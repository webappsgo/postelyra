// Package backup creates and verifies portable postelyra backups.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"

	"github.com/webappsgo/postelyra/src/paths"
)

const (
	archiveVersion = "1.0.0"
	argonMemoryKiB = 64 * 1024
	argonTime      = 3
	argonThreads   = 4
	keyBytes       = 32
	maxHeaderBytes = 5 + 16 + 4 + 4 + 1 + 12 + 8
)

var archiveMagic = []byte("BKUP1")

// ErrBaseMissing identifies an incremental whose full backup is absent.
var ErrBaseMissing = errors.New("ERR_BASE_MISSING")

// ErrBaseCorrupt identifies an invalid incremental base backup.
var ErrBaseCorrupt = errors.New("ERR_BASE_CORRUPT")

// Options describes a point-in-time backup. SQLite database snapshots are
// included; remote database table images are intentionally excluded.
type Options struct {
	Paths          *paths.Paths
	ProjectName    string
	AppVersion     string
	CreatedBy      string
	ConfigFile     string
	Driver         string
	Database       *database.DB
	Password       string
	ComplianceMode bool
	IncludeSSL     bool
	IncludeData    bool
	// ReferencedFiles maps archive-relative names to files referenced by TLS,
	// identity-provider, or other external connection configuration.
	ReferencedFiles map[string]string
	// ExternalCert and ExternalKey are custom panel TLS files outside Config/ssl.
	ExternalCert string
	ExternalKey  string
	// Filename may be a bare filename. Empty uses the manual backup timestamp.
	Filename string
	// SnapshotAt pins manifest timestamps for a coordinated backup run.
	SnapshotAt time.Time
}

// Limits bound archive expansion and parsing. Zero values use conservative
// package defaults.
type Limits struct {
	MaxArchiveBytes  int64
	MaxExpandedBytes int64
	MaxFileBytes     int64
	MaxFiles         int
	MaxManifestBytes int64
	MaxPathLength    int
}

// ConfiguredRestoreLimits parses the server.restore limits. Invalid values
// fall back to the documented restore defaults and are reported to operators.
func ConfiguredRestoreLimits(maxArchiveSize, maxExpandedSize string, maxFiles, maxPathLength int) Limits {
	if maxFiles < 0 {
		slog.Warn("invalid restore file-count limit; using default", "setting", "server.restore.max_files", "value", maxFiles, "default", 1_000_000)
	}
	if maxPathLength < 0 {
		slog.Warn("invalid restore path-length limit; using default", "setting", "server.restore.max_path_length", "value", maxPathLength, "default", 4096)
	}
	limits := Limits{MaxFiles: maxFiles, MaxPathLength: maxPathLength}
	limits.MaxArchiveBytes = configuredSize("server.restore.max_archive_size", maxArchiveSize, 20<<30)
	limits.MaxExpandedBytes = configuredSize("server.restore.max_expanded_size", maxExpandedSize, 50<<30)
	return normalizedLimits(limits)
}

func configuredSize(name, value string, fallback int64) int64 {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	text := strings.ToUpper(strings.TrimSpace(value))
	multiplier := int64(1)
	for suffix, factor := range map[string]int64{"KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40} {
		if strings.HasSuffix(text, suffix) {
			text = strings.TrimSpace(strings.TrimSuffix(text, suffix))
			multiplier = factor
			break
		}
	}
	number, err := strconv.ParseInt(text, 10, 64)
	if err != nil || number <= 0 || number > math.MaxInt64/multiplier {
		slog.Warn("invalid restore size limit; using default", "setting", name, "value", value, "default_bytes", fallback)
		return fallback
	}
	return number * multiplier
}

// FileEntry records the content hash of one regular archive file.
type FileEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime_unix_nano,omitempty"`
	SHA256  string `json:"sha256"`
}

// Manifest describes the archive and its contents. Passwords and encryption
// key material are never placed in this structure.
type Manifest struct {
	Version          string      `json:"version"`
	CreatedAt        time.Time   `json:"created_at"`
	CreatedBy        string      `json:"created_by,omitempty"`
	AppVersion       string      `json:"app_version"`
	Contents         []string    `json:"contents"`
	Encrypted        bool        `json:"encrypted"`
	EncryptionMethod string      `json:"encryption_method,omitempty"`
	Checksum         string      `json:"checksum"`
	Type             string      `json:"type"`
	SnapshotAt       time.Time   `json:"snapshot_at"`
	SHA256           string      `json:"sha256"`
	Files            []FileEntry `json:"files"`
	BaseBackup       string      `json:"base_backup,omitempty"`
	BaseSHA256       string      `json:"base_sha256,omitempty"`
	Deleted          []string    `json:"deleted,omitempty"`
}

type archiveFile struct {
	name    string
	data    []byte
	mode    os.FileMode
	modTime time.Time
}

// Snapshot is an immutable in-memory view that can produce a full and
// incremental archive from the same captured state.
type Snapshot struct {
	options Options
	at      time.Time
	files   []archiveFile
}

// CapturedAt returns the UTC point-in-time represented by this snapshot.
func (s *Snapshot) CapturedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.at
}

// Capture reads application files and SQLite snapshots once for a coordinated backup run.
func Capture(ctx context.Context, opts Options) (*Snapshot, error) {
	opts, err := prepareOptions(opts)
	if err != nil {
		return nil, err
	}
	snapshotAt := opts.SnapshotAt.UTC()
	if snapshotAt.IsZero() {
		snapshotAt = time.Now().UTC()
	}
	files, err := collectFiles(ctx, opts, snapshotAt)
	if err != nil {
		return nil, err
	}
	return &Snapshot{options: opts, at: snapshotAt, files: files}, nil
}

// Create writes a full backup, verifies it, and returns its absolute path.
// The unencrypted tar.gz is held in memory and is never written to disk.
func Create(ctx context.Context, opts Options) (string, error) {
	snapshot, err := Capture(ctx, opts)
	if err != nil {
		return "", err
	}
	return snapshot.CreateFull(ctx, opts.Filename)
}

func prepareOptions(opts Options) (Options, error) {
	if opts.Paths == nil {
		return opts, errors.New("backup paths are required")
	}
	pathsCopy := *opts.Paths
	opts.Paths = &pathsCopy
	if strings.TrimSpace(opts.Paths.Backup) == "" {
		return opts, errors.New("backup directory path is required")
	}
	if opts.ProjectName == "" {
		opts.ProjectName = "postelyra"
	}
	if opts.ComplianceMode && opts.Password == "" {
		return opts, errors.New("compliance mode requires an encrypted backup password")
	}
	if opts.Driver == "" {
		opts.Driver = "sqlite"
	}
	if opts.ConfigFile == "" {
		opts.ConfigFile = filepath.Join(opts.Paths.Config, "server.yml")
	}
	if err := os.MkdirAll(opts.Paths.Backup, 0700); err != nil {
		return opts, fmt.Errorf("create backup directory: %w", err)
	}
	if err := os.Chmod(opts.Paths.Backup, 0700); err != nil {
		return opts, fmt.Errorf("protect backup directory: %w", err)
	}
	return opts, nil
}

// CreateFull writes a verified full archive from this snapshot.
func (s *Snapshot) CreateFull(ctx context.Context, filename string) (string, error) {
	if s == nil {
		return "", errors.New("backup snapshot is required")
	}
	opts := s.options
	if filename != "" {
		opts.Filename = filename
	}
	_, tarBytes, err := makeArchive(s.files, s.at, opts)
	if err != nil {
		return "", err
	}
	archiveBytes := tarBytes
	if opts.Password != "" {
		archiveBytes, err = encryptArchive(tarBytes, opts.Password)
		if err != nil {
			return "", err
		}
	}
	archiveName := opts.Filename
	if archiveName == "" {
		archiveName = fmt.Sprintf("%s_backup_%s.tar.gz", safeName(opts.ProjectName), s.at.Format("2006-01-02_150405"))
	}
	target, err := backupTarget(opts.Paths.Backup, archiveName, opts.Password)
	if err != nil {
		return "", err
	}
	if err := atomicWrite(target, archiveBytes, 0600); err != nil {
		return "", err
	}
	if _, err := Verify(ctx, target, opts.Password, Limits{}); err != nil {
		_ = os.Remove(target)
		return "", fmt.Errorf("verify newly created backup: %w", err)
	}
	stage, err := os.MkdirTemp(opts.Paths.Backup, ".verify-*")
	if err != nil {
		_ = os.Remove(target)
		return "", fmt.Errorf("create verification staging directory: %w", err)
	}
	if err := os.Remove(stage); err != nil {
		_ = os.Remove(target)
		return "", err
	}
	if _, err := Extract(ctx, target, opts.Password, stage, Limits{}); err != nil {
		_ = os.Remove(target)
		return "", fmt.Errorf("test backup content extraction: %w", err)
	}
	if err := os.RemoveAll(stage); err != nil {
		_ = os.RemoveAll(stage)
		_ = os.Remove(target)
		return "", fmt.Errorf("remove backup verification files: %w", err)
	}
	return target, nil
}

// CreateIncremental writes a cumulative differential archive against a full
// backup. Options.SnapshotAt lets a caller use the same T0 for this and a full.
func CreateIncremental(ctx context.Context, opts Options, baseFilename string) (string, error) {
	snapshot, err := Capture(ctx, opts)
	if err != nil {
		return "", err
	}
	return snapshot.CreateIncremental(ctx, baseFilename, opts.Filename)
}

// CreateIncremental writes a differential archive from this exact snapshot.
func (s *Snapshot) CreateIncremental(ctx context.Context, baseFilename, filename string) (string, error) {
	if s == nil {
		return "", errors.New("backup snapshot is required")
	}
	opts := s.options
	if filename != "" {
		opts.Filename = filename
	}
	backupDir, err := filepath.Abs(opts.Paths.Backup)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(baseFilename) {
		baseFilename = filepath.Join(backupDir, baseFilename)
	}
	baseFilename, err = filepath.Abs(baseFilename)
	if err != nil {
		return "", err
	}
	if filepath.Dir(baseFilename) != backupDir || filepath.Base(baseFilename) == "." || filepath.Base(baseFilename) == ".." {
		return "", errors.New("incremental base must be a file in the backup directory")
	}
	baseManifest, err := Verify(ctx, baseFilename, opts.Password, Limits{})
	if err != nil {
		return "", fmt.Errorf("verify incremental base: %w", err)
	}
	if baseManifest.Type != "full" {
		return "", errors.New("incremental backup base must be a full backup")
	}
	baseSHA256, err := hashBackup(baseFilename)
	if err != nil {
		return "", fmt.Errorf("hash incremental base: %w", err)
	}
	baseFiles := make(map[string]FileEntry, len(baseManifest.Files))
	for _, file := range baseManifest.Files {
		baseFiles[file.Path] = file
	}
	changed := make([]archiveFile, 0, len(s.files))
	for _, file := range s.files {
		digest := sha256.Sum256(file.data)
		base, exists := baseFiles[file.name]
		modified := base.ModTime != file.modTime.UTC().UnixNano()
		if file.name == "server.db" || file.name == "users.db" {
			modified = false
		}
		if !exists || base.Size != int64(len(file.data)) || modified || !strings.EqualFold(base.SHA256, hex.EncodeToString(digest[:])) {
			changed = append(changed, file)
		}
		delete(baseFiles, file.name)
	}
	deleted := make([]string, 0, len(baseFiles))
	for name := range baseFiles {
		deleted = append(deleted, name)
	}
	sort.Strings(deleted)
	baseName := filepath.Base(baseFilename)
	_, archiveBytes, err := makeArchiveOfType(changed, s.at, opts, "incremental", baseName, baseSHA256, deleted)
	if err != nil {
		return "", err
	}
	if opts.Password != "" {
		archiveBytes, err = encryptArchive(archiveBytes, opts.Password)
		if err != nil {
			return "", err
		}
	}
	archiveName := opts.Filename
	if archiveName == "" {
		archiveName = safeName(opts.ProjectName) + "-daily.tar.gz"
	}
	target, err := backupTarget(opts.Paths.Backup, archiveName, opts.Password)
	if err != nil {
		return "", err
	}
	if err := writeVerifiedReplacement(ctx, target, archiveBytes, opts.Password, Limits{}); err != nil {
		return "", err
	}
	return target, nil
}

func collectFiles(ctx context.Context, opts Options, snapshot time.Time) ([]archiveFile, error) {
	files := make([]archiveFile, 0)
	configRoot := opts.Paths.Config
	if err := addFile(ctx, &files, opts.ConfigFile, "server.yml", 0600); err != nil {
		return nil, fmt.Errorf("include server.yml: %w", err)
	}
	if err := addApplicationSecrets(ctx, &files, opts.Database); err != nil {
		return nil, fmt.Errorf("include application secrets: %w", err)
	}
	for _, item := range []struct{ source, name string }{
		{config.ConfigAreaDirectory(configRoot), "server.d"},
		{filepath.Join(configRoot, "template"), "template"},
		{filepath.Join(configRoot, "security"), "security"},
	} {
		if err := addPath(ctx, &files, item.source, item.name); err != nil {
			return nil, err
		}
	}
	if err := addRedactedSecretsFile(ctx, &files, filepath.Join(configRoot, "secrets.yml")); err != nil {
		return nil, fmt.Errorf("include redacted secrets.yml: %w", err)
	}
	if opts.Paths.Data != "" {
		if err := addPath(ctx, &files, filepath.Join(opts.Paths.Data, "assets"), "assets"); err != nil {
			return nil, err
		}
	}
	if opts.IncludeSSL {
		if err := addPath(ctx, &files, opts.Paths.SSL, "ssl"); err != nil {
			return nil, err
		}
	}
	if opts.IncludeData {
		if err := addPath(ctx, &files, opts.Paths.Data, "data"); err != nil {
			return nil, err
		}
	}
	for name, source := range opts.ReferencedFiles {
		archiveName := path.Clean(name)
		if archiveName == "." || strings.HasPrefix(archiveName, "../") || strings.HasPrefix(archiveName, "/") {
			return nil, fmt.Errorf("invalid referenced-file archive path %q", name)
		}
		if err := addFile(ctx, &files, source, path.Join("connection-tls", archiveName), 0600); err != nil {
			return nil, fmt.Errorf("include referenced file %q: %w", name, err)
		}
	}
	if opts.ExternalCert != "" || opts.ExternalKey != "" {
		for _, item := range []struct{ src, dst string }{{opts.ExternalCert, "ssl-external/cert.pem"}, {opts.ExternalKey, "ssl-external/key.pem"}} {
			if item.src == "" {
				continue
			}
			if err := addFile(ctx, &files, item.src, item.dst, 0600); err != nil {
				return nil, fmt.Errorf("include external TLS file: %w", err)
			}
		}
	}
	if opts.Driver == "sqlite" {
		if opts.Database == nil {
			return nil, errors.New("local SQLite database store is required")
		}
		serverSnapshot, err := opts.Database.SnapshotServer(ctx)
		if err != nil {
			return nil, err
		}
		if err := addDatabaseSnapshot(&files, "server.db", serverSnapshot, snapshot); err != nil {
			return nil, err
		}
		usersSnapshot, err := opts.Database.SnapshotUsers(ctx)
		if err != nil {
			return nil, err
		}
		if err := addDatabaseSnapshot(&files, "users.db", usersSnapshot, snapshot); err != nil {
			return nil, err
		}
	} else {
		slog.Info("remote database is not included in backup", "driver", opts.Driver)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	return files, nil
}

func addDatabaseSnapshot(files *[]archiveFile, name string, data []byte, snapshot time.Time) error {
	if len(data) == 0 {
		return fmt.Errorf("local SQLite snapshot for %s is empty", name)
	}
	*files = append(*files, archiveFile{name: name, data: data, mode: 0600, modTime: snapshot.UTC()})
	return nil
}

func addRedactedSecretsFile(ctx context.Context, files *[]archiveFile, source string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing non-regular backup input %s", source)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	data, err = redactBackupSecrets(data)
	if err != nil {
		return err
	}
	*files = append(*files, archiveFile{name: "secrets.yml", data: data, mode: 0600, modTime: info.ModTime().UTC()})
	return nil
}

func redactBackupSecrets(data []byte) ([]byte, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("parse secrets.yml: %w", err)
	}
	if len(document.Content) == 0 {
		return data, nil
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("secrets.yml root must be a mapping")
	}
	for _, keyPath := range [][]string{{"server", "token"}, {"server", "backup", "encryption_password"}} {
		parent := root
		for _, key := range keyPath[:len(keyPath)-1] {
			if parent.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("secrets.yml %s must be a mapping", strings.Join(keyPath[:len(keyPath)-1], "."))
			}
			parent = backupYAMLMapValue(parent, key)
			if parent == nil {
				break
			}
		}
		if parent == nil {
			continue
		}
		if parent.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("secrets.yml %s must be a mapping", strings.Join(keyPath[:len(keyPath)-1], "."))
		}
		secret := backupYAMLMapValue(parent, keyPath[len(keyPath)-1])
		if secret != nil {
			secret.Kind = yaml.ScalarNode
			secret.Tag = "!!str"
			secret.Value = ""
			secret.Content = nil
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, fmt.Errorf("encode redacted secrets.yml: %w", err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("secrets.yml contains multiple YAML documents")
		}
		return nil, fmt.Errorf("parse trailing secrets.yml content: %w", err)
	}
	return encoded, nil
}

func backupYAMLMapValue(mapping *yaml.Node, key string) *yaml.Node {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func addPath(ctx context.Context, files *[]archiveFile, source, archiveRoot string) error {
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %s: %w", source, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to follow symlink %s", source)
	}
	if !info.IsDir() {
		return addFile(ctx, files, source, archiveRoot, 0)
	}
	return filepath.WalkDir(source, func(filename string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to follow symlink %s", filename)
		}
		rel, err := filepath.Rel(source, filename)
		if err != nil {
			return err
		}
		name := archiveRoot
		if rel != "." {
			name = path.Join(archiveRoot, filepath.ToSlash(rel))
		}
		if entry.IsDir() {
			return nil
		}
		return addFile(ctx, files, filename, name, 0)
	})
}

func addFile(ctx context.Context, files *[]archiveFile, source, name string, forcedMode os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") || strings.Contains(clean, "\\") {
		return fmt.Errorf("unsafe backup path %q", name)
	}
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular backup input %s", source)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	mode := info.Mode().Perm()
	if forcedMode != 0 {
		mode = forcedMode
	}
	*files = append(*files, archiveFile{name: clean, data: data, mode: mode, modTime: info.ModTime().UTC()})
	return nil
}

func makeArchive(files []archiveFile, snapshot time.Time, opts Options) (Manifest, []byte, error) {
	return makeArchiveOfType(files, snapshot, opts, "full", "", "", nil)
}

func makeArchiveOfType(files []archiveFile, snapshot time.Time, opts Options, archiveType, baseBackup, baseSHA256 string, deleted []string) (Manifest, []byte, error) {
	for _, file := range files {
		if file.name == "manifest.json" {
			return Manifest{}, nil, errors.New("backup input collides with reserved manifest.json path")
		}
	}
	manifest := Manifest{
		Version: archiveVersion, CreatedAt: snapshot, AppVersion: opts.AppVersion,
		CreatedBy: opts.CreatedBy, Type: archiveType, SnapshotAt: snapshot.UTC(),
		BaseBackup: baseBackup, BaseSHA256: baseSHA256, Deleted: deleted,
		Contents: make([]string, 0, len(files)), Files: make([]FileEntry, 0, len(files)),
	}
	if opts.Password != "" {
		manifest.Encrypted = true
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	for _, file := range files {
		digest := sha256.Sum256(file.data)
		manifest.Contents = append(manifest.Contents, file.name)
		modifiedAt := file.modTime
		if modifiedAt.IsZero() {
			modifiedAt = snapshot
		}
		manifest.Files = append(manifest.Files, FileEntry{Path: file.name, Size: int64(len(file.data)), ModTime: modifiedAt.UTC().UnixNano(), SHA256: hex.EncodeToString(digest[:])})
	}
	checksum, err := manifestChecksum(manifest.Files)
	if err != nil {
		return Manifest{}, nil, err
	}
	manifest.Checksum, manifest.SHA256 = "sha256:"+checksum, "sha256:"+checksum
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("encode backup manifest: %w", err)
	}
	var output bytes.Buffer
	gz := gzip.NewWriter(&output)
	tw := tar.NewWriter(gz)
	for _, file := range files {
		modifiedAt := file.modTime
		if modifiedAt.IsZero() {
			modifiedAt = snapshot
		}
		header := &tar.Header{Name: file.name, Mode: int64(file.mode), Size: int64(len(file.data)), ModTime: modifiedAt, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(header); err != nil {
			return Manifest{}, nil, fmt.Errorf("write backup header %s: %w", file.name, err)
		}
		if _, err := tw.Write(file.data); err != nil {
			return Manifest{}, nil, fmt.Errorf("write backup file %s: %w", file.name, err)
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(manifestBytes)), ModTime: snapshot, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return Manifest{}, nil, err
	}
	if _, err := tw.Write(manifestBytes); err != nil {
		return Manifest{}, nil, err
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, nil, err
	}
	if err := gz.Close(); err != nil {
		return Manifest{}, nil, err
	}
	return manifest, output.Bytes(), nil
}

// Verify validates the archive, manifest, all file hashes, and encryption
// without changing any application paths.
func Verify(ctx context.Context, filename, password string, limits Limits) (Manifest, error) {
	var manifest Manifest
	info, err := os.Lstat(filename)
	if err != nil {
		return manifest, fmt.Errorf("open backup: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return manifest, errors.New("backup path must be a regular file")
	}
	limits = normalizedLimits(limits)
	if info.Size() <= 0 || info.Size() > limits.MaxArchiveBytes {
		return manifest, errors.New("backup archive size is invalid or exceeds the configured limit")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return manifest, fmt.Errorf("read backup: %w", err)
	}
	manifest, err = verifyBytes(ctx, data, password, limits)
	if err != nil {
		return manifest, err
	}
	if manifest.Type == "incremental" {
		if err := verifyIncrementalBase(ctx, filename, manifest, password, limits); err != nil {
			return Manifest{}, err
		}
	}
	return manifest, nil
}

// PasswordMatchesArchive compares a password against an encrypted archive's
// cleartext key ID without decrypting or trusting its manifest.
func PasswordMatchesArchive(filename, password string) (bool, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("backup encryption header is missing or invalid")
	}
	file, err := os.Open(filename)
	if err != nil {
		return false, err
	}
	defer common.CloseOnReturn(file, "close backup header file")
	prefix := make([]byte, 2)
	if _, err := io.ReadFull(file, prefix); err != nil {
		return false, errors.New("backup encryption header is truncated")
	}
	if prefix[0] == 0x1f && prefix[1] == 0x8b {
		return password == "", nil
	}
	if info.Size() < int64(maxHeaderBytes) {
		return false, errors.New("backup encryption header is truncated")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	header := make([]byte, maxHeaderBytes)
	if _, err := io.ReadFull(file, header); err != nil {
		return false, errors.New("backup encryption header is truncated")
	}
	if !bytes.HasPrefix(header, archiveMagic) {
		return false, errors.New("backup encryption header is invalid")
	}
	offset := len(archiveMagic)
	salt := header[offset : offset+16]
	offset += 16
	memory := binary.BigEndian.Uint32(header[offset : offset+4])
	offset += 4
	iterations := binary.BigEndian.Uint32(header[offset : offset+4])
	offset += 4
	threads := header[offset]
	offset++
	offset += 12
	claimedID := header[offset : offset+8]
	if memory < 8*1024 || memory > 256*1024 || iterations == 0 || iterations > 10 || threads == 0 || threads > 8 {
		return false, errors.New("encrypted backup uses unsafe Argon2id parameters")
	}
	if password == "" {
		return false, nil
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memory, threads, keyBytes)
	return hmac.Equal(claimedID, []byte(keyID(key))), nil
}

func verifyIncrementalBase(ctx context.Context, incrementalFilename string, manifest Manifest, password string, limits Limits) error {
	baseFilename := filepath.Join(filepath.Dir(incrementalFilename), manifest.BaseBackup)
	info, err := os.Lstat(baseFilename)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: incremental base backup is missing", ErrBaseMissing)
	}
	if err != nil {
		return fmt.Errorf("%w: inspect incremental base: %v", ErrBaseCorrupt, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: incremental base is not a regular file", ErrBaseCorrupt)
	}
	limits = normalizedLimits(limits)
	if info.Size() <= 0 || info.Size() > limits.MaxArchiveBytes {
		return fmt.Errorf("%w: incremental base size is invalid", ErrBaseCorrupt)
	}
	baseData, err := os.ReadFile(baseFilename)
	if err != nil {
		return fmt.Errorf("%w: read incremental base: %v", ErrBaseCorrupt, err)
	}
	baseManifest, err := verifyBytes(ctx, baseData, password, limits)
	if err != nil {
		return fmt.Errorf("%w: incremental base is invalid: %v", ErrBaseCorrupt, err)
	}
	if baseManifest.Type != "full" {
		return fmt.Errorf("%w: incremental base is not a full backup", ErrBaseCorrupt)
	}
	digest, err := hashBackup(baseFilename)
	if err != nil {
		return fmt.Errorf("%w: hash incremental base: %v", ErrBaseCorrupt, err)
	}
	if !strings.EqualFold(digest, manifest.BaseSHA256) {
		return fmt.Errorf("%w: incremental base checksum does not match", ErrBaseCorrupt)
	}
	return nil
}

func hashBackup(filename string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer common.CloseOnReturn(file, "close backup hash file")
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func backupTarget(directory, filename, password string) (string, error) {
	if filepath.Base(filename) != filename || filename == "." || filename == ".." {
		return "", errors.New("backup filename must be a plain filename")
	}
	if password != "" {
		if !strings.HasSuffix(filename, ".enc") {
			if !strings.HasSuffix(filename, ".tar.gz") {
				return "", errors.New("backup filename must end in .tar.gz")
			}
			filename += ".enc"
		}
		if !strings.HasSuffix(filename, ".tar.gz.enc") {
			return "", errors.New("encrypted backup filename must end in .tar.gz.enc")
		}
	} else if !strings.HasSuffix(filename, ".tar.gz") || strings.HasSuffix(filename, ".enc") {
		return "", errors.New("unencrypted backup filename must end in .tar.gz")
	}
	return filepath.Join(directory, filename), nil
}

func writeVerifiedReplacement(ctx context.Context, target string, data []byte, password string, limits Limits) error {
	directory := filepath.Dir(target)
	temp, err := os.CreateTemp(directory, ".incremental-*.tmp")
	if err != nil {
		return fmt.Errorf("create incremental temporary archive: %w", err)
	}
	tempName := temp.Name()
	defer common.RemoveOnReturn(tempName, "remove temporary incremental backup")
	if err := temp.Chmod(0600); err != nil {
		common.CloseOnReturn(temp, "close failed temporary incremental backup")
		return err
	}
	if _, err := temp.Write(data); err != nil {
		common.CloseOnReturn(temp, "close temporary incremental backup after write failure")
		return fmt.Errorf("write incremental archive: %w", err)
	}
	if err := temp.Sync(); err != nil {
		common.CloseOnReturn(temp, "close temporary incremental backup after sync failure")
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if _, err := Verify(ctx, tempName, password, limits); err != nil {
		return fmt.Errorf("verify incremental archive: %w", err)
	}
	stage, err := os.MkdirTemp(directory, ".incremental-verify-*")
	if err != nil {
		return err
	}
	defer common.RemoveAllOnReturn(stage, "remove incremental verification stage")
	if _, err := Extract(ctx, tempName, password, filepath.Join(stage, "contents"), limits); err != nil {
		return fmt.Errorf("test incremental archive extraction: %w", err)
	}
	if existing, err := os.Lstat(target); err == nil && (existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular()) {
		return errors.New("incremental destination must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tempName, target); err != nil {
		return fmt.Errorf("publish incremental backup: %w", err)
	}
	directoryFile, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(directoryFile, "sync backup directory")
	return directoryFile.Sync()
}

func verifyBytes(ctx context.Context, archiveBytes []byte, password string, limits Limits) (Manifest, error) {
	var manifest Manifest
	plain, encrypted, err := decodeEncrypted(archiveBytes, password)
	if err != nil {
		return manifest, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return manifest, fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer common.CloseOnReturn(gz, "close backup archive reader")
	tr := tar.NewReader(gz)
	actual := make(map[string]FileEntry)
	var total int64
	manifestSeen := false
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return manifest, err
		}
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return manifest, fmt.Errorf("read backup tar: %w", err)
		}
		if count >= limits.MaxFiles+1 {
			return manifest, errors.New("backup contains too many files")
		}
		name, err := safeArchiveName(header.Name, limits.MaxPathLength)
		if err != nil {
			return manifest, err
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != 0 {
			return manifest, fmt.Errorf("backup contains unsupported entry type at %q", header.Name)
		}
		if header.Size < 0 || header.Size > limits.MaxFileBytes || total > limits.MaxExpandedBytes-header.Size {
			return manifest, errors.New("backup expansion exceeds configured limits")
		}
		total += header.Size
		if name == "manifest.json" {
			if manifestSeen || header.Size > limits.MaxManifestBytes {
				return manifest, errors.New("backup manifest is duplicated or too large")
			}
			fileData, err := io.ReadAll(io.LimitReader(tr, limits.MaxManifestBytes+1))
			if err != nil || int64(len(fileData)) != header.Size {
				return manifest, errors.New("read archive manifest: invalid size")
			}
			if err := json.Unmarshal(fileData, &manifest); err != nil {
				return manifest, fmt.Errorf("invalid backup manifest: %w", err)
			}
			manifestSeen = true
			continue
		}
		if _, duplicate := actual[name]; duplicate {
			return manifest, fmt.Errorf("backup contains duplicate path %q", name)
		}
		hasher := sha256.New()
		written, err := io.CopyN(hasher, tr, header.Size)
		if err != nil || written != header.Size {
			return manifest, fmt.Errorf("read archive file %q: invalid size", name)
		}
		actual[name] = FileEntry{Path: name, Size: header.Size, ModTime: header.ModTime.UTC().UnixNano(), SHA256: hex.EncodeToString(hasher.Sum(nil))}
	}
	if err := gz.Close(); err != nil {
		return manifest, fmt.Errorf("validate gzip trailer: %w", err)
	}
	if !manifestSeen {
		return manifest, errors.New("backup manifest is missing")
	}
	if manifest.Version != archiveVersion || manifest.Type != "full" && manifest.Type != "incremental" {
		return manifest, errors.New("backup manifest version or type is unsupported")
	}
	if manifest.Type == "full" {
		if manifest.BaseBackup != "" || manifest.BaseSHA256 != "" || len(manifest.Deleted) > 0 {
			return manifest, errors.New("full backup manifest contains incremental metadata")
		}
	} else {
		if manifest.BaseBackup == "" || manifest.BaseBackup == "." || manifest.BaseBackup == ".." || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup || strings.ContainsAny(manifest.BaseBackup, `/\\`) {
			return manifest, errors.New("incremental backup manifest has an invalid base filename")
		}
		if decoded, err := hex.DecodeString(manifest.BaseSHA256); err != nil || len(decoded) != sha256.Size {
			return manifest, errors.New("incremental backup manifest has an invalid base checksum")
		}
		deleted := make(map[string]bool, len(manifest.Deleted))
		for _, deletedPath := range manifest.Deleted {
			name, err := safeArchiveName(deletedPath, limits.MaxPathLength)
			if err != nil || name == "manifest.json" || deleted[name] {
				return manifest, errors.New("incremental backup manifest has an invalid deleted path")
			}
			if _, changed := actual[name]; changed {
				return manifest, fmt.Errorf("incremental backup both changes and deletes %q", name)
			}
			deleted[name] = true
		}
	}
	if manifest.Encrypted != encrypted || encrypted && manifest.EncryptionMethod != "AES-256-GCM" {
		return manifest, errors.New("backup encryption metadata does not match the archive")
	}
	if err := checkManifestFiles(manifest.Files, actual, limits.MaxPathLength); err != nil {
		return manifest, err
	}
	if len(manifest.Contents) != len(manifest.Files) {
		return manifest, errors.New("backup manifest contents do not match its file list")
	}
	listed := make(map[string]bool, len(manifest.Contents))
	for _, item := range manifest.Contents {
		name, err := safeArchiveName(item, limits.MaxPathLength)
		if err != nil || listed[name] {
			return manifest, errors.New("backup manifest contains an invalid contents entry")
		}
		listed[name] = true
	}
	for _, item := range manifest.Files {
		if !listed[item.Path] {
			return manifest, fmt.Errorf("backup manifest omits %q from contents", item.Path)
		}
	}
	checksum, err := manifestChecksum(manifest.Files)
	if err != nil {
		return manifest, err
	}
	if manifest.Checksum != "sha256:"+checksum || manifest.SHA256 != "sha256:"+checksum {
		return manifest, errors.New("backup checksum does not match the manifest")
	}
	return manifest, nil
}

// Extract verifies and extracts an archive to a new private directory. It
// never overwrites an existing destination; callers can atomically apply the
// staged tree only after verification succeeds.
func Extract(ctx context.Context, filename, password, destination string, limits Limits) (Manifest, error) {
	manifest, err := Verify(ctx, filename, password, limits)
	if err != nil {
		return Manifest{}, err
	}
	limits = normalizedLimits(limits)
	if manifest.Type == "incremental" {
		basePath := filepath.Join(filepath.Dir(filename), manifest.BaseBackup)
		baseManifest, err := Verify(ctx, basePath, password, limits)
		if err != nil {
			return Manifest{}, err
		}
		if err := validateCombinedIncrementalLimits(baseManifest, manifest, limits); err != nil {
			return Manifest{}, err
		}
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		return Manifest{}, fmt.Errorf("create restore staging directory: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(destination)
		}
	}()
	if manifest.Type == "incremental" {
		base := filepath.Join(filepath.Dir(filename), manifest.BaseBackup)
		if err := extractArchiveContents(ctx, base, password, destination, limits, false); err != nil {
			return Manifest{}, fmt.Errorf("extract incremental base: %w", err)
		}
		if err := extractArchiveContents(ctx, filename, password, destination, limits, true); err != nil {
			return Manifest{}, fmt.Errorf("apply incremental archive: %w", err)
		}
		for _, deleted := range manifest.Deleted {
			target := filepath.Join(destination, filepath.FromSlash(deleted))
			if !within(destination, target) {
				return Manifest{}, fmt.Errorf("deleted path escapes restore directory: %q", deleted)
			}
			info, err := os.Lstat(target)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return Manifest{}, fmt.Errorf("cannot safely remove deleted backup path %q", deleted)
			}
			if err := os.Remove(target); err != nil {
				return Manifest{}, fmt.Errorf("remove deleted backup path %q: %w", deleted, err)
			}
		}
	} else if err := extractArchiveContents(ctx, filename, password, destination, limits, false); err != nil {
		return Manifest{}, err
	}
	cleanup = false
	return manifest, nil
}

func validateCombinedIncrementalLimits(base, incremental Manifest, limits Limits) error {
	files := make(map[string]int64, len(base.Files)+len(incremental.Files))
	for _, file := range base.Files {
		files[file.Path] = file.Size
	}
	for _, file := range incremental.Files {
		files[file.Path] = file.Size
	}
	for _, name := range incremental.Deleted {
		delete(files, name)
	}
	if len(files) > limits.MaxFiles {
		return errors.New("restored backup contains too many files")
	}
	var total int64
	for _, size := range files {
		if size < 0 || size > limits.MaxFileBytes || total > limits.MaxExpandedBytes-size {
			return errors.New("combined backup expansion exceeds configured limits")
		}
		total += size
	}
	return nil
}

func extractArchiveContents(ctx context.Context, filename, password, destination string, limits Limits, replace bool) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return err
	}
	plain, _, err := decodeEncrypted(data, password)
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(gz, "close extracted backup reader")
	tr := tar.NewReader(gz)
	var total int64
	count := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		count++
		if count > limits.MaxFiles+1 {
			return errors.New("backup contains too many files")
		}
		name, err := safeArchiveName(header.Name, limits.MaxPathLength)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, filepath.FromSlash(name))
		if !within(destination, target) {
			return fmt.Errorf("backup path escapes restore directory: %q", name)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != 0 {
			return fmt.Errorf("backup contains unsupported entry type at %q", name)
		}
		if header.Size < 0 || header.Size > limits.MaxFileBytes || total > limits.MaxExpandedBytes-header.Size {
			return errors.New("backup expansion exceeds configured limits")
		}
		total += header.Size
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		mode := os.FileMode(header.Mode).Perm() & 0700
		if name == "server.yml" || name == "secrets.yml" || strings.HasSuffix(name, ".key") || strings.Contains(name, "ssl/") {
			mode = 0600
		}
		if mode == 0 {
			mode = 0600
		}
		flags := os.O_CREATE | os.O_WRONLY
		if replace {
			flags |= os.O_TRUNC
			if info, err := os.Lstat(target); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
				return fmt.Errorf("restore target %q is not a regular file", name)
			} else if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else {
			flags |= os.O_EXCL
		}
		file, err := os.OpenFile(target, flags, mode)
		if err != nil {
			return fmt.Errorf("create restore file %q: %w", name, err)
		}
		written, copyErr := io.CopyN(file, tr, header.Size)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || written != header.Size {
			return fmt.Errorf("extract archive file %q: %w", name, errors.Join(copyErr, closeErr))
		}
	}
	return nil
}

// Restore is an explicit alias for staged extraction. Existing application
// state is never overwritten by this package.
func Restore(ctx context.Context, filename, password, stagingDirectory string, limits Limits) (Manifest, error) {
	return Extract(ctx, filename, password, stagingDirectory, limits)
}

func encryptArchive(plain []byte, password string) ([]byte, error) {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, keyBytes)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	header := make([]byte, maxHeaderBytes)
	offset := copy(header, archiveMagic)
	offset += copy(header[offset:], salt)
	binary.BigEndian.PutUint32(header[offset:offset+4], argonMemoryKiB)
	offset += 4
	binary.BigEndian.PutUint32(header[offset:offset+4], argonTime)
	offset += 4
	header[offset] = argonThreads
	offset++
	offset += copy(header[offset:], nonce)
	copy(header[offset:], keyID(key))
	return append(header, aead.Seal(nil, nonce, plain, header)...), nil
}

func decodeEncrypted(input []byte, password string) ([]byte, bool, error) {
	if !bytes.HasPrefix(input, archiveMagic) {
		if len(input) >= 2 && input[0] == 0x1f && input[1] == 0x8b {
			return input, false, nil
		}
		return nil, false, errors.New("invalid backup format")
	}
	if len(input) < maxHeaderBytes+16 {
		return nil, true, errors.New("encrypted backup header is truncated")
	}
	if password == "" {
		return nil, true, errors.New("encrypted backup requires a password")
	}
	offset := len(archiveMagic)
	salt := input[offset : offset+16]
	offset += 16
	memory := binary.BigEndian.Uint32(input[offset : offset+4])
	offset += 4
	iterations := binary.BigEndian.Uint32(input[offset : offset+4])
	offset += 4
	threads := input[offset]
	offset++
	nonce := input[offset : offset+12]
	offset += 12
	claimedID := input[offset : offset+8]
	if memory < 8*1024 || memory > 256*1024 || iterations == 0 || iterations > 10 || threads == 0 || threads > 8 {
		return nil, true, errors.New("encrypted backup uses unsafe Argon2id parameters")
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memory, threads, keyBytes)
	if !hmac.Equal(claimedID, []byte(keyID(key))) {
		return nil, true, errors.New("invalid backup password")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, true, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, true, err
	}
	plain, err := aead.Open(nil, nonce, input[maxHeaderBytes:], input[:maxHeaderBytes])
	if err != nil {
		return nil, true, errors.New("encrypted backup integrity check failed")
	}
	return plain, true, nil
}

func keyID(key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	return hex.EncodeToString(mac.Sum(nil))[:8]
}

func manifestChecksum(files []FileEntry) (string, error) {
	copyFiles := append([]FileEntry(nil), files...)
	sort.Slice(copyFiles, func(i, j int) bool { return copyFiles[i].Path < copyFiles[j].Path })
	encoded, err := json.Marshal(copyFiles)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func checkManifestFiles(expected []FileEntry, actual map[string]FileEntry, maxPathLength int) error {
	if len(expected) != len(actual) {
		return errors.New("backup manifest file count does not match archive")
	}
	seen := make(map[string]bool, len(expected))
	for _, entry := range expected {
		name, err := safeArchiveName(entry.Path, maxPathLength)
		if err != nil || name == "manifest.json" || seen[name] {
			return errors.New("backup manifest contains an invalid or duplicate path")
		}
		seen[name] = true
		actualEntry, ok := actual[name]
		if !ok || actualEntry.Size != entry.Size || entry.ModTime != 0 && actualEntry.ModTime != entry.ModTime || !strings.EqualFold(actualEntry.SHA256, entry.SHA256) {
			return fmt.Errorf("backup content checksum failed for %q", name)
		}
	}
	return nil
}

func safeArchiveName(name string, maxPathLength int) (string, error) {
	if maxPathLength <= 0 {
		maxPathLength = 4096
	}
	if len(name) > maxPathLength {
		return "", fmt.Errorf("archive path exceeds maximum length of %d bytes", maxPathLength)
	}
	if strings.Contains(name, "\\") || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != strings.TrimSuffix(name, "/") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	return clean, nil
}

func within(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func normalizedLimits(limits Limits) Limits {
	if limits.MaxArchiveBytes <= 0 {
		limits.MaxArchiveBytes = 20 << 30
	}
	if limits.MaxExpandedBytes <= 0 {
		limits.MaxExpandedBytes = 50 << 30
	}
	if limits.MaxFileBytes <= 0 || limits.MaxFileBytes > limits.MaxExpandedBytes {
		limits.MaxFileBytes = limits.MaxExpandedBytes
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = 1_000_000
	}
	if limits.MaxPathLength <= 0 {
		limits.MaxPathLength = 4096
	}
	if limits.MaxManifestBytes <= 0 {
		limits.MaxManifestBytes = 16 << 20
	}
	return limits
}

func atomicWrite(filename string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(filename)
	tmp, err := os.CreateTemp(dir, ".backup-*.tmp")
	if err != nil {
		return fmt.Errorf("create backup temporary file: %w", err)
	}
	tempName := tmp.Name()
	defer common.RemoveOnReturn(tempName, "remove temporary backup file")
	if err := tmp.Chmod(mode); err != nil {
		common.CloseOnReturn(tmp, "close failed temporary backup")
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		common.CloseOnReturn(tmp, "close temporary backup after write failure")
		return fmt.Errorf("write backup: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		common.CloseOnReturn(tmp, "close temporary backup after sync failure")
		return fmt.Errorf("sync backup: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tempName, filename); err != nil {
		return fmt.Errorf("publish backup: %w", err)
	}
	if err := os.Remove(tempName); err != nil {
		_ = os.Remove(filename)
		return fmt.Errorf("remove temporary backup: %w", err)
	}
	dirFile, err := os.Open(dir)
	if err == nil {
		err = dirFile.Sync()
		_ = dirFile.Close()
	}
	if err != nil {
		_ = os.Remove(filename)
	}
	return err
}

func safeName(name string) string {
	var out strings.Builder
	for _, char := range name {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' {
			out.WriteRune(char)
		}
	}
	if out.Len() == 0 {
		return "postelyra"
	}
	return out.String()
}
