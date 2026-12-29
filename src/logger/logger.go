package logger

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/common"
)

var errInvalidAuditAnchor = errors.New("invalid audit anchor")

// Level represents log severity levels
type Level int

const (
	DebugLevel Level = iota
	InfoLevel
	WarnLevel
	ErrorLevel
)

// String returns the string representation of the level
func (l Level) String() string {
	switch l {
	case DebugLevel:
		return "DEBUG"
	case InfoLevel:
		return "INFO"
	case WarnLevel:
		return "WARN"
	case ErrorLevel:
		return "ERROR"
	default:
		return "UNKNOWN"
	}
}

// Logger provides structured logging per AI.md PART 11
type Logger struct {
	mu     sync.Mutex
	level  Level
	logDir string

	// Log files per AI.md PART 11
	serverLog             *os.File
	errorLog              *os.File
	accessLog             *os.File
	auditLog              *os.File
	auditFile             string
	auditMode             os.FileMode
	auditPrevHash         string
	auditLine             int
	auditSize             int64
	auditRotate           string
	auditKeep             string
	auditCompress         bool
	auditCompressOverride bool
	compress              bool
	rotatePolicy          string
	keepPolicy            string
	filePolicies          map[string]LogFilePolicy
	legacyRotationSize    bool
	auditEnabled          bool
	auditBrokenReported   bool
	auditNodeID           string
	securityLog           *os.File
	debugLog              *os.File

	// Format settings
	format         string // "text" or "json"
	accessFormat   string
	accessCustom   string
	securityFormat string
	serverFormat   string
	errorFormat    string
	debugFormat    string
	syslogSettings SyslogConfig
	consoleOut     io.Writer
	debugEnabled   bool

	maxSize         int64
	maxAge          int
	openedAt        map[string]time.Time
	remote          *remoteLoki
	remoteSyslog    *remoteSyslog
	remoteWarningAt time.Time
}

// Config holds logger configuration
type Config struct {
	Level                 string
	LogDir                string
	Format                string
	MaxSize               int64
	MaxAge                int
	Console               bool
	AuditFile             string
	AuditMode             os.FileMode
	AuditRotate           string
	AuditKeep             string
	AccessFormat          string
	AccessCustom          string
	ServerFormat          string
	ErrorFormat           string
	SecurityFormat        string
	DebugFormat           string
	AuditCompress         bool
	AuditCompressOverride bool
	Compress              bool
	RotatePolicy          string
	KeepPolicy            string
	LogFiles              []LogFilePolicy
}

// LogFilePolicy controls one local log file's rotation, retention and compression.
type LogFilePolicy struct {
	Kind        string
	File        string
	Rotate      string
	Keep        string
	Compress    bool
	CompressSet bool
}

// Global logger instance
var global *Logger
var once sync.Once

// AuditRecord is the typed representation persisted in the audit file and its
// queryable database mirror.
type AuditRecord struct {
	ID                                     string
	Time                                   time.Time
	Event, Category, Severity, Result      string
	ActorType, ActorID, ActorIP, UserAgent string
	TargetType, TargetID                   string
	Details                                map[string]any
	Source, NodeID, Reason                 string
	Prev                                   string
}

var auditMirror func(AuditRecord) error

// ConfigureAuditMirror installs the best-effort queryable mirror writer.
func ConfigureAuditMirror(writer func(AuditRecord) error) {
	if global == nil {
		return
	}
	global.mu.Lock()
	auditMirror = writer
	global.mu.Unlock()
}

// ConfigureAuditNodeID adds the running node identifier to subsequent audit entries.
func ConfigureAuditNodeID(nodeID string) {
	if global == nil {
		return
	}
	global.mu.Lock()
	global.auditNodeID = strings.TrimSpace(nodeID)
	global.mu.Unlock()
}

// Init initializes the global logger per AI.md PART 8 Step 10
func Init(cfg Config) error {
	var err error
	once.Do(func() {
		global, err = New(cfg)
	})
	return err
}

// ConsoleWrite serializes one console write with logger output so multi-line
// startup output cannot be interleaved with a concurrent log record.
func ConsoleWrite(data []byte) error {
	if global == nil {
		written, err := os.Stdout.Write(data)
		if err == nil && written != len(data) {
			return io.ErrShortWrite
		}
		return err
	}
	global.mu.Lock()
	defer global.mu.Unlock()
	writer := global.consoleOut
	if writer == nil {
		writer = os.Stdout
	}
	written, err := writer.Write(data)
	if err == nil && written != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// New creates a new logger instance
func New(cfg Config) (*Logger, error) {
	level := parseLevel(cfg.Level)
	legacyRotationSize := cfg.RotatePolicy == "" && cfg.MaxSize > 0
	if cfg.AuditFile == "" {
		cfg.AuditFile = "audit.log"
	}
	if !validAuditLogName(cfg.AuditFile) {
		return nil, errors.New("audit log filename is invalid")
	}
	if cfg.AuditMode == 0 {
		cfg.AuditMode = 0600
	}
	if cfg.AuditRotate == "" {
		cfg.AuditRotate = "daily"
	}
	if cfg.AuditKeep == "" {
		cfg.AuditKeep = "none"
	}
	if cfg.RotatePolicy == "" {
		cfg.RotatePolicy = "weekly,50MB"
	}
	if cfg.KeepPolicy == "" {
		cfg.KeepPolicy = "none"
	}
	if cfg.AccessFormat == "" {
		cfg.AccessFormat = "apache"
	}
	if cfg.ServerFormat == "" {
		cfg.ServerFormat = "text"
	}
	if cfg.ErrorFormat == "" {
		cfg.ErrorFormat = "text"
	}
	if cfg.SecurityFormat == "" {
		cfg.SecurityFormat = "fail2ban"
	}
	if cfg.DebugFormat == "" {
		cfg.DebugFormat = "text"
	}

	l := &Logger{
		level:        level,
		logDir:       cfg.LogDir,
		format:       cfg.Format,
		accessFormat: cfg.AccessFormat, accessCustom: cfg.AccessCustom,
		serverFormat: cfg.ServerFormat, errorFormat: cfg.ErrorFormat,
		securityFormat: cfg.SecurityFormat, debugFormat: cfg.DebugFormat,
		maxSize:               cfg.MaxSize,
		maxAge:                cfg.MaxAge,
		openedAt:              make(map[string]time.Time),
		auditFile:             cfg.AuditFile,
		auditMode:             cfg.AuditMode,
		auditRotate:           cfg.AuditRotate,
		auditKeep:             cfg.AuditKeep,
		auditCompress:         cfg.AuditCompress,
		auditCompressOverride: cfg.AuditCompressOverride,
		compress:              cfg.Compress,
		rotatePolicy:          cfg.RotatePolicy,
		keepPolicy:            cfg.KeepPolicy,
		filePolicies:          make(map[string]LogFilePolicy),
		legacyRotationSize:    legacyRotationSize,
		auditEnabled:          true,
		consoleOut:            os.Stdout,
	}
	for _, policy := range cfg.LogFiles {
		l.filePolicies[policy.Kind] = policy
	}

	// Create log directory
	if err := os.MkdirAll(cfg.LogDir, 0755); err != nil {
		return nil, fmt.Errorf("creating log directory: %w", err)
	}

	// Open log files per AI.md PART 11
	var openErr error

	l.serverLog, openErr = l.openLogFile(l.logFileName("server", "server.log"))
	if openErr != nil {
		return nil, fmt.Errorf("opening server.log: %w", openErr)
	}

	l.errorLog, openErr = l.openLogFile(l.logFileName("error", "error.log"))
	if openErr != nil {
		return nil, fmt.Errorf("opening error.log: %w", openErr)
	}

	l.accessLog, openErr = l.openLogFile(l.logFileName("access", "access.log"))
	if openErr != nil {
		return nil, fmt.Errorf("opening access.log: %w", openErr)
	}

	l.auditLog, openErr = l.openAuditLogFile(l.auditFile, l.auditMode)
	if openErr != nil {
		return nil, fmt.Errorf("opening %s: %w", l.auditFile, openErr)
	}
	if err := l.initializeAuditChain(); err != nil {
		return nil, fmt.Errorf("initializing audit chain: %w", err)
	}

	l.securityLog, openErr = l.openLogFile(l.logFileName("security", "security.log"))
	if openErr != nil {
		return nil, fmt.Errorf("opening security.log: %w", openErr)
	}

	if level == DebugLevel {
		l.debugLog, openErr = l.openLogFile(l.logFileName("debug", "debug.log"))
		if openErr != nil {
			return nil, fmt.Errorf("opening debug.log: %w", openErr)
		}
	}

	return l, nil
}

func (l *Logger) logFileName(kind, fallback string) string {
	if policy, ok := l.filePolicies[kind]; ok && validLogFileName(policy.File) {
		return policy.File
	}
	return fallback
}

func validLogFileName(name string) bool {
	if name == "" || len(name) > 128 || filepath.Base(name) != name {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '.' || c == '_' || c == '-')
		if !valid {
			return false
		}
	}
	return name != "." && name != ".."
}

// ConfigureLevel updates the running logger after server.yml is loaded.
func ConfigureLevel(level string) error {
	if global == nil {
		return errors.New("logger is not initialized")
	}
	level = strings.ToLower(strings.TrimSpace(level))
	invalid := level != "" && level != "debug" && level != "info" && level != "warn" && level != "warning" && level != "error"
	global.mu.Lock()
	global.level = parseLevel(level)
	if global.level == DebugLevel && global.debugEnabled && global.debugLog == nil {
		file, err := global.openLogFile(global.logFileName("debug", "debug.log"))
		if err != nil {
			global.mu.Unlock()
			return fmt.Errorf("opening debug.log: %w", err)
		}
		global.debugLog = file
	}
	global.mu.Unlock()
	if invalid {
		Warnf("Invalid server.logs.level %q; using info", level)
	}
	return nil
}

// ConfigureAuditFile applies the configured audit filename after full config load.
func ConfigureAuditFile(name string) error {
	if global == nil {
		return errors.New("logger is not initialized")
	}
	if name == "" {
		name = "audit.log"
	}
	if !validAuditLogName(name) {
		return errors.New("audit log filename is invalid")
	}
	global.mu.Lock()
	defer global.mu.Unlock()
	if global.auditFile == name {
		return nil
	}
	file, err := global.openAuditLogFile(name, global.auditMode)
	if err != nil {
		return fmt.Errorf("opening %s: %w", name, err)
	}
	previousFile, previousName, previousHash, previousLine, previousSize := global.auditLog, global.auditFile, global.auditPrevHash, global.auditLine, global.auditSize
	global.auditLog, global.auditFile = file, name
	global.auditPrevHash = ""
	global.auditBrokenReported = false
	if err := global.initializeAuditChain(); err != nil {
		_ = file.Close()
		global.auditLog, global.auditFile, global.auditPrevHash, global.auditLine, global.auditSize = previousFile, previousName, previousHash, previousLine, previousSize
		global.auditBrokenReported = false
		return fmt.Errorf("initializing %s: %w", name, err)
	}
	if previousFile != nil {
		if err := previousFile.Close(); err != nil {
			return fmt.Errorf("closing %s after audit filename change: %w", previousName, err)
		}
	}
	return nil
}

// ConfigureAuditPolicy applies audit rotation and retention after full config load.
func ConfigureAuditPolicy(rotate, keep string, compress, enabled bool) error {
	if global == nil {
		return errors.New("logger is not initialized")
	}
	if _, _, ok := parseAuditRotation(rotate); !ok {
		slog.Warn("invalid configuration value, using default", "setting", "log.audit.rotate", "default", "daily")
		rotate = "daily"
	}
	if !validAuditKeep(keep) {
		slog.Warn("invalid configuration value, using default", "setting", "log.audit.keep", "default", "none")
		keep = "none"
	}
	global.mu.Lock()
	global.auditRotate = rotate
	global.auditKeep = keep
	global.auditCompress = compress
	global.auditEnabled = enabled
	global.mu.Unlock()
	return nil
}

func parseAuditRotation(value string) (unit string, size int64, ok bool) {
	return parseRotationPolicy(value)
}

func parseRotationPolicy(value string) (unit string, size int64, ok bool) {
	parts := strings.Split(value, ",")
	if len(parts) > 2 || len(parts) == 0 {
		return "", 0, false
	}
	unit = strings.ToLower(strings.TrimSpace(parts[0]))
	switch unit {
	case "never", "daily", "weekly", "monthly", "yearly":
	case "":
		return "", 0, false
	default:
		parsed, valid := parseAuditSize(unit)
		if !valid || len(parts) == 2 {
			return "", 0, false
		}
		return "size", parsed, true
	}
	if len(parts) == 2 {
		parsed, valid := parseAuditSize(strings.TrimSpace(parts[1]))
		if !valid {
			return "", 0, false
		}
		size = parsed
	}
	return unit, size, true
}

func parseAuditSize(value string) (int64, bool) {
	value = strings.ToUpper(strings.TrimSpace(value))
	multiplier := int64(0)
	switch {
	case strings.HasSuffix(value, "MB"):
		multiplier, value = 1024*1024, strings.TrimSuffix(value, "MB")
	case strings.HasSuffix(value, "GB"):
		multiplier, value = 1024*1024*1024, strings.TrimSuffix(value, "GB")
	default:
		return 0, false
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount < 1 || amount > int64(^uint64(0)>>1)/multiplier {
		return 0, false
	}
	return amount * multiplier, true
}

func validAuditKeep(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "forever" {
		return true
	}
	if value == "" {
		return false
	}
	suffix := value[len(value)-1:]
	if suffix == "d" || suffix == "w" || suffix == "m" {
		value = strings.TrimSuffix(value, suffix)
	}
	amount, err := strconv.Atoi(value)
	return err == nil && amount > 0
}

func (l *Logger) archiveAudit(path string, now time.Time) error {
	if l.auditKeep == "none" {
		return os.Remove(path)
	}
	base := l.auditFile + "." + now.UTC().Format("2006-01-02")
	if l.auditCompress {
		base += ".gz"
	}
	destination := filepath.Join(l.logDir, base)
	for suffix := 1; ; suffix++ {
		if _, err := os.Lstat(destination); os.IsNotExist(err) {
			break
		} else if err != nil {
			return err
		}
		extension := ""
		if l.auditCompress {
			extension = ".gz"
		}
		destination = filepath.Join(l.logDir, fmt.Sprintf("%s.%d%s", baseWithoutGzip(base), suffix, extension))
	}
	if !l.auditCompress {
		return os.Rename(path, destination)
	}
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	archive, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, l.auditMode)
	if err != nil {
		_ = source.Close()
		return err
	}
	keepArchive := false
	defer func() {
		if !keepArchive {
			_ = os.Remove(destination)
		}
	}()
	compressor := gzip.NewWriter(archive)
	_, copyErr := io.Copy(compressor, source)
	closeGzipErr := compressor.Close()
	closeSourceErr := source.Close()
	syncErr := archive.Sync()
	closeArchiveErr := archive.Close()
	if err := errors.Join(copyErr, closeGzipErr, closeSourceErr, syncErr, closeArchiveErr); err != nil {
		return err
	}
	keepArchive = true
	if err := os.Remove(path); err != nil {
		return err
	}
	return nil
}

func baseWithoutGzip(name string) string {
	return strings.TrimSuffix(name, ".gz")
}

func (l *Logger) pruneAuditArchives(now time.Time) {
	if l.auditKeep == "none" || l.auditKeep == "forever" {
		return
	}
	entries, err := os.ReadDir(l.logDir)
	if err != nil {
		slog.Warn("list audit archives", "error", err)
		return
	}
	type archive struct {
		path string
		name string
		date time.Time
	}
	archives := make([]archive, 0)
	prefix := l.auditFile + "."
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasPrefix(name, prefix) {
			continue
		}
		remainder := strings.TrimPrefix(name, prefix)
		remainder = strings.TrimSuffix(remainder, ".gz")
		datePart := remainder
		if len(datePart) > 10 {
			if datePart[10] != '.' {
				continue
			}
			if _, err := strconv.Atoi(datePart[11:]); err != nil {
				continue
			}
			datePart = datePart[:10]
		}
		date, err := time.Parse("2006-01-02", datePart)
		if err != nil {
			continue
		}
		archives = append(archives, archive{path: filepath.Join(l.logDir, name), name: name, date: date.UTC()})
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].date.Equal(archives[j].date) {
			return archives[i].name > archives[j].name
		}
		return archives[i].date.After(archives[j].date)
	})
	keep := strings.ToLower(l.auditKeep)
	if count, err := strconv.Atoi(keep); err == nil {
		for index := count; index < len(archives); index++ {
			if err := os.Remove(archives[index].path); err != nil && !os.IsNotExist(err) {
				slog.Warn("remove expired audit archive", "file", archives[index].name, "error", err)
			}
		}
		return
	}
	unit := keep[len(keep)-1:]
	amount, _ := strconv.Atoi(strings.TrimSuffix(keep, unit))
	cutoff := now.UTC()
	switch unit {
	case "d":
		cutoff = cutoff.AddDate(0, 0, -amount)
	case "w":
		cutoff = cutoff.AddDate(0, 0, -amount*7)
	case "m":
		cutoff = cutoff.AddDate(0, -amount, 0)
	}
	for _, item := range archives {
		if item.date.Before(cutoff) {
			if err := os.Remove(item.path); err != nil && !os.IsNotExist(err) {
				slog.Warn("remove expired audit archive", "file", item.name, "error", err)
			}
		}
	}
}

// ConfigureDebug enables or closes the optional debug log file.
func ConfigureDebug(enabled bool) error {
	if global == nil {
		return errors.New("logger is not initialized")
	}
	global.mu.Lock()
	defer global.mu.Unlock()
	global.debugEnabled = enabled
	if enabled && global.debugLog == nil {
		file, err := global.openLogFile(global.logFileName("debug", "debug.log"))
		if err != nil {
			return fmt.Errorf("opening debug.log: %w", err)
		}
		global.debugLog = file
	}
	if !enabled && global.debugLog != nil {
		if err := global.debugLog.Close(); err != nil {
			return fmt.Errorf("closing debug.log: %w", err)
		}
		global.debugLog = nil
	}
	return nil
}

// openLogFile opens a log file for appending
func (l *Logger) openLogFile(name string) (*os.File, error) {
	return l.openLogFileMode(name, 0640)
}

func (l *Logger) openLogFileMode(name string, mode os.FileMode) (*os.File, error) {
	path := filepath.Join(l.logDir, name)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, mode)
	if err == nil && l.openedAt != nil {
		l.openedAt[name] = time.Now()
	}
	return file, err
}

func (l *Logger) openAuditLogFile(name string, mode os.FileMode) (*os.File, error) {
	path := filepath.Join(l.logDir, name)
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("audit log path is not a regular file: %s", path)
	} else if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect audit log path %s: %w", path, err)
	}
	file, err := l.openLogFileMode(name, mode)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("set audit log mode: %w", err)
	}
	return file, nil
}

func (l *Logger) auditAnchorPath() string {
	stem := strings.TrimSuffix(l.auditFile, filepath.Ext(l.auditFile))
	return filepath.Join(l.logDir, stem+".anchor")
}

func (l *Logger) initializeAuditChain() error {
	anchor, err := readAuditAnchor(l.auditAnchorPath())
	anchorInvalid := errors.Is(err, errInvalidAuditAnchor)
	if err != nil && !anchorInvalid {
		return err
	}
	last, lineCount, brokenLine, reason, err := inspectAuditChain(filepath.Join(l.logDir, l.auditFile), anchor)
	if err != nil {
		return err
	}
	if anchorInvalid {
		if brokenLine == 0 {
			brokenLine = 1
		}
		reason = "anchor_mismatch"
	}
	if last == "" {
		last = anchor
	}
	if last == "" {
		last = strings.Repeat("0", 64)
	}
	l.auditPrevHash = last
	l.auditLine = lineCount
	info, err := os.Stat(filepath.Join(l.logDir, l.auditFile))
	if err != nil {
		return err
	}
	l.auditSize = info.Size()
	if brokenLine > 0 {
		l.auditPrevHash = last
		l.reportAuditChainBroken(reason, brokenLine)
	}
	return nil
}

func (l *Logger) verifyAuditFile(path string) (string, error) {
	anchor, err := readAuditAnchor(l.auditAnchorPath())
	anchorInvalid := errors.Is(err, errInvalidAuditAnchor)
	if err != nil && !anchorInvalid {
		return "", err
	}
	last, lineCount, brokenLine, reason, err := inspectAuditChain(path, anchor)
	if err != nil {
		return "", err
	}
	if anchorInvalid {
		if brokenLine == 0 {
			brokenLine = 1
		}
		reason = "anchor_mismatch"
	}
	previousHash := l.auditPrevHash
	if brokenLine == 0 && previousHash != "" {
		if lineCount == 0 && l.auditLine > 0 {
			brokenLine, reason = 1, "anchor_mismatch"
		} else if lineCount > 0 && last != previousHash {
			brokenLine = lineCount
			if lineCount < l.auditLine {
				brokenLine = lineCount + 1
			}
			reason = "anchor_mismatch"
		}
	}
	l.auditLine = lineCount
	if last == "" {
		last = anchor
	}
	if last == "" {
		last = strings.Repeat("0", 64)
	}
	if brokenLine > 0 {
		l.auditPrevHash = last
		l.reportAuditChainBroken(reason, brokenLine)
		last = l.auditPrevHash
	} else {
		l.auditPrevHash = last
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	l.auditSize = info.Size()
	if last == "" {
		if anchor != "" {
			return anchor, nil
		}
		return strings.Repeat("0", 64), nil
	}
	return last, nil
}

func (l *Logger) verifyAuditTail() error {
	path := filepath.Join(l.logDir, l.auditFile)
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() != l.auditSize {
		_, err := l.verifyAuditFile(path)
		return err
	}
	if info.Size() == 0 {
		return nil
	}
	lastHash, err := auditTailHash(path, info.Size())
	if err != nil {
		return err
	}
	if lastHash != l.auditPrevHash {
		l.auditPrevHash = lastHash
		line := l.auditLine
		if line == 0 {
			line = 1
		}
		l.reportAuditChainBroken("anchor_mismatch", line)
	}
	return nil
}

func auditTailHash(path string, size int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	end := size
	var lastByte [1]byte
	if _, err := file.ReadAt(lastByte[:], size-1); err != nil {
		return "", err
	}
	if lastByte[0] == '\n' {
		end--
	}
	start := end
	chunk := make([]byte, 64*1024)
	for start > 0 {
		readStart := start - int64(len(chunk))
		if readStart < 0 {
			readStart = 0
		}
		length := int(start - readStart)
		if _, err := file.ReadAt(chunk[:length], readStart); err != nil && err != io.EOF {
			return "", err
		}
		if newline := bytes.LastIndexByte(chunk[:length], '\n'); newline >= 0 {
			start = readStart + int64(newline+1)
			break
		}
		start = readStart
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.NewSectionReader(file, start, end-start)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func inspectAuditChain(path, anchor string) (last string, lineCount int, brokenLine int, reason string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, 0, "", err
	}
	defer func() { _ = file.Close() }()

	expected := anchor
	if expected == "" {
		expected = strings.Repeat("0", 64)
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := append([]byte(nil), scanner.Bytes()...)
		var entry map[string]json.RawMessage
		prev := ""
		if json.Unmarshal(line, &entry) == nil {
			_ = json.Unmarshal(entry["prev"], &prev)
		}
		if brokenLine == 0 && prev != expected {
			brokenLine = lineNumber
			reason = "anchor_mismatch"
			if lineNumber == 1 && anchor == "" && prev != strings.Repeat("0", 64) {
				reason = "anchor_missing"
			}
		}
		sum := sha256.Sum256(line)
		expected = hex.EncodeToString(sum[:])
		last = expected
	}
	if err := scanner.Err(); err != nil {
		return "", 0, 0, "", err
	}
	return last, lineNumber, brokenLine, reason, nil
}

func readAuditAnchor(path string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errInvalidAuditAnchor
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return "", fmt.Errorf("secure audit anchor: %w", err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if len(value) != 64 {
		return "", errInvalidAuditAnchor
	}
	if _, err := hex.DecodeString(value); err != nil || strings.ToLower(value) != value {
		return "", errInvalidAuditAnchor
	}
	return value, nil
}

func writeAuditAnchor(path, value string) error {
	if len(value) != 64 {
		return fmt.Errorf("invalid audit chain hash")
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".audit-anchor-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := io.WriteString(temporary, value+"\n"); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func (l *Logger) reportAuditChainBroken(reason string, line int) {
	if l.auditBrokenReported {
		return
	}
	l.auditBrokenReported = true
	if err := l.appendCanonicalAudit(AuditRecord{
		Event: "security.audit_chain_broken", Category: "security", Severity: "critical",
		ActorType: "system", Result: "failure", Reason: reason,
		Details: map[string]any{"file": l.auditFile, "line": line},
	}, true); err != nil {
		slog.Error("write audit chain alert", "error", err)
	}
}

func (l *Logger) appendCanonicalAudit(record AuditRecord, mirror bool) error {
	if record.ID == "" {
		id, err := newAuditULID(time.Now().UTC())
		if err != nil {
			return err
		}
		record.ID = id
	}
	if record.Time.IsZero() {
		record.Time = time.Now().UTC()
	}
	record.Time = record.Time.UTC().Truncate(time.Millisecond)
	if record.NodeID == "" {
		record.NodeID = l.auditNodeID
	}
	if record.Prev == "" {
		record.Prev = l.auditPrevHash
	}
	if record.Details == nil {
		record.Details = make(map[string]any)
	}
	if mirror {
		record.Details["audit_id"] = record.ID
	}
	encoded, err := json.Marshal(record.auditJSON())
	if err != nil {
		return err
	}
	if err := l.auditLog.Sync(); err != nil {
		return fmt.Errorf("sync audit log before append: %w", err)
	}
	if err := l.appendAuditLine(encoded); err != nil {
		return err
	}
	if err := l.auditLog.Sync(); err != nil {
		return fmt.Errorf("sync audit log append: %w", err)
	}
	if mirror {
		var mirrorErr error
		if auditMirror == nil {
			mirrorErr = errors.New("audit database mirror is not configured")
		} else {
			mirrorErr = auditMirror(record)
		}
		if mirrorErr != nil {
			slog.Error("audit.mirror_failed", "audit_id", record.ID, "error", mirrorErr)
			failure, idErr := newAuditULID(time.Now().UTC())
			if idErr == nil {
				alert := AuditRecord{ID: failure, Time: time.Now().UTC(), Event: "audit.mirror_failed", Category: "system", Severity: "error", ActorType: "system", Result: "failure", Details: map[string]any{"audit_id": record.ID}}
				if alertErr := l.appendCanonicalAudit(alert, false); alertErr != nil {
					slog.Error("write audit mirror failure record", "error", alertErr)
				}
			}
		}
	}
	l.forwardRemoteLocked("audit", string(encoded))
	return nil
}

func (record AuditRecord) auditJSON() map[string]any {
	actor := map[string]any{"type": record.ActorType}
	if record.ActorID != "" && record.ActorType != "system" && record.ActorType != "anonymous" {
		actor["id"] = record.ActorID
	}
	if record.ActorIP != "" {
		actor["ip"] = record.ActorIP
	}
	if record.UserAgent != "" {
		actor["user_agent"] = record.UserAgent
	}
	entry := map[string]any{
		"id": record.ID, "time": record.Time.Format("2006-01-02T15:04:05.000Z07:00"),
		"event": record.Event, "category": record.Category, "severity": record.Severity,
		"actor": actor, "details": record.Details, "result": record.Result, "prev": record.Prev,
	}
	if record.TargetType != "" || record.TargetID != "" {
		target := map[string]any{}
		if record.TargetType != "" {
			target["type"] = record.TargetType
		}
		if record.TargetID != "" {
			target["id"] = record.TargetID
		}
		entry["target"] = target
	}
	if record.NodeID != "" {
		entry["node_id"] = record.NodeID
	}
	if record.Source != "" {
		entry["source"] = record.Source
	}
	if record.Reason != "" {
		entry["reason"] = record.Reason
	}
	return entry
}

func newAuditULID(now time.Time) (string, error) {
	var raw [16]byte
	millis := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		raw[i] = byte(millis)
		millis >>= 8
	}
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", err
	}
	value := new(big.Int).SetBytes(raw[:])
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	encoded := make([]byte, 26)
	base := big.NewInt(32)
	quotient, remainder := new(big.Int), new(big.Int)
	for i := len(encoded) - 1; i >= 0; i-- {
		quotient.QuoRem(value, base, remainder)
		encoded[i] = alphabet[remainder.Int64()]
		value.Set(quotient)
	}
	return string(encoded), nil
}

func (l *Logger) appendAuditLine(entry []byte) error {
	line := append(append([]byte(nil), entry...), '\n')
	written, err := l.auditLog.Write(line)
	if err == nil && written != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return err
	}
	sum := sha256.Sum256(entry)
	l.auditPrevHash = hex.EncodeToString(sum[:])
	l.auditLine++
	l.auditSize += int64(len(line))
	return nil
}

// Rotate applies the built-in retention policy: access logs rotate monthly,
// audit logs daily, and the remaining logs weekly or at the configured size.
func (l *Logger) Rotate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	files := []struct {
		kind string
		name string
		file **os.File
		mode os.FileMode
	}{
		{"access", l.logFileName("access", "access.log"), &l.accessLog, 0640},
		{"audit", l.auditFile, &l.auditLog, l.auditMode},
		{"server", l.logFileName("server", "server.log"), &l.serverLog, 0640},
		{"error", l.logFileName("error", "error.log"), &l.errorLog, 0640},
		{"security", l.logFileName("security", "security.log"), &l.securityLog, 0640},
		{"debug", l.logFileName("debug", "debug.log"), &l.debugLog, 0640},
	}
	var failures []error
	now := time.Now().UTC()
	for _, item := range files {
		if *item.file == nil {
			continue
		}
		info, err := (*item.file).Stat()
		if err != nil {
			failures = append(failures, fmt.Errorf("stat %s: %w", item.name, err))
			continue
		}
		policy := l.filePolicies[item.kind]
		rotate, keep := policy.Rotate, policy.Keep
		if item.kind == "audit" {
			rotate, keep = l.auditRotate, l.auditKeep
		}
		if rotate == "" {
			rotate = l.rotatePolicy
		}
		if keep == "" {
			keep = l.keepPolicy
		}
		unit, sizeLimit, ok := parseRotationPolicy(rotate)
		if !ok {
			unit, sizeLimit, ok = parseRotationPolicy(l.rotatePolicy)
		}
		if !ok {
			unit, sizeLimit = "daily", 0
		}
		if l.legacyRotationSize {
			sizeLimit = l.maxSize
		}
		opened := info.ModTime()
		if tracked, ok := l.openedAt[item.name]; ok {
			if tracked.Before(opened) {
				opened = tracked
			}
		}
		if !rotationDue(opened.UTC(), now, unit, sizeLimit, info.Size()) {
			continue
		}
		path := filepath.Join(l.logDir, item.name)
		compress := l.compress
		if policy.CompressSet {
			compress = policy.Compress
		}
		if item.kind == "audit" {
			compress = l.auditCompress
		}
		var auditNextHash, previousAnchor string
		var anchorExisted bool
		if item.kind == "audit" {
			previousAnchor, err = readAuditAnchor(l.auditAnchorPath())
			if err != nil && !errors.Is(err, errInvalidAuditAnchor) {
				failures = append(failures, fmt.Errorf("read audit anchor before rotation: %w", err))
				continue
			}
			_, statErr := os.Lstat(l.auditAnchorPath())
			anchorExisted = statErr == nil
			lastHash, verifyErr := l.verifyAuditFile(path)
			if verifyErr != nil {
				failures = append(failures, fmt.Errorf("verify %s before rotation: %w", item.name, verifyErr))
				continue
			}
			if err := writeAuditAnchor(l.auditAnchorPath(), lastHash); err != nil {
				failures = append(failures, fmt.Errorf("write audit anchor: %w", err))
				continue
			}
			l.auditPrevHash, auditNextHash = lastHash, lastHash
		}
		if err := (*item.file).Close(); err != nil {
			failures = append(failures, fmt.Errorf("close %s: %w", item.name, err))
			continue
		}
		if item.kind == "audit" {
			if err := l.archiveAudit(path, now); err != nil {
				failures = append(failures, fmt.Errorf("archive rotated %s: %w", item.name, err))
				if anchorExisted && previousAnchor != "" {
					_ = writeAuditAnchor(l.auditAnchorPath(), previousAnchor)
				} else {
					_ = os.Remove(l.auditAnchorPath())
				}
				reopened, reopenErr := l.openAuditLogFile(item.name, item.mode)
				if reopenErr != nil {
					l.auditLog = nil
					failures = append(failures, fmt.Errorf("reopen %s after archive failure: %w", item.name, reopenErr))
				} else {
					l.auditLog = reopened
				}
				continue
			}
			l.pruneAuditArchives(now)
		} else {
			if err := archiveRotatedLog(path, item.name, now, keep, compress, item.mode); err != nil {
				failures = append(failures, fmt.Errorf("archive rotated %s: %w", item.name, err))
				reopened, reopenErr := l.openLogFileMode(item.name, item.mode)
				if reopenErr != nil {
					*item.file = nil
					failures = append(failures, fmt.Errorf("reopen %s after archive failure: %w", item.name, reopenErr))
				} else {
					*item.file = reopened
				}
				continue
			}
			if err := pruneRotatedLogs(l.logDir, item.name, keep, now); err != nil {
				failures = append(failures, fmt.Errorf("prune %s archives: %w", item.name, err))
			}
		}
		var file *os.File
		if item.kind == "audit" {
			file, err = l.openAuditLogFile(item.name, item.mode)
		} else {
			file, err = l.openLogFileMode(item.name, item.mode)
		}
		if err != nil {
			*item.file = nil
			failures = append(failures, fmt.Errorf("reopen %s: %w", item.name, err))
			continue
		}
		*item.file = file
		l.openedAt[item.name] = now
		if item.kind == "audit" {
			l.auditPrevHash = auditNextHash
			l.auditLine = 0
			l.auditSize = 0
		}
	}
	return errors.Join(failures...)
}

func archiveRotatedLog(path, name string, now time.Time, keep string, compress bool, mode os.FileMode) error {
	if strings.EqualFold(keep, "none") {
		return os.Remove(path)
	}
	base := name + "." + now.UTC().Format("2006-01-02")
	if compress {
		base += ".gz"
	}
	destination := filepath.Join(filepath.Dir(path), base)
	for suffix := 1; ; suffix++ {
		if _, err := os.Lstat(destination); os.IsNotExist(err) {
			break
		} else if err != nil {
			return err
		}
		extension := ""
		if compress {
			extension = ".gz"
		}
		destination = filepath.Join(filepath.Dir(path), fmt.Sprintf("%s.%d%s", baseWithoutGzip(base), suffix, extension))
	}
	if !compress {
		return os.Rename(path, destination)
	}
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	archive, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		_ = source.Close()
		return err
	}
	keepArchive := false
	defer func() {
		if !keepArchive {
			_ = os.Remove(destination)
		}
	}()
	compressor := gzip.NewWriter(archive)
	_, copyErr := io.Copy(compressor, source)
	closeGzipErr := compressor.Close()
	closeSourceErr := source.Close()
	syncErr := archive.Sync()
	closeArchiveErr := archive.Close()
	if err := errors.Join(copyErr, closeGzipErr, closeSourceErr, syncErr, closeArchiveErr); err != nil {
		return err
	}
	keepArchive = true
	return os.Remove(path)
}

func pruneRotatedLogs(directory, name, keep string, now time.Time) error {
	if strings.EqualFold(keep, "none") || strings.EqualFold(keep, "forever") {
		return nil
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	type archive struct {
		path, name string
		modified   time.Time
	}
	archives := make([]archive, 0)
	prefix := name + "."
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		dateText := strings.TrimSuffix(strings.TrimPrefix(entry.Name(), prefix), ".gz")
		if len(dateText) > 10 {
			if len(dateText) < 12 || dateText[10] != '.' {
				continue
			}
			if _, err := strconv.Atoi(dateText[11:]); err != nil {
				continue
			}
			dateText = dateText[:10]
		}
		if _, err := time.Parse("2006-01-02", dateText); err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		archives = append(archives, archive{filepath.Join(directory, entry.Name()), entry.Name(), info.ModTime().UTC()})
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].modified.Equal(archives[j].modified) {
			return archives[i].name > archives[j].name
		}
		return archives[i].modified.After(archives[j].modified)
	})
	policy := strings.ToLower(strings.TrimSpace(keep))
	if count, err := strconv.Atoi(policy); err == nil {
		for i := count; i < len(archives); i++ {
			if err := os.Remove(archives[i].path); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}
	unit := policy[len(policy)-1:]
	amount, _ := strconv.Atoi(strings.TrimSuffix(policy, unit))
	cutoff := now.UTC()
	switch unit {
	case "d":
		cutoff = cutoff.AddDate(0, 0, -amount)
	case "w":
		cutoff = cutoff.AddDate(0, 0, -amount*7)
	case "m":
		cutoff = cutoff.AddDate(0, -amount, 0)
	}
	for _, item := range archives {
		if item.modified.Before(cutoff) {
			if err := os.Remove(item.path); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func rotationDue(last, now time.Time, unit string, maxSize, size int64) bool {
	if unit == "never" {
		return false
	}
	if maxSize > 0 && size >= maxSize {
		return true
	}
	switch unit {
	case "day", "daily":
		return last.Year() != now.Year() || last.YearDay() != now.YearDay()
	case "month", "monthly":
		return last.Year() != now.Year() || last.Month() != now.Month()
	case "yearly":
		return last.Year() != now.Year()
	case "size":
		return false
	default:
		lastYear, lastWeek := last.ISOWeek()
		nowYear, nowWeek := now.ISOWeek()
		return lastYear != nowYear || lastWeek != nowWeek
	}
}

// Close closes all log files
func (l *Logger) Close() error {
	l.mu.Lock()
	remote := l.remote
	l.remote = nil
	syslog := l.remoteSyslog
	l.remoteSyslog = nil
	l.mu.Unlock()
	if remote != nil {
		remote.close()
	}
	if syslog != nil {
		syslog.close()
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	var errs []error

	if l.serverLog != nil {
		if err := l.serverLog.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if l.errorLog != nil {
		if err := l.errorLog.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if l.accessLog != nil {
		if err := l.accessLog.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if l.auditLog != nil {
		if err := l.auditLog.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if l.securityLog != nil {
		if err := l.securityLog.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if l.debugLog != nil {
		if err := l.debugLog.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("closing log files: %v", errs)
	}

	return nil
}

// writeLog writes a log entry per AI.md PART 11
// Log files MUST use raw text only (no emojis, no ANSI codes)
func (l *Logger) writeLog(level Level, msg string, fields map[string]interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Skip if below log level
	if level < l.level || level == DebugLevel && !l.debugEnabled {
		return
	}

	timestamp := time.Now().Format(time.RFC3339)

	var entry string
	format := l.serverFormat
	switch level {
	case ErrorLevel:
		format = l.errorFormat
	case DebugLevel:
		format = l.debugFormat
	}
	if format == "json" {
		entry = l.formatJSON(timestamp, level, msg, fields)
	} else {
		entry = l.formatText(timestamp, level, msg, fields)
	}

	// Write to appropriate log file
	var logFile *os.File
	switch level {
	case ErrorLevel:
		logFile = l.errorLog
	case DebugLevel:
		logFile = l.debugLog
	default:
		logFile = l.serverLog
	}

	if logFile != nil {
		if _, err := fmt.Fprintln(logFile, entry); err != nil {
			slog.Error("write application log", "error", err)
		}
	}

	// Also write to server.log for all levels
	if logFile != l.serverLog && l.serverLog != nil {
		if _, err := fmt.Fprintln(l.serverLog, entry); err != nil {
			slog.Error("write server log", "error", err)
		}
	}
	l.forwardRemoteLocked(strings.ToLower(level.String()), entry)
}

// formatText formats log entry as plain text per AI.md PART 11
func (l *Logger) formatText(timestamp string, level Level, msg string, fields map[string]interface{}) string {
	entry := fmt.Sprintf("%s [%s] %s", timestamp, level.String(), sanitize(msg))

	if len(fields) > 0 {
		for k, v := range fields {
			entry += fmt.Sprintf(" %s=%v", sanitize(k), redacted(k, v))
		}
	}

	return entry
}

// formatJSON formats log entry as JSON per AI.md PART 11
func (l *Logger) formatJSON(timestamp string, level Level, msg string, fields map[string]interface{}) string {
	entry := map[string]interface{}{"time": timestamp, "level": level.String(), "msg": sanitize(msg)}
	for key, value := range fields {
		entry[key] = redacted(key, value)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return `{"level":"ERROR","msg":"log record could not be encoded"}`
	}
	return string(encoded)
}

func redacted(key string, value interface{}) interface{} {
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), " ", "_"))
	for _, sensitive := range []string{"password", "passwd", "token", "secret", "authorization", "cookie", "private_key", "api_key", "credential"} {
		if strings.Contains(normalized, sensitive) {
			return "[REDACTED]"
		}
	}
	return sanitize(fmt.Sprint(value))
}

func sanitize(value string) string {
	value = ansiEscape.ReplaceAllString(value, "")
	value = strings.Map(func(character rune) rune {
		if character < 32 || character > 126 {
			return ' '
		}
		return character
	}, value)
	return sensitiveAssignment.ReplaceAllString(value, "$2=[REDACTED]")
}

var sensitiveAssignment = regexp.MustCompile(`(?i)(["']?)(password|passwd|token|secret|authorization|cookie|api[_-]?key)(["']?\s*[:=]\s*["']?)([^"'\s,;&}]+)`)
var ansiEscape = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)

// parseLevel converts string level to Level type
func parseLevel(s string) Level {
	switch s {
	case "debug":
		return DebugLevel
	case "info":
		return InfoLevel
	case "warn", "warning":
		return WarnLevel
	case "error":
		return ErrorLevel
	default:
		return InfoLevel
	}
}

// Global logging functions

// Debug logs a debug message
func Debug(msg string) {
	if global != nil {
		global.writeLog(DebugLevel, msg, nil)
	}
}

// Debugf logs a formatted debug message
func Debugf(format string, args ...interface{}) {
	if global != nil {
		global.writeLog(DebugLevel, fmt.Sprintf(format, args...), nil)
	}
}

// Info logs an info message
func Info(msg string) {
	if global != nil {
		global.writeLog(InfoLevel, msg, nil)
	}
}

// Infof logs a formatted info message
func Infof(format string, args ...interface{}) {
	if global != nil {
		global.writeLog(InfoLevel, fmt.Sprintf(format, args...), nil)
	}
}

// Warn logs a warning message
func Warn(msg string) {
	if global != nil {
		global.writeLog(WarnLevel, msg, nil)
	}
}

// Warnf logs a formatted warning message
func Warnf(format string, args ...interface{}) {
	if global != nil {
		global.writeLog(WarnLevel, fmt.Sprintf(format, args...), nil)
	}
}

// Error logs an error message
func Error(msg string) {
	if global != nil {
		global.writeLog(ErrorLevel, msg, nil)
	}
}

// Errorf logs a formatted error message
func Errorf(format string, args ...interface{}) {
	if global != nil {
		global.writeLog(ErrorLevel, fmt.Sprintf(format, args...), nil)
	}
}

// Close closes the global logger
func Close() error {
	if global != nil {
		return global.Close()
	}
	return nil
}

// Rotate applies the configured built-in rotation policy.
func Rotate() error {
	if global == nil {
		return nil
	}
	return global.Rotate()
}

// ReadLog returns a bounded, newest-first view of an operator log.
func ReadLog(name string, limit, offset int, search string) ([]string, int, error) {
	if global == nil {
		return nil, 0, errors.New("logger is not initialized")
	}
	files := []string{global.auditFile}
	for kind := range global.filePolicies {
		files = append(files, global.logFileName(kind, kind+".log"))
	}
	return ReadLogAt(global.logDir, name, limit, offset, search, files...)
}

// ReadLogAt returns a bounded view from a configured log directory.
func ReadLogAt(logDir, name string, limit, offset int, search string, configuredAuditFile ...string) ([]string, int, error) {
	allowed := map[string]bool{"server.log": true, "error.log": true, "access.log": true, "security.log": true, "debug.log": true}
	for _, file := range configuredAuditFile {
		if validLogFileName(file) {
			allowed[file] = true
		}
	}
	if strings.TrimSpace(logDir) == "" || !allowed[name] || filepath.Base(name) != name || limit < 1 || limit > 500 || offset < 0 {
		return nil, 0, errors.New("invalid log query")
	}
	path := filepath.Join(logDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, errors.New("log is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer common.CloseOnReturn(file, "close log viewer file")
	const maxBytes = 64 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if len(data) > maxBytes {
		return nil, 0, errors.New("log exceeds viewer size limit")
	}
	needle := strings.ToLower(strings.TrimSpace(search))
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	matched := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" || (needle != "" && !strings.Contains(strings.ToLower(line), needle)) {
			continue
		}
		matched = append(matched, sanitize(line))
	}
	total := len(matched)
	start := total - offset - limit
	if start < 0 {
		start = 0
	}
	end := total - offset
	if end < 0 {
		end = 0
	}
	if end > total {
		end = total
	}
	page := make([]string, 0, end-start)
	for i := end - 1; i >= start; i-- {
		page = append(page, matched[i])
	}
	return page, total, nil
}

func validAuditLogName(name string) bool {
	if len(name) < 1 || len(name) > 64 || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", rune(name[0])) {
		return false
	}
	for _, char := range name {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

// Audit logs an audit event per AI.md PART 11
// Audit log MUST be JSON only (machine-parseable)
func Audit(event string, actor string, fields map[string]interface{}) {
	if global == nil || global.auditLog == nil {
		return
	}

	global.mu.Lock()
	defer global.mu.Unlock()
	if !global.auditEnabled {
		return
	}
	if global.auditPrevHash != "" {
		if err := global.verifyAuditTail(); err != nil {
			slog.Error("verify audit log before append", "error", err)
		}
	}

	record := legacyAuditRecord(event, actor, fields)
	if err := global.appendCanonicalAudit(record, true); err != nil {
		slog.Error("write audit event", "error", err)
	}
}

// AuditRequest adds the HTTP source and peer metadata to an audit event.
func AuditRequest(request *http.Request, event, actor string, fields map[string]interface{}) {
	if request == nil {
		Audit(event, actor, fields)
		return
	}
	copyFields := make(map[string]interface{}, len(fields)+3)
	for key, value := range fields {
		copyFields[key] = value
	}
	if _, exists := copyFields["source"]; !exists {
		copyFields["source"] = "web"
		if request.URL.Path == "/mcp" || strings.HasPrefix(request.URL.Path, "/mcp/") {
			copyFields["source"] = "mcp"
		} else if strings.HasPrefix(request.URL.Path, "/api/") {
			copyFields["source"] = "api"
		}
	}
	if _, exists := copyFields["ip"]; !exists {
		peer := strings.TrimSpace(request.RemoteAddr)
		if host, _, err := net.SplitHostPort(peer); err == nil {
			peer = host
		}
		if net.ParseIP(peer) != nil {
			copyFields["ip"] = peer
		}
	}
	if _, exists := copyFields["user_agent"]; !exists && request.UserAgent() != "" {
		copyFields["user_agent"] = request.UserAgent()
	}
	Audit(event, actor, copyFields)
}

func legacyAuditRecord(event, actor string, fields map[string]interface{}) AuditRecord {
	record := AuditRecord{Event: sanitize(event), Category: auditCategory(event), Severity: "info", Result: "success", ActorType: "admin", ActorID: sanitize(actor), Details: map[string]any{}}
	if actor == "system" || actor == "scheduler" || actor == "server" || actor == "cli" {
		record.ActorType, record.ActorID = "system", ""
	}
	if actor == "scheduler" {
		record.Source = "scheduler"
	}
	if actor == "cli" {
		record.Source = "cli"
	}
	if strings.HasPrefix(event, "user.") {
		record.ActorType = "user"
	}
	if actor == "anonymous" {
		record.ActorType, record.ActorID = "anonymous", ""
	}
	for key, value := range fields {
		switch key {
		case "actor_type":
			record.ActorType = fmt.Sprint(value)
		case "actor_id":
			record.ActorID = fmt.Sprint(value)
		case "ip", "actor_ip":
			record.ActorIP = fmt.Sprint(value)
		case "user_agent":
			record.UserAgent = fmt.Sprint(value)
		case "source":
			record.Source = fmt.Sprint(value)
		case "category":
			record.Category = fmt.Sprint(value)
		case "severity":
			record.Severity = fmt.Sprint(value)
		case "result":
			result := strings.ToLower(fmt.Sprint(value))
			if result == "failure" || result == "failed" || result == "error" {
				record.Result = "failure"
			} else {
				record.Result = "success"
			}
		case "target_type":
			record.TargetType = fmt.Sprint(value)
		case "target_id":
			record.TargetID = fmt.Sprint(value)
		case "node_id":
			record.NodeID = fmt.Sprint(value)
		case "reason":
			record.Reason = fmt.Sprint(value)
		default:
			record.Details[key] = sanitizeAuditValue(key, value)
		}
	}
	if record.ActorType == "system" || record.ActorType == "anonymous" {
		record.ActorID = ""
	}
	if record.Category == "" {
		record.Category = auditCategory(event)
	}
	if strings.HasSuffix(event, ".failed") || strings.HasSuffix(event, "_failed") {
		record.Result, record.Severity = "failure", "error"
	}
	switch record.Severity {
	case "info", "warn", "error", "critical":
	default:
		record.Severity = "info"
	}
	return record
}

func sanitizeAuditValue(key string, value any) any {
	if redacted(key, "") == "[REDACTED]" {
		return "[REDACTED]"
	}
	switch typed := value.(type) {
	case string:
		return sanitize(typed)
	case map[string]any:
		clean := make(map[string]any, len(typed))
		for nestedKey, nestedValue := range typed {
			clean[nestedKey] = sanitizeAuditValue(nestedKey, nestedValue)
		}
		return clean
	case map[string]string:
		clean := make(map[string]any, len(typed))
		for nestedKey, nestedValue := range typed {
			clean[nestedKey] = sanitizeAuditValue(nestedKey, nestedValue)
		}
		return clean
	case []any:
		clean := make([]any, len(typed))
		for i, nested := range typed {
			clean[i] = sanitizeAuditValue(key, nested)
		}
		return clean
	default:
		return value
	}
}

func auditCategory(event string) string {
	parts := strings.SplitN(event, ".", 2)
	if len(parts) == 2 {
		if strings.Contains(parts[1], "login") || strings.Contains(parts[1], "logout") || strings.Contains(parts[1], "password") || strings.Contains(parts[1], "mfa") || strings.Contains(parts[1], "passkey") {
			return "authentication"
		}
		switch parts[0] {
		case "auth", "login", "logout", "registration", "mfa", "totp", "passkey", "external":
			return "authentication"
		case "security":
			return "security"
		case "config", "server":
			return "configuration"
		case "db", "database":
			return "database"
		default:
			return parts[0]
		}
	}
	return "system"
}

// Security logs a security event per AI.md PART 11
// Default format: fail2ban compatible
func Security(msg string, ip string) {
	if global == nil || global.securityLog == nil {
		return
	}

	global.mu.Lock()
	defer global.mu.Unlock()

	entry, err := RenderSecurity(global.securityFormat, SecurityEvent{Time: time.Now(), RemoteIP: sanitize(ip), Message: fmt.Sprintf("%s from %s", sanitize(msg), sanitize(ip)), Event: "security.event", RequestID: ""})
	if err != nil {
		slog.Error("format security log", "error", err)
		return
	}
	if _, err := fmt.Fprintln(global.securityLog, entry); err != nil {
		slog.Error("write security log", "error", err)
	}
	global.forwardRemoteLocked("security", entry)
}

// Access logs an HTTP access event per AI.md PART 11
// Default format: Apache Combined Log Format
func Access(ip, method, path string, status, size int, userAgent, referer string) {
	AccessWithRequestID(ip, method, path, status, size, userAgent, referer, "")
}

// AccessWithRequestID writes an access entry while preserving the request ID in every layout.
func AccessWithRequestID(ip, method, path string, status, size int, userAgent, referer, requestID string) {
	LogAccessEvent(AccessEvent{Time: time.Now(), RemoteIP: ip, Method: method, Path: path, Protocol: "HTTP/1.1", Status: status, Bytes: size, UserAgent: userAgent, Referer: referer, RequestID: requestID})
}

// LogAccessEvent writes one request event using the active access format.
func LogAccessEvent(event AccessEvent) {
	if global == nil || global.accessLog == nil {
		return
	}

	global.mu.Lock()
	defer global.mu.Unlock()

	event.Path = redactAccessURL(event.Path)
	event.Referer = redactAccessURL(event.Referer)

	entry, err := RenderAccess(global.accessFormat, global.accessCustom, event)
	if err != nil {
		slog.Error("format access log", "error", err)
		return
	}

	if _, err := fmt.Fprintln(global.accessLog, entry); err != nil {
		slog.Error("write access log", "error", err)
	}
	global.forwardRemoteLocked("access", entry)
}

func redactAccessURL(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return "[redacted]"
	}
	query := parsed.Query()
	for key := range query {
		switch strings.ToLower(key) {
		case "token", "code", "state", "secret", "api_key", "access_token", "refresh_token":
			query.Set(key, "[redacted]")
		}
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery = query.Encode()
	}
	parts := strings.Split(parsed.Path, "/")
	if len(parts) > 1 {
		last := len(parts) - 1
		previous := strings.ToLower(parts[last-1])
		redactLast := previous == "verify" || previous == "reset" || previous == "activate"
		if previous == "user" || previous == "server" {
			redactLast = last > 1 && strings.EqualFold(parts[last-2], "invite")
		}
		if redactLast {
			parts[last] = "[redacted]"
			parsed.Path = strings.Join(parts, "/")
			parsed.RawPath = ""
		}
	}
	return parsed.String()
}
