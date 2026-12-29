package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
)

// RetentionPolicy controls full backup history and the hard storage limit.
type RetentionPolicy struct {
	MaxBackups   int
	KeepWeekly   int
	KeepMonthly  int
	KeepYearly   int
	MaxTotalSize string
}

type retainedArchive struct {
	path     string
	name     string
	manifest Manifest
	size     int64
	modTime  time.Time
}

// DefaultRetentionPolicy returns AI.md's backup retention defaults.
func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{MaxBackups: 1, MaxTotalSize: "10%"}
}

// ValidateRetentionSize reports whether a max_total_size value is valid.
func ValidateRetentionSize(value string) bool {
	_, valid := retentionSize(value)
	return valid
}

// ParseRetentionPolicy normalizes server.backup.retention values and warns on invalid values.
func ParseRetentionPolicy(values map[string]any) RetentionPolicy {
	policy := DefaultRetentionPolicy()
	if value, ok := values["max_backups"]; ok {
		if parsed, valid := retentionCount(value, 1, 365, false); valid {
			policy.MaxBackups = parsed
		} else {
			slog.Warn("invalid server.backup.retention.max_backups; using default", "default", 1)
		}
	}
	for _, field := range []struct {
		name string
		max  int
		dest *int
	}{
		{name: "keep_weekly", max: 52, dest: &policy.KeepWeekly},
		{name: "keep_monthly", max: 12, dest: &policy.KeepMonthly},
		{name: "keep_yearly", max: 10, dest: &policy.KeepYearly},
	} {
		if value, ok := values[field.name]; ok {
			if parsed, valid := retentionCount(value, 0, field.max, true); valid {
				*field.dest = parsed
			} else {
				slog.Warn("invalid server.backup.retention value; using default", "setting", field.name, "default", 0)
			}
		}
	}
	if value, ok := values["max_total_size"]; ok {
		if parsed, valid := retentionSize(value); valid {
			policy.MaxTotalSize = parsed
		} else {
			slog.Warn("invalid server.backup.retention.max_total_size; using default", "default", "10%")
		}
	}
	return policy
}

// ApplyRetention removes old or over-limit backup archives and returns deleted filenames.
func ApplyRetention(ctx context.Context, directory, password string, policy RetentionPolicy) ([]string, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, fmt.Errorf("backup retention directory is required")
	}
	if policy.MaxBackups < 1 || policy.MaxBackups > 365 || policy.KeepWeekly < 0 || policy.KeepWeekly > 52 || policy.KeepMonthly < 0 || policy.KeepMonthly > 12 || policy.KeepYearly < 0 || policy.KeepYearly > 10 {
		return nil, fmt.Errorf("backup retention policy has invalid counts")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read backup retention directory: %w", err)
	}
	archives := make([]retainedArchive, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if entry.IsDir() || (!strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc")) {
			continue
		}
		filename := filepath.Join(directory, name)
		info, err := os.Lstat(filename)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		manifest, err := Verify(ctx, filename, password, Limits{})
		if err != nil {
			slog.Warn("backup retention preserved an unverifiable archive", "filename", name, "error", err.Error())
			continue
		}
		if manifest.Type != "full" && manifest.Type != "incremental" {
			continue
		}
		archives = append(archives, retainedArchive{path: filename, name: name, manifest: manifest, size: info.Size(), modTime: info.ModTime()})
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].manifest.SnapshotAt.Equal(archives[j].manifest.SnapshotAt) {
			return archives[i].name < archives[j].name
		}
		return archives[i].manifest.SnapshotAt.After(archives[j].manifest.SnapshotAt)
	})

	keep := make(map[string]bool)
	fulls := make([]retainedArchive, 0, len(archives))
	incrementals := make(map[string]retainedArchive)
	for _, archive := range archives {
		if archive.manifest.Type == "full" {
			fulls = append(fulls, archive)
			continue
		}
		group := incrementalGroup(archive.name)
		if current, exists := incrementals[group]; !exists || archive.manifest.SnapshotAt.After(current.manifest.SnapshotAt) {
			incrementals[group] = archive
		}
	}
	for index, archive := range fulls {
		if index < policy.MaxBackups {
			keep[archive.name] = true
		}
	}
	keepCalendarBackups(keep, fulls, policy)

	fullByName := make(map[string]retainedArchive, len(fulls))
	for _, archive := range fulls {
		fullByName[archive.name] = archive
	}
	for _, archive := range incrementals {
		base, exists := fullByName[archive.manifest.BaseBackup]
		if !exists || archive.manifest.BaseSHA256 == "" {
			continue
		}
		checksum, err := fileSHA256(base.path)
		if err != nil || !strings.EqualFold(checksum, archive.manifest.BaseSHA256) {
			slog.Warn("backup retention preserved no incremental with an invalid base", "filename", archive.name)
			continue
		}
		keep[archive.name] = true
		keep[base.name] = true
	}

	deleted := make([]string, 0)
	for _, archive := range archives {
		if keep[archive.name] {
			continue
		}
		if err := removeRetentionArchive(archive.path); err != nil {
			return deleted, fmt.Errorf("remove expired backup %s: %w", archive.name, err)
		}
		deleted = append(deleted, archive.name)
	}

	limit, enabled, err := retentionLimit(directory, policy.MaxTotalSize)
	if err != nil {
		return deleted, err
	}
	if !enabled {
		return deleted, nil
	}
	remaining, err := listRetentionArchives(ctx, directory, password)
	if err != nil {
		return deleted, err
	}
	total := int64(0)
	for _, archive := range remaining {
		total += archive.size
	}
	if total <= limit {
		return deleted, nil
	}
	sort.Slice(remaining, func(i, j int) bool {
		if remaining[i].manifest.SnapshotAt.Equal(remaining[j].manifest.SnapshotAt) {
			return remaining[i].modTime.Before(remaining[j].modTime)
		}
		return remaining[i].manifest.SnapshotAt.Before(remaining[j].manifest.SnapshotAt)
	})
	for total > limit {
		protected := make(map[string]bool)
		for _, archive := range remaining {
			if archive.manifest.Type == "incremental" {
				protected[archive.manifest.BaseBackup] = true
			}
		}
		removed := false
		for index, archive := range remaining {
			if protected[archive.name] {
				continue
			}
			if err := removeRetentionArchive(archive.path); err != nil {
				return deleted, fmt.Errorf("remove over-limit backup %s: %w", archive.name, err)
			}
			deleted = append(deleted, archive.name)
			total -= archive.size
			remaining = append(remaining[:index], remaining[index+1:]...)
			removed = true
			break
		}
		if !removed {
			return deleted, fmt.Errorf("backup storage remains above max_total_size because retained incrementals require their base backups")
		}
	}
	return deleted, nil
}

func keepCalendarBackups(keep map[string]bool, fulls []retainedArchive, policy RetentionPolicy) {
	if policy.KeepWeekly > 0 {
		count := 0
		seen := make(map[string]bool)
		for _, archive := range fulls {
			date := archive.manifest.SnapshotAt.UTC()
			if date.Weekday() != time.Sunday {
				continue
			}
			year, week := date.ISOWeek()
			key := fmt.Sprintf("%04d-%02d", year, week)
			if seen[key] {
				continue
			}
			seen[key] = true
			keep[archive.name] = true
			count++
			if count == policy.KeepWeekly {
				break
			}
		}
	}
	if policy.KeepMonthly > 0 {
		count := 0
		seen := make(map[string]bool)
		for _, archive := range fulls {
			date := archive.manifest.SnapshotAt.UTC()
			if date.Day() != 1 {
				continue
			}
			key := date.Format("2006-01")
			if seen[key] {
				continue
			}
			seen[key] = true
			keep[archive.name] = true
			count++
			if count == policy.KeepMonthly {
				break
			}
		}
	}
	if policy.KeepYearly > 0 {
		count := 0
		seen := make(map[int]bool)
		for _, archive := range fulls {
			date := archive.manifest.SnapshotAt.UTC()
			if date.Month() != time.January || date.Day() != 1 || seen[date.Year()] {
				continue
			}
			seen[date.Year()] = true
			keep[archive.name] = true
			count++
			if count == policy.KeepYearly {
				break
			}
		}
	}
}

func retentionCount(value any, minimum, maximum int, allowFalsey bool) (int, bool) {
	if text, ok := value.(string); ok {
		trimmed := strings.ToLower(strings.TrimSpace(text))
		if allowFalsey && isRetentionFalsey(trimmed) {
			return 0, true
		}
		parsed, err := strconv.Atoi(trimmed)
		if err != nil || parsed < minimum || parsed > maximum {
			return 0, false
		}
		return parsed, true
	}
	parsed, ok := numericRetentionValue(value)
	if !ok || parsed < minimum || parsed > maximum {
		return 0, false
	}
	return parsed, true
}

func numericRetentionValue(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, true
	case int64:
		maxInt := int64(int(^uint(0) >> 1))
		if number < -maxInt-1 || number > maxInt {
			return 0, false
		}
		return int(number), true
	case uint64:
		if number > uint64(int(^uint(0)>>1)) {
			return 0, false
		}
		return int(number), true
	case float64:
		maxInt := float64(int(^uint(0) >> 1))
		if math.Trunc(number) != number || number < -maxInt-1 || number > maxInt {
			return 0, false
		}
		return int(number), true
	default:
		return 0, false
	}
}

func isRetentionFalsey(value string) bool {
	switch value {
	case "0", "false", "no", "none", "disable", "disabled", "off":
		return true
	default:
		return false
	}
}

func retentionSize(value any) (string, bool) {
	text := strings.TrimSpace(fmt.Sprint(value))
	if isRetentionFalsey(strings.ToLower(text)) {
		return "0", true
	}
	if strings.HasSuffix(text, "%") {
		percent, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(text, "%")), 64)
		if err != nil || percent <= 0 || percent > 100 {
			return "", false
		}
		return strconv.FormatFloat(percent, 'f', -1, 64) + "%", true
	}
	bytes, err := parseRetentionBytes(text)
	if err != nil || bytes <= 0 {
		return "", false
	}
	return strconv.FormatInt(bytes, 10), true
}

func parseRetentionBytes(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	unit := int64(1)
	for _, suffix := range []struct {
		name       string
		multiplier int64
	}{
		{name: "KIB", multiplier: 1 << 10}, {name: "KB", multiplier: 1 << 10}, {name: "K", multiplier: 1 << 10},
		{name: "MIB", multiplier: 1 << 20}, {name: "MB", multiplier: 1 << 20}, {name: "M", multiplier: 1 << 20},
		{name: "GIB", multiplier: 1 << 30}, {name: "GB", multiplier: 1 << 30}, {name: "G", multiplier: 1 << 30},
		{name: "TIB", multiplier: 1 << 40}, {name: "TB", multiplier: 1 << 40}, {name: "T", multiplier: 1 << 40},
	} {
		if strings.HasSuffix(value, suffix.name) {
			unit = suffix.multiplier
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			break
		}
	}
	number, err := strconv.ParseFloat(value, 64)
	maxInt64 := float64(int64(^uint64(0) >> 1))
	if err != nil || number <= 0 || number > maxInt64/float64(unit) {
		return 0, fmt.Errorf("invalid backup size limit")
	}
	return int64(number * float64(unit)), nil
}

func retentionLimit(directory, configured string) (int64, bool, error) {
	if strings.TrimSpace(configured) == "" || isRetentionFalsey(strings.ToLower(strings.TrimSpace(configured))) {
		return 0, false, nil
	}
	if strings.HasSuffix(configured, "%") {
		percent, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(configured, "%")), 64)
		if err != nil || percent <= 0 || percent > 100 {
			return 0, false, fmt.Errorf("invalid max_total_size percentage")
		}
		capacity, err := retentionVolumeCapacity(directory)
		if err != nil {
			return 0, false, fmt.Errorf("read backup volume capacity: %w", err)
		}
		return int64(float64(capacity) * percent / 100), true, nil
	}
	limit, err := parseRetentionBytes(configured)
	if err != nil {
		return 0, false, err
	}
	return limit, true, nil
}

func incrementalGroup(filename string) string {
	base := strings.ToLower(filename)
	if strings.Contains(base, "-daily.") {
		return "daily"
	}
	if strings.Contains(base, "-hourly.") {
		return "hourly"
	}
	return filename
}

func fileSHA256(filename string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer common.CloseOnReturn(file, "close retained backup checksum file")
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func listRetentionArchives(ctx context.Context, directory, password string) ([]retainedArchive, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	archives := make([]retainedArchive, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if entry.IsDir() || (!strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc")) {
			continue
		}
		filename := filepath.Join(directory, name)
		info, err := os.Lstat(filename)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		manifest, err := Verify(ctx, filename, password, Limits{})
		if err != nil {
			continue
		}
		archives = append(archives, retainedArchive{path: filename, name: name, manifest: manifest, size: info.Size(), modTime: info.ModTime()})
	}
	return archives, nil
}

func removeRetentionArchive(filename string) error {
	info, err := os.Lstat(filename)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to remove non-regular backup path")
	}
	return os.Remove(filename)
}
