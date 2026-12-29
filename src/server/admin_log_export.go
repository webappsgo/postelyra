package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

const maxAdminLogExportBytes int64 = 100 << 20

type exportedLogEntry struct {
	Time  *string `json:"time"`
	Line  string  `json:"line,omitempty"`
	Entry any     `json:"entry,omitempty"`
}

func (s *Server) handleAdminLogExportAPI(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	kind := strings.TrimSpace(chi.URLParam(r, "type"))
	file, ok := s.logFileForKind(kind)
	if !ok {
		writeProfileAPIError(w, http.StatusNotFound, i18n.Translate(lang, "errors.not_found"))
		return
	}

	query := r.URL.Query()
	format := query.Get("format")
	formatAllowed := format == "json" || format == "text"
	if format == "cef" && kind == "security" && s.cfg != nil && s.cfg.Log.Security.Type == "cef" {
		formatAllowed = true
	}
	if !formatAllowed {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "format is not valid for this log type")
		return
	}
	since, hasSince, err := parseExportTime(query.Get("since"))
	if err != nil {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "since must be a UTC RFC 3339 timestamp")
		return
	}
	until, hasUntil, err := parseExportTime(query.Get("until"))
	if err != nil {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "until must be a UTC RFC 3339 timestamp")
		return
	}
	if hasSince && hasUntil && since.After(until) {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "since must not be after until")
		return
	}
	limit := 100000
	if raw := query.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 100000 {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "limit must be between 1 and 100000")
			return
		}
	}
	if len(query.Get("q")) > 2000 {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "q is too long")
		return
	}
	if strings.TrimSpace(s.logDirectory) == "" {
		writeProfileAPIError(w, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.logs.unavailable"))
		return
	}
	entries, err := readFilteredExport(filepath.Join(s.logDirectory, file), since, hasSince, until, hasUntil, query.Get("q"), limit, format, kind, s.cfg)
	if err != nil {
		status := http.StatusServiceUnavailable
		if err == errLogExportTooLarge {
			status = http.StatusRequestEntityTooLarge
		}
		writeProfileAPIError(w, status, i18n.Translate(lang, "server_admin.logs.unavailable"))
		return
	}
	stamp := time.Now().UTC().Format("20060102150405")
	var exportSize int64
	for _, entry := range entries {
		encoded, err := encodeExportEntry(format, kind, s.cfg, entry)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.logs.unavailable"))
			return
		}
		exportSize += int64(len(encoded))
		if exportSize > maxAdminLogExportBytes {
			writeProfileAPIError(w, http.StatusRequestEntityTooLarge, i18n.Translate(lang, "server_admin.logs.unavailable"))
			return
		}
	}
	extension := ".log"
	contentType := "text/plain; charset=utf-8"
	if format == "json" {
		extension = ".ndjson"
		contentType = "application/x-ndjson"
	}
	filename := fmt.Sprintf("postelyra-%s-%s%s", kind, stamp, extension)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	writer := bufio.NewWriter(w)
	for _, entry := range entries {
		encoded, err := encodeExportEntry(format, kind, s.cfg, entry)
		if err != nil {
			return
		}
		if _, err := writer.Write(encoded); err != nil {
			return
		}
	}
	if err := writer.Flush(); err != nil {
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "log.exported", principal.Username, map[string]interface{}{"type": kind, "format": format, "since": query.Get("since"), "until": query.Get("until"), "q": query.Get("q"), "limit": limit, "entries": len(entries)})
}

func encodeExportEntry(format, kind string, cfg *config.Config, entry rawExportEntry) ([]byte, error) {
	if format != "json" {
		return []byte(entry.raw + "\n"), nil
	}
	value := exportedLogEntry{Line: entry.raw}
	if !entry.timestamp.IsZero() {
		timestamp := entry.timestamp.UTC().Format(time.RFC3339)
		value.Time = &timestamp
	}
	if logKindUsesJSON(cfg, kind) {
		var structured any
		if json.Unmarshal([]byte(entry.raw), &structured) == nil {
			value.Line = ""
			value.Entry = structured
		}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

var errLogExportTooLarge = fmt.Errorf("log export exceeds size limit")

type rawExportEntry struct {
	raw       string
	timestamp time.Time
}

func readFilteredExport(path string, since time.Time, hasSince bool, until time.Time, hasUntil bool, q string, limit int, format, kind string, cfg *config.Config) (entries []rawExportEntry, resultErr error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("log is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close log file: %w", err))
		}
	}()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return nil, errors.New("log file changed while opening")
	}
	var matched []rawExportEntry
	reader := bufio.NewReaderSize(file, 64*1024)
	const maxLineBytes = maxAdminLogExportBytes
	var serializedSize int64
	for {
		line := readBoundedExportLine(reader, maxLineBytes, q)
		if line.eof && len(line.raw) == 0 {
			break
		}
		timeMatches := !hasSince && !hasUntil || line.timestampOK && (!hasSince || !line.timestamp.Before(since)) && (!hasUntil || !line.timestamp.After(until))
		if line.matched && timeMatches {
			if line.tooLarge {
				return nil, errLogExportTooLarge
			}
			entry := rawExportEntry{raw: line.raw, timestamp: line.timestamp}
			encoded, err := encodeExportEntry(format, kind, cfg, entry)
			if err != nil {
				return nil, err
			}
			if int64(len(encoded)) > maxAdminLogExportBytes {
				return nil, errLogExportTooLarge
			}
			serializedSize += int64(len(encoded))
			if serializedSize > maxAdminLogExportBytes {
				return nil, errLogExportTooLarge
			}
			matched = append(matched, entry)
			if len(matched) >= limit {
				break
			}
		}
		if line.err != nil {
			if line.err == io.EOF {
				break
			}
			return nil, line.err
		}
	}
	return matched, nil
}

type boundedExportLine struct {
	raw         string
	timestamp   time.Time
	timestampOK bool
	matched     bool
	tooLarge    bool
	eof         bool
	err         error
}

func readBoundedExportLine(reader *bufio.Reader, maxBytes int64, q string) boundedExportLine {
	var result boundedExportLine
	line := make([]byte, 0, 4096)
	const timestampPrefixLimit = 64 * 1024
	var prefix []byte
	var qTail []byte
	tooLong := false
	for {
		fragment, err := reader.ReadSlice('\n')
		result.eof = err == io.EOF
		if len(fragment) > 0 {
			chunk := fragment
			if chunk[len(chunk)-1] == '\n' {
				chunk = chunk[:len(chunk)-1]
			}
			if len(prefix) < timestampPrefixLimit {
				remaining := timestampPrefixLimit - len(prefix)
				if len(chunk) > remaining {
					prefix = append(prefix, chunk[:remaining]...)
				} else {
					prefix = append(prefix, chunk...)
				}
			}
			if len(prefix) > 0 && !result.timestampOK {
				if timestamp, ok := timestampFromLogLine(string(prefix)); ok {
					result.timestamp = timestamp
					result.timestampOK = true
				}
			}
			window := append(qTail, chunk...)
			if q == "" || bytes.Contains(window, []byte(q)) {
				result.matched = true
			}
			if len(q) > 1 {
				tailLength := len(q) - 1
				if len(window) > tailLength {
					qTail = append(qTail[:0], window[len(window)-tailLength:]...)
				} else {
					qTail = append(qTail[:0], window...)
				}
			}
			if !tooLong && int64(len(line))+int64(len(chunk)) <= maxBytes+1 {
				line = append(line, chunk...)
			} else {
				tooLong = true
				line = nil
			}
		}
		if err == nil || err == io.EOF {
			break
		}
		if err != bufio.ErrBufferFull {
			result.err = err
			return result
		}
	}
	result.raw = string(line)
	result.tooLarge = tooLong
	result.err = func() error {
		if result.eof {
			return io.EOF
		}
		return nil
	}()
	return result
}

func parseExportTime(value string) (time.Time, bool, error) {
	if value == "" {
		return time.Time{}, false, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, false, err
	}
	_, offset := parsed.Zone()
	if offset != 0 {
		return time.Time{}, false, fmt.Errorf("timestamp is not UTC")
	}
	return parsed.UTC(), true, nil
}

func timestampFromLogLine(line string) (time.Time, bool) {
	if strings.HasPrefix(line, "CEF:") {
		for _, field := range strings.Fields(strings.ReplaceAll(line, "|", " ")) {
			if strings.HasPrefix(field, "rt=") {
				if milliseconds, err := strconv.ParseInt(strings.TrimPrefix(field, "rt="), 10, 64); err == nil {
					return time.UnixMilli(milliseconds).UTC(), true
				}
			}
		}
	}
	if start := strings.IndexByte(line, '['); start >= 0 {
		if end := strings.IndexByte(line[start+1:], ']'); end >= 0 {
			value := line[start+1 : start+1+end]
			if timestamp, err := time.Parse("02/Jan/2006:15:04:05 -0700", value); err == nil {
				return timestamp.UTC(), true
			}
		}
	}
	var structured map[string]any
	if json.Unmarshal([]byte(line), &structured) == nil {
		if value, ok := structured["time"].(string); ok {
			if timestamp, err := time.Parse(time.RFC3339Nano, value); err == nil {
				return timestamp, true
			}
		}
	}
	if index := strings.Index(line, `"time"`); index >= 0 {
		valueStart := strings.IndexByte(line[index+len(`"time"`):], ':')
		if valueStart >= 0 {
			rest := strings.TrimSpace(line[index+len(`"time"`)+valueStart+1:])
			if strings.HasPrefix(rest, `"`) {
				if end := strings.IndexByte(rest[1:], '"'); end >= 0 {
					value := rest[1 : end+1]
					if timestamp, err := time.Parse(time.RFC3339Nano, value); err == nil {
						return timestamp, true
					}
				}
			}
		}
	}
	first := strings.Fields(line)
	if len(first) == 0 {
		return time.Time{}, false
	}
	for _, candidate := range first[:min(len(first), 2)] {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if timestamp, err := time.Parse(layout, candidate); err == nil {
				return timestamp, true
			}
		}
	}
	return time.Time{}, false
}

func (s *Server) logFileForKind(kind string) (string, bool) {
	if s == nil || s.cfg == nil {
		return "", false
	}
	var file string
	switch kind {
	case "access":
		file = s.cfg.Log.Access.File
	case "server":
		file = s.cfg.Log.Server.File
	case "error":
		file = s.cfg.Log.Error.File
	case "audit":
		file = s.cfg.Log.Audit.File
	case "security":
		file = s.cfg.Log.Security.File
	case "debug":
		file = s.cfg.Log.Debug.File
	default:
		return "", false
	}
	if kind == "audit" && !config.IsValidAuditFileName(file) || !config.ValidLogFileName(file) {
		return "", false
	}
	return file, true
}

func logKindForFile(cfg *config.Config, name string) string {
	if cfg == nil {
		return ""
	}
	for _, kind := range []string{"access", "server", "error", "audit", "security", "debug"} {
		file := ""
		switch kind {
		case "access":
			file = cfg.Log.Access.File
		case "server":
			file = cfg.Log.Server.File
		case "error":
			file = cfg.Log.Error.File
		case "audit":
			file = cfg.Log.Audit.File
		case "security":
			file = cfg.Log.Security.File
		case "debug":
			file = cfg.Log.Debug.File
		}
		if file == name && config.ValidLogFileName(file) {
			return kind
		}
	}
	return ""
}

func logKindUsesJSON(cfg *config.Config, kind string) bool {
	if cfg == nil {
		return false
	}
	switch kind {
	case "access":
		return cfg.Log.Access.Type == "json"
	case "server":
		return cfg.Log.Server.Type == "json"
	case "error":
		return cfg.Log.Error.Type == "json"
	case "audit":
		return cfg.Log.Audit.Type == "json"
	case "security":
		return cfg.Log.Security.Type == "json"
	case "debug":
		return cfg.Log.Debug.Type == "json"
	default:
		return false
	}
}
