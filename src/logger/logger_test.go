package logger

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() {
	auditMirror = func(AuditRecord) error { return nil }
}

type consoleWriteCounter struct {
	bytes.Buffer
	writes int
}

func forceAuditRotation(instance *Logger) {
	instance.openedAt[instance.auditFile] = time.Now().AddDate(0, 0, -2)
}

func (w *consoleWriteCounter) Write(value []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(value)
}

func TestConsoleWriteUsesSingleLoggerSerializedWrite(t *testing.T) {
	writer := &consoleWriteCounter{}
	previous := global
	global = &Logger{consoleOut: writer}
	t.Cleanup(func() { global = previous })
	if err := ConsoleWrite([]byte("first\nsecond\n")); err != nil {
		t.Fatalf("ConsoleWrite: %v", err)
	}
	if writer.writes != 1 || writer.String() != "first\nsecond\n" {
		t.Fatalf("writes=%d output=%q", writer.writes, writer.String())
	}
}

func TestLoggerWritesSeparateLogsAndFiltersLevels(t *testing.T) {
	dir := t.TempDir()
	l, err := New(Config{Level: "info", LogDir: dir, Format: "text"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l.writeLog(InfoLevel, "visible", nil)
	l.writeLog(DebugLevel, "filtered", nil)
	l.writeLog(ErrorLevel, "failure", nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	serverLog, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverLog), "visible") || !strings.Contains(string(serverLog), "failure") || strings.Contains(string(serverLog), "filtered") {
		t.Fatalf("unexpected server log contents: %s", serverLog)
	}
	errorLog, err := os.ReadFile(filepath.Join(dir, "error.log"))
	if err != nil || !strings.Contains(string(errorLog), "failure") {
		t.Fatalf("error log missing failure: contents=%q err=%v", errorLog, err)
	}
}

func TestAuditAndAccessFormats(t *testing.T) {
	dir := t.TempDir()
	l, err := New(Config{Level: "debug", LogDir: dir, Format: "json"})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = l
	t.Cleanup(func() { global = previous })
	Audit("login", "admin", map[string]interface{}{"result": "ok"})
	Access("127.0.0.1", "GET", "/", 200, 10, "agent", "")
	Security("denied", "127.0.0.1")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	audit, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(strings.SplitN(strings.TrimSpace(string(audit)), "\n", 2)[0]), &record); err != nil || record["event"] != "login" {
		t.Fatalf("audit record invalid: %s, err=%v", audit, err)
	}
	access, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil || !strings.Contains(string(access), `"GET / HTTP/1.1" 200 10`) || !strings.Contains(string(access), `"-"`) {
		t.Fatalf("access log missing combined format: %q err=%v", access, err)
	}
	security, err := os.ReadFile(filepath.Join(dir, "security.log"))
	if err != nil || !strings.Contains(string(security), "denied from 127.0.0.1") {
		t.Fatalf("security log missing event: %q err=%v", security, err)
	}
}

func TestCanonicalAuditRecordSchemaAndFileFirstMirror(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{LogDir: directory, AuditFile: "audit.log", AuditMode: 0600})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = instance.Close() }()
	previousMirror := auditMirror
	defer func() { auditMirror = previousMirror }()
	called := false
	auditMirror = func(record AuditRecord) error {
		called = true
		if record.Details["audit_id"] != record.ID {
			t.Errorf("mirror details audit_id = %v, want %s", record.Details["audit_id"], record.ID)
		}
		data, readErr := os.ReadFile(filepath.Join(directory, "audit.log"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !strings.Contains(string(data), `"id":"`+record.ID+`"`) {
			t.Fatal("mirror ran before the authoritative file append")
		}
		return nil
	}
	if err := instance.appendCanonicalAudit(AuditRecord{Event: "admin.login", Category: "authentication", Severity: "info", Result: "success", ActorType: "admin", ActorID: "steward", ActorIP: "192.0.2.1", Source: "api", Details: map[string]any{"mfa_used": true, "count": 2}}, true); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("audit mirror was not called")
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(data), &record); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "time", "event", "category", "severity", "actor", "result", "prev", "details", "source"} {
		if _, ok := record[key]; !ok {
			t.Errorf("canonical audit field %q is missing", key)
		}
	}
	if id, ok := record["id"].(string); !ok || len(id) != 26 {
		t.Fatalf("ULID = %#v", record["id"])
	}
	actor, ok := record["actor"].(map[string]any)
	if !ok || actor["type"] != "admin" || actor["id"] != "steward" || actor["ip"] != "192.0.2.1" {
		t.Fatalf("actor = %#v", record["actor"])
	}
	details, ok := record["details"].(map[string]any)
	if !ok || details["mfa_used"] != true || details["count"] != float64(2) {
		t.Fatalf("details lost JSON types: %#v", record["details"])
	}
	if record["source"] != "api" || record["result"] != "success" {
		t.Fatalf("source/result = %#v/%#v", record["source"], record["result"])
	}
	if timestamp, ok := record["time"].(string); !ok || !strings.HasSuffix(timestamp, "Z") || len(timestamp) < 24 || timestamp[len(timestamp)-5] != '.' {
		t.Fatalf("timestamp lacks UTC millisecond precision: %#v", record["time"])
	}
}

func TestAuditULIDShape(t *testing.T) {
	id, err := newAuditULID(time.Date(2026, 1, 2, 3, 4, 5, 6_000_000, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 26 || strings.ContainsAny(id, "ILOU") {
		t.Fatalf("invalid Crockford ULID %q", id)
	}
}

func TestAuditRequestAddsSourceAndNetworkActorMetadata(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{LogDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	previousMirror := auditMirror
	auditMirror = func(AuditRecord) error { return nil }
	request := httptest.NewRequest("POST", "/api/v1/admin/settings", nil)
	request.RemoteAddr = "192.0.2.44:1234"
	request.Header.Set("User-Agent", "audit-test-agent")
	AuditRequest(request, "admin.settings_updated", "operator", nil)
	global = previous
	auditMirror = previousMirror
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(data), &record); err != nil {
		t.Fatal(err)
	}
	actor, ok := record["actor"].(map[string]any)
	if !ok || actor["ip"] != "192.0.2.44" || actor["user_agent"] != "audit-test-agent" || record["source"] != "api" {
		t.Fatalf("request metadata missing: %#v", record)
	}
}

func TestAuditMirrorFailureIsRecordedWithoutDroppingFileEntry(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{LogDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = instance.Close() }()
	previousMirror := auditMirror
	defer func() { auditMirror = previousMirror }()
	auditMirror = func(AuditRecord) error { return errors.New("mirror unavailable") }
	if err := instance.appendCanonicalAudit(AuditRecord{Event: "config.updated", Category: "configuration", Severity: "info", Result: "success", ActorType: "admin", ActorID: "operator"}, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("audit file has %d records after mirror failure, want original plus alert: %s", len(lines), data)
	}
	var original, alert map[string]any
	if err := json.Unmarshal(lines[0], &original); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(lines[1], &alert); err != nil {
		t.Fatal(err)
	}
	if original["event"] != "config.updated" || alert["event"] != "audit.mirror_failed" {
		t.Fatalf("unexpected events after mirror failure: %#v %#v", original, alert)
	}
}

func TestAccessURLRedactsOneShotCredentials(t *testing.T) {
	secret := "one-time-secret-value"
	for _, raw := range []string{
		"/server/auth/password/reset?token=" + secret,
		"/server/auth/verify/" + secret,
		"/server/auth/activate/" + secret,
		"/server/auth/invite/user/" + secret,
		"/server/auth/oidc/provider/callback?code=" + secret + "&state=other-secret",
	} {
		redacted := redactAccessURL(raw)
		if strings.Contains(redacted, secret) || !strings.Contains(redacted, "redacted") {
			t.Errorf("redactAccessURL(%q) = %q", raw, redacted)
		}
	}
}

func TestReadLogFiltersAndMasksEntries(t *testing.T) {
	dir := t.TempDir()
	l, err := New(Config{Level: "info", LogDir: dir, Format: "text"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte("one token=plain-secret\ntwo token=other-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := global
	global = l
	t.Cleanup(func() { global = previous })
	entries, total, err := ReadLog("access.log", 1, 0, "two")
	if err != nil || total != 1 || len(entries) != 1 || !strings.Contains(entries[0], "two") || strings.Contains(entries[0], "other-secret") {
		t.Fatalf("ReadLog filtered result = %#v total=%d err=%v", entries, total, err)
	}
	entries, _, err = ReadLog("access.log", 2, 0, "")
	if err != nil || len(entries) != 2 || strings.Contains(strings.Join(entries, " "), "plain-secret") || strings.Contains(strings.Join(entries, " "), "other-secret") {
		t.Fatalf("ReadLog did not mask sensitive values: %#v err=%v", entries, err)
	}
	if _, _, err := ReadLog("../access.log", 10, 0, ""); err == nil {
		t.Fatal("ReadLog accepted a path traversal filename")
	}
}

func TestConfiguredAuditFilenameModeAndReadPath(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory, Format: "json", AuditFile: "events-2026.log", AuditMode: 0640, AuditRotate: "daily"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = instance.Close() }()
	info, err := os.Stat(filepath.Join(directory, "events-2026.log"))
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("configured audit file mode = %v, err=%v", info, err)
	}
	previous := global
	global = instance
	t.Cleanup(func() { global = previous })
	Audit("configured_name", "admin", nil)
	entries, total, err := ReadLog("events-2026.log", 10, 0, "")
	if err != nil || total != 1 || len(entries) != 1 || !strings.Contains(entries[0], "configured_name") {
		t.Fatalf("custom audit log read = %#v total=%d err=%v", entries, total, err)
	}
	if _, _, err := ReadLog("audit.log", 10, 0, ""); err == nil {
		t.Fatal("ReadLog accepted the inactive default audit filename")
	}
	forceAuditRotation(instance)
	if err := instance.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	info, err = os.Stat(filepath.Join(directory, "events-2026.log"))
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("rotated audit file mode = %v, err=%v", info, err)
	}
}

func TestLoggerRejectsUnsafeAuditFilename(t *testing.T) {
	if _, err := New(Config{LogDir: t.TempDir(), AuditFile: "../outside.log"}); err == nil {
		t.Fatal("New accepted an unsafe audit filename")
	}
}

func TestLoggerRejectsAuditSymlinkAndRepairsMode(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "outside.log")
	if err := os.WriteFile(target, []byte("outside"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "events.log")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := New(Config{LogDir: directory, AuditFile: "events.log", AuditMode: 0600}); err == nil {
		t.Fatal("New accepted a symlinked audit log")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("symlink target mode changed to %04o", info.Mode().Perm())
	}
	if err := os.Remove(filepath.Join(directory, "events.log")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "events.log")
	if err := os.WriteFile(path, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	instance, err := New(Config{LogDir: directory, AuditFile: "events.log", AuditMode: 0600})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = instance.Close() }()
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("audit log mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestReadAuditAnchorRepairsPrivateMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.anchor")
	want := strings.Repeat("a", 64)
	if err := os.WriteFile(path, []byte(want+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	value, err := readAuditAnchor(path)
	if err != nil || value != want {
		t.Fatalf("readAuditAnchor = %q, err=%v", value, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("audit anchor mode = %v, err=%v", info, err)
	}
}

func TestAuditRotationCompressesAndRetainsArchives(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory, AuditFile: "events.jsonl", AuditRotate: "daily", AuditKeep: "forever", AuditCompress: true})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	Audit("archived", "admin", nil)
	forceAuditRotation(instance)
	if err := instance.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var archivePath string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "events.jsonl.") && strings.HasSuffix(entry.Name(), ".gz") {
			archivePath = filepath.Join(directory, entry.Name())
			break
		}
	}
	if archivePath == "" {
		t.Fatalf("compressed audit archive missing: %v", entries)
	}
	archive, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(archive)
	if err != nil {
		_ = archive.Close()
		t.Fatal(err)
	}
	contents, readErr := io.ReadAll(reader)
	closeReaderErr := reader.Close()
	closeArchiveErr := archive.Close()
	if err := errors.Join(readErr, closeReaderErr, closeArchiveErr); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(contents, []byte(`"event":"archived"`)) {
		t.Fatalf("compressed archive omitted audit entry: %s", contents)
	}
}

func TestAuditRetentionKeepsNewestCount(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory, AuditRotate: "daily", AuditKeep: "1"})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	for _, event := range []string{"first", "second", "third"} {
		Audit(event, "admin", nil)
		forceAuditRotation(instance)
		if err := instance.Rotate(); err != nil {
			t.Fatalf("Rotate: %v", err)
		}
	}
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "audit.log.") && !strings.HasSuffix(entry.Name(), ".anchor") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("retained audit archive count = %d, want 1 (files: %v)", count, entries)
	}
}

func TestAuditHashChainAndRotationAnchor(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory, AuditFile: "events.jsonl", AuditMode: 0600, AuditRotate: "daily"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	previous := global
	global = instance
	Audit("first", "admin", nil)
	first, err := os.ReadFile(filepath.Join(directory, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	firstLine := strings.TrimSpace(string(first))
	var firstRecord map[string]any
	if err := json.Unmarshal([]byte(firstLine), &firstRecord); err != nil || firstRecord["prev"] != strings.Repeat("0", 64) {
		t.Fatalf("first audit entry has invalid chain start: %s err=%v", first, err)
	}
	forceAuditRotation(instance)
	if err := instance.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	anchor, err := os.ReadFile(filepath.Join(directory, "events.anchor"))
	if err != nil {
		t.Fatalf("read anchor: %v", err)
	}
	sum := sha256.Sum256([]byte(firstLine))
	wantAnchor := hex.EncodeToString(sum[:])
	if strings.TrimSpace(string(anchor)) != wantAnchor {
		t.Fatalf("anchor = %q, want %q", strings.TrimSpace(string(anchor)), wantAnchor)
	}
	Audit("after_rotation", "admin", nil)
	second, err := os.ReadFile(filepath.Join(directory, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var secondRecord map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(second), &secondRecord); err != nil || secondRecord["prev"] != wantAnchor {
		t.Fatalf("rotated audit entry has invalid chain start: %s err=%v", second, err)
	}
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAuditChainReportsTamperedPredecessorOnce(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory, AuditRotate: "daily"})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	Audit("first", "admin", nil)
	Audit("second", "admin", nil)
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "audit.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte("first"), []byte("xxxxx"), 1)
	if bytes.Equal(data, tampered) {
		t.Fatal("test setup did not modify the first audit entry")
	}
	if err := os.WriteFile(path, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	instance, err = New(Config{Level: "info", LogDir: directory})
	if err != nil {
		t.Fatalf("New after tampering: %v", err)
	}
	global = instance
	Audit("post_detection", "admin", nil)
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(result), "security.audit_chain_broken") != 1 {
		t.Fatalf("expected exactly one chain alert, contents: %s", result)
	}
	lines := bytes.Split(bytes.TrimSpace(result), []byte("\n"))
	var alert map[string]any
	for _, line := range lines {
		var candidate map[string]any
		if json.Unmarshal(line, &candidate) == nil && candidate["event"] == "security.audit_chain_broken" {
			alert = candidate
			break
		}
	}
	if alert == nil {
		t.Fatalf("chain alert record not found: %s", result)
	}
	details, _ := alert["details"].(map[string]any)
	if alert["reason"] != "anchor_mismatch" || alert["severity"] != "critical" || details["file"] != "audit.log" || details["line"] != float64(2) {
		t.Fatalf("unexpected chain alert: %#v", alert)
	}
}

func TestAuditChainReportsMissingAnchor(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory, AuditRotate: "daily"})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	Audit("before_rotation", "admin", nil)
	forceAuditRotation(instance)
	if err := instance.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	Audit("after_rotation", "admin", nil)
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(directory, "audit.anchor")); err != nil {
		t.Fatal(err)
	}
	instance, err = New(Config{Level: "info", LogDir: directory})
	if err != nil {
		t.Fatalf("New without anchor: %v", err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"reason":"anchor_missing"`) || !strings.Contains(string(data), `"line":1`) {
		t.Fatalf("missing-anchor alert not recorded: %s", data)
	}
}

func TestAuditChainReportsInvalidAnchorAndKeepsRunning(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	Audit("before_restart", "admin", nil)
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "audit.anchor"), []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	instance, err = New(Config{Level: "info", LogDir: directory})
	if err != nil {
		t.Fatalf("New with invalid anchor: %v", err)
	}
	global = instance
	Audit("after_detection", "admin", nil)
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "security.audit_chain_broken") != 1 || !strings.Contains(string(data), `"reason":"anchor_mismatch"`) {
		t.Fatalf("invalid anchor was not reported: %s", data)
	}
}

func TestAuditChainDetectsActiveTailTamperingOnNextAppend(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	Audit("original_tail", "admin", nil)
	path := filepath.Join(directory, "audit.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte("original_tail"), []byte("modified_tail"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	Audit("after_tamper", "admin", nil)
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(result), "security.audit_chain_broken") != 1 || !strings.Contains(string(result), `"line":1`) {
		t.Fatalf("active tail tampering was not reported at append: %s", result)
	}
}

func TestConfigureAuditFileAfterFullConfigLoad(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	t.Cleanup(func() {
		global = previous
		_ = instance.Close()
	})
	if err := ConfigureAuditFile("custom.audit"); err != nil {
		t.Fatalf("ConfigureAuditFile: %v", err)
	}
	Audit("configured", "admin", nil)
	data, err := os.ReadFile(filepath.Join(directory, "custom.audit"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(bytes.Split(bytes.TrimSpace(data), []byte("\n"))[0], &record); err != nil || record["event"] != "configured" || record["prev"] != strings.Repeat("0", 64) {
		t.Fatalf("configured audit chain invalid: %s err=%v", data, err)
	}
}

func TestAuditCanBeDisabledByConfiguration(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	if err := ConfigureAuditPolicy("daily", "none", false, false); err != nil {
		t.Fatal(err)
	}
	Audit("disabled_event", "admin", nil)
	global = previous
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(data)) != 0 {
		t.Fatalf("disabled audit log contains entries: %s", data)
	}
}

func TestLevelStringAndParsing(t *testing.T) {
	for _, test := range []struct {
		level Level
		name  string
	}{{DebugLevel, "DEBUG"}, {InfoLevel, "INFO"}, {WarnLevel, "WARN"}, {ErrorLevel, "ERROR"}, {Level(99), "UNKNOWN"}} {
		if test.level.String() != test.name {
			t.Errorf("String() = %q, want %q", test.level.String(), test.name)
		}
	}
	if parseLevel("warning") != WarnLevel || parseLevel("bogus") != InfoLevel {
		t.Fatal("parseLevel did not map aliases/default")
	}
}

func TestRotationDeletesExpiredFileContentsAndReopensLogs(t *testing.T) {
	dir := t.TempDir()
	l, err := New(Config{Level: "info", LogDir: dir, Format: "text", MaxSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	l.writeLog(InfoLevel, "rotate me", nil)
	if err := l.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	for _, name := range []string{"server.log", "error.log", "access.log", "audit.log", "security.log"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("%s not reopened: %v", name, err)
			continue
		}
		if info.Size() != 0 {
			t.Errorf("%s still contains rotated bytes: size=%d", name, info.Size())
		}
	}
}

func TestJSONLogEscapesControlCharactersAndRedactsSecrets(t *testing.T) {
	l := &Logger{}
	entry := l.formatJSON("now", ErrorLevel, "request failed password=hunter2", map[string]interface{}{"api_token": "secret-value", "detail": "bad\nline"})
	var record map[string]any
	if err := json.Unmarshal([]byte(entry), &record); err != nil {
		t.Fatalf("invalid JSON log entry %q: %v", entry, err)
	}
	encoded := string(entry)
	for _, secret := range []string{"hunter2", "secret-value", "bad\\nline"} {
		if strings.Contains(encoded, secret) {
			t.Errorf("log entry leaked %q: %s", secret, encoded)
		}
	}
}

func TestLogSanitizationKeepsFilesASCIIAndUncolored(t *testing.T) {
	got := sanitize("plain\x1b[31m red\x1b[0m café\nnext")
	if got != "plain red caf  next" {
		t.Fatalf("sanitize() = %q", got)
	}
	for _, character := range got {
		if character < 32 || character > 126 {
			t.Fatalf("sanitize() retained non-ASCII or control character %q", character)
		}
	}
}

func TestConfigureDebugControlsDebugLogOutput(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "debug", LogDir: directory, Format: "text"})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = instance
	t.Cleanup(func() { global = previous })
	if err := ConfigureDebug(true); err != nil {
		t.Fatal(err)
	}
	instance.writeLog(DebugLevel, "enabled debug record", nil)
	if err := ConfigureDebug(false); err != nil {
		t.Fatal(err)
	}
	instance.writeLog(DebugLevel, "disabled debug record", nil)
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "debug.log"))
	if err != nil || !strings.Contains(string(data), "enabled debug record") || strings.Contains(string(data), "disabled debug record") {
		t.Fatalf("debug log = %q, error %v", data, err)
	}
}

func TestGlobalLoggingHelpersAndLevelUpdates(t *testing.T) {
	previous := global
	instance, err := New(Config{Level: "debug", LogDir: t.TempDir(), Format: "text"})
	if err != nil {
		t.Fatal(err)
	}
	global = instance
	closed := false
	t.Cleanup(func() {
		global = previous
		if !closed {
			if err := instance.Close(); err != nil {
				t.Errorf("close logger: %v", err)
			}
		}
	})
	Debug("debug message")
	Debugf("debug %s", "formatted")
	Info("info message")
	Infof("info %s", "formatted")
	Warn("warning message")
	Warnf("warning %s", "formatted")
	Error("error message")
	Errorf("error %s", "formatted")
	for _, level := range []string{"warning", "error", "invalid"} {
		if err := ConfigureLevel(level); err != nil {
			t.Errorf("ConfigureLevel(%q): %v", level, err)
		}
	}
	if err := ConfigureLevel("debug"); err != nil {
		t.Fatal(err)
	}
	if err := Rotate(); err != nil {
		t.Fatalf("global Rotate: %v", err)
	}
	if err := Close(); err != nil {
		t.Fatalf("global Close: %v", err)
	}
	closed = true
	global = nil
	if err := ConfigureLevel("info"); err == nil {
		t.Fatal("ConfigureLevel succeeded without a global logger")
	}
}

func TestLogRotationUsesConfiguredFileGlobalCompressionAndRetention(t *testing.T) {
	directory := t.TempDir()
	instance, err := New(Config{Level: "info", LogDir: directory, RotatePolicy: "weekly", KeepPolicy: "none", Compress: true, LogFiles: []LogFilePolicy{{Kind: "access", File: "http-requests.log", Rotate: "daily", Keep: "1"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := instance.Close(); err != nil {
			t.Errorf("close logger: %v", err)
		}
	})
	if _, err := instance.accessLog.WriteString("sample access line\n"); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(directory, "http-requests.log")
	rotationTime := time.Now().UTC()
	old := rotationTime.Add(-48 * time.Hour)
	if err := os.Chtimes(active, old, old); err != nil {
		t.Fatal(err)
	}
	if err := instance.Rotate(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(directory, "http-requests.log."+rotationTime.Format("2006-01-02")+".gz")
	file, err := os.Open(archive)
	if err != nil {
		t.Fatalf("compressed archive missing: %v", err)
	}
	reader, err := gzip.NewReader(file)
	if err != nil {
		if closeErr := file.Close(); closeErr != nil {
			t.Errorf("close compressed archive: %v", closeErr)
		}
		t.Fatal(err)
	}
	contents, readErr := io.ReadAll(reader)
	closeErr := errors.Join(reader.Close(), file.Close())
	if err := errors.Join(readErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if string(contents) != "sample access line\n" {
		t.Fatalf("archive contents = %q", contents)
	}
	if _, err := os.Stat(active); err != nil {
		t.Fatalf("new active file missing: %v", err)
	}
}
