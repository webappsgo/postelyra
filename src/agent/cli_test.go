package agent

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func invokeAgentCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr, "test-version")
	return code, stdout.String(), stderr.String()
}

func TestRunHandlesHelpVersionAndInvalidArguments(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantOutput string
		wantError  string
	}{
		{name: "help", args: []string{"--help"}, wantOutput: "Usage: postelyra-agent"},
		{name: "version", args: []string{"--version"}, wantOutput: "postelyra-agent test-version"},
		{name: "invalid flag", args: []string{"--not-a-flag"}, wantCode: 2, wantError: "invalid command-line flags"},
		{name: "multiple commands", args: []string{"test", "status"}, wantCode: 2, wantError: "at most one subcommand"},
		{name: "unknown command", args: []string{"unknown"}, wantCode: 2, wantError: "unknown subcommand unknown"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, stderr := invokeAgentCLI(t, test.args...)
			if code != test.wantCode {
				t.Fatalf("exit code = %d, want %d; stderr=%q", code, test.wantCode, stderr)
			}
			if !strings.Contains(stdout, test.wantOutput) {
				t.Errorf("stdout %q does not contain %q", stdout, test.wantOutput)
			}
			if !strings.Contains(stderr, test.wantError) {
				t.Errorf("stderr %q does not contain %q", stderr, test.wantError)
			}
		})
	}
}

func TestRunPrintsShellHelpAndCompletions(t *testing.T) {
	code, stdout, stderr := invokeAgentCLI(t, "--shell", "--help")
	if code != 0 || !strings.Contains(stdout, "Shell actions:") || stderr != "" {
		t.Fatalf("shell help result = %d, %q, %q", code, stdout, stderr)
	}
	code, stdout, stderr = invokeAgentCLI(t, "--shell", "completions", "bash")
	if code != 0 || !strings.Contains(stdout, "complete -W") || !strings.Contains(stdout, "--address") || !strings.Contains(stdout, "--port") || stderr != "" {
		t.Fatalf("bash completion result = %d, %q, %q", code, stdout, stderr)
	}
	code, _, stderr = invokeAgentCLI(t, "--shell", "completions", "unsupported")
	if code != 2 || !strings.Contains(stderr, "supported completion shells") {
		t.Fatalf("unsupported completion result = %d, %q", code, stderr)
	}
}

func TestAgentHelpDocumentsSMTPListenerOverrides(t *testing.T) {
	code, stdout, stderr := invokeAgentCLI(t, "--help")
	if code != 0 || !strings.Contains(stdout, "--address IP --port PORT") || stderr != "" {
		t.Fatalf("SMTP listener flag help = %d, %q, %q", code, stdout, stderr)
	}
	code, _, stderr = invokeAgentCLI(t, "--address", "127.0.0.1", "--port", "0", "test")
	if code != 1 || !strings.Contains(stderr, "smtp.port must be between") {
		t.Fatalf("invalid SMTP listener override = %d, %q", code, stderr)
	}
}

func TestRunValidatesConfiguredCommandsBeforeStartingRuntime(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := invokeAgentCLI(t, "--config", dir, "register")
	if code != 1 || !strings.Contains(stderr, "register requires") {
		t.Fatalf("unenrolled register result = %d, %q", code, stderr)
	}
	code, _, stderr = invokeAgentCLI(t, "--config", dir, "test")
	if code != 1 || !strings.Contains(stderr, "server.primary is not configured") {
		t.Fatalf("unconfigured test result = %d, %q", code, stderr)
	}
	code, _, stderr = invokeAgentCLI(t, "--config", dir, "--mode", "invalid", "test")
	if code != 1 || !strings.Contains(stderr, "mode must be") {
		t.Fatalf("invalid mode result = %d, %q", code, stderr)
	}
}

func TestPrintShellSupportsInitializationAndRejectsUnknownActions(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := printShell(&stdout, &stderr, []string{"init", "sh"}); code != 0 || !strings.Contains(stdout.String(), "command postelyra-agent") {
		t.Fatalf("shell init result = %d, %q", code, stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := printShell(&stdout, &stderr, []string{"bad", "bash"}); code != 2 || !strings.Contains(stderr.String(), "expected completions or init") {
		t.Fatalf("invalid shell action result = %d, %q", code, stderr.String())
	}
}

func TestAgentStatusCommandsReportSpoolAndConnectionState(t *testing.T) {
	dataDir := t.TempDir()
	state, err := OpenState(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"agent_id": "agent-one"}); err != nil {
		t.Fatal(err)
	}
	if err := state.EnqueueMail("queue_012345678901234567890123", "sender@example.test", []string{"recipient@example.test"}, []byte("From: sender@example.test\\r\\n\\r\\nmessage"), 1<<20, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "relay.example.test"
	cfg.Server.Primary = "https://primary.example.test"
	var stdout, stderr bytes.Buffer
	if code := runStatus(cfg, dataDir, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "Agent mail spool: 1 messages") || !strings.Contains(stdout.String(), "Waiting for server") || stderr.Len() != 0 {
		t.Fatalf("waiting status = %d, stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := runDetailedStatus(cfg, dataDir, "1.0.0", &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "Waiting for server") || !strings.Contains(stdout.String(), "Last report: never") || !strings.Contains(stdout.String(), "Agent mail spool: 1 messages") {
		t.Fatalf("unconnected detailed status = %d, stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	state, err = OpenState(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"last_server_connection_at": "2026-12-14T00:00:00Z", "last_report_at": "2026-12-14T00:01:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := runDetailedStatus(cfg, dataDir, "1.0.0", &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Connected") || !strings.Contains(stdout.String(), "Last report: 2026-12-14T00:01:00Z") {
		t.Fatalf("connected detailed status = %d, stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := runStatus(cfg, dataDir, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Agent mail spool: 1 messages") || !strings.Contains(stdout.String(), "Connected") {
		t.Fatalf("connected status = %d, stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}
