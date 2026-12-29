package svcmgr

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckHealthHTTPAndJSONContracts(t *testing.T) {
	for _, test := range []struct {
		name, body, contentType string
		status                  int
		want                    string
		wantErr                 bool
	}{{"plain healthy", "healthy\n", "text/plain", http.StatusOK, "healthy", false}, {"json degraded", `{"status":"degraded"}`, "application/json", http.StatusOK, "degraded", false}, {"restart required", `{"status":"restart_required"}`, "application/json", http.StatusOK, "restart_required", false}, {"invalid json", `{`, "application/json", http.StatusOK, "", true}, {"unknown status", "starting", "text/plain", http.StatusOK, "", true}, {"unhealthy response", `{"status":"unhealthy"}`, "application/json", http.StatusServiceUnavailable, "", true}} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", test.contentType)
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			got, err := CheckHealth(context.Background(), server.URL, time.Second)
			if (err != nil) != test.wantErr || got != test.want {
				t.Fatalf("CheckHealth = (%q, %v), want (%q, error=%v)", got, err, test.want, test.wantErr)
			}
		})
	}
	if _, err := CheckHealth(context.Background(), "://bad-url", time.Second); err == nil {
		t.Fatal("CheckHealth accepted an invalid endpoint")
	}
}

func TestEnsureServiceFileRejectsDirectoriesAndSymlinks(t *testing.T) {
	directory := t.TempDir()
	if err := EnsureServiceFile(directory, 0600); err == nil {
		t.Fatal("service file preparation accepted a directory")
	}
	target := filepath.Join(directory, "target.pem")
	if err := os.WriteFile(target, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := EnsureServiceFile(link, 0600); err == nil {
		t.Fatal("service file preparation accepted a symlink")
	}
}

func TestServiceUnitPathsContentsAndArguments(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, kind := range []string{"systemd", "openrc", "sysv", "rc.d", "runit", "s6", "launchd"} {
		manager := Manager{Kind: kind, UserMode: true}
		if manager.unitPath() == "" || manager.unitContents("/usr/local/bin/postelyra") == "" {
			t.Errorf("%s has no unit path or service definition", kind)
		}
		if len(manager.actionArgs("start")) == 0 || len(manager.enableArgs()) == 0 || len(manager.disableArgs()) == 0 {
			t.Errorf("%s has incomplete action arguments", kind)
		}
	}
	if got := (Manager{Kind: "openrc"}).unitContents("/usr/local/bin/postelyra"); !strings.Contains(got, `retry="TERM/90/KILL/5"`) {
		t.Fatalf("OpenRC service does not allow the graceful shutdown budget: %s", got)
	}
	if got := (Manager{Kind: "systemd", UserMode: true}).actionArgs("stop"); len(got) != 2 || got[0] != "stop" || got[1] != name {
		t.Fatalf("systemd action arguments = %v", got)
	}
	if got := (Manager{Kind: "s6"}).actionArgs("start"); len(got) != 2 || got[0] != "-u" {
		t.Fatalf("s6 action arguments = %v", got)
	}
	if got := (Manager{Kind: "launchd", UserMode: true}).actionArgs("stop"); len(got) != 2 || got[0] != "bootout" {
		t.Fatalf("launchd stop arguments = %v", got)
	}
	if got := (Manager{Kind: "launchd", UserMode: true}).unitContents("/tmp/mail\"admin"); !strings.Contains(got, "mail&amp;") && !strings.Contains(got, "&quot;") {
		t.Fatalf("launchd plist did not quote executable path: %s", got)
	}
}

func TestServiceInstallAndUnsupportedOperations(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	manager := Manager{Kind: "systemd", UserMode: true}
	if err := manager.install("/usr/local/bin/postelyra"); err != nil {
		t.Fatalf("install user unit: %v", err)
	}
	unit := filepath.Join(root, ".config/systemd/user/postelyra.service")
	contents, err := os.ReadFile(unit)
	if err != nil || !strings.Contains(string(contents), "ExecStart=\"/usr/local/bin/postelyra\"") {
		t.Fatalf("installed unit = %q, %v", contents, err)
	}
	if err := (Manager{Kind: "s6", UserMode: true}).Action(context.Background(), "reload", "postelyra"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("s6 reload = %v, want ErrUnavailable", err)
	}
	if err := (Manager{Kind: "s6", UserMode: true}).Action(context.Background(), "--install", "postelyra"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("s6 install = %v, want ErrUnavailable", err)
	}
	unknown := Manager{Kind: "unknown", UserMode: true}
	if err := unknown.run(context.Background(), "start"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown manager run = %v, want ErrUnavailable", err)
	}
	if _, err := unknown.output(context.Background(), "status"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown manager output = %v, want ErrUnavailable", err)
	}
	if _, err := unknown.Inspect(context.Background()); err != nil {
		t.Fatalf("Inspect on uninstalled service: %v", err)
	}
}

func TestServiceFilesystemAndEscapingHelpers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service")
	if fileExists(path) {
		t.Fatal("fileExists reported a missing path")
	}
	if err := os.WriteFile(path, []byte("service"), 0600); err != nil {
		t.Fatal(err)
	}
	if !fileExists(path) || !strings.Contains(xmlEscape(`<a&"b>`), "&amp;") {
		t.Fatal("filesystem or XML escaping helper failed")
	}
	if err := (Manager{Kind: "unknown", UserMode: true}).install("postelyra"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown manager install = %v, want ErrUnavailable", err)
	}
}

func TestInspectAllServiceManagersWithInjectedCommands(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	for _, kind := range []string{"systemd", "openrc", "runit", "s6", "sysv", "launchd", "rc.d"} {
		t.Run(kind, func(t *testing.T) {
			unit := filepath.Join(t.TempDir(), "service-unit")
			if err := os.WriteFile(unit, []byte("installed"), 0600); err != nil {
				t.Fatal(err)
			}
			manager := Manager{Kind: kind, UserMode: true, unitPathOverride: unit}
			manager.runOverride = func(context.Context, string, ...string) error { return nil }
			manager.outputOverride = func(_ context.Context, executable string, args ...string) (string, error) {
				joinedArgs := strings.Join(args, " ")
				switch kind {
				case "systemd":
					if strings.Contains(joinedArgs, "ActiveState") {
						return "active", nil
					}
					if strings.Contains(joinedArgs, "is-enabled") {
						return "enabled", nil
					}
					if strings.Contains(joinedArgs, "MainPID") {
						return "42", nil
					}
				case "sysv":
					if executable == "chkconfig" {
						return "postelyra on", nil
					}
				case "launchd":
					return "state = running", nil
				case "runit":
					return "run: /var/service/postelyra: (pid 42)", nil
				case "s6":
					return "up (pid 42)", nil
				}
				return "", nil
			}
			status, err := manager.Inspect(context.Background())
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if status.Service != "installed" {
				t.Fatalf("service status = %#v", status)
			}
			if kind == "systemd" || kind == "runit" || kind == "s6" || kind == "sysv" || kind == "launchd" {
				if status.State != "running" {
					t.Errorf("state = %q, want running", status.State)
				}
			}
			if kind == "systemd" && (status.Autostart != "enabled" || status.PID != "42") {
				t.Errorf("systemd status = %#v", status)
			}
		})
	}
}

func TestActionsAndManagerCommandRouting(t *testing.T) {
	for _, kind := range []string{"systemd", "openrc", "runit", "s6", "sysv", "launchd", "rc.d"} {
		manager := Manager{Kind: kind, UserMode: true}
		var calls int
		manager.runOverride = func(_ context.Context, executable string, args ...string) error {
			calls++
			if executable == "" || len(args) == 0 {
				t.Errorf("%s command = %q %v", kind, executable, args)
			}
			return nil
		}
		if err := manager.Action(context.Background(), "start", "postelyra"); err != nil {
			t.Errorf("%s start: %v", kind, err)
		}
		if calls != 1 {
			t.Errorf("%s start command calls = %d", kind, calls)
		}
	}
	manager := Manager{Kind: "systemd", UserMode: true, unitPathOverride: filepath.Join(t.TempDir(), "postelyra.service")}
	var calls []string
	manager.runOverride = func(_ context.Context, executable string, args ...string) error {
		calls = append(calls, executable+" "+strings.Join(args, " "))
		return nil
	}
	manager.confirmUninstallOverride = func() bool { return false }
	if err := manager.Action(context.Background(), "--install", "postelyra"); err != nil || len(calls) != 2 {
		t.Fatalf("systemd install action calls=%v err=%v", calls, err)
	}
	calls = nil
	if err := manager.Action(context.Background(), "--disable", "postelyra"); err != nil || len(calls) != 2 {
		t.Fatalf("systemd disable action calls=%v err=%v", calls, err)
	}
	if err := manager.Action(context.Background(), "--uninstall", "postelyra"); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("noninteractive uninstall = %v, want cancelled", err)
	}
}

func TestCommandHelpersAndDetection(t *testing.T) {
	if err := runCommand(context.Background(), "true"); err != nil {
		t.Fatalf("runCommand true: %v", err)
	}
	if err := runCommand(context.Background(), "false"); err == nil || !strings.Contains(err.Error(), "exit code") {
		t.Fatalf("runCommand false = %v, want exit-code error", err)
	}
	if err := runCommand(context.Background(), filepath.Join(t.TempDir(), "missing-command")); err == nil {
		t.Fatal("runCommand accepted a missing executable")
	}
	if output, err := commandOutput(context.Background(), "echo", "service"); err != nil || strings.TrimSpace(output) != "service" {
		t.Fatalf("commandOutput = %q, %v", output, err)
	}
	inputPath := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(inputPath, []byte("no\n"), 0600); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := input.Close(); err != nil {
			t.Errorf("close test input: %v", err)
		}
	}()
	if confirmUninstallFrom(input) {
		t.Fatal("negative uninstall confirmation was accepted")
	}
	confirmPath := filepath.Join(t.TempDir(), "confirmation")
	if err := os.WriteFile(confirmPath, []byte("y\n"), 0600); err != nil {
		t.Fatal(err)
	}
	confirmation, err := os.Open(confirmPath)
	if err != nil {
		t.Fatal(err)
	}
	if !confirmUninstallFrom(confirmation) {
		_ = confirmation.Close()
		t.Fatal("affirmative uninstall confirmation was rejected")
	}
	if err := confirmation.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = Detect()
	if err != nil && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Detect returned unexpected error: %v", err)
	}
	_ = commandRunning("postelyra-test-command-that-is-not-running")
}
