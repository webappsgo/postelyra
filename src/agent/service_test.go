package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type serviceCommandCall struct {
	name string
	args []string
}

type serviceCommandRecorder struct {
	calls      []serviceCommandCall
	failAction string
	failErr    error
}

func (r *serviceCommandRecorder) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, serviceCommandCall{name: name, args: append([]string(nil), args...)})
	if len(args) > 0 && args[0] == r.failAction {
		return nil, r.failErr
	}
	return nil, nil
}

func TestAgentServiceUnitsUseFixedExecutableAndRestartPolicy(t *testing.T) {
	linux := ServiceManager{Kind: "systemd"}
	unit := linux.unit("/usr/local/bin/postelyra-agent", "/etc/webappsgo/postelyra", "/var/lib/webappsgo/postelyra", "/var/log/webappsgo/postelyra", "/var/run/webappsgo/postelyra-agent.pid")
	for _, required := range []string{"ExecStart=\"/usr/local/bin/postelyra-agent\"", "Restart=on-failure", "User=root", "After=network-online.target"} {
		if !strings.Contains(unit, required) {
			t.Errorf("systemd unit missing %q", required)
		}
	}
	if strings.Contains(unit, "postfix") {
		t.Fatal("systemd unit retains an external Postfix dependency")
	}
	if strings.Contains(unit, "sh -c") {
		t.Fatal("systemd unit executes a shell command")
	}
	freebsd := ServiceManager{Kind: "rc.d"}
	rc := freebsd.unit("/usr/local/bin/postelyra-agent", "/etc/webappsgo/postelyra", "/var/lib/webappsgo/postelyra", "/var/log/webappsgo/postelyra", "/var/run/webappsgo/postelyra-agent.pid")
	for _, required := range []string{"# PROVIDE: postelyra_agent", "# REQUIRE: NETWORKING", "command='/usr/local/bin/postelyra-agent'", "run_rc_command \"$1\""} {
		if !strings.Contains(rc, required) {
			t.Errorf("FreeBSD rc.d service missing %q", required)
		}
	}
	if strings.Contains(rc, "postfix") {
		t.Fatal("FreeBSD rc.d service retains an external Postfix dependency")
	}
}

func TestVersionComparisonForAgentUpdates(t *testing.T) {
	for _, value := range []struct {
		current, candidate string
		want               bool
	}{
		{"1.2.3", "1.2.4", true}, {"1.2.3", "1.2.3", false}, {"1.3.0", "1.2.9", false}, {"devel", "1.0.0", true}, {"1.0.0", "devel", false},
	} {
		if got := newerVersion(value.current, value.candidate); got != value.want {
			t.Errorf("newerVersion(%q, %q) = %t, want %t", value.current, value.candidate, got, value.want)
		}
	}
}

func TestAgentServiceControlUsesFixedManagerCommands(t *testing.T) {
	for _, value := range []struct {
		kind        string
		wantName    string
		wantService string
	}{
		{kind: "systemd", wantName: "systemctl", wantService: "postelyra-agent.service"},
		{kind: "rc.d", wantName: "service", wantService: "postelyra_agent"},
	} {
		recorder := &serviceCommandRecorder{}
		manager := &ServiceManager{Runner: recorder, Kind: value.kind}
		if err := manager.serviceCommand(context.Background(), "reload"); err != nil {
			t.Fatalf("%s reload failed: %v", value.kind, err)
		}
		if len(recorder.calls) != 1 {
			t.Fatalf("%s reload produced %d commands, want 1", value.kind, len(recorder.calls))
		}
		call := recorder.calls[0]
		if call.name != value.wantName || len(call.args) != 2 {
			t.Errorf("%s reload command = %s %v", value.kind, call.name, call.args)
			continue
		}
		if value.kind == "systemd" {
			if call.args[0] != "restart" || call.args[1] != value.wantService {
				t.Errorf("%s reload command = %s %v", value.kind, call.name, call.args)
			}
		} else if call.args[0] != value.wantService || call.args[1] != "restart" {
			t.Errorf("%s reload command = %s %v", value.kind, call.name, call.args)
		}
	}
}

func TestAgentServiceUninstallPreservesUnitWhenDisableFails(t *testing.T) {
	for _, value := range []struct {
		kind, disableAction string
	}{
		{kind: "systemd", disableAction: "disable"},
		{kind: "rc.d", disableAction: "postelyra_agent_enable=NO"},
	} {
		t.Run(value.kind, func(t *testing.T) {
			unitPath := filepath.Join(t.TempDir(), "postelyra-agent.service")
			if err := os.WriteFile(unitPath, []byte("service unit"), 0600); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("disable failed")
			recorder := &serviceCommandRecorder{failAction: value.disableAction, failErr: failure}
			manager := &ServiceManager{Runner: recorder, Kind: value.kind, UnitPath: unitPath}
			if err := manager.uninstall(context.Background()); !errors.Is(err, failure) {
				t.Fatalf("uninstall error = %v, want %v", err, failure)
			}
			if _, err := os.Stat(unitPath); err != nil {
				t.Fatalf("unit was removed after disable failed: %v", err)
			}
		})
	}
}

func TestAgentServiceInstallWritesAtomicPlatformUnit(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []struct{ kind, suffix string }{{"systemd", ".service"}, {"rc.d", "postelyra_agent"}} {
		path := filepath.Join(t.TempDir(), "services", "postelyra-agent"+value.suffix)
		manager := &ServiceManager{Kind: value.kind, UnitPath: path}
		if err := manager.install(binary, "/etc/webappsgo/postelyra", "/var/lib/webappsgo/postelyra", "/var/log/webappsgo/postelyra", "/run/postelyra-agent.pid"); err != nil {
			t.Fatalf("%s install failed: %v", value.kind, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("%s unit was not installed: %v", value.kind, err)
		}
		if info.Mode().Perm() != 0644 {
			t.Errorf("%s unit mode = %04o, want 0644", value.kind, info.Mode().Perm())
		}
		if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
			t.Errorf("%s install left a temporary file: %v", value.kind, err)
		}
	}
}
