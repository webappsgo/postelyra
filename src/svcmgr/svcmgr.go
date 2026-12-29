package svcmgr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/paths"
)

const name = "postelyra"
const projectName = "postelyra"
const launchdLabel = "io.github.webappsgo.postelyra"

var serviceAccountName = name

var ErrUnavailable = errors.New("no supported service manager is available")
var ErrPermission = errors.New("service management requires elevated privileges")

// ServiceAccountName returns the dedicated account used by the service manager.
func ServiceAccountName() string {
	return serviceAccountName
}

func CheckHealth(ctx context.Context, endpoint string, timeout time.Duration) (string, error) {
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("invalid health endpoint: %w", err)
	}
	request.Header.Set("Accept", "text/plain, application/json;q=0.9")
	client := &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{Proxy: nil, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("health endpoint is unreachable: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close service health response")
	body, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if err != nil {
		return "", fmt.Errorf("reading health response: %w", err)
	}
	state := strings.TrimSpace(string(body))
	if strings.Contains(response.Header.Get("Content-Type"), "json") {
		var payload struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(body, &payload); err != nil || payload.Status == "" {
			return "", errors.New("health endpoint returned invalid status data")
		}
		state = payload.Status
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if state == "" {
			state = http.StatusText(response.StatusCode)
		}
		return "", fmt.Errorf("health endpoint reports %s (HTTP %d)", state, response.StatusCode)
	}
	switch state {
	case "healthy", "degraded", "restart_required":
		return state, nil
	default:
		if state == "" {
			state = "unknown"
		}
		return "", fmt.Errorf("health endpoint reports %s", state)
	}
}

type Manager struct {
	Kind                     string
	UserMode                 bool
	unitPathOverride         string
	runOverride              func(context.Context, string, ...string) error
	outputOverride           func(context.Context, string, ...string) (string, error)
	confirmUninstallOverride func() bool
}

type Status struct {
	Service   string
	State     string
	Autostart string
	PID       string
}

func Detect() (Manager, error) {
	if runtime.GOOS == "windows" {
		return Manager{}, ErrUnavailable
	}
	if runtime.GOOS == "darwin" {
		return Manager{Kind: "launchd", UserMode: os.Geteuid() != 0}, nil
	}
	if runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "netbsd" || runtime.GOOS == "dragonfly" {
		return Manager{Kind: "rc.d"}, nil
	}
	if fileExists("/run/systemd/system") {
		return Manager{Kind: "systemd", UserMode: os.Geteuid() != 0}, nil
	}
	if fileExists("/sbin/openrc-run") && fileExists("/run/openrc") {
		return Manager{Kind: "openrc"}, nil
	}
	if fileExists("/etc/runit") || hasCommand("sv") {
		return Manager{Kind: "runit"}, nil
	}
	if hasCommand("s6-svc") && commandRunning("s6-svscan") {
		return Manager{Kind: "s6"}, nil
	}
	if fileExists("/etc/init.d/") && (hasCommand("update-rc.d") || hasCommand("chkconfig")) {
		return Manager{Kind: "sysv"}, nil
	}
	return Manager{}, ErrUnavailable
}

func (m Manager) Inspect(ctx context.Context) (Status, error) {
	status := Status{Service: "not installed", State: "stopped", Autostart: "disabled"}
	if !m.installed() {
		return status, nil
	}
	status.Service = "installed"
	switch m.Kind {
	case "systemd":
		state, err := m.output(ctx, "show", "-p", "ActiveState", "--value", name)
		if err != nil {
			return Status{}, err
		}
		if strings.TrimSpace(state) == "active" {
			status.State = "running"
		}
		enabled, err := m.output(ctx, "is-enabled", name)
		if err == nil && strings.TrimSpace(enabled) == "enabled" {
			status.Autostart = "enabled"
		}
		pid, _ := m.output(ctx, "show", "-p", "MainPID", "--value", name)
		if p := strings.TrimSpace(pid); p != "" && p != "0" {
			status.PID = p
		}
	case "openrc":
		if err := m.run(ctx, name, "status"); err == nil {
			status.State = "running"
		}
		if _, err := os.Stat("/etc/runlevels/default/" + name); err == nil {
			status.Autostart = "enabled"
		}
	case "runit":
		serviceDir := filepath.Join("/var/service", name)
		if output, err := m.commandOutput(ctx, "sv", "status", serviceDir); err == nil {
			status.Autostart = "enabled"
			if strings.HasPrefix(output, "run:") {
				status.State = "running"
			}
		}
	case "s6":
		if output, err := m.commandOutput(ctx, "s6-svstat", filepath.Join("/run/service", name)); err == nil {
			status.Autostart = "enabled"
			if strings.Contains(strings.ToLower(output), "up") {
				status.State = "running"
			}
		}
	case "sysv":
		if err := m.run(ctx, name, "status"); err == nil {
			status.State = "running"
		}
		if output, err := m.output(ctx, "--list"); err == nil && strings.Contains(output, name) {
			status.Autostart = "enabled"
		}
	case "launchd":
		target := "system/" + launchdLabel
		if m.UserMode {
			target = "gui/" + strconv.Itoa(os.Getuid()) + "/" + launchdLabel
		}
		output, err := m.output(ctx, "print", target)
		if err == nil && strings.Contains(output, "state = running") {
			status.State = "running"
		}
		if m.installed() {
			status.Autostart = "enabled"
		}
	case "rc.d":
		if err := m.run(ctx, name, "status"); err == nil {
			status.State = "running"
		}
		if fileExists(filepath.Join("/etc/rc.conf.d", name)) {
			status.Autostart = "enabled"
		}
	}
	return status, nil
}

func (m Manager) Action(ctx context.Context, action string, binary string) error {
	if os.Geteuid() != 0 && !m.UserMode {
		return ErrPermission
	}
	if action == "reload" && (m.Kind == "launchd" || m.Kind == "runit" || m.Kind == "s6") {
		return fmt.Errorf("reload is not supported by %s: %w", m.Kind, ErrUnavailable)
	}
	if action == "--install" {
		if m.Kind == "s6" {
			return fmt.Errorf("s6 service registration must be provisioned by the host's s6-overlay configuration: %w", ErrUnavailable)
		}
		if err := m.install(binary); err != nil {
			return err
		}
		if m.Kind == "runit" {
			serviceLink := filepath.Join("/var/service", name)
			if err := os.MkdirAll(filepath.Dir(serviceLink), 0755); err != nil {
				return err
			}
			if err := os.Symlink(filepath.Dir(m.unitPath()), serviceLink); err != nil && !os.IsExist(err) {
				return err
			}
		}
		if m.Kind != "runit" {
			if err := m.run(ctx, m.enableArgs()...); err != nil {
				return err
			}
		}
		return m.run(ctx, m.actionArgs("start")...)
	}
	if action == "--disable" {
		if err := m.run(ctx, m.actionArgs("stop")...); err != nil {
			return fmt.Errorf("stop service before disabling it: %w", err)
		}
		if m.Kind == "runit" {
			if err := os.Remove(filepath.Join("/var/service", name)); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}
		return m.run(ctx, m.disableArgs()...)
	}
	if action == "--uninstall" {
		confirm := m.confirmUninstallOverride
		if confirm == nil {
			confirm = confirmUninstall
		}
		if !confirm() {
			return errors.New("uninstall cancelled")
		}
		if err := m.run(ctx, m.actionArgs("stop")...); err != nil {
			return fmt.Errorf("stop service before uninstalling it: %w", err)
		}
		if m.Kind == "runit" {
			if err := os.Remove(filepath.Join("/var/service", name)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove runit service link: %w", err)
			}
		} else {
			if err := m.run(ctx, m.disableArgs()...); err != nil {
				return fmt.Errorf("disable service before uninstalling it: %w", err)
			}
		}
		if err := os.Remove(m.unitPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		if m.Kind == "runit" {
			if err := os.Remove(filepath.Dir(m.unitPath())); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove runit service directory: %w", err)
			}
		}
		if m.Kind == "systemd" {
			if err := m.run(ctx, "daemon-reload"); err != nil {
				return fmt.Errorf("reload systemd after service removal: %w", err)
			}
		}
		appPaths := paths.GetDefaultPaths()
		if err := DeleteSystemAccount(appPaths.Config); err != nil {
			return fmt.Errorf("removing service account: %w", err)
		}
		for _, directory := range []string{appPaths.Config, appPaths.Data, appPaths.Cache, appPaths.Log, appPaths.Backup, appPaths.PID} {
			if directory == "" || directory == string(filepath.Separator) || !filepath.IsAbs(directory) {
				continue
			}
			if err := os.RemoveAll(directory); err != nil {
				return fmt.Errorf("removing application data %s: %w", directory, err)
			}
		}
		if _, err := fmt.Fprintf(os.Stdout, "Service uninstalled. Delete binary manually: %s\n", binary); err != nil {
			return fmt.Errorf("write service uninstall result: %w", err)
		}
		return nil
	}
	return m.run(ctx, m.actionArgs(action)...)
}

func (m Manager) installed() bool {
	if m.unitPathOverride != "" {
		return fileExists(m.unitPathOverride)
	}
	if m.Kind == "runit" && m.UserMode {
		return fileExists(filepath.Join(os.Getenv("HOME"), ".local", "service", name))
	}
	return fileExists(m.unitPath())
}

func (m Manager) unitPath() string {
	if m.unitPathOverride != "" {
		return m.unitPathOverride
	}
	switch m.Kind {
	case "systemd":
		if m.UserMode {
			return filepath.Join(os.Getenv("HOME"), ".config/systemd/user", name+".service")
		}
		return filepath.Join("/etc/systemd/system", name+".service")
	case "openrc", "sysv":
		return filepath.Join("/etc/init.d", name)
	case "runit":
		if m.UserMode {
			return filepath.Join(os.Getenv("HOME"), ".local/service", name, "run")
		}
		return filepath.Join("/etc/sv", name, "run")
	case "s6":
		return filepath.Join("/etc/s6-overlay/s6-rc.d", name, "run")
	case "launchd":
		if m.UserMode {
			return filepath.Join(os.Getenv("HOME"), "Library/LaunchAgents", launchdLabel+".plist")
		}
		return "/Library/LaunchDaemons/" + launchdLabel + ".plist"
	case "rc.d":
		return filepath.Join("/usr/local/etc/rc.d", name)
	default:
		return ""
	}
}

func (m Manager) install(binary string) error {
	if os.Geteuid() != 0 && !m.UserMode {
		return ErrPermission
	}
	path := m.unitPath()
	if path == "" {
		return ErrUnavailable
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	contents := m.unitContents(binary)
	if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
		return err
	}
	if m.Kind == "runit" {
		return os.Chmod(path, 0755)
	}
	if m.Kind == "openrc" || m.Kind == "sysv" || m.Kind == "rc.d" {
		return os.Chmod(path, 0755)
	}
	return nil
}

func (m Manager) unitContents(binary string) string {
	quoted := strconv.Quote(binary)
	switch m.Kind {
	case "systemd":
		return fmt.Sprintf("[Unit]\nDescription=postelyra service\nDocumentation=https://webappsgo.github.io/postelyra\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=5\nStandardOutput=journal\nStandardError=journal\nProtectSystem=true\nProtectHome=yes\nPrivateTmp=yes\nExecStartPre=+/usr/bin/install -d -m 0755 /etc/webappsgo/%s /var/lib/webappsgo/%s /var/cache/webappsgo/%s /var/log/webappsgo/%s /var/run/webappsgo/%s\nReadWritePaths=-/etc/webappsgo/%s\nReadWritePaths=-/var/lib/webappsgo/%s\nReadWritePaths=-/var/cache/webappsgo/%s\nReadWritePaths=-/var/log/webappsgo/%s\nReadWritePaths=-/var/run/webappsgo/%s\nReadWritePaths=-/mnt/Backups/webappsgo/%s\nReadWritePaths=-/usr/local/bin\n\n[Install]\nWantedBy=multi-user.target\n", quoted, name, name, name, name, name, name, name, name, name, name, name)
	case "openrc":
		return fmt.Sprintf("#!/sbin/openrc-run\nname=%q\ndescription=%q\ncommand=%s\ncommand_args=\"\"\npidfile=\"/var/run/webappsgo-%s.pid\"\ncommand_background=true\nretry=\"TERM/90/KILL/5\"\noutput_log=\"/var/log/webappsgo/%s/server.log\"\nerror_log=\"/var/log/webappsgo/%s/error.log\"\n\ndepend() {\n    need net\n    after firewall\n    use dns logger\n}\n\nstart_pre() {\n    checkpath -d -m 0755 /var/run/webappsgo\n    checkpath -d -m 0755 /var/log/webappsgo\n    checkpath -d -m 0755 -o %s:%s /var/run/webappsgo/%s\n    checkpath -d -m 0755 -o %s:%s /var/log/webappsgo/%s\n}\n", name, projectName, quoted, name, name, name, serviceAccountName, serviceAccountName, name, serviceAccountName, serviceAccountName, name)
	case "sysv":
		return "#!/bin/sh\n### BEGIN INIT INFO\n# Provides: " + name + "\n# Required-Start: $network\n# Required-Stop: $network\n# Default-Start: 2 3 4 5\n# Default-Stop: 0 1 6\n### END INIT INFO\ncase \"$1\" in start) start-stop-daemon --start --background --make-pidfile --pidfile /run/" + name + ".pid --exec " + quoted + " ;; stop) start-stop-daemon --stop --pidfile /run/" + name + ".pid --retry TERM/30/KILL/5 ;; restart) $0 stop; $0 start ;; reload) kill -HUP $(cat /run/" + name + ".pid) ;; status) test -f /run/" + name + ".pid && kill -0 $(cat /run/" + name + ".pid) ;; *) echo \"Usage: $0 {start|stop|restart|reload|status}\" >&2; exit 2 ;; esac\n"
	case "rc.d":
		return "#!/bin/sh\n# PROVIDE: " + name + "\n# REQUIRE: NETWORKING\n. /etc/rc.subr\nname=\"" + name + "\"\nrcvar=\"" + name + "_enable\"\ncommand=" + quoted + "\ncommand_args=\"--daemon\"\npidfile=\"/var/run/" + name + ".pid\"\nload_rc_config $name\nrun_rc_command \"$1\"\n"
	case "runit":
		return "#!/bin/sh\nexec " + quoted + "\n"
	case "s6":
		return "#!/bin/sh\nexec " + quoted + "\n"
	case "launchd":
		return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>" + launchdLabel + "</string><key>ProgramArguments</key><array><string>" + xmlEscape(binary) + "</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>\n"
	default:
		return ""
	}
}

func (m Manager) actionArgs(action string) []string {
	switch m.Kind {
	case "systemd":
		return []string{action, name}
	case "openrc":
		return []string{name, action}
	case "runit":
		return []string{action, filepath.Join("/var/service", name)}
	case "s6":
		flag := map[string]string{"start": "-u", "stop": "-d", "restart": "-r", "reload": "-h"}[action]
		return []string{flag, filepath.Join("/run/service", name)}
	case "sysv", "rc.d":
		return []string{name, action}
	case "launchd":
		target := "system/" + launchdLabel
		if m.UserMode {
			target = "gui/" + strconv.Itoa(os.Getuid()) + "/" + launchdLabel
		}
		if action == "stop" {
			return []string{"bootout", target}
		}
		return []string{"kickstart", "-k", target}
	default:
		return nil
	}
}

func (m Manager) enableArgs() []string {
	switch m.Kind {
	case "systemd":
		return []string{"enable", name}
	case "openrc":
		return []string{"add", name, "default"}
	case "sysv":
		if hasCommand("update-rc.d") {
			return []string{"defaults", name}
		}
		return []string{name, "on"}
	case "rc.d":
		return []string{"enable", name}
	case "launchd":
		if m.UserMode {
			return []string{"bootstrap", "gui/" + strconv.Itoa(os.Getuid()), m.unitPath()}
		}
		return []string{"bootstrap", "system", m.unitPath()}
	case "runit":
		return []string{"start", filepath.Join("/var/service", name)}
	case "s6":
		return []string{"-u", filepath.Join("/run/service", name)}
	default:
		return nil
	}
}

func (m Manager) disableArgs() []string {
	switch m.Kind {
	case "systemd":
		return []string{"disable", name}
	case "openrc":
		return []string{"del", name, "default"}
	case "sysv":
		if hasCommand("update-rc.d") {
			return []string{"-f", name, "remove"}
		}
		return []string{name, "off"}
	case "rc.d":
		return []string{"disable", name}
	case "launchd":
		if m.UserMode {
			return []string{"bootout", "gui/" + strconv.Itoa(os.Getuid()) + "/" + launchdLabel}
		}
		return []string{"bootout", "system/" + launchdLabel}
	case "runit":
		return []string{"rm", filepath.Join("/var/service", name)}
	case "s6":
		return []string{"-d", filepath.Join("/run/service", name)}
	default:
		return nil
	}
}

func (m Manager) run(ctx context.Context, args ...string) error {
	if len(args) == 0 {
		return ErrUnavailable
	}
	name := args[0]
	if m.Kind == "systemd" {
		if m.UserMode {
			return m.runCommand(ctx, "systemctl", append([]string{"--user"}, args...)...)
		}
		return m.runCommand(ctx, "systemctl", args...)
	}
	if m.Kind == "openrc" {
		if args[0] == "add" || args[0] == "del" {
			return m.runCommand(ctx, "rc-update", args...)
		}
		return m.runCommand(ctx, "rc-service", args...)
	}
	if m.Kind == "runit" {
		return m.runCommand(ctx, "sv", args...)
	}
	if m.Kind == "s6" {
		return m.runCommand(ctx, "s6-svc", args...)
	}
	if m.Kind == "sysv" {
		if name == "defaults" || name == "-f" {
			return m.runCommand(ctx, "update-rc.d", args...)
		}
		if name == projectName && args[len(args)-1] == "on" {
			return m.runCommand(ctx, "chkconfig", args...)
		}
		return m.runCommand(ctx, "/etc/init.d/"+name, args[1:]...)
	}
	if m.Kind == "launchd" {
		return m.runCommand(ctx, "launchctl", args...)
	}
	if m.Kind == "rc.d" {
		if name == "enable" || name == "disable" {
			return m.runCommand(ctx, "rcctl", args...)
		}
		return m.runCommand(ctx, "service", args...)
	}
	return ErrUnavailable
}

func (m Manager) output(ctx context.Context, args ...string) (string, error) {
	if m.Kind == "systemd" {
		if m.UserMode {
			args = append([]string{"--user"}, args...)
		}
		return m.commandOutput(ctx, "systemctl", args...)
	}
	if m.Kind == "launchd" {
		return m.commandOutput(ctx, "launchctl", args...)
	}
	if m.Kind == "sysv" {
		return m.commandOutput(ctx, "chkconfig", args...)
	}
	return "", ErrUnavailable
}

func (m Manager) runCommand(ctx context.Context, executable string, args ...string) error {
	if m.runOverride != nil {
		return m.runOverride(ctx, executable, args...)
	}
	return runCommand(ctx, executable, args...)
}

func (m Manager) commandOutput(ctx context.Context, executable string, args ...string) (string, error) {
	if m.outputOverride != nil {
		return m.outputOverride(ctx, executable, args...)
	}
	return commandOutput(ctx, executable, args...)
}

func confirmUninstall() bool {
	return confirmUninstallFrom(os.Stdin)
}

func confirmUninstallFrom(input *os.File) bool {
	fmt.Fprint(os.Stderr, "This will delete ALL data, configs, and the system user. Continue? [y/N] ")
	answer, _ := bufio.NewReader(input).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes")
}

func runCommand(ctx context.Context, executable string, args ...string) error {
	if executable == "" {
		return ErrUnavailable
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var execErr *exec.ExitError
		if errors.As(err, &execErr) {
			return fmt.Errorf("%s failed with exit code %d", executable, execErr.ExitCode())
		}
		return fmt.Errorf("running %s: %w", executable, err)
	}
	return nil
}

func commandOutput(ctx context.Context, executable string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, executable, args...)
	output, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(output), nil
}

func hasCommand(command string) bool { _, err := exec.LookPath(command); return err == nil }

func fileExists(path string) bool { _, err := os.Stat(path); return err == nil }

func commandRunning(command string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return runCommand(ctx, "pgrep", "-x", command) == nil
}

func xmlEscape(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	return strings.ReplaceAll(value, "\"", "&quot;")
}
