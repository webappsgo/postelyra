package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type ServiceManager struct {
	Runner   CommandRunner
	Kind     string
	UnitPath string
}

func NewServiceManager() *ServiceManager {
	manager := &ServiceManager{Runner: systemRunner{}}
	switch runtime.GOOS {
	case "freebsd":
		manager.Kind = "rc.d"
		manager.UnitPath = "/usr/local/etc/rc.d/postelyra_agent"
	case "linux":
		manager.Kind = "systemd"
		manager.UnitPath = "/etc/systemd/system/postelyra-agent.service"
	}
	return manager
}

func (m *ServiceManager) Action(ctx context.Context, action, binary, configDir, dataDir, logDir, pidPath string) error {
	if os.Geteuid() != 0 {
		return errors.New("agent service management requires root privileges")
	}
	if m.Runner == nil {
		m.Runner = systemRunner{}
	}
	if m.Kind == "" {
		return errors.New("agent service management is unavailable on this platform")
	}
	if action == "--help" || action == "help" {
		return nil
	}
	if action == "--install" {
		if err := prepareAgentDirectories(Directories{Config: configDir, Data: dataDir, Log: logDir, PID: pidPath}); err != nil {
			return err
		}
		if err := m.install(binary, configDir, dataDir, logDir, pidPath); err != nil {
			return err
		}
		if m.Kind == "systemd" {
			if _, err := m.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
				return err
			}
			if _, err := m.Runner.Run(ctx, "systemctl", "enable", "--now", "postelyra-agent.service"); err != nil {
				return err
			}
		} else {
			if _, err := m.Runner.Run(ctx, "sysrc", "postelyra_agent_enable=YES"); err != nil {
				return err
			}
			if _, err := m.Runner.Run(ctx, "service", "postelyra_agent", "start"); err != nil {
				return err
			}
		}
		return nil
	}
	if action == "--uninstall" {
		return m.uninstall(ctx)
	}
	if action == "--disable" {
		if err := m.serviceCommand(ctx, "stop"); err != nil {
			return err
		}
		if m.Kind == "systemd" {
			_, err := m.Runner.Run(ctx, "systemctl", "disable", "postelyra-agent.service")
			return err
		}
		_, err := m.Runner.Run(ctx, "sysrc", "postelyra_agent_enable=NO")
		return err
	}
	if action != "start" && action != "stop" && action != "restart" && action != "reload" {
		return agentErrorf("agent.cli.error.unsupported_service_action", "unsupported agent service action {action}", map[string]string{"action": action}, nil)
	}
	return m.serviceCommand(ctx, action)
}

func (m *ServiceManager) uninstall(ctx context.Context) error {
	if err := m.serviceCommand(ctx, "stop"); err != nil {
		return err
	}
	if m.Kind == "systemd" {
		if _, err := m.Runner.Run(ctx, "systemctl", "disable", "postelyra-agent.service"); err != nil {
			return err
		}
	} else {
		if _, err := m.Runner.Run(ctx, "sysrc", "postelyra_agent_enable=NO"); err != nil {
			return err
		}
	}
	if err := os.Remove(m.UnitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if m.Kind == "systemd" {
		_, err := m.Runner.Run(ctx, "systemctl", "daemon-reload")
		return err
	}
	return nil
}

func (m *ServiceManager) serviceCommand(ctx context.Context, action string) error {
	if action == "reload" {
		action = "restart"
	}
	if m.Kind == "systemd" {
		_, err := m.Runner.Run(ctx, "systemctl", action, "postelyra-agent.service")
		return err
	}
	_, err := m.Runner.Run(ctx, "service", "postelyra_agent", action)
	return err
}

func (m *ServiceManager) install(binary, configDir, dataDir, logDir, pidPath string) (resultErr error) {
	for _, value := range []string{binary, configDir, dataDir, logDir, pidPath} {
		if !filepath.IsAbs(value) || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("agent service paths must be absolute and contain no control characters")
		}
	}
	info, err := os.Lstat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("agent service executable must be a regular non-symlink file")
	}
	if err := rejectSymlinkPath(filepath.Dir(m.UnitPath)); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.UnitPath), 0755); err != nil {
		return err
	}
	contents := m.unit(binary, configDir, dataDir, logDir, pidPath)
	tmp, err := os.CreateTemp(filepath.Dir(m.UnitPath), ".postelyra-agent-service-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err := os.Remove(name); !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if err := tmp.Chmod(0644); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if _, err := tmp.WriteString(contents); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, m.UnitPath)
}

func (m *ServiceManager) unit(binary, configDir, dataDir, logDir, pidPath string) string {
	if m.Kind == "systemd" {
		quote := func(value string) string {
			value = strings.ReplaceAll(value, "\\", "\\\\")
			return strings.ReplaceAll(value, "\"", "\\\"")
		}
		command := "\"" + quote(binary) + "\" --config=\"" + quote(configDir) + "\" --data=\"" + quote(dataDir) + "\" --log=\"" + quote(logDir) + "\""
		writable := []string{"/run/systemd/system", configDir, dataDir, logDir, filepath.Dir(pidPath)}
		escaped := make([]string, 0, len(writable))
		for _, value := range writable {
			escaped = append(escaped, systemdPath(value))
		}
		return "[Unit]\nDescription=Postelyra mail node agent\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=" + command + "\nRestart=on-failure\nRestartSec=10\nUser=root\nProtectSystem=full\nProtectHome=false\nPrivateTmp=true\nReadWritePaths=" + strings.Join(escaped, " ") + "\n\n[Install]\nWantedBy=multi-user.target\n"
	}
	quoted := shellQuote(binary)
	commandArgs := "--config " + shellQuote(configDir) + " --data " + shellQuote(dataDir) + " --log " + shellQuote(logDir)
	return "#!/bin/sh\n# PROVIDE: postelyra_agent\n# REQUIRE: NETWORKING\n# KEYWORD: shutdown\n\n. /etc/rc.subr\nname=postelyra_agent\nrcvar=postelyra_agent_enable\ncommand=" + quoted + "\ncommand_args=" + shellQuote(commandArgs) + "\npidfile=" + shellQuote(pidPath) + "\n\nload_rc_config $name\n: ${postelyra_agent_enable:=NO}\nrun_rc_command \"$1\"\n"
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }
func systemdPath(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	return strings.ReplaceAll(value, " ", "\\x20")
}
