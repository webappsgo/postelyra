package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/webappsgo/postelyra/src/config"
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("process exited with status %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error {
	return e.err
}

func ExitCode(err error) int {
	var coded *exitError
	if errors.As(err, &coded) {
		return coded.code
	}
	if err != nil {
		return 1
	}
	return 0
}

func Run(ctx context.Context, cfg config.ServerConfig) error {
	signals := append([]os.Signal{os.Interrupt}, terminationSignals()...)
	signalContext, stop := signal.NotifyContext(ctx, signals...)
	defer stop()
	return run(signalContext, cfg, runRuntime)
}

func run(ctx context.Context, cfg config.ServerConfig, start func(context.Context, config.ServerConfig) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	Version = cfg.Version
	CommitID = cfg.CommitID
	BuildEpoch = cfg.BuildEpoch
	OfficialSite = cfg.OfficialSite
	BuildDate = resolvedBuildDate("unknown", BuildEpoch)
	binaryName = filepath.Base(os.Args[0])
	serverOptions = cliServerOptions(cfg.CLI)
	commandArgs = append([]string(nil), cfg.CLI.CommandArgs...)
	maintenanceArgs = append([]string(nil), cfg.CLI.MaintenanceArgs...)
	maintenancePassword = cfg.CLI.MaintenancePassword
	maintenanceIncludeSSL = cfg.CLI.MaintenanceIncludeSSL
	maintenanceIncludeData = cfg.CLI.MaintenanceIncludeData
	runtimeConfig = cfg

	if name, ok := commandHelp(cfg.CLI.Args, "shell", "service", "maintenance", "update"); ok {
		printCommandHelp(name)
		return nil
	}
	if cfg.CLI.Help {
		printHelp()
		return nil
	}
	if serverOptions.version {
		printVersion()
		return nil
	}
	if serverOptions.status {
		checkStatus()
		return nil
	}
	if serverOptions.shell != "" {
		handleShell()
		return nil
	}
	if serverOptions.service != "" {
		handleService()
		return nil
	}
	if serverOptions.maintenance != "" {
		handleMaintenance()
		return nil
	}
	if serverOptions.update != "" {
		handleUpdate()
		return nil
	}
	return start(ctx, cfg)
}

func cliServerOptions(options config.CLIOptions) serverCLIOptions {
	return serverCLIOptions{
		configDir: options.ConfigDir, dataDir: options.DataDir, cacheDir: options.CacheDir,
		logDir: options.LogDir, backupDir: options.BackupDir, pidFile: options.PIDFile,
		mode: options.Mode, address: options.Address, color: options.Color, language: options.Language,
		baseURL: options.BaseURL, shell: options.Shell, service: options.Service,
		maintenance: options.Maintenance, update: options.Update, portSpec: options.PortSpec,
		port: options.Port, httpsPort: options.HTTPSPort, status: options.Status,
		daemon: options.Daemon, debug: options.Debug, i2p: options.I2P, version: options.Version,
	}
}

func runRuntime(ctx context.Context, _ config.ServerConfig) error {
	startServer(ctx)
	if serverExitCode != 0 {
		return &exitError{code: serverExitCode}
	}
	return nil
}
