package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/postelyra/src/paths"
)

// CLIOptions contains command-line options parsed before runtime startup.
type CLIOptions struct {
	ConfigDir              string
	DataDir                string
	CacheDir               string
	LogDir                 string
	BackupDir              string
	PIDFile                string
	Mode                   string
	Address                string
	Color                  string
	Language               string
	BaseURL                string
	Shell                  string
	Service                string
	Maintenance            string
	Update                 string
	PortSpec               string
	Port                   int
	HTTPSPort              int
	Status                 bool
	Help                   bool
	Daemon                 bool
	Debug                  bool
	I2P                    bool
	Version                bool
	Args                   []string
	CommandArgs            []string
	MaintenanceArgs        []string
	MaintenancePassword    string
	MaintenanceIncludeSSL  bool
	MaintenanceIncludeData bool
}

// Load parses command-line options and resolves runtime paths. File-backed
// configuration is loaded by LoadFiles during app startup.
func Load(args []string) (ServerConfig, error) {
	options, err := parseCLIOptions(args)
	if err != nil {
		return ServerConfig{}, err
	}
	resolved := paths.GetDefaultPaths()
	if options.ConfigDir != "" {
		resolved.Config = options.ConfigDir
		resolved.SSL = filepath.Join(resolved.Config, "ssl")
	}
	if options.DataDir != "" {
		resolved.Data = options.DataDir
		resolved.Security = filepath.Join(resolved.Data, "security")
		resolved.DBDir = filepath.Join(resolved.Data, "db")
	}
	if databaseDir := os.Getenv("DATABASE_DIR"); databaseDir != "" {
		resolved.DBDir = filepath.Clean(databaseDir)
	}
	if options.CacheDir != "" {
		resolved.Cache = options.CacheDir
	}
	resolved.Temp = filepath.Join(resolved.Cache, "tmp")
	if options.LogDir != "" {
		resolved.Log = options.LogDir
	}
	resolved.Backup = paths.GetBackupDir(options.BackupDir, resolved.Data)
	if options.PIDFile != "" {
		resolved.PID = options.PIDFile
	}
	defaults := defaultConfig()
	return ServerConfig{
		Server:     defaults.Server,
		Web:        defaults.Web,
		Data:       defaults.Data,
		CLI:        options,
		Paths:      *resolved,
		ConfigFile: filepath.Join(resolved.Config, "server.yml"),
	}, nil
}

func parseCLIOptions(args []string) (CLIOptions, error) {
	options := CLIOptions{Color: "auto", Args: append([]string(nil), args...)}
	filtered, err := extractCLIMaintenanceFlags(args, &options)
	if err != nil {
		return CLIOptions{}, err
	}
	set := flag.NewFlagSet("postelyra", flag.ContinueOnError)
	set.SetOutput(discardWriter{})
	set.BoolVar(&options.Version, "version", false, "Show version")
	set.BoolVar(&options.Version, "v", false, "Show version")
	set.BoolVar(&options.Help, "help", false, "Show help")
	set.BoolVar(&options.Help, "h", false, "Show help")
	set.BoolVar(&options.Status, "status", false, "Show server status and health")
	set.StringVar(&options.ConfigDir, "config", "", "Config directory")
	set.StringVar(&options.DataDir, "data", "", "Data directory")
	set.StringVar(&options.CacheDir, "cache", "", "Cache directory")
	set.StringVar(&options.LogDir, "log", "", "Log directory")
	set.StringVar(&options.BackupDir, "backup", "", "Backup directory")
	set.StringVar(&options.PIDFile, "pid", "", "PID file path")
	set.StringVar(&options.Address, "address", "", "Listen address")
	set.StringVar(&options.PortSpec, "port", "", "Listen port or HTTP,HTTPS pair")
	set.StringVar(&options.Mode, "mode", "", "Application mode")
	set.StringVar(&options.BaseURL, "baseurl", "", "URL path prefix")
	set.StringVar(&options.Color, "color", "auto", "Color output")
	set.StringVar(&options.Language, "lang", "", "Language for output")
	set.BoolVar(&options.Daemon, "daemon", false, "Run as background daemon")
	set.BoolVar(&options.Daemon, "d", false, "Run as background daemon")
	set.BoolVar(&options.Debug, "debug", false, "Enable debug logging")
	set.BoolVar(&options.I2P, "i2p", false, "Enable I2P eepsite")
	set.StringVar(&options.Shell, "shell", "", "Shell integration command")
	set.StringVar(&options.Service, "service", "", "Service management command")
	set.StringVar(&options.Maintenance, "maintenance", "", "Maintenance command")
	set.StringVar(&options.Update, "update", "", "Update command")
	if err := set.Parse(normalizeCLIArgs(filtered)); err != nil {
		return CLIOptions{}, err
	}
	options.CommandArgs = append([]string(nil), set.Args()...)
	if len(options.CommandArgs) > 0 {
		if options.Shell == "completions" || options.Shell == "init" {
			if len(options.CommandArgs) > 1 {
				return CLIOptions{}, fmt.Errorf("unexpected argument %q", options.CommandArgs[1])
			}
		} else if options.Maintenance != "" || options.Update != "" || hasCLIFlag(args, "update") {
			options.MaintenanceArgs = append([]string(nil), options.CommandArgs...)
		} else {
			return CLIOptions{}, fmt.Errorf("unexpected argument %q", options.CommandArgs[0])
		}
	}
	if options.Maintenance == "" && (options.MaintenancePassword != "" || options.MaintenanceIncludeSSL || options.MaintenanceIncludeData) {
		return CLIOptions{}, errors.New("--password, --include-ssl, and --include-data require --maintenance backup or restore")
	}
	if options.BaseURL != "" {
		options.BaseURL, err = NormalizeBaseURL(options.BaseURL)
		if err != nil {
			return CLIOptions{}, err
		}
	}
	if options.PortSpec != "" || hasCLIFlag(args, "port") {
		options.Port, options.HTTPSPort, err = ParsePortSpec(options.PortSpec)
		if err != nil {
			return CLIOptions{}, fmt.Errorf("--port: %w", err)
		}
	}
	if options.Mode != "" && options.Mode != "production" && options.Mode != "development" && options.Mode != "debug" {
		return CLIOptions{}, errors.New("--mode must be production, development, or debug")
	}
	if !strings.EqualFold(options.Color, "auto") {
		color, parseErr := ParseBool(options.Color, false)
		if parseErr != nil {
			return CLIOptions{}, errors.New("--color must be auto or a truthy/falsey boolean value")
		}
		if color {
			options.Color = "on"
		} else {
			options.Color = "off"
		}
	}
	return options, nil
}

func extractCLIMaintenanceFlags(args []string, options *CLIOptions) ([]string, error) {
	filtered := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch {
		case arg == "--password":
			if index+1 >= len(args) || args[index+1] == "" {
				return nil, errors.New("--password requires a value")
			}
			if options.MaintenancePassword != "" {
				return nil, errors.New("--password may be specified only once")
			}
			index++
			options.MaintenancePassword = args[index]
		case strings.HasPrefix(arg, "--password="):
			if options.MaintenancePassword != "" || strings.TrimPrefix(arg, "--password=") == "" {
				return nil, errors.New("--password requires one non-empty value")
			}
			options.MaintenancePassword = strings.TrimPrefix(arg, "--password=")
		case arg == "--include-ssl" || arg == "--include-ssl=true":
			options.MaintenanceIncludeSSL = true
		case arg == "--include-ssl=false":
			options.MaintenanceIncludeSSL = false
		case arg == "--include-data" || arg == "--include-data=true":
			options.MaintenanceIncludeData = true
		case arg == "--include-data=false":
			options.MaintenanceIncludeData = false
		default:
			filtered = append(filtered, arg)
		}
	}
	return filtered, nil
}

func normalizeCLIArgs(args []string) []string {
	normalized := append([]string(nil), args...)
	for index, arg := range normalized {
		if arg == "-d" {
			normalized[index] = "--daemon"
		}
	}
	return normalized
}

func hasCLIFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "--"+name || strings.HasPrefix(arg, "--"+name+"=") {
			return true
		}
	}
	return false
}

type discardWriter struct{}

func (discardWriter) Write(value []byte) (int, error) { return len(value), nil }
