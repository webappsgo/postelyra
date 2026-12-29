package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/common/output"

	"github.com/webappsgo/postelyra/src/backup"
	appcache "github.com/webappsgo/postelyra/src/cache"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/geoip"
	"github.com/webappsgo/postelyra/src/logger"
	appmode "github.com/webappsgo/postelyra/src/mode"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/pidfile"
	"github.com/webappsgo/postelyra/src/scheduler"
	"github.com/webappsgo/postelyra/src/securitydata"
	"github.com/webappsgo/postelyra/src/server"
	serverbanner "github.com/webappsgo/postelyra/src/server/banner"
	service "github.com/webappsgo/postelyra/src/svcmgr"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// Build info - set via -ldflags at build time (per AI.md PART 26)
var (
	Version                = "dev"
	CommitID               = "unknown"
	BuildEpoch             = "0"
	BuildDate              = "unknown"
	OfficialSite           = "" // Empty = users must use --server flag
	pendingSetupToken      string
	serverOptions          serverCLIOptions
	commandArgs            []string
	maintenanceArgs        []string
	maintenancePassword    string
	maintenanceIncludeSSL  bool
	maintenanceIncludeData bool
	maintenanceWasRoot     bool
	serverExitCode         int
	runtimeConfig          config.ServerConfig
	activeUpdateAttempt    string
	updateAttemptWatchdog  *time.Timer
	startupUpdateNotice    *updateNotice
)

const mailProjectName = "postelyra"

func scheduleStartupTask(sched *scheduler.Scheduler, id string) {
	status, err := sched.TaskStatus(id)
	if err != nil {
		logger.Warnf("Startup task %s is unavailable: %v", id, err)
		return
	}
	if !status.Enabled {
		return
	}
	if err := sched.RunNow(id); err != nil {
		logger.Warnf("Startup task %s could not be scheduled: %v", id, err)
	}
}

func needsStartupGeoIPRefresh(manager *geoip.Manager, torNetwork bool) bool {
	return manager != nil && !torNetwork && manager.Status(time.Now().UTC()).Stale
}

var errBackupPasswordMismatch = errors.New("password_mismatch")

func init() {
	BuildDate = resolvedBuildDate(BuildDate, BuildEpoch)
}

func resolvedBuildDate(buildDate, buildEpoch string) string {
	if strings.TrimSpace(buildDate) != "" && buildDate != "unknown" {
		return buildDate
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(buildEpoch), 10, 64)
	if err != nil || epoch <= 0 {
		return buildDate
	}
	return time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}

type serverCLIOptions struct {
	configDir, dataDir, cacheDir, logDir, backupDir, pidFile                     string
	mode, address, color, language, baseURL, shell, service, maintenance, update string
	mxAddress, submissionAddress, smtpsAddress                                   string
	portSpec                                                                     string
	port, httpsPort, mxPort, submissionPort, smtpsPort                           int
	status, daemon, debug, i2p, version                                          bool
}

// Binary name (for display in help/error messages per AI.md PART 8)
var binaryName = filepath.Base(os.Args[0])

func shouldDaemonize(cfg *config.Config) bool {
	return shouldDaemonizeForContext(cfg != nil && bool(cfg.Server.Daemonize), serverOptions.daemon, paths.IsContainer(), runningUnderServiceManager(), os.Getenv("_DAEMON_CHILD") != "")
}

func runningUnderServiceManager() bool {
	return server.HasServiceSupervisor()
}

func setupTokenDisclosureAllowed(inputTTY, outputTTY, serviceManaged bool) bool {
	return inputTTY && outputTTY && !serviceManaged
}

func shouldDaemonizeForContext(configured, requested, container, serviceManaged, daemonChild bool) bool {
	if container || serviceManaged || daemonChild {
		return false
	}
	return requested || configured
}

func daemonizeProcess() (bool, error) {
	if os.Getenv("_DAEMON_CHILD") != "" {
		return false, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("resolve executable: %w", err)
	}
	args := make([]string, 0, len(os.Args)-1)
	for _, arg := range os.Args[1:] {
		if arg != "--daemon" && arg != "-d" {
			args = append(args, arg)
		}
	}
	cmd := exec.Command(executable, args...)
	cmd.Env = append(os.Environ(), "_DAEMON_CHILD=1")
	configureDetachedProcess(cmd)
	if err := cmd.Start(); err != nil {
		return false, fmt.Errorf("start detached process: %w", err)
	}
	fmt.Printf("%s started in background (PID %d)\n", binaryName, cmd.Process.Pid)
	return true, nil
}

func parseServerFlags(args []string) error {
	args, err := extractMaintenanceFlags(args)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = printHelp
	fs.BoolVar(&serverOptions.version, "version", false, "Show version")
	fs.BoolVar(&serverOptions.version, "v", false, "Show version")
	fs.BoolVar(&serverOptions.status, "status", false, "Show server status and health")
	fs.StringVar(&serverOptions.configDir, "config", "", "Config directory")
	fs.StringVar(&serverOptions.dataDir, "data", "", "Data directory")
	fs.StringVar(&serverOptions.cacheDir, "cache", "", "Cache directory")
	fs.StringVar(&serverOptions.logDir, "log", "", "Log directory")
	fs.StringVar(&serverOptions.backupDir, "backup", "", "Backup directory")
	fs.StringVar(&serverOptions.pidFile, "pid", "", "PID file path")
	fs.StringVar(&serverOptions.address, "address", "", "Listen address")
	fs.StringVar(&serverOptions.portSpec, "port", "", "Listen port or HTTP,HTTPS pair")
	fs.StringVar(&serverOptions.mxAddress, "mx-address", "", "SMTP MX listener address")
	fs.IntVar(&serverOptions.mxPort, "mx-port", 0, "SMTP MX listener port")
	fs.StringVar(&serverOptions.submissionAddress, "submission-address", "", "SMTP submission listener address")
	fs.IntVar(&serverOptions.submissionPort, "submission-port", 0, "SMTP submission listener port")
	fs.StringVar(&serverOptions.smtpsAddress, "smtps-address", "", "SMTPS listener address")
	fs.IntVar(&serverOptions.smtpsPort, "smtps-port", 0, "SMTPS listener port")
	fs.StringVar(&serverOptions.mode, "mode", "", "Application mode: production, development, or debug")
	fs.StringVar(&serverOptions.baseURL, "baseurl", "", "URL path prefix")
	fs.StringVar(&serverOptions.color, "color", "auto", "Color output: auto, on, or off")
	fs.StringVar(&serverOptions.language, "lang", "", "Language for output")
	fs.BoolVar(&serverOptions.daemon, "daemon", false, "Run as background daemon")
	fs.BoolVar(&serverOptions.debug, "debug", false, "Enable debug logging")
	fs.BoolVar(&serverOptions.i2p, "i2p", false, "Enable I2P eepsite")
	fs.StringVar(&serverOptions.shell, "shell", "", "Shell integration command")
	fs.StringVar(&serverOptions.service, "service", "", "Service management command")
	fs.StringVar(&serverOptions.maintenance, "maintenance", "", "Maintenance command")
	fs.StringVar(&serverOptions.update, "update", "", "Update command")
	if err := fs.Parse(normalizeCommandArgs(args)); err != nil {
		return err
	}
	if serverOptions.baseURL != "" {
		baseURL, err := config.NormalizeBaseURL(serverOptions.baseURL)
		if err != nil {
			return err
		}
		serverOptions.baseURL = baseURL
	}
	if len(fs.Args()) != 0 {
		if serverOptions.shell == "completions" || serverOptions.shell == "init" {
			if len(fs.Args()) > 1 {
				return fmt.Errorf("unexpected argument %q", fs.Args()[1])
			}
			commandArgs = fs.Args()
		} else if serverOptions.maintenance != "" || serverOptions.update != "" || flagProvided(args, "update") {
			maintenanceArgs = append([]string(nil), fs.Args()...)
		} else {
			return fmt.Errorf("unexpected argument %q", fs.Args()[0])
		}
	}
	if serverOptions.maintenance == "" && (maintenancePassword != "" || maintenanceIncludeSSL || maintenanceIncludeData) {
		return errors.New("--password, --include-ssl, and --include-data require --maintenance backup or restore")
	}
	if serverOptions.portSpec != "" || flagProvided(args, "port") {
		httpPort, httpsPort, err := config.ParsePortSpec(serverOptions.portSpec)
		if err != nil {
			return fmt.Errorf("--port: %w", err)
		}
		serverOptions.port, serverOptions.httpsPort = httpPort, httpsPort
	}
	if serverOptions.mode != "" && serverOptions.mode != "production" && serverOptions.mode != "development" && serverOptions.mode != "debug" {
		return fmt.Errorf("--mode must be production, development, or debug")
	}
	if strings.EqualFold(serverOptions.color, "auto") {
		serverOptions.color = "auto"
	} else {
		color, err := config.ParseBool(serverOptions.color, false)
		if err != nil {
			return fmt.Errorf("--color must be auto or a truthy/falsey boolean value")
		}
		if color {
			serverOptions.color = "on"
		} else {
			serverOptions.color = "off"
		}
	}
	return nil
}

func extractMaintenanceFlags(args []string) ([]string, error) {
	filtered := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--password":
			if i+1 >= len(args) || args[i+1] == "" {
				return nil, errors.New("--password requires a value")
			}
			if maintenancePassword != "" {
				return nil, errors.New("--password may be specified only once")
			}
			i++
			maintenancePassword = args[i]
		case strings.HasPrefix(arg, "--password="):
			if maintenancePassword != "" || strings.TrimPrefix(arg, "--password=") == "" {
				return nil, errors.New("--password requires one non-empty value")
			}
			maintenancePassword = strings.TrimPrefix(arg, "--password=")
		case arg == "--include-ssl":
			maintenanceIncludeSSL = true
		case arg == "--include-data":
			maintenanceIncludeData = true
		default:
			filtered = append(filtered, arg)
		}
	}
	return filtered, nil
}

func normalizeCommandArgs(args []string) []string {
	result := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if (args[i] == "--service" || args[i] == "--maintenance") && i+1 < len(args) {
			result = append(result, args[i]+"="+args[i+1])
			i++
			continue
		}
		result = append(result, args[i])
	}
	return result
}

func flagProvided(args []string, name string) bool {
	for _, arg := range args {
		if arg == "--"+name || strings.HasPrefix(arg, "--"+name+"=") {
			return true
		}
	}
	return false
}

func commandHelp(args []string, commands ...string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		for _, name := range commands {
			if args[i] == "--"+name && (args[i+1] == "--help" || args[i+1] == "-h" || args[i+1] == "help") {
				return name, true
			}
		}
	}
	return "", false
}

func printCommandHelp(name string) {
	switch name {
	case "shell":
		printShellHelp()
	case "service":
		printServiceHelp()
	case "maintenance":
		printMaintenanceHelp()
	case "update":
		printUpdateHelp()
	}
}

// printHelp displays the main help message per AI.md PART 8
func printHelp() {
	fmt.Printf("%s %s - Email Infrastructure Management Panel\n\n", binaryName, Version)
	fmt.Printf("Usage:\n")
	fmt.Printf("  %s [flags]\n\n", binaryName)
	fmt.Printf("Information:\n")
	fmt.Printf("  -h, --help                        Show help\n")
	fmt.Printf("  -v, --version                     Show version\n")
	fmt.Printf("      --status                      Show server status and health\n\n")
	fmt.Printf("Shell Integration:\n")
	fmt.Printf("      --shell completions [SHELL]   Print shell completions\n")
	fmt.Printf("      --shell init [SHELL]          Print shell init command\n")
	fmt.Printf("      --shell --help                Show shell help\n\n")
	fmt.Printf("Server Configuration:\n")
	fmt.Printf("      --mode {production|development}  Application mode (default: production)\n")
	fmt.Printf("      --config DIR                  Config directory\n")
	fmt.Printf("      --data DIR                    Data directory\n")
	fmt.Printf("      --cache DIR                   Cache directory\n")
	fmt.Printf("      --log DIR                     Log directory\n")
	fmt.Printf("      --backup DIR                  Backup directory\n")
	fmt.Printf("      --pid FILE                    PID file path\n")
	fmt.Printf("      --address ADDR                Listen address (default: [::])\n")
	fmt.Printf("      --port PORT                   Listen port or HTTP,HTTPS pair (default: random 64xxx, 80 in container)\n")
	fmt.Printf("      --mx-address ADDR             SMTP MX listener address\n")
	fmt.Printf("      --mx-port PORT                SMTP MX listener port (default: 25)\n")
	fmt.Printf("      --submission-address ADDR     SMTP submission listener address\n")
	fmt.Printf("      --submission-port PORT        SMTP submission listener port (default: 587)\n")
	fmt.Printf("      --smtps-address ADDR          SMTPS listener address\n")
	fmt.Printf("      --smtps-port PORT             SMTPS listener port (default: 465)\n")
	fmt.Printf("      --baseurl PATH                URL path prefix (default: /)\n")
	fmt.Printf("      --daemon                      Run as daemon (detach from terminal)\n")
	fmt.Printf("      --debug                       Enable diagnostic endpoints and verbose debug output\n")
	fmt.Printf("      --i2p                         Enable the I2P eepsite\n")
	fmt.Printf("      --color {auto|on|off}          Color output (default: auto)\n")
	fmt.Printf("      --lang CODE                   Language for output (default: auto)\n\n")
	fmt.Printf("Service Management:\n")
	fmt.Printf("      --service CMD                 Service management (--service --help for details)\n")
	fmt.Printf("      --maintenance CMD             Maintenance operations (--maintenance --help for details)\n")
	fmt.Printf("      --update [CMD]                Check/perform updates (--update --help for details)\n\n")
	fmt.Printf("Run '%s --service --help' for detailed service help.\n", binaryName)
}

// printVersion displays version information per AI.md PART 8 and PART 26
func printVersion() {
	fmt.Printf("%s version %s (%s)\n", binaryName, Version, CommitID)
	fmt.Println("Email Infrastructure Management Panel")
	fmt.Printf("Commit: %s\n", CommitID)
	fmt.Printf("Built: %s\n", BuildDate)
	fmt.Printf("Go: %s\n", runtime.Version())
	fmt.Printf("Platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)
	if OfficialSite != "" {
		fmt.Printf("Site: %s\n", OfficialSite)
	}
}

// checkStatus queries the running server and displays status
// Per AI.md PART 8: Exit 0 if healthy, 1 if unhealthy
func checkStatus() {
	appPaths := paths.GetDefaultPaths()
	if serverOptions.configDir != "" {
		appPaths.Config = serverOptions.configDir
	}
	if serverOptions.dataDir != "" {
		appPaths.Data = serverOptions.dataDir
	}
	configFile := filepath.Join(appPaths.Config, "server.yml")
	if _, err := os.Stat(configFile); err != nil {
		fmt.Fprintf(os.Stderr, "%s: unhealthy: cannot read configuration: %v\n", binaryName, err)
		os.Exit(1)
	}
	cfg, err := config.LoadFiles(configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: unhealthy: invalid configuration: %v\n", binaryName, err)
		os.Exit(1)
	}
	printPersistedUpdateStatus(cfg)
	host := strings.Trim(cfg.Server.Address, "[]")
	if host == "" || host == "::" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	port := cfg.Server.Port
	scheme := "http"
	if serverOptions.port > 0 {
		port = serverOptions.port
		if serverOptions.httpsPort > 0 {
			port = serverOptions.httpsPort
			scheme = "https"
		}
	} else if cfg.Server.HTTPSPort > 0 {
		port = cfg.Server.HTTPSPort
		scheme = "https"
	} else if bool(cfg.Server.SSL.Enabled) || port == 443 {
		scheme = "https"
	}
	if serverOptions.address != "" {
		host = strings.Trim(serverOptions.address, "[]")
	}
	endpoint := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, fmt.Sprint(port)), Path: "/server/healthz"}
	status, err := service.CheckHealth(context.Background(), endpoint.String(), 3*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: unhealthy: %v\n", binaryName, err)
		os.Exit(1)
	}
	fmt.Printf("%s: %s\n", binaryName, status)
	i2pState, i2pProvider := readI2PHealthStatus(endpoint.String())
	if i2pState == "running" {
		if i2pProvider == "" || i2pProvider == "none" {
			fmt.Printf("I2P Eepsite: running\n")
		} else {
			fmt.Printf("I2P Eepsite: running (%s)\n", i2pProvider)
		}
		if address, err := os.ReadFile(filepath.Join(appPaths.Data, "i2p", "site", "hostname")); err == nil {
			if value := strings.TrimSpace(string(address)); value != "" {
				fmt.Printf("  Address: %s\n", value)
			}
		}
	} else {
		fmt.Printf("I2P Eepsite: %s\n", i2pState)
	}
}

func printPersistedUpdateStatus(cfg *config.Config) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	state, latest, checked := "unknown", "unknown", "never"
	db, err := database.Connect(cfg)
	if err != nil {
		fmt.Printf("Update status: %s\n", state)
		return
	}
	defer common.CloseOnReturn(db, "close update status database")
	var channel, current string
	var available int
	var checkedAt int64
	query := `SELECT channel,current_version,latest_version,available,checked_at FROM update_check_state WHERE id=?`
	err = db.ReadServerRow(ctx, query, []any{"server"}, &channel, &current, &latest, &available, &checkedAt)
	latestAttempt := ""
	historyQuery := `SELECT status FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC LIMIT 1`
	historyErr := db.ReadServerRow(ctx, historyQuery, []any{"update_check"}, &latestAttempt)
	if err == nil {
		checkedTime := time.Unix(checkedAt, 0).UTC()
		checked = checkedTime.Format(time.RFC3339)
		age := time.Since(checkedTime)
		if age >= 0 && age <= 48*time.Hour && current == Version {
			if available != 0 {
				state = "available"
			} else {
				state = "current"
			}
		}
	}
	fmt.Printf("Update status: %s (channel %s, latest %s, last successful check %s)", state, channel, latest, checked)
	if latestAttempt == "failed" {
		fmt.Print("; latest update_check task attempt failed; showing last successful result")
	} else if historyErr != nil && !errors.Is(historyErr, sql.ErrNoRows) {
		fmt.Print("; latest update_check task status unavailable")
	}
	fmt.Println()
}

func readI2PHealthStatus(endpoint string) (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "error", "none"
	}
	request.Header.Set("Accept", "application/json")
	transport := &http.Transport{Proxy: nil, ResponseHeaderTimeout: 3 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return "error", "none"
	}
	defer common.CloseOnReturn(response.Body, "close I2P status response")
	var payload struct {
		Features struct {
			I2P struct {
				State    string `json:"state"`
				Provider string `json:"provider"`
			} `json:"i2p"`
		} `json:"features"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&payload) != nil || payload.Features.I2P.State == "" {
		return "error", "none"
	}
	return payload.Features.I2P.State, payload.Features.I2P.Provider
}

// handleShell manages shell integration commands
func handleShell() {
	if serverOptions.shell == "" {
		printShellHelp()
		os.Exit(2)
	}

	subcmd := serverOptions.shell
	switch subcmd {
	case "--help":
		printShellHelp()
	case "completions":
		shell, err := selectedShell(commandArgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", binaryName, err)
			os.Exit(2)
		}
		if err := printCompletions(shell); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", binaryName, err)
			os.Exit(1)
		}
	case "init":
		shell, err := selectedShell(commandArgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", binaryName, err)
			os.Exit(2)
		}
		printShellInit(shell)
	default:
		fmt.Fprintf(os.Stderr, "%s: unknown shell command: %s\nRun '%s --shell --help' for usage.\n", binaryName, subcmd, binaryName)
		os.Exit(2)
	}
}

func selectedShell(args []string) (string, error) {
	if len(args) > 1 {
		return "", fmt.Errorf("unexpected shell argument %q", args[1])
	}
	shell := ""
	if len(args) > 0 {
		shell = strings.ToLower(filepath.Base(args[0]))
	} else {
		shell = strings.ToLower(filepath.Base(os.Getenv("SHELL")))
	}
	if shell == "" || shell == "." {
		return "", fmt.Errorf("cannot detect shell; pass bash, zsh, fish, or powershell")
	}
	if shell == "pwsh" || shell == "powershell.exe" {
		shell = "powershell"
	}
	switch shell {
	case "bash", "zsh", "fish", "powershell":
		return shell, nil
	default:
		return "", fmt.Errorf("unsupported shell %q; choose bash, zsh, fish, or powershell", shell)
	}
}

func printCompletions(shell string) error {
	flags := "--help --version --status --shell --mode --config --data --cache --log --backup --pid --address --port --mx-address --mx-port --submission-address --submission-port --smtps-address --smtps-port --baseurl --daemon --debug --i2p --color --lang --service --maintenance --update"
	command := strings.TrimSpace(binaryName)
	switch shell {
	case "bash":
		fmt.Printf("_%s_complete() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n  if [[ \"$prev\" == --color ]]; then\n    COMPREPLY=( $(compgen -W 'auto on off' -- \"$cur\") )\n  else\n    COMPREPLY=( $(compgen -W '%s' -- \"$cur\") )\n  fi\n}\ncomplete -F _%s_complete %s\n", sanitizeCompletionName(command), flags, sanitizeCompletionName(command), shellQuote(command))
	case "zsh":
		fmt.Printf("#compdef %s\n_arguments '--color[Color output]:mode:(auto on off)' '*:option:(%s)'\n", command, flags)
	case "fish":
		for _, name := range strings.Fields(flags) {
			if name == "--color" {
				fmt.Printf("complete -c %s -f -l color -r -a 'auto on off'\n", shellQuote(command))
				continue
			}
			fmt.Printf("complete -c %s -f -l %s\n", shellQuote(command), strings.TrimPrefix(name, "--"))
		}
	case "powershell":
		fmt.Printf("Register-ArgumentCompleter -CommandName '%s' -ScriptBlock { param($wordToComplete, $commandAst, $cursorPosition) $elements = $commandAst.CommandElements; if ($elements.Count -ge 2 -and $elements[-2].ToString() -eq '--color') { 'auto','on','off' } else { '%s'.Split(' ') } | Where-Object { $_ -like \"$wordToComplete*\" } }\n", strings.ReplaceAll(command, "'", "''"), flags)
	default:
		return fmt.Errorf("unsupported shell %q", shell)
	}
	return nil
}

func printShellInit(shell string) {
	quoted := shellQuote(binaryName)
	switch shell {
	case "bash", "zsh":
		fmt.Printf("source <(%s --shell completions %s)\n", quoted, shell)
	case "fish":
		fmt.Printf("%s --shell completions fish | source\n", quoted)
	case "powershell":
		fmt.Printf("Invoke-Expression (& %s --shell completions powershell)\n", quoted)
	}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func sanitizeCompletionName(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// printShellHelp displays shell integration help
func printShellHelp() {
	fmt.Printf("%s shell integration\n\n", binaryName)
	fmt.Printf("Usage:\n")
	fmt.Printf("  %s --shell <command> [options]\n\n", binaryName)
	fmt.Printf("Commands:\n")
	fmt.Printf("  completions [SHELL]   Generate shell completions (bash, zsh, fish, powershell)\n")
	fmt.Printf("  init [SHELL]          Print shell initialization command\n")
	fmt.Printf("  --help                Show this help\n")
}

// handleService manages service operations
func handleService() {
	if serverOptions.service == "" {
		printServiceHelp()
		os.Exit(2)
	}

	subcmd := serverOptions.service
	if subcmd == "--help" || subcmd == "help" {
		printServiceHelp()
		return
	}
	if !validServiceCommand(subcmd) {
		fmt.Fprintf(os.Stderr, "%s: unknown service command %q\nRun '%s --service --help' for usage.\n", binaryName, subcmd, binaryName)
		os.Exit(2)
	}
	manager, err := service.Detect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: service management unavailable: %v\n", binaryName, err)
		os.Exit(69)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if subcmd == "--install" && os.Geteuid() == 0 {
		appPaths := paths.GetDefaultPaths()
		if err := paths.MigrateLegacyDatabasePaths(appPaths, true); err != nil {
			fmt.Fprintf(os.Stderr, "%s: migrate legacy database files: %v\n", binaryName, err)
			os.Exit(1)
		}
		if err := service.PrepareSystemAccount(appPaths.Config, appPaths.Data); err != nil {
			fmt.Fprintf(os.Stderr, "%s: prepare service account: %v\n", binaryName, err)
			os.Exit(1)
		}
		if err := appPaths.EnsureAllDirs(true); err != nil {
			fmt.Fprintf(os.Stderr, "%s: prepare service directories: %v\n", binaryName, err)
			os.Exit(1)
		}
		if err := service.ChownApplicationPaths(appPaths); err != nil {
			fmt.Fprintf(os.Stderr, "%s: set service directory ownership: %v\n", binaryName, err)
			os.Exit(1)
		}
	}
	if err := manager.Action(ctx, subcmd, os.Args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "%s: service %s failed: %v\n", binaryName, subcmd, err)
		switch {
		case errors.Is(err, service.ErrPermission):
			os.Exit(77)
		case errors.Is(err, service.ErrUnavailable):
			os.Exit(69)
		default:
			os.Exit(1)
		}
	}
}

func validServiceCommand(value string) bool {
	switch value {
	case "start", "stop", "restart", "reload", "--install", "--uninstall", "--disable":
		return true
	default:
		return false
	}
}

// printServiceHelp displays service management help
func printServiceHelp() {
	fmt.Printf("%s service management\n\n", binaryName)
	fmt.Printf("Usage:\n")
	fmt.Printf("  %s --service <command>\n\n", binaryName)
	fmt.Printf("Commands:\n")
	fmt.Printf("  start        Start the service\n")
	fmt.Printf("  stop         Stop the service\n")
	fmt.Printf("  restart      Restart the service\n")
	fmt.Printf("  reload       Reload configuration\n")
	fmt.Printf("  --install    Install and enable service\n")
	fmt.Printf("  --disable    Disable service\n")
	fmt.Printf("  --uninstall  Uninstall service\n")
	fmt.Printf("  --help       Show this help\n")
	manager, err := service.Detect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: service status unavailable: %v\n", binaryName, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	status, err := manager.Inspect(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: service status unavailable: %v\n", binaryName, err)
		return
	}
	fmt.Printf("\nCurrent status:\n  Service:    %s\n  State:      %s\n  Auto-start: %s\n", status.Service, status.State, status.Autostart)
	if status.PID != "" {
		fmt.Printf("  PID:        %s\n", status.PID)
	}
}

// handleMaintenance manages maintenance operations
func handleMaintenance() {
	if serverOptions.maintenance == "" {
		printMaintenanceHelp()
		os.Exit(2)
	}

	subcmd := serverOptions.maintenance
	if subcmd != "--help" {
		switch subcmd {
		case "backup", "restore", "mode", "setup", "setup-token", "secret":
			if subcmd == "secret" {
				maintenanceWasRoot = os.Geteuid() == 0
			}
			if err := prepareMaintenanceExecution(); err != nil {
				fmt.Fprintf(os.Stderr, "%s: maintenance privilege setup failed: %v\n", binaryName, err)
				os.Exit(1)
			}
		}
	}
	switch subcmd {
	case "--help":
		printMaintenanceHelp()
		os.Exit(0)
	case "backup":
		var err error
		if len(maintenanceArgs) > 0 && maintenanceArgs[0] == "test" {
			maintenanceArgs = maintenanceArgs[1:]
			err = runBackupTestCommand()
		} else {
			err = runBackupCommand()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: backup failed: %v\n", binaryName, err)
			os.Exit(1)
		}
	case "restore":
		if err := runRestoreCommand(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: restore failed: %v\n", binaryName, err)
			os.Exit(1)
		}
	case "update":
		serverOptions.update = "yes"
		if len(maintenanceArgs) > 0 {
			serverOptions.update = maintenanceArgs[0]
			if serverOptions.update == "branch" {
				if len(maintenanceArgs) != 2 {
					fmt.Fprintf(os.Stderr, "%s: usage: --maintenance update branch {stable|beta|devel}\n", binaryName)
					os.Exit(2)
				}
				maintenanceArgs = maintenanceArgs[1:]
			} else {
				if len(maintenanceArgs) != 1 {
					fmt.Fprintf(os.Stderr, "%s: usage: --maintenance update [check|yes]\n", binaryName)
					os.Exit(2)
				}
				maintenanceArgs = nil
			}
		}
		handleUpdate()
	case "mode":
		if len(maintenanceArgs) != 1 {
			fmt.Fprintf(os.Stderr, "%s: usage: --maintenance mode {production|development|debug}\n", binaryName)
			os.Exit(2)
		}
		if err := setApplicationMode(maintenanceArgs[0]); err != nil {
			fmt.Fprintf(os.Stderr, "%s: mode change failed: %v\n", binaryName, err)
			os.Exit(1)
		}
		fmt.Printf("Application mode set to %s\n", maintenanceArgs[0])
	case "setup":
		if len(maintenanceArgs) > 1 {
			fmt.Fprintf(os.Stderr, "%s: usage: --maintenance setup [SETUP_TOKEN]\n", binaryName)
			os.Exit(2)
		}
		if err := runMaintenanceSetup(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: setup recovery failed: %v\n", binaryName, err)
			os.Exit(1)
		}
	case "setup-token":
		if len(maintenanceArgs) != 0 {
			fmt.Fprintf(os.Stderr, "%s: usage: --maintenance setup-token\n", binaryName)
			os.Exit(2)
		}
		if err := runMaintenanceSetupToken(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: setup token rotation failed: %v\n", binaryName, err)
			os.Exit(1)
		}
	case "secret":
		if err := runSecretRotationCommand(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: secret rotation failed: %v\n", binaryName, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "%s: unsupported maintenance command %q\n", binaryName, subcmd)
		os.Exit(1)
	}
}

func prepareMaintenanceExecution() error {
	appPaths := maintenancePaths()
	privileged := os.Geteuid() == 0
	if privileged {
		if err := paths.MigrateLegacyDatabasePaths(appPaths, true); err != nil {
			return fmt.Errorf("migrate legacy database files: %w", err)
		}
		if err := service.PrepareSystemAccount(appPaths.Config, appPaths.Data); err != nil {
			return fmt.Errorf("prepare service identity: %w", err)
		}
	}
	if err := appPaths.EnsureAllDirs(privileged); err != nil {
		return fmt.Errorf("prepare application directories: %w", err)
	}
	if privileged {
		if err := service.ChownApplicationPaths(appPaths); err != nil {
			return fmt.Errorf("repair application ownership: %w", err)
		}
	}
	if shouldDropMaintenancePrivileges(serverOptions.maintenance) {
		if err := service.DropPrivileges(); err != nil {
			return fmt.Errorf("drop to service identity: %w", err)
		}
	}
	return nil
}

func shouldDropMaintenancePrivileges(operation string) bool {
	return operation != "setup-token"
}

func setApplicationMode(mode string) error {
	mode = strings.TrimSpace(mode)
	if mode != "production" && mode != "development" && mode != "debug" {
		return errors.New("mode must be production, development, or debug")
	}
	configFile := filepath.Join(maintenancePaths().Config, "server.yml")
	data, err := os.ReadFile(configFile)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse config file: %w", err)
	}
	serverConfig, ok := document["server"].(map[string]any)
	if !ok {
		return errors.New("config file is missing the server mapping")
	}
	serverConfig["mode"] = mode
	updated, err := yaml.Marshal(document)
	if err != nil {
		return fmt.Errorf("encode config file: %w", err)
	}
	return replaceConfigFile(configFile, updated)
}

func runMaintenanceSetup() error {
	appPaths := maintenancePaths()
	cfg, err := maintenanceConfig(appPaths)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	db, err := database.Connect(cfg)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer common.CloseOnReturn(db, "close maintenance database")
	if err := db.EnsureSchema(); err != nil {
		return fmt.Errorf("ensure database schema: %w", err)
	}
	var activePrimaryCount int
	if err := db.ReadUsersRow(context.Background(), "SELECT COUNT(*) FROM admins WHERE is_primary=1 AND enabled=1 AND password<>''", nil, &activePrimaryCount); err != nil {
		return fmt.Errorf("check administrator setup: %w", err)
	}
	setupAuth, err := auth.New(db, cfg)
	if err != nil {
		return fmt.Errorf("initialize setup authorization: %w", err)
	}
	if activePrimaryCount == 0 {
		return initializePendingSetupToken(appPaths.Config, len(maintenanceArgs) == 1, setupAuth)
	}
	if len(maintenanceArgs) == 1 {
		if err := setupAuth.VerifySetupToken(maintenanceArgs[0]); err != nil {
			return errors.New("setup token is invalid")
		}
		scope, err := setupAuth.SetupTokenScope(maintenanceArgs[0])
		if err != nil {
			return errors.New("setup token is invalid")
		}
		marker, err := readSetupTokenMarker(appPaths.Config)
		if err != nil {
			return err
		}
		replacedRestore := marker.replacedRestore || marker.scope == "restore" || scope == "restore"
		if _, err := writeSetupTokenValue(appPaths.Config, maintenanceArgs[0], "credentials", replacedRestore); err != nil {
			return fmt.Errorf("prepare credentials recovery: %w", err)
		}
		logger.Audit("admin.credentials_recovery_started", "system", map[string]any{"category": "security", "source": "cli_token", "target_type": "admin", "target_id": "primary", "severity": "warn"})
		fmt.Println("Credentials recovery is ready. Enter the setup token at the server administration URL.")
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("installed-server recovery requires root or a valid setup token")
	}
	if !setupTokenDisclosureAllowed(term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())), runningUnderServiceManager()) {
		return errors.New("installed-server recovery requires an interactive operator TTY")
	}
	reader := bufio.NewReader(os.Stdin)
	scope, err := promptSetupRecoveryScope(reader)
	if err != nil {
		return err
	}
	if err := confirmSetupRecoveryScope(reader, scope); err != nil {
		return err
	}
	var primaryID int64
	if err := db.ReadUsersRow(context.Background(), "SELECT id FROM admins WHERE is_primary=1 LIMIT 1", nil, &primaryID); err != nil {
		return fmt.Errorf("find primary Server Admin: %w", err)
	}
	if scope == "mfa" {
		if err := resetPrimaryAdminMFA(db, primaryID); err != nil {
			return err
		}
		logger.Audit("admin.mfa_recovered", "system", map[string]any{"category": "security", "source": "cli", "target_type": "admin", "target_id": "primary", "severity": "warn"})
		fmt.Println("Primary Server Admin MFA was reset. Sign in with the existing password and enroll MFA again.")
		return nil
	}
	marker, markerErr := readSetupTokenMarker(appPaths.Config)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return markerErr
	}
	existingRestore := marker.replacedRestore || marker.scope == "restore"
	token, err := writeScopedSetupToken(appPaths.Config, "credentials", existingRestore)
	if err != nil {
		return fmt.Errorf("generate credentials recovery token: %w", err)
	}
	logger.Audit("admin.credentials_recovery_started", "system", map[string]any{"category": "security", "source": "cli", "target_type": "admin", "target_id": "primary", "severity": "warn"})
	fmt.Printf("Primary Server Admin credentials recovery is ready. Setup token (shown once): %s\n", token)
	return nil
}

func initializePendingSetupToken(configDir string, hasProvidedToken bool, setupAuth *auth.Service) error {
	if hasProvidedToken {
		if len(maintenanceArgs) != 1 || setupAuth.VerifySetupToken(maintenanceArgs[0]) != nil {
			return errors.New("setup token is invalid")
		}
		return nil
	}
	marker, err := readSetupTokenMarker(configDir)
	if err == nil {
		if marker.scope != "setup" {
			return errors.New("recovery marker exists without an active primary administrator")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	token, err := writeSetupToken(configDir)
	if err != nil {
		return fmt.Errorf("initialize setup token: %w", err)
	}
	if setupTokenDisclosureAllowed(term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())), runningUnderServiceManager()) {
		_, err := fmt.Fprintf(os.Stdout, "Setup token (shown once): %s\n", token)
		if err != nil {
			return fmt.Errorf("write setup token to terminal: %w", err)
		}
	}
	return nil
}

func promptSetupRecoveryScope(reader *bufio.Reader) (string, error) {
	if _, err := fmt.Fprint(os.Stderr, "Primary administrator recovery scope (credentials/mfa): "); err != nil {
		return "", err
	}
	answer, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read recovery scope: %w", err)
	}
	scope := strings.TrimSpace(answer)
	if scope != "credentials" && scope != "mfa" {
		return "", errors.New("recovery cancelled: choose credentials or mfa")
	}
	return scope, nil
}

func confirmSetupRecoveryScope(reader *bufio.Reader, scope string) error {
	if _, err := fmt.Fprintf(os.Stderr, "Type %s to confirm this primary administrator recovery: ", scope); err != nil {
		return err
	}
	answer, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read recovery confirmation: %w", err)
	}
	if strings.TrimSpace(answer) != scope {
		return errors.New("setup recovery cancelled")
	}
	return nil
}

func resetPrimaryAdminMFA(db *database.DB, adminID int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, statement := range []string{
			"DELETE FROM totp_secrets WHERE user_type='admin' AND user_id=?",
			"DELETE FROM passkeys WHERE user_type='admin' AND user_id=?",
			"DELETE FROM recovery_keys WHERE user_type='admin' AND user_id=?",
			"DELETE FROM recovery_acknowledgements WHERE user_type='admin' AND user_id=?",
			"DELETE FROM webauthn_users WHERE user_type='admin' AND user_id=?",
			"DELETE FROM webauthn_challenges WHERE user_type='admin' AND user_id=?",
			"DELETE FROM partial_sessions WHERE user_type='admin' AND user_id=?",
		} {
			if _, err := tx.ExecContext(ctx, db.Bind(statement), adminID); err != nil {
				return fmt.Errorf("reset primary administrator MFA state: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("reset primary administrator MFA state: %w", err)
	}
	if _, err := db.WriteServerExec(ctx, db.Bind("DELETE FROM admin_sessions WHERE admin_id=?"), adminID); err != nil {
		return fmt.Errorf("revoke primary administrator sessions after MFA reset: %w", err)
	}
	return nil
}

func runMaintenanceSetupToken() error {
	if err := setupTokenRotationAllowed(os.Geteuid(), term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())), runningUnderServiceManager(), 0); err != nil {
		return err
	}
	token, err := rotatePendingSetupToken(maintenancePaths())
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(os.Stdout, "Setup token (shown once): %s\n", token); err != nil {
		return fmt.Errorf("write setup token to terminal: %w", err)
	}
	return nil
}

func rotatePendingSetupToken(appPaths *paths.Paths) (string, error) {
	cfg, err := maintenanceConfig(appPaths)
	if err != nil {
		return "", fmt.Errorf("load configuration: %w", err)
	}
	db, err := database.Connect(cfg)
	if err != nil {
		return "", fmt.Errorf("connect database: %w", err)
	}
	defer common.CloseOnReturn(db, "close setup-token database")
	if err := db.EnsureSchema(); err != nil {
		return "", fmt.Errorf("ensure database schema: %w", err)
	}
	var activePrimaryCount int
	if err := db.ReadUsersRow(context.Background(), "SELECT COUNT(*) FROM admins WHERE is_primary=1 AND enabled=1 AND password<>''", nil, &activePrimaryCount); err != nil {
		return "", fmt.Errorf("check setup state: %w", err)
	}
	tokenPath := filepath.Join(appPaths.Config, "setup_token.txt")
	info, err := os.Lstat(tokenPath)
	if err != nil {
		return "", fmt.Errorf("pending setup token is unavailable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("pending setup token file is not a private regular file")
	}
	storedHash, err := os.ReadFile(tokenPath)
	if err != nil {
		return "", fmt.Errorf("read pending setup-token hash: %w", err)
	}
	scope, replacedRestore, _, err := parseSetupTokenMarker(string(storedHash))
	if err != nil {
		return "", fmt.Errorf("pending setup token is invalid: %w", err)
	}
	if activePrimaryCount == 0 && scope != "setup" {
		return "", errors.New("first-run setup token has an invalid recovery scope")
	}
	if activePrimaryCount > 0 && scope == "setup" {
		return "", errors.New("setup is complete; no recovery is pending")
	}
	if scope == "setup" {
		return writeSetupToken(appPaths.Config)
	}
	token, err := writeScopedSetupToken(appPaths.Config, scope, replacedRestore)
	if err != nil {
		return "", fmt.Errorf("rotate pending setup token: %w", err)
	}
	return token, nil
}

func setupTokenRotationAllowed(euid int, inputTTY, outputTTY, serviceManaged bool, adminCount int) error {
	if euid != 0 {
		return errors.New("setup-token rotation requires root")
	}
	if !setupTokenDisclosureAllowed(inputTTY, outputTTY, serviceManaged) {
		return errors.New("setup-token rotation requires an interactive operator TTY")
	}
	if adminCount != 0 {
		return errors.New("setup is complete; pending setup tokens cannot be rotated")
	}
	return nil
}

func writeSetupToken(configDir string) (string, error) {
	return writeSetupTokenRecord(configDir, "", "", false)
}

func writeScopedSetupToken(configDir, scope string, replacedRestore bool) (string, error) {
	if scope != "restore" && scope != "credentials" {
		return "", errors.New("setup recovery scope is invalid")
	}
	return writeSetupTokenRecord(configDir, "", scope, replacedRestore)
}

func writeSetupTokenValue(configDir, token, scope string, replacedRestore bool) (string, error) {
	if scope != "restore" && scope != "credentials" {
		return "", errors.New("setup recovery scope is invalid")
	}
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 {
		return "", errors.New("setup token is invalid")
	}
	return writeSetupTokenRecord(configDir, token, scope, replacedRestore)
}

func writeSetupTokenRecord(configDir, token, scope string, replacedRestore bool) (string, error) {
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return "", err
	}
	if replacedRestore && scope != "credentials" {
		return "", errors.New("restore replacement metadata requires credentials scope")
	}
	tokenPath := filepath.Join(configDir, "setup_token.txt")
	previousOwner := ""
	if info, err := os.Lstat(tokenPath); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("setup token path is not a regular file")
		}
		if owner, ownerErr := pathOwnerIdentity(tokenPath); ownerErr == nil {
			previousOwner = owner
		} else {
			return "", fmt.Errorf("read setup token owner: %w", ownerErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if token == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		token = hex.EncodeToString(raw)
	}
	digest := sha256.Sum256([]byte(token))
	temp, err := os.CreateTemp(configDir, ".setup-token-*.tmp")
	if err != nil {
		return "", err
	}
	name := temp.Name()
	defer common.RemoveOnReturn(name, "remove temporary setup token")
	if err := temp.Chmod(0600); err != nil {
		common.CloseOnReturn(temp, "close setup token after chmod failure")
		return "", err
	}
	if os.Geteuid() == 0 && previousOwner != "" {
		if err := preserveFileOwner(temp, previousOwner); err != nil {
			common.CloseOnReturn(temp, "close setup token after owner preservation failure")
			return "", err
		}
		if err := temp.Chmod(0600); err != nil {
			common.CloseOnReturn(temp, "close setup token after permission restoration failure")
			return "", err
		}
	}
	encodedHash := hex.EncodeToString(digest[:])
	record := encodedHash + "\n"
	if scope != "" {
		record = "recovery:" + scope + ":" + encodedHash + "\n"
	}
	if replacedRestore {
		record += "replaced:restore\n"
	}
	if _, err := io.WriteString(temp, record); err != nil {
		common.CloseOnReturn(temp, "close setup token after write failure")
		return "", err
	}
	if err := temp.Sync(); err != nil {
		common.CloseOnReturn(temp, "close setup token after sync failure")
		return "", err
	}
	if err := temp.Close(); err != nil {
		return "", err
	}
	if err := renamePath(name, tokenPath); err != nil {
		return "", err
	}
	if err := syncDirectory(configDir); err != nil {
		return "", err
	}
	return token, nil
}

func parseSetupTokenMarker(value string) (string, bool, string, error) {
	lines := strings.Split(strings.TrimSpace(value), "\n")
	first := strings.TrimSpace(lines[0])
	scope, encodedHash := "setup", first
	parts := strings.Split(first, ":")
	if len(parts) == 2 && parts[0] == "recovery" {
		scope, encodedHash = "restore", parts[1]
	} else if len(parts) == 3 && parts[0] == "recovery" && (parts[1] == "restore" || parts[1] == "credentials") {
		scope, encodedHash = parts[1], parts[2]
	} else if len(parts) != 1 {
		return "", false, "", errors.New("recovery marker format is invalid")
	}
	decoded, err := hex.DecodeString(encodedHash)
	if err != nil || len(decoded) != sha256.Size {
		return "", false, "", errors.New("setup token hash is invalid")
	}
	replacedRestore := false
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.TrimSpace(line) != "replaced:restore" || replacedRestore {
			return "", false, "", errors.New("setup token metadata is invalid")
		}
		replacedRestore = true
	}
	if replacedRestore && scope != "credentials" {
		return "", false, "", errors.New("restore replacement metadata requires credentials scope")
	}
	return scope, replacedRestore, encodedHash, nil
}

type setupTokenMarker struct {
	scope           string
	replacedRestore bool
	hash            string
}

func readSetupTokenMarker(configDir string) (setupTokenMarker, error) {
	tokenPath := filepath.Join(configDir, "setup_token.txt")
	info, err := os.Lstat(tokenPath)
	if err != nil {
		return setupTokenMarker{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return setupTokenMarker{}, errors.New("setup token file must be a private regular file")
	}
	contents, err := os.ReadFile(tokenPath)
	if err != nil {
		return setupTokenMarker{}, err
	}
	scope, replacedRestore, hash, err := parseSetupTokenMarker(string(contents))
	if err != nil {
		return setupTokenMarker{}, err
	}
	return setupTokenMarker{scope: scope, replacedRestore: replacedRestore, hash: hash}, nil
}

func replaceConfigFile(configFile string, updated []byte) error {
	info, err := os.Stat(configFile)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(configFile), ".server-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	tmpName := tmp.Name()
	defer common.RemoveOnReturn(tmpName, "remove temporary server configuration")
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		common.CloseOnReturn(tmp, "close config file after chmod failure")
		return err
	}
	if _, err := tmp.Write(updated); err != nil {
		common.CloseOnReturn(tmp, "close config file after write failure")
		return err
	}
	if err := tmp.Sync(); err != nil {
		common.CloseOnReturn(tmp, "close config file after sync failure")
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return renamePath(tmpName, configFile)
}

func maintenancePaths() *paths.Paths {
	appPaths := paths.GetDefaultPaths()
	if serverOptions.configDir != "" {
		appPaths.Config = filepath.Clean(serverOptions.configDir)
		appPaths.SSL = filepath.Join(appPaths.Config, "ssl")
	}
	if serverOptions.dataDir != "" {
		appPaths.Data = filepath.Clean(serverOptions.dataDir)
		appPaths.Security = filepath.Join(appPaths.Data, "security")
		appPaths.DBDir = filepath.Join(appPaths.Data, "db")
	}
	if serverOptions.cacheDir != "" {
		appPaths.Cache = filepath.Clean(serverOptions.cacheDir)
	}
	if serverOptions.backupDir != "" {
		appPaths.Backup = filepath.Clean(serverOptions.backupDir)
	}
	appPaths.Backup = paths.GetBackupDir(serverOptions.backupDir, appPaths.Data)
	appPaths.Temp = filepath.Join(appPaths.Cache, "tmp")
	return appPaths
}

func maintenanceConfig(appPaths *paths.Paths) (*config.Config, error) {
	filename := filepath.Join(appPaths.Config, "server.yml")
	if _, err := os.Stat(filename); errors.Is(err, os.ErrNotExist) {
		return createDefaultConfig(appPaths), nil
	} else if err != nil {
		return nil, err
	}
	cfg, err := config.LoadFiles(filename)
	if err != nil {
		logger.Warnf("Ignoring invalid configuration file and using built-in defaults: %v", err)
		return createDefaultConfig(appPaths), nil
	}
	if cfg.Server.Database.Driver == "sqlite" && cfg.Server.Database.Name == "" && cfg.Server.Database.URL == "" {
		cfg.Server.Database.Name = filepath.Join(appPaths.DBDir, "server.db")
	}
	normalizeSQLiteDatabasePath(cfg, appPaths.DBDir)
	return cfg, nil
}

func normalizeSQLiteDatabasePath(cfg *config.Config, dbDir string) {
	if cfg == nil || cfg.Server.Database.Driver != "sqlite" {
		return
	}
	rawPath := cfg.Server.Database.URL
	if rawPath == "" {
		rawPath = cfg.Server.Database.Name
	}
	if rawPath == "" {
		rawPath = filepath.Join(dbDir, "server.db")
	}
	resolved, err := config.ResolveSQLitePath(rawPath, dbDir)
	if err != nil {
		cfg.Server.Database.URLInvalid = true
		logger.Warnf("invalid db.url; startup will enter maintenance mode: %v", err)
		return
	}
	cfg.Server.Database.Name = resolved
	cfg.Server.Database.URL = ""
	cfg.Server.Database.DBDir = dbDir
}

func runBackupCommand() error {
	if len(maintenanceArgs) > 1 {
		return errors.New("backup accepts at most one filename")
	}
	appPaths := maintenancePaths()
	cfg, err := maintenanceConfig(appPaths)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	configFile := filepath.Join(appPaths.Config, "server.yml")
	if _, err := os.Stat(configFile); err != nil {
		return fmt.Errorf("backup requires an existing server.yml: %w", err)
	}
	db, err := database.Connect(cfg)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer common.CloseOnReturn(db, "close backup database")
	password := maintenancePassword
	compliance, encryptEnabled, err := backupPolicy(configFile)
	if err != nil {
		return err
	}
	if password == "" && (compliance || encryptEnabled) {
		password, err = promptSecret("Enter backup password: ")
		if err != nil {
			return err
		}
	}
	if compliance && password == "" {
		return errors.New("compliance mode requires backup encryption; configure server.backup.encryption.enabled and set a password")
	}
	filename := ""
	if len(maintenanceArgs) == 1 {
		filename = maintenanceArgs[0]
	}
	externalCert, externalKey := externalTLSFiles(appPaths, cfg)
	created, err := backup.Create(context.Background(), backup.Options{
		Paths: appPaths, ProjectName: mailProjectName, AppVersion: Version, CreatedBy: "cli",
		ConfigFile: configFile, Driver: db.Driver(), Database: db,
		Password: password, ComplianceMode: compliance, IncludeSSL: maintenanceIncludeSSL,
		IncludeData: maintenanceIncludeData, Filename: filename,
		ExternalCert: externalCert, ExternalKey: externalKey,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Backup created and verified: %s\n", created)
	return nil
}

func runBackupTestCommand() error {
	if len(maintenanceArgs) > 1 {
		return errors.New("backup test accepts at most one filename")
	}
	filename := ""
	if len(maintenanceArgs) == 1 {
		filename = maintenanceArgs[0]
	}
	archives, err := selectBackupTestArchives(maintenancePaths().Backup, mailProjectName, filename)
	if err != nil {
		return err
	}
	needsPassword := false
	for _, archive := range archives {
		unencrypted, err := backup.PasswordMatchesArchive(archive, "")
		if err == nil && !unencrypted {
			needsPassword = true
			break
		}
	}
	password := os.Getenv("POSTELYRA_BACKUP_PASSWORD")
	if needsPassword && password == "" {
		password, err = promptSecret("Enter backup password: ")
		if err != nil {
			return fmt.Errorf("encrypted backup verification requires POSTELYRA_BACKUP_PASSWORD or an interactive password prompt: %w", err)
		}
	}

	failures := 0
	for _, archive := range archives {
		manifest, err := verifyBackupArchive(context.Background(), archive, password)
		if err != nil {
			failures++
			reason := err.Error()
			if errors.Is(err, errBackupPasswordMismatch) {
				reason = "password_mismatch"
			}
			fmt.Printf("FAIL: %s: %s\n", filepath.Base(archive), reason)
			continue
		}
		fmt.Printf("PASS: %s (%s)\n", filepath.Base(archive), manifest.Type)
	}
	if failures > 0 {
		return fmt.Errorf("backup verification failed for %d of %d archive(s)", failures, len(archives))
	}
	fmt.Printf("Verified %d backup archive(s).\n", len(archives))
	return nil
}

func selectBackupTestArchives(directory, projectName, requested string) ([]string, error) {
	if requested != "" {
		if filepath.Base(requested) != requested || strings.ContainsAny(requested, "/\\\x00\r\n") || (!strings.HasSuffix(requested, ".tar.gz") && !strings.HasSuffix(requested, ".tar.gz.enc")) {
			return nil, errors.New("backup filename must be a .tar.gz or .tar.gz.enc file in the backup directory")
		}
		filename := filepath.Join(directory, requested)
		info, err := os.Lstat(filename)
		if err != nil {
			return nil, fmt.Errorf("inspect backup %q: %w", requested, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("backup %q is not a regular file", requested)
		}
		return []string{filename}, nil
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read backup directory: %w", err)
	}
	type candidate struct {
		path string
		name string
		date time.Time
		mod  time.Time
	}
	var full []candidate
	var incrementals []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
			continue
		}
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if isBackupTestIncremental(name, projectName) {
			incrementals = append(incrementals, path)
			continue
		}
		full = append(full, candidate{path: path, name: name, date: backupDateFromFilename(name, info.ModTime()), mod: info.ModTime()})
	}
	if len(full) == 0 {
		return nil, errors.New("no full backup is available to test")
	}
	sort.Slice(full, func(i, j int) bool {
		if full[i].date.Equal(full[j].date) {
			return full[i].mod.After(full[j].mod)
		}
		return full[i].date.After(full[j].date)
	})
	sort.Strings(incrementals)
	archives := []string{full[0].path}
	archives = append(archives, incrementals...)
	return archives, nil
}

func isBackupTestIncremental(filename, projectName string) bool {
	name := strings.TrimSuffix(filename, ".enc")
	return name == projectName+"-daily.tar.gz" || name == projectName+"-hourly.tar.gz"
}

func backupDateFromFilename(filename string, fallback time.Time) time.Time {
	name := strings.TrimSuffix(strings.TrimSuffix(filename, ".enc"), ".tar.gz")
	marker := strings.Index(name, "_backup_")
	if marker < 0 {
		return fallback.UTC()
	}
	value := name[marker+len("_backup_"):]
	for _, layout := range []string{"2006-01-02_150405", "2006-01-02"} {
		if stamp, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return stamp
		}
	}
	return fallback.UTC()
}

func verifyBackupArchive(ctx context.Context, filename, password string) (manifest backup.Manifest, resultErr error) {
	unencrypted, err := backup.PasswordMatchesArchive(filename, "")
	if err != nil {
		return backup.Manifest{}, fmt.Errorf("invalid backup archive: %w", err)
	}
	if unencrypted {
		password = ""
	} else {
		matched, err := backup.PasswordMatchesArchive(filename, password)
		if err != nil {
			return backup.Manifest{}, fmt.Errorf("invalid backup encryption header: %w", err)
		}
		if !matched {
			return backup.Manifest{}, errBackupPasswordMismatch
		}
	}
	tempRoot, err := backupTestTempRoot()
	if err != nil {
		return backup.Manifest{}, err
	}
	stage, err := os.MkdirTemp(tempRoot, "mail-")
	if err != nil {
		return backup.Manifest{}, fmt.Errorf("create private backup test directory: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(stage); cleanupErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove private backup test directory: %w", cleanupErr))
		}
	}()
	manifest, err = backup.Extract(ctx, filename, password, filepath.Join(stage, "contents"), backup.Limits{})
	if err != nil {
		if !unencrypted && strings.Contains(strings.ToLower(err.Error()), "password") {
			return backup.Manifest{}, errBackupPasswordMismatch
		}
		return backup.Manifest{}, fmt.Errorf("verify and extract backup: %w", err)
	}
	return manifest, nil
}

func backupTestTempRoot() (string, error) {
	buildInfo, ok := debug.ReadBuildInfo()
	if !ok || buildInfo.Main.Path == "" {
		return "", errors.New("module build information is unavailable")
	}
	parts := strings.Split(buildInfo.Main.Path, "/")
	if len(parts) < 2 {
		return "", errors.New("module organization cannot be determined")
	}
	root := filepath.Join(os.TempDir(), parts[len(parts)-2])
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", fmt.Errorf("create project temporary root: %w", err)
	}
	return root, nil
}

func externalTLSFiles(appPaths *paths.Paths, cfg *config.Config) (string, string) {
	resolve := func(configured string) string {
		configured = strings.TrimSpace(configured)
		if configured == "" {
			return ""
		}
		filename := configured
		if !filepath.IsAbs(filename) {
			filename = filepath.Join(appPaths.Config, filename)
		}
		filename = filepath.Clean(filename)
		relative, err := filepath.Rel(appPaths.SSL, filename)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
			return ""
		}
		return filename
	}
	return resolve(cfg.Server.SSL.CertFile), resolve(cfg.Server.SSL.KeyFile)
}

func backupPolicy(configFile string) (bool, bool, error) {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return false, false, err
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return false, false, err
	}
	serverConfig, _ := document["server"].(map[string]any)
	complianceConfig, _ := serverConfig["compliance"].(map[string]any)
	compliance := false
	for _, value := range complianceConfig {
		if parseConfiguredBool(value) {
			compliance = true
			break
		}
	}
	backupConfig, _ := serverConfig["backup"].(map[string]any)
	encryptionConfig, _ := backupConfig["encryption"].(map[string]any)
	return compliance, parseConfiguredBool(encryptionConfig["enabled"]), nil
}

func parseConfiguredBool(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		parsed, err := config.ParseBool(typed, false)
		return err == nil && parsed
	default:
		return false
	}
}

func runRestoreCommand() error {
	if len(maintenanceArgs) > 1 {
		return errors.New("restore accepts at most one backup file")
	}
	if maintenanceIncludeSSL || maintenanceIncludeData {
		return errors.New("--include-ssl and --include-data apply only to backup")
	}
	archivePath := ""
	if len(maintenanceArgs) == 1 {
		archivePath = maintenanceArgs[0]
	} else {
		archives, err := selectBackupTestArchives(maintenancePaths().Backup, mailProjectName, "")
		if err != nil {
			return fmt.Errorf("select newest full backup: %w", err)
		}
		archivePath = archives[0]
	}
	info, err := os.Lstat(archivePath)
	if err != nil {
		return fmt.Errorf("open backup: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("backup path must be a regular file")
	}
	appPaths := maintenancePaths()
	if _, running, err := pidfile.Check(appPaths.PID); err != nil {
		return fmt.Errorf("check server state: %w", err)
	} else if running {
		return errors.New("stop the server before restoring a backup")
	}
	cfg, err := maintenanceConfig(appPaths)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	wasEmpty, err := databaseWasEmpty(cfg)
	if err != nil {
		return err
	}
	if err := authorizeRestore(cfg, wasEmpty); err != nil {
		return err
	}
	password := maintenancePassword
	if password == "" {
		password = os.Getenv("POSTELYRA_BACKUP_PASSWORD")
	}
	if password == "" {
		file, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		magic := make([]byte, 5)
		_, readErr := io.ReadFull(file, magic)
		_ = file.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return readErr
		}
		if string(magic) == "BKUP1" {
			password, err = promptSecret("Enter backup password: ")
			if err != nil {
				return err
			}
		}
	}
	fmt.Println("Verifying backup integrity...")
	limits := backup.ConfiguredRestoreLimits(cfg.Server.Restore.MaxArchiveSize, cfg.Server.Restore.MaxExpandedSize, cfg.Server.Restore.MaxFiles, cfg.Server.Restore.MaxPathLength)
	manifest, err := backup.Verify(context.Background(), archivePath, password, limits)
	if err != nil {
		return err
	}
	scheduledPassword := ""
	if manifest.Encrypted {
		scheduledPassword = os.Getenv("POSTELYRA_BACKUP_PASSWORD_NEW")
		if scheduledPassword == "" {
			scheduledPassword, err = promptSecret("Enter new scheduled-backup password: ")
			if err != nil {
				return err
			}
			confirmation, confirmErr := promptSecret("Confirm new scheduled-backup password: ")
			if confirmErr != nil {
				return confirmErr
			}
			if subtle.ConstantTimeCompare([]byte(scheduledPassword), []byte(confirmation)) != 1 {
				return errors.New("scheduled-backup password confirmation does not match")
			}
		}
		if err := validateScheduledBackupPassword(scheduledPassword); err != nil {
			return err
		}
	}
	if manifest.AppVersion != "" && manifest.AppVersion != Version {
		fmt.Fprintf(os.Stderr, "Warning: backup was created by version %s; running version is %s\n", manifest.AppVersion, Version)
	}
	if err := confirmRestoreAction(); err != nil {
		return err
	}
	var restoreErr error
	if scheduledPassword == "" {
		restoreErr = applyRestoreArchive(archivePath, password, appPaths, cfg)
	} else {
		restoreErr = applyRestoreArchiveWithScheduledPassword(archivePath, password, scheduledPassword, appPaths, cfg)
	}
	if restoreErr != nil {
		return restoreErr
	}
	fmt.Println("Restore completed. Start the server to apply the restored configuration and database.")
	return nil
}

func validateScheduledBackupPassword(password string) error {
	if password == "" || len(password) > 1024 || strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("scheduled-backup password is invalid")
	}
	return nil
}

func confirmRestoreAction() error {
	fmt.Fprint(os.Stderr, "Type RESTORE to confirm: ")
	confirmation, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read restore confirmation: %w", err)
	}
	if strings.TrimSpace(confirmation) != "RESTORE" {
		return errors.New("restore cancelled: confirmation must be RESTORE")
	}
	return nil
}

func restoreBackupArchive(archivePath, password string, appPaths *paths.Paths, cfg *config.Config) error {
	return restoreBackupArchiveWithScheduledPassword(archivePath, password, "", appPaths, cfg)
}

func restoreBackupArchiveWithScheduledPassword(archivePath, password, scheduledPassword string, appPaths *paths.Paths, cfg *config.Config) error {
	limits := backup.ConfiguredRestoreLimits(cfg.Server.Restore.MaxArchiveSize, cfg.Server.Restore.MaxExpandedSize, cfg.Server.Restore.MaxFiles, cfg.Server.Restore.MaxPathLength)
	manifest, err := backup.Verify(context.Background(), archivePath, password, limits)
	if err != nil {
		return fmt.Errorf("verify backup before restore: %w", err)
	}
	if manifest.Encrypted && scheduledPassword == "" {
		return errors.New("encrypted restore requires a new scheduled-backup password")
	}
	if !manifest.Encrypted && scheduledPassword != "" {
		return errors.New("unencrypted restore does not accept a scheduled-backup password")
	}
	if manifest.AppVersion != "" && manifest.AppVersion != Version {
		logger.Warnf("restoring backup created by version %s with version %s", manifest.AppVersion, Version)
	}
	return applyRestoreArchiveWithScheduledPassword(archivePath, password, scheduledPassword, appPaths, cfg)
}

func applyRestoreArchive(archivePath, password string, appPaths *paths.Paths, cfg *config.Config) error {
	return applyRestoreArchiveWithScheduledPassword(archivePath, password, "", appPaths, cfg)
}

func applyRestoreArchiveWithScheduledPassword(archivePath, password, scheduledPassword string, appPaths *paths.Paths, cfg *config.Config) error {
	if err := os.MkdirAll(appPaths.Data, 0700); err != nil {
		return fmt.Errorf("prepare restore staging parent: %w", err)
	}
	stage, err := os.MkdirTemp(appPaths.Data, ".restore-*")
	if err != nil {
		return fmt.Errorf("create restore staging directory: %w", err)
	}
	defer common.RemoveAllOnReturn(stage, "remove restore staging directory")
	if err := os.Chmod(stage, 0700); err != nil {
		return err
	}
	contents := filepath.Join(stage, "contents")
	limits := backup.ConfiguredRestoreLimits(cfg.Server.Restore.MaxArchiveSize, cfg.Server.Restore.MaxExpandedSize, cfg.Server.Restore.MaxFiles, cfg.Server.Restore.MaxPathLength)
	if _, err := backup.Extract(context.Background(), archivePath, password, contents, limits); err != nil {
		return fmt.Errorf("stage backup: %w", err)
	}
	if scheduledPassword != "" {
		if err := storeRestoredScheduledBackupPassword(contents, cfg.Server.Security.EncryptionKey, scheduledPassword); err != nil {
			return err
		}
	}
	if err := applyRestoreStage(contents, appPaths, cfg.Server.Database.Driver); err != nil {
		return err
	}
	if cfg.Server.Database.Driver != "sqlite" {
		if err := restoreRemoteDatabaseFromArchive(contents, cfg); err != nil {
			return fmt.Errorf("restore remote database: %w", err)
		}
	}
	return nil
}

func storeRestoredScheduledBackupPassword(stage, encryptionKey, password string) error {
	if err := validateScheduledBackupPassword(password); err != nil {
		return err
	}
	configPath := filepath.Join(stage, "server.yml")
	complianceMode, err := restoredBackupComplianceMode(configPath)
	if err != nil {
		return fmt.Errorf("read restored backup encryption policy: %w", err)
	}
	archiveEncryptionKey, err := restoredEncryptionKey(stage, encryptionKey)
	if err != nil {
		return err
	}
	if err := config.UpdateBackupEncryptionPasswordAt(configPath, archiveEncryptionKey, password, complianceMode); err != nil {
		return fmt.Errorf("store restored scheduled backup password: %w", err)
	}
	return nil
}

func restoredBackupComplianceMode(filename string) (bool, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return false, err
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return false, err
	}
	serverConfig, _ := document["server"].(map[string]any)
	complianceConfig, _ := serverConfig["compliance"].(map[string]any)
	for _, value := range complianceConfig {
		switch typed := value.(type) {
		case bool:
			if typed {
				return true, nil
			}
		case string:
			if parsed, err := config.ParseBool(typed, false); err == nil && parsed {
				return true, nil
			}
		}
	}
	return false, nil
}

func restoredEncryptionKey(stage, fallback string) (string, error) {
	filename := filepath.Join(stage, "secrets.yml")
	info, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return fallback, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 1<<20 {
		return "", errors.New("restored secrets file is invalid")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	var secrets struct {
		Security struct {
			EncryptionKey string `yaml:"encryption_key"`
		} `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return "", fmt.Errorf("read restored encryption key: %w", err)
	}
	key := strings.TrimSpace(secrets.Security.EncryptionKey)
	if key == "" {
		return fallback, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("restored encryption key is invalid")
	}
	return key, nil
}

func promptSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read password from terminal: %w", err)
	}
	if len(value) == 0 {
		return "", errors.New("password cannot be empty")
	}
	return string(value), nil
}

func confirmAction(prompt string) (bool, error) {
	fmt.Fprint(os.Stderr, prompt)
	reader := bufio.NewReader(os.Stdin)
	answer, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes"), nil
}

func databaseWasEmpty(cfg *config.Config) (bool, error) {
	if cfg.Server.Database.Driver == "sqlite" {
		filename := cfg.Server.Database.DSN()
		info, err := os.Stat(filename)
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if info.Size() == 0 {
			return true, nil
		}
	}
	db, err := database.Connect(cfg)
	if err != nil {
		return false, fmt.Errorf("check database state: %w", err)
	}
	defer common.CloseOnReturn(db, "close database after setup state check")
	var count int
	if err := db.ReadUsersRow(context.Background(), "SELECT COUNT(*) FROM admins", nil, &count); err != nil {
		if cfg.Server.Database.Driver == "sqlite" && strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return true, nil
		}
		return false, fmt.Errorf("check admin state: %w", err)
	}
	return count == 0, nil
}

func authorizeRestore(cfg *config.Config, empty bool) error {
	if empty {
		return nil
	}
	if os.Geteuid() == 0 {
		return nil
	}
	current, err := user.Current()
	if err != nil {
		return err
	}
	if !isServiceAccount(current.Username) {
		return errors.New("restore requires administrator authorization; run as root or the service user")
	}
	db, err := database.Connect(cfg)
	if err != nil {
		return fmt.Errorf("connect database for authorization: %w", err)
	}
	defer common.CloseOnReturn(db, "close restore authorization database")
	username, err := promptSecret("Administrator username: ")
	if err != nil {
		return err
	}
	password, err := promptSecret("Administrator password: ")
	if err != nil {
		return err
	}
	var encoded string
	if err := db.ReadUsersRow(context.Background(), "SELECT password FROM admins WHERE lower(username) = lower(?) AND enabled = 1", []any{username}, &encoded); err != nil {
		return errors.New("invalid administrator credentials")
	}
	valid, err := auth.VerifyPassword(encoded, password)
	if err != nil || !valid {
		return errors.New("invalid administrator credentials")
	}
	return nil
}

func isServiceAccount(username string) bool {
	return username == service.ServiceAccountName()
}

type restoreTarget struct {
	source string
	target string
}

func applyRestoreStage(stage string, appPaths *paths.Paths, driver string) error {
	if err := preserveRestoreOperatorToken(filepath.Join(stage, "secrets.yml"), filepath.Join(appPaths.Config, "secrets.yml")); err != nil {
		return fmt.Errorf("preserve target operator token: %w", err)
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		return err
	}
	if _, exists := entryNamed(entries, "security"); exists {
		if err := validateRestoreSecurityDirectory(filepath.Join(stage, "security")); err != nil {
			return err
		}
	}
	_, externalSSLPresent := entryNamed(entries, "ssl-external")
	if externalSSLPresent {
		sslDir := filepath.Join(stage, "ssl")
		if err := os.MkdirAll(sslDir, 0700); err != nil {
			return err
		}
		for _, name := range []string{"cert.pem", "key.pem"} {
			source := filepath.Join(stage, "ssl-external", name)
			if _, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			destination := filepath.Join(sslDir, name)
			if err := os.Remove(destination); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := copyRestoreEntry(source, destination); err != nil {
				return err
			}
		}
		if err := rewriteRestoredTLSConfig(filepath.Join(stage, "server.yml"), appPaths.SSL); err != nil {
			return err
		}
	}
	dataEntryExists := false
	for _, entry := range entries {
		if entry.Name() == "data" {
			dataEntryExists = true
			break
		}
	}
	var databaseTargetsWithinData bool
	if dataEntryExists && driver == "sqlite" {
		relDB, relErr := filepath.Rel(appPaths.Data, appPaths.DBDir)
		if relErr == nil && relDB != ".." && !strings.HasPrefix(relDB, ".."+string(os.PathSeparator)) && !filepath.IsAbs(relDB) {
			databaseTargetsWithinData = true
			for _, name := range []string{"server.db", "users.db"} {
				source := filepath.Join(stage, name)
				if _, err := os.Lstat(source); err == nil {
					destination := filepath.Join(stage, "data", relDB, name)
					if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
						return err
					}
					_ = os.Remove(destination)
					if err := copyRestoreEntry(source, destination); err != nil {
						return fmt.Errorf("stage database %s: %w", name, err)
					}
				}
			}
		}
	}
	var targets []restoreTarget
	for _, entry := range entries {
		name := entry.Name()
		source := filepath.Join(stage, name)
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup stage contains a symlink at %q", name)
		}
		var target string
		switch name {
		case "manifest.json":
			continue
		case "app_secrets.json":
			// SQLite restores use the rows restored from server.db. Remote
			// restores apply this export only when the target has no secrets.
			continue
		case "server.yml", "secrets.yml":
			target = filepath.Join(appPaths.Config, name)
		case "server.d", "assets", "template", "ssl", "security":
			target = filepath.Join(appPaths.Config, name)
		case "yaml.d":
			target = filepath.Join(appPaths.Config, "server.d")
		case "ssl-external":
			continue
		case "connection-tls":
			target = filepath.Join(appPaths.Config, "ssl", "connection-tls")
		case "server.db", "users.db":
			if driver == "sqlite" && !databaseTargetsWithinData {
				target = filepath.Join(appPaths.DBDir, name)
			} else {
				continue
			}
		case "data":
			target = appPaths.Data
		default:
			return fmt.Errorf("backup contains an unsupported restore root %q", name)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup stage contains a symlink at %q", name)
		}
		targets = append(targets, restoreTarget{source: source, target: target})
	}
	if externalSSLPresent {
		if _, exists := entryNamed(entries, "ssl"); !exists {
			targets = append(targets, restoreTarget{source: filepath.Join(stage, "ssl"), target: appPaths.SSL})
		}
	}
	return replaceRestoreTargets(targets)
}

func preserveRestoreOperatorToken(restoreSecretsPath, targetSecretsPath string) error {
	targetDocument, targetExists, err := readRestoreSecretsDocument(targetSecretsPath)
	if err != nil {
		return fmt.Errorf("read target secrets.yml: %w", err)
	}
	if !targetExists {
		return nil
	}
	targetRoot := targetDocument.Content[0]
	targetServer := restoreYAMLMapValue(targetRoot, "server")
	if targetServer == nil {
		return nil
	}
	if targetServer.Kind != yaml.MappingNode {
		return errors.New("target secrets.yml server entry is not a mapping")
	}
	targetToken := restoreYAMLMapValue(targetServer, "token")
	if targetToken == nil {
		return nil
	}

	restoreDocument, restoreExists, err := readRestoreSecretsDocument(restoreSecretsPath)
	if err != nil {
		return fmt.Errorf("read restored secrets.yml: %w", err)
	}
	if !restoreExists {
		restoreDocument = &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	restoreRoot := restoreDocument.Content[0]
	restoreServer := restoreYAMLMapValue(restoreRoot, "server")
	if restoreServer == nil {
		restoreServer = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		restoreRoot.Content = append(restoreRoot.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, restoreServer)
	}
	if restoreServer.Kind != yaml.MappingNode {
		return errors.New("restored secrets.yml server entry is not a mapping")
	}
	restoreYAMLSetMapValue(restoreServer, "token", targetToken)
	encoded, err := yaml.Marshal(restoreDocument)
	if err != nil {
		return fmt.Errorf("encode restored secrets.yml: %w", err)
	}
	if err := os.WriteFile(restoreSecretsPath, encoded, 0600); err != nil {
		return fmt.Errorf("write restored secrets.yml: %w", err)
	}
	return nil
}

func readRestoreSecretsDocument(filename string) (*yaml.Node, bool, error) {
	info, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 1<<20 {
		return nil, false, errors.New("secrets.yml is not a bounded regular file")
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, false, err
	}
	defer common.CloseOnReturn(file, "close secrets file after restore inspection")
	decoder := yaml.NewDecoder(file)
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, false, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, false, errors.New("secrets.yml root is not a mapping")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, false, errors.New("secrets.yml contains multiple YAML documents")
		}
		return nil, false, err
	}
	return &document, true, nil
}

func restoreYAMLMapValue(mapping *yaml.Node, key string) *yaml.Node {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func restoreYAMLSetMapValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content[index+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func validateRestoreSecurityDirectory(directory string) error {
	allowed := map[string]bool{
		"pgp.pub.asc": true, "pgp.priv.asc.enc": true, "pgp.priv.old.asc.enc": true,
		"pgp.pub.asc.new": true, "pgp.priv.asc.enc.new": true, "pgp.priv.old.asc.enc.new": true,
		"pgp.pub.asc.sig": true, "pgp.pub.asc.sig.new": true, "keyservers.state": true,
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("backup security root must be a real directory")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return fmt.Errorf("backup security directory contains unsupported file %q", entry.Name())
		}
		fileInfo, err := os.Lstat(filepath.Join(directory, entry.Name()))
		if err != nil {
			return err
		}
		if !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup security entry %q is not a regular file", entry.Name())
		}
	}
	return nil
}

type restoredApplicationSecret struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

func restoreRemoteDatabaseFromArchive(stage string, cfg *config.Config) error {
	db, err := database.Connect(cfg)
	if err != nil {
		return fmt.Errorf("connect configured remote database: %w", err)
	}
	defer common.CloseOnReturn(db, "close remote database after restore")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	populated, err := db.HasRows(ctx, database.StoreServer)
	if err != nil {
		return fmt.Errorf("inspect configured database: %w", err)
	}
	if populated {
		return nil
	}
	if db.Driver() == "sqlite" {
		populated, err = db.HasRows(ctx, database.StoreUsers)
		if err != nil {
			return fmt.Errorf("inspect configured users database: %w", err)
		}
		if populated {
			return nil
		}
	}
	serverBackup := filepath.Join(stage, "server.db")
	if info, err := os.Lstat(serverBackup); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("SQLite backup database is not a regular file")
		}
		if _, err := os.Lstat(filepath.Join(stage, "users.db")); err == nil {
			if info, err := os.Lstat(filepath.Join(stage, "users.db")); err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("SQLite users backup is not a regular file")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := seedSQLiteBackupDatabases(ctx, stage, db); err != nil {
			if errors.Is(err, errRemoteDatabasePopulated) {
				return nil
			}
			return fmt.Errorf("seed empty remote database from SQLite backup: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	secrets, err := readRestoredApplicationSecrets(stage)
	if err != nil {
		return err
	}
	if len(secrets) == 0 {
		return nil
	}
	return db.ImportAppSecrets(ctx, toDatabaseApplicationSecrets(secrets))
}

var errRemoteDatabasePopulated = errors.New("configured remote database contains application data")

func readRestoredApplicationSecrets(stage string) ([]restoredApplicationSecret, error) {
	filename := filepath.Join(stage, "app_secrets.json")
	info, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 4<<20 {
		return nil, errors.New("backup application secrets file is invalid")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	var secrets []restoredApplicationSecret
	if err := json.Unmarshal(data, &secrets); err != nil || len(secrets) == 0 {
		return nil, errors.New("backup application secrets are invalid or empty")
	}
	return secrets, nil
}

func seedSQLiteBackupDatabases(ctx context.Context, stage string, target *database.DB) error {
	if target == nil || !target.HasServerStore() {
		return errors.New("a configured remote database is required")
	}
	serverBackup := filepath.Join(stage, "server.db")
	info, err := os.Lstat(serverBackup)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("SQLite backup database is not a regular file")
	}
	usersBackup := filepath.Join(stage, "users.db")
	if info, err := os.Lstat(usersBackup); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("SQLite users backup is not a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	sourceConfig := &config.Config{}
	sourceConfig.Server.Database.Driver = "sqlite"
	sourceConfig.Server.Database.Name = serverBackup
	source, err := database.Connect(sourceConfig)
	if err != nil {
		return fmt.Errorf("open restored SQLite databases: %w", err)
	}
	defer common.CloseOnReturn(source, "close restored SQLite databases")
	err = target.SeedSQLiteBackupDatabases(ctx, source)
	if errors.Is(err, database.ErrRestoreTargetPopulated) {
		return errRemoteDatabasePopulated
	}
	if err != nil {
		return fmt.Errorf("initialize and seed database stores: %w", err)
	}
	return nil
}

func toDatabaseApplicationSecrets(secrets []restoredApplicationSecret) []database.ApplicationSecret {
	converted := make([]database.ApplicationSecret, len(secrets))
	for index, secret := range secrets {
		converted[index] = database.ApplicationSecret{Name: secret.Name, Value: secret.Value, UpdatedAt: secret.UpdatedAt}
	}
	return converted
}

func entryNamed(entries []os.DirEntry, name string) (os.DirEntry, bool) {
	for _, entry := range entries {
		if entry.Name() == name {
			return entry, true
		}
	}
	return nil, false
}

func rewriteRestoredTLSConfig(filename, sslDir string) error {
	data, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	serverConfig, _ := document["server"].(map[string]any)
	sslConfig, _ := serverConfig["ssl"].(map[string]any)
	if sslConfig == nil {
		sslConfig = make(map[string]any)
		serverConfig["ssl"] = sslConfig
	}
	if _, ok := sslConfig["cert_file"]; ok {
		sslConfig["cert_file"] = filepath.Join(sslDir, "cert.pem")
	}
	if _, ok := sslConfig["key_file"]; ok {
		sslConfig["key_file"] = filepath.Join(sslDir, "key.pem")
	}
	encoded, err := yaml.Marshal(document)
	if err != nil {
		return err
	}
	return os.WriteFile(filename, encoded, 0600)
}

func replaceRestoreTargets(targets []restoreTarget) error {
	items := make([]restoreReplacement, 0, len(targets))
	cleanup := func() {
		for _, item := range items {
			_ = os.RemoveAll(item.prepared)
			if item.previous != "" {
				_ = os.RemoveAll(item.previous)
			}
		}
	}
	for index, item := range targets {
		parent := filepath.Dir(item.target)
		if err := os.MkdirAll(parent, 0700); err != nil {
			cleanup()
			return err
		}
		prepared := filepath.Join(parent, fmt.Sprintf(".restore-new-%d-%d", os.Getpid(), index))
		if err := copyRestoreEntry(item.source, prepared); err != nil {
			cleanup()
			_ = os.RemoveAll(prepared)
			return err
		}
		items = append(items, restoreReplacement{target: item.target, prepared: prepared, previous: prepared + ".old"})
	}
	committed := 0
	for index := range items {
		item := &items[index]
		if _, err := os.Lstat(item.target); err == nil {
			if err := renamePath(item.target, item.previous); err != nil {
				rollbackRestore(items, committed)
				cleanup()
				return err
			}
			item.hadPrevious = true
		} else if !errors.Is(err, os.ErrNotExist) {
			rollbackRestore(items, committed)
			cleanup()
			return err
		}
		if err := renamePath(item.prepared, item.target); err != nil {
			if item.hadPrevious {
				_ = renamePath(item.previous, item.target)
			}
			rollbackRestore(items, committed)
			cleanup()
			return err
		}
		committed++
	}
	for _, item := range items {
		if item.hadPrevious {
			if err := os.RemoveAll(item.previous); err != nil {
				return fmt.Errorf("remove replaced restore data: %w", err)
			}
		}
	}
	cleanup()
	return nil
}

type restoreReplacement struct {
	target, prepared, previous string
	hadPrevious                bool
}

func rollbackRestore(items []restoreReplacement, committed int) {
	for index := committed - 1; index >= 0; index-- {
		item := items[index]
		_ = os.RemoveAll(item.target)
		if item.hadPrevious {
			_ = renamePath(item.previous, item.target)
		}
	}
}

func copyRestoreEntry(source, destination string) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing symlink in restore stage")
	}
	if info.IsDir() {
		if err := os.Mkdir(destination, 0700); err != nil {
			return err
		}
		entries, err := os.ReadDir(source)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyRestoreEntry(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return errors.New("restore stage contains a non-regular file")
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(input, "close restore source file")
	mode := info.Mode().Perm() & 0700
	if mode == 0 {
		mode = 0600
	}
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	return errors.Join(copyErr, closeErr)
}

// printMaintenanceHelp displays maintenance operations help
func printMaintenanceHelp() {
	fmt.Printf("%s maintenance operations\n\n", binaryName)
	fmt.Printf("Usage:\n")
	fmt.Printf("  %s --maintenance <command> [options]\n\n", binaryName)
	fmt.Printf("Commands:\n")
	fmt.Printf("  backup [FILE]     Create backup\n")
	fmt.Printf("  backup test [FILE] Verify a backup without changing live data\n")
	fmt.Printf("                    Default: newest full and present daily/hourly incrementals\n")
	fmt.Printf("                    Password: POSTELYRA_BACKUP_PASSWORD or an interactive prompt\n")
	fmt.Printf("  restore [FILE]    Restore from backup; defaults to the newest full archive\n")
	fmt.Printf("  update [COMMAND]  Manage updates (check, yes, branch BRANCH)\n")
	fmt.Printf("  mode MODE         Set application mode (production, development, debug)\n")
	fmt.Printf("  setup [TOKEN]     Reset primary admin credentials and issue a setup token\n")
	fmt.Printf("  setup-token       Rotate a pending setup token (root + interactive TTY)\n")
	fmt.Printf("  secret rotate NAME --reason TEXT [--confirm NAME]\n")
	fmt.Printf("  --help            Show this help\n")
}

type secretRotationCLIOptions struct {
	name    string
	confirm string
	reason  string
}

func parseSecretRotationCLIArgs(args []string) (secretRotationCLIOptions, error) {
	if len(args) < 2 || args[0] != "rotate" {
		return secretRotationCLIOptions{}, errors.New("usage: --maintenance secret rotate {installation_secret|encryption_key} --reason TEXT [--confirm NAME]")
	}
	options := secretRotationCLIOptions{name: args[1]}
	if options.name != "installation_secret" && options.name != "encryption_key" {
		return secretRotationCLIOptions{}, errors.New("secret name must be installation_secret or encryption_key")
	}
	for index := 2; index < len(args); index++ {
		argument := args[index]
		readValue := func(flag string) (string, error) {
			if index+1 >= len(args) || args[index+1] == "" || strings.HasPrefix(args[index+1], "--") {
				return "", fmt.Errorf("%s requires a value", flag)
			}
			index++
			return args[index], nil
		}
		switch {
		case argument == "--confirm":
			value, err := readValue(argument)
			if err != nil {
				return secretRotationCLIOptions{}, err
			}
			if options.confirm != "" {
				return secretRotationCLIOptions{}, errors.New("--confirm may be supplied only once")
			}
			options.confirm = value
		case strings.HasPrefix(argument, "--confirm="):
			if options.confirm != "" || strings.TrimPrefix(argument, "--confirm=") == "" {
				return secretRotationCLIOptions{}, errors.New("--confirm must have one nonempty value")
			}
			options.confirm = strings.TrimPrefix(argument, "--confirm=")
		case argument == "--reason":
			value, err := readValue(argument)
			if err != nil {
				return secretRotationCLIOptions{}, err
			}
			if options.reason != "" {
				return secretRotationCLIOptions{}, errors.New("--reason may be supplied only once")
			}
			options.reason = value
		case strings.HasPrefix(argument, "--reason="):
			if options.reason != "" || strings.TrimPrefix(argument, "--reason=") == "" {
				return secretRotationCLIOptions{}, errors.New("--reason must have one nonempty value")
			}
			options.reason = strings.TrimPrefix(argument, "--reason=")
		default:
			return secretRotationCLIOptions{}, fmt.Errorf("unexpected secret rotation argument %q", argument)
		}
	}
	if options.reason == "" || len([]rune(strings.TrimSpace(options.reason))) < 10 || len([]rune(strings.TrimSpace(options.reason))) > 500 {
		return secretRotationCLIOptions{}, errors.New("--reason is required and must contain 10 to 500 characters")
	}
	return options, nil
}

func runSecretRotationCommand() error {
	options, err := parseSecretRotationCLIArgs(maintenanceArgs)
	if err != nil {
		return err
	}
	if options.confirm == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("non-interactive rotation requires --confirm {name}")
		}
		fmt.Fprintf(os.Stderr, "Type %s to confirm: ", options.name)
		answer, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("read rotation confirmation: %w", readErr)
		}
		options.confirm = strings.TrimSpace(answer)
	}
	if options.confirm != options.name {
		return errors.New("typed secret name does not match")
	}
	appPaths := maintenancePaths()
	cfg, err := maintenanceConfig(appPaths)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	rootActor := maintenanceWasRoot || os.Geteuid() == 0
	if !rootActor {
		token, promptErr := promptSecret("Enter server.token: ")
		if promptErr != nil {
			return promptErr
		}
		if len(token) != len(cfg.Server.Token) || subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Server.Token)) != 1 {
			return errors.New("operator credential was not accepted")
		}
	}
	auditFile := cfg.Log.Audit.File
	if auditFile == "" {
		auditFile = "audit.log"
	}
	permissions, err := prepareAuditLogPermissions(appPaths.Log, config.AuditPermissionSettings{File: auditFile}, false)
	if err != nil {
		return fmt.Errorf("prepare audit logging: %w", err)
	}
	if err := logger.Init(logger.Config{Level: "info", LogDir: appPaths.Log, Format: "text", MaxSize: 50 << 20, MaxAge: 7, AuditFile: permissions.file, AuditMode: permissions.mode, AuditRotate: cfg.Log.Audit.Rotate, AuditKeep: cfg.Log.Audit.Keep, AuditCompress: cfg.Log.Audit.Compress, AuditCompressOverride: cfg.Log.Audit.CompressSet, Compress: cfg.Log.Compress, RotatePolicy: cfg.Log.Rotate, KeepPolicy: cfg.Log.Keep, LogFiles: loggerFilePolicies(cfg)}); err != nil {
		return fmt.Errorf("initialize audit logging: %w", err)
	}
	defer common.ReportCleanupError("close secret-rotation logger", logger.Close())
	logger.ConfigureAuditNodeID(cfg.Server.Cluster.ID)
	if err := logger.ConfigureAuditFile(cfg.Log.Audit.File); err != nil {
		return fmt.Errorf("configure audit log: %w", err)
	}
	if err := logger.ConfigureAuditPolicy(cfg.Log.Audit.Rotate, cfg.Log.Audit.Keep, cfg.Log.Audit.Compress, cfg.Log.Audit.Enabled); err != nil {
		return fmt.Errorf("configure audit retention: %w", err)
	}
	db, err := database.Connect(cfg)
	if err != nil {
		return fmt.Errorf("connect primary database: %w", err)
	}
	defer common.CloseOnReturn(db, "close secret-rotation database")
	rotator := server.New(cfg, db)
	actor := "cli:server.token"
	if rootActor {
		actor = "cli:root"
	}
	if err := rotator.RotateSecret(context.Background(), options.name, actor, strings.TrimSpace(options.reason), "local"); err != nil {
		return err
	}
	fmt.Printf("%s rotated successfully\n", options.name)
	return nil
}

// handleUpdate manages update operations
func handleUpdate() {
	subcmd := "yes"
	if serverOptions.update != "" {
		subcmd = serverOptions.update
	}
	if subcmd == "check" || subcmd == "branch" {
		if err := prepareMaintenanceExecution(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: update privilege setup failed: %v\n", binaryName, err)
			os.Exit(1)
		}
	}

	switch subcmd {
	case "--help":
		printUpdateHelp()
		return
	case "branch":
		if len(maintenanceArgs) != 1 {
			fmt.Fprintln(os.Stderr, "usage: --update branch {stable|beta|devel}")
			os.Exit(1)
		}
		if err := setUpdateBranch(maintenanceArgs[0]); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", binaryName, err)
			os.Exit(1)
		}
		fmt.Printf("Update branch set to %s\n", normalizedUpdateBranch(maintenanceArgs[0]))
	case "check", "yes":
		if len(maintenanceArgs) != 0 {
			fmt.Fprintf(os.Stderr, "%s: unexpected update argument %q\n", binaryName, maintenanceArgs[0])
			os.Exit(1)
		}
		if err := runUpdate(context.Background(), subcmd == "yes"); err != nil {
			fmt.Fprintf(os.Stderr, "%s: update failed: %v\n", binaryName, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "%s: unsupported update command %q\n", binaryName, subcmd)
		os.Exit(1)
	}
}

// printUpdateHelp displays update operations help
func printUpdateHelp() {
	fmt.Printf("%s update operations\n\n", binaryName)
	fmt.Printf("Usage:\n")
	fmt.Printf("  %s --update [command]\n\n", binaryName)
	fmt.Printf("Commands:\n")
	fmt.Printf("  check              Check for updates (default)\n")
	fmt.Printf("  yes                Download and install update\n")
	fmt.Printf("  branch BRANCH      Switch to branch (stable, beta, devel)\n")
	fmt.Printf("  --help             Show this help\n")
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	Prerelease  bool          `json:"prerelease"`
	PublishedAt time.Time     `json:"published_at"`
	Assets      []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

var (
	updateReleaseAPIURL = "https://api.github.com/repos/webappsgo/postelyra/releases"
	updateReleaseClient = &http.Client{Timeout: 20 * time.Second}
)

func runUpdate(ctx context.Context, install bool) error {
	appPaths := maintenancePaths()
	branch := "stable"
	configFile := filepath.Join(appPaths.Config, "server.yml")
	if _, err := os.Stat(configFile); err == nil {
		var document map[string]any
		data, readErr := os.ReadFile(configFile)
		if readErr != nil {
			return fmt.Errorf("read update configuration: %w", readErr)
		}
		if yamlErr := yaml.Unmarshal(data, &document); yamlErr != nil {
			return fmt.Errorf("parse update configuration: %w", yamlErr)
		}
		if serverConfig, ok := document["server"].(map[string]any); ok {
			if updateConfig, ok := serverConfig["update"].(map[string]any); ok {
				if value, ok := updateConfig["branch"].(string); ok && value != "" {
					branch = value
				}
			}
		}
	}
	branch = normalizedUpdateBranch(branch)
	if branch == "" {
		return errors.New("configured update branch must be stable, beta, or devel")
	}
	release, err := findUpdate(ctx, branch, Version)
	if err != nil {
		return err
	}
	if release == nil {
		fmt.Printf("%s is up to date on the %s channel\n", binaryName, branch)
		if !install {
			if err := persistManualUpdateCheck(ctx, appPaths, branch, Version, Version, false); err != nil {
				return err
			}
		}
		return nil
	}
	fmt.Printf("Update available: %s -> %s (%s)\n", Version, release.TagName, branch)
	if !install {
		if err := persistManualUpdateCheck(ctx, appPaths, branch, Version, release.TagName, true); err != nil {
			return err
		}
		return nil
	}
	if err := validateManualUpdateInstallPath(); err != nil {
		return err
	}
	return installRelease(ctx, release)
}

func persistManualUpdateCheck(ctx context.Context, appPaths *paths.Paths, branch, current, latest string, available bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	configFile := filepath.Join(appPaths.Config, "server.yml")
	cfg, err := config.LoadFiles(configFile)
	if err != nil {
		return fmt.Errorf("load update persistence configuration: %w", err)
	}
	db, err := database.Connect(cfg)
	if err != nil {
		return fmt.Errorf("open update persistence database: %w", err)
	}
	defer common.CloseOnReturn(db, "close update persistence database")
	if err := db.EnsureSchema(); err != nil {
		return fmt.Errorf("initialize update persistence schema: %w", err)
	}
	flag := 0
	if available {
		flag = 1
	}
	query := `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET channel=excluded.channel,current_version=excluded.current_version,latest_version=excluded.latest_version,available=excluded.available,checked_at=excluded.checked_at`
	switch cfg.Server.Database.Driver {
	case "mysql":
		query = `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES(?,?,?,?,?,?) ON DUPLICATE KEY UPDATE channel=VALUES(channel),current_version=VALUES(current_version),latest_version=VALUES(latest_version),available=VALUES(available),checked_at=VALUES(checked_at)`
	case "postgres", "postgresql", "pgx":
		query = `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO UPDATE SET channel=EXCLUDED.channel,current_version=EXCLUDED.current_version,latest_version=EXCLUDED.latest_version,available=EXCLUDED.available,checked_at=EXCLUDED.checked_at`
	}
	if _, err := db.WriteServerExec(ctx, query, "server", branch, current, latest, flag, time.Now().UTC().Unix()); err != nil {
		return fmt.Errorf("persist successful update check: %w", err)
	}
	return nil
}

func validateManualUpdateInstallPath() error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for update: %w", err)
	}
	info, err := os.Lstat(executable)
	if err != nil {
		return fmt.Errorf("inspect executable for update: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("manual update requires a regular non-symlink executable")
	}
	if !pathOwnedByCurrentUser(executable) {
		return errors.New("manual update requires the effective user to own the executable")
	}
	directory := filepath.Dir(executable)
	dirInfo, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect executable directory: %w", err)
	}
	if !dirInfo.IsDir() {
		return errors.New("manual update executable directory is not a real directory")
	}
	if !pathOwnedByCurrentUser(directory) || !ownerWritablePath(directory, dirInfo.Mode()) {
		return errors.New("manual update requires an owner-writable executable directory owned by the effective user")
	}
	return nil
}

func findUpdate(ctx context.Context, branch, current string) (*githubRelease, error) {
	if branch != "stable" && branch != "beta" && branch != "devel" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, updateReleaseAPIURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "postelyra-updater")
	response, err := updateReleaseClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query GitHub releases: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close update release response")
	if response.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub releases returned HTTP %d", response.StatusCode)
	}
	var releases []githubRelease
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode GitHub releases: %w", err)
	}
	candidates := make([]server.UpdateReleaseCandidate, 0, len(releases))
	for _, release := range releases {
		candidates = append(candidates, server.UpdateReleaseCandidate{TagName: release.TagName, Prerelease: release.Prerelease, Published: release.PublishedAt})
	}
	tag := server.SelectUpdateTag(candidates, branch, current, updateBuildEpoch(), time.Now().UTC(), 0)
	if tag == "" {
		return nil, nil
	}
	for i := range releases {
		if releases[i].TagName == tag {
			return &releases[i], nil
		}
	}
	return nil, nil
}

func sameUpdateVersion(tag, version string) bool {
	return strings.TrimPrefix(tag, "v") == strings.TrimPrefix(version, "v")
}

func matchesUpdateBranch(release githubRelease, branch string) bool {
	isBeta := strings.HasSuffix(release.TagName, "-beta")
	isDevel := release.TagName == "devel"
	isStable := !release.Prerelease && !isBeta && !isDevel && stableUpdateTag(release.TagName)
	switch branch {
	case "stable":
		return isStable
	case "beta":
		return isStable || isBeta
	case "devel":
		return isStable || isBeta || isDevel
	default:
		return false
	}
}

func stableUpdateTag(tag string) bool {
	tag = strings.TrimPrefix(tag, "v")
	parts := strings.Split(tag, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

func normalizedUpdateBranch(branch string) string {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "stable", "beta":
		return strings.ToLower(strings.TrimSpace(branch))
	case "devel", "daily", "rolling", "dev", "development":
		return "devel"
	default:
		return ""
	}
}

func updateBuildEpoch() int64 {
	value, err := strconv.ParseInt(BuildEpoch, 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func setUpdateBranch(branch string) error {
	branch = normalizedUpdateBranch(branch)
	if branch == "" {
		return errors.New("update branch must be stable, beta, or devel")
	}
	configFile := filepath.Join(maintenancePaths().Config, "server.yml")
	data, err := os.ReadFile(configFile)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse config file: %w", err)
	}
	serverConfig, ok := document["server"].(map[string]any)
	if !ok {
		return errors.New("config file is missing the server mapping")
	}
	updateConfig, ok := serverConfig["update"].(map[string]any)
	if !ok {
		updateConfig = make(map[string]any)
		serverConfig["update"] = updateConfig
	}
	updateConfig["branch"] = branch
	updated, err := yaml.Marshal(document)
	if err != nil {
		return fmt.Errorf("encode config file: %w", err)
	}
	info, err := os.Stat(configFile)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(configFile), ".server-update-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	tmpName := tmp.Name()
	defer common.RemoveOnReturn(tmpName, "remove temporary update configuration")
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(updated); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renamePath(tmpName, configFile); err != nil {
		return fmt.Errorf("replace config file: %w", err)
	}
	return nil
}

func installRelease(ctx context.Context, release *githubRelease) error {
	assetName := "postelyra-" + runtime.GOOS + "-" + runtime.GOARCH
	var binaryURL, checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			binaryURL = asset.BrowserDownloadURL
		}
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" || checksumURL == "" {
		return fmt.Errorf("release %s is missing the %s binary or sha256.txt", release.TagName, assetName)
	}
	currentPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve running executable: %w", err)
	}
	currentInfo, err := os.Stat(currentPath)
	if err != nil {
		return err
	}
	stagePath := currentPath + ".new"
	if err := os.Remove(stagePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale update temporary file: %w", err)
	}
	if err := downloadUpdateAsset(ctx, binaryURL, stagePath); err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	checksum, err := fetchUpdateChecksum(ctx, checksumURL, assetName)
	if err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	if err := verifyUpdateChecksum(stagePath, checksum); err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	if err := os.Chmod(stagePath, currentInfo.Mode().Perm()); err != nil {
		_ = os.Remove(stagePath)
		return fmt.Errorf("set staged binary permissions: %w", err)
	}
	if err := renamePath(stagePath, currentPath); err != nil {
		_ = os.Remove(stagePath)
		return fmt.Errorf("replace executable: %w", err)
	}
	if err := syncDirectory(filepath.Dir(currentPath)); err != nil {
		return err
	}
	fmt.Printf("Installed %s; restarting\n", release.TagName)
	return restartUpdatedProcess()
}

func downloadUpdateAsset(ctx context.Context, assetURL, destination string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close update asset response")
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("update download returned HTTP %d", response.StatusCode)
	}
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, io.LimitReader(response.Body, 256<<20))
	closeErr := output.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(destination)
		return fmt.Errorf("save update download: %w", err)
	}
	return nil
}

func fetchUpdateChecksum(ctx context.Context, checksumURL, assetName string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", err
	}
	response, err := (&http.Client{Timeout: 30 * time.Second}).Do(request)
	if err != nil {
		return "", err
	}
	defer common.CloseOnReturn(response.Body, "close update checksum response")
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum download returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == assetName && len(fields[0]) == 64 {
			if _, err := hex.DecodeString(fields[0]); err == nil {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	return "", fmt.Errorf("sha256.txt has no valid checksum for %s", assetName)
}

func verifyUpdateChecksum(filename, expected string) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(file, "close update checksum file")
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if actual != strings.ToLower(expected) {
		return fmt.Errorf("update checksum mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

func copyFileForUpdate(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(input, "close update source file")
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(destination)
		return err
	}
	return nil
}

func restartUpdatedProcess() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return replaceProcess(executable, os.Args, os.Environ())
}

// startServer initializes and starts the HTTP server
// Per AI.md PART 8: This is PHASE 6 - actual server startup
func startServer(ctx context.Context) {
	fmt.Printf("%s - Email Infrastructure Management Panel\n", binaryName)
	fmt.Printf("Version: %s (commit: %s)\n\n", Version, CommitID)

	// PHASE 6 per AI.md PART 8 Server Startup Sequence

	// Step 6: Determine run context
	isRoot := os.Geteuid() == 0
	fmt.Printf("[INFO] Running as: ")
	if isRoot {
		fmt.Println("root (privileged)")
	} else {
		fmt.Println("user (non-privileged)")
	}

	// Step 7: Resolve all paths
	appPaths := &runtimeConfig.Paths
	if err := appPaths.ResolveAppPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to resolve application paths: %v\n", err)
		os.Exit(1)
	}
	if isRoot {
		if err := prepareStartupUpdate(appPaths); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Update startup recovery failed: %v\n", err)
			os.Exit(1)
		}
	}
	if isRoot {
		if err := service.PrepareSystemAccount(appPaths.Config, appPaths.Data); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to prepare service account: %v\n", err)
			os.Exit(1)
		}
	}
	fmt.Printf("[INFO] Config dir: %s\n", appPaths.Config)
	fmt.Printf("[INFO] Data dir: %s\n", appPaths.Data)
	fmt.Printf("[INFO] Log dir: %s\n", appPaths.Log)
	fmt.Printf("[INFO] Database dir: %s\n", appPaths.DBDir)

	// Step 8/9: Setup directories
	fmt.Println("[INFO] Creating directories...")
	if err := appPaths.EnsureAllDirs(isRoot); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to create directories: %v\n", err)
		if paths.IsPrivatePathError(err) {
			os.Exit(78)
		}
		os.Exit(1)
	}
	if isRoot {
		if err := paths.MigrateLegacyDatabasePaths(appPaths, true); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to migrate legacy database files: %v\n", err)
			os.Exit(1)
		}
		if err := appPaths.EnforcePrivatePaths(); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to secure private application paths: %v\n", err)
			if paths.IsPrivatePathError(err) {
				os.Exit(78)
			}
			os.Exit(1)
		}
	}
	if serverOptions.pidFile != "" {
		if err := paths.EnsureDir(filepath.Dir(appPaths.PID), isRoot); err != nil {
			fmt.Fprintf(os.Stderr, "%s: failed to create PID directory: %v\n", binaryName, err)
			os.Exit(1)
		}
	}
	if isRoot {
		if err := service.ChownApplicationPaths(appPaths); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to set service directory ownership: %v\n", err)
			os.Exit(1)
		}
	}
	auditSettings := config.AuditPermissionSettings{File: "audit.log"}
	if isRoot {
		auditSettings = config.PeekAuditPermissionSettings(filepath.Join(appPaths.Config, "server.yml"))
	}
	auditPermissions, err := prepareAuditLogPermissions(appPaths.Log, auditSettings, isRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to prepare audit log permissions: %v\n", err)
		os.Exit(1)
	}

	// Step 10: Initialize logging per AI.md PART 11
	fmt.Println("[INFO] Initializing logging...")
	logConfig := logger.Config{
		Level:       "info",
		LogDir:      appPaths.Log,
		Format:      "text",
		MaxSize:     50 * 1024 * 1024, // 50MB
		MaxAge:      7,                // 7 days
		Console:     os.Getenv("_DAEMON_CHILD") == "",
		AuditFile:   auditPermissions.file,
		AuditMode:   auditPermissions.mode,
		AuditRotate: "daily",
		AuditKeep:   "none",
	}

	if err := logger.Init(logConfig); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to initialize logging: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		common.ReportCleanupError("close application logger", logger.Close())
	}()

	logger.Info("Server starting...")
	logger.Infof("Version: %s (commit: %s)", Version, CommitID)

	// Step 13: Load configuration
	cfg, err := loadConfig(appPaths)
	if err != nil {
		logger.Errorf("Failed to load config: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to load config: %v\n", err)
		if paths.IsPrivatePathError(err) {
			os.Exit(78)
		}
		os.Exit(1)
	}
	if !isRoot && cfg.Log.Audit.Group != "" {
		logger.Warn("log.audit.group is ignored in user mode")
	}
	logger.ConfigureAuditNodeID(cfg.Server.Cluster.ID)
	if err := logger.ConfigureAuditFile(cfg.Log.Audit.File); err != nil {
		logger.Errorf("Failed to configure audit log: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to configure audit log: %v\n", err)
		os.Exit(1)
	}
	if err := logger.ConfigureAuditPolicy(cfg.Log.Audit.Rotate, cfg.Log.Audit.Keep, cfg.Log.Audit.Compress, cfg.Log.Audit.Enabled); err != nil {
		logger.Errorf("Failed to configure audit rotation: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to configure audit rotation: %v\n", err)
		os.Exit(1)
	}
	configureOutputPreferences(cfg)
	configureRemoteLogRedaction(cfg)
	if err := configureRemoteLogging(cfg.Server.Logs); err != nil {
		logger.Errorf("Failed to initialize remote logging: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to initialize remote logging: %v\n", err)
		os.Exit(1)
	}
	if err := configureLogFormatRuntime(cfg); err != nil {
		logger.Errorf("Failed to initialize configured log formats: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to initialize configured log formats: %v\n", err)
		os.Exit(1)
	}
	if cfg.Server.StandaloneAfterClusterRemoval {
		if err := config.ClearClusterPrivateKey(); err != nil {
			logger.Errorf("Failed to clear removed cluster key: %v", err)
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to clear removed cluster key: %v\n", err)
			os.Exit(1)
		}
	}
	if flagProvided(os.Args[1:], "i2p") {
		enabled := config.Boolean(serverOptions.i2p)
		cfg.Server.I2P.Enabled = &enabled
	}
	if serverOptions.port > 0 {
		cfg.Server.Port = serverOptions.port
		cfg.Server.HTTPSPort = serverOptions.httpsPort
	}
	if serverOptions.address != "" {
		cfg.Server.Address = serverOptions.address
	}
	if serverOptions.mxAddress != "" {
		cfg.Server.SMTP.MX.Address = serverOptions.mxAddress
	}
	if flagProvided(os.Args[1:], "mx-port") {
		cfg.Server.SMTP.MX.Port = serverOptions.mxPort
	}
	if serverOptions.submissionAddress != "" {
		cfg.Server.SMTP.Submission.Address = serverOptions.submissionAddress
	}
	if flagProvided(os.Args[1:], "submission-port") {
		cfg.Server.SMTP.Submission.Port = serverOptions.submissionPort
	}
	if serverOptions.smtpsAddress != "" {
		cfg.Server.SMTP.SMTPS.Address = serverOptions.smtpsAddress
	}
	if flagProvided(os.Args[1:], "smtps-port") {
		cfg.Server.SMTP.SMTPS.Port = serverOptions.smtpsPort
	}
	if err := config.ValidateSMTPListeners(&cfg.Server.SMTP); err != nil {
		fmt.Fprintf(os.Stderr, "%s: invalid SMTP listener options: %v\n", binaryName, err)
		os.Exit(2)
	}
	applyServerModeOptions(cfg, serverOptions)
	if shouldDaemonize(cfg) {
		started, err := daemonizeProcess()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: failed to start daemon: %v\n", binaryName, err)
			os.Exit(1)
		}
		if started {
			return
		}
	}
	if cfg.Server.PIDFile == nil || bool(*cfg.Server.PIDFile) {
		if !paths.IsContainer() {
			pidPath := getPIDPath(appPaths)
			logger.Infof("PID file: %s", pidPath)
			pid, isRunning, err := pidfile.Check(pidPath)
			if err != nil {
				logger.Warnf("PID file check failed: %v", err)
			} else if isRunning {
				logger.Errorf("Server already running (PID %d)", pid)
				fmt.Fprintf(os.Stderr, "[ERROR] Server already running (PID %d)\n", pid)
				os.Exit(1)
			} else if pid > 0 {
				logger.Infof("Removing stale PID file (process %d not running)", pid)
				_ = pidfile.Remove(pidPath)
			}
			if err := pidfile.Write(pidPath); err != nil {
				logger.Errorf("Failed to write PID file: %v", err)
				fmt.Fprintf(os.Stderr, "[ERROR] Failed to write PID file: %v\n", err)
				os.Exit(1)
			}
			defer func() {
				if err := pidfile.Remove(pidPath); err != nil {
					logger.Warnf("Failed to remove PID file: %v", err)
				}
			}()
		}
	}

	// Step 14: Reconfigure logging from config and application mode.
	logLevel := strings.TrimSpace(cfg.Server.Logs.Level)
	if logLevel == "" {
		if cfg.Server.Mode == "development" || cfg.Server.Mode == "debug" {
			logLevel = "debug"
		} else {
			logLevel = "info"
		}
	}
	if err := logger.ConfigureLevel(logLevel); err != nil {
		logger.Errorf("Failed to configure logging: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to configure logging: %v\n", err)
		os.Exit(1)
	}
	if err := logger.ConfigureDebug(bool(cfg.Server.Logs.Debug.Enabled)); err != nil {
		logger.Errorf("Failed to configure debug logging: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to configure debug logging: %v\n", err)
		os.Exit(1)
	}
	logger.Info("Configuration loaded successfully")

	// Step 15: Initialize database
	logger.Info("Connecting to database...")
	db, err := initDatabase(cfg)
	if err != nil {
		logger.Errorf("Database initialization failed: %v", err)
		maintenance := server.NewDatabaseMaintenanceServer(cfg)
		maintenance.SetLogDirectory(appPaths.Log)
		maintenance.SetDatabaseRecoveryCheck(func(ctx context.Context) error {
			defer logger.ConfigureAuditMirror(nil)
			recovered, connectErr := initDatabase(cfg)
			if connectErr != nil {
				return connectErr
			}
			return recovered.Close()
		})
		var startErr error
		if isRoot {
			startErr = maintenance.StartWithPrivilegeDrop()
		} else {
			startErr = maintenance.Start()
		}
		if startErr != nil {
			logger.Errorf("Database maintenance server failed to start: %v", startErr)
			fmt.Fprintf(os.Stderr, "[ERROR] Database maintenance server failed to start: %v\n", startErr)
			os.Exit(1)
		}
		logger.Warn("Server started in database maintenance mode: setting=db.url")
		maintenance.WaitForShutdown(ctx)
		if maintenance.ServiceRestartRequested() {
			serverExitCode = 75
		}
		return
	}
	defer common.CloseOnReturn(db, "close server database")
	logger.Info("Database connected successfully")
	cacheClient, err := appcache.New(cfg.Server.Cache, appPaths.Config)
	if err != nil {
		logger.Errorf("Cache initialization failed: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Cache initialization failed: %v\n", err)
		common.ReportCleanupError("close database after cache initialization failure", db.Close())
		os.Exit(1)
	}
	defer common.CloseOnReturn(cacheClient, "close cache connection")
	var geoIPManager *geoip.Manager
	geoIPManager, err = geoip.New(filepath.Join(appPaths.Security, "geoip"))
	if err != nil {
		logger.Warnf("GeoIP initialization unavailable: %v", err)
	} else {
		if err := geoIPManager.Open(); err != nil {
			logger.Warnf("Existing GeoIP data is unavailable; country policy will fail open until the scheduled update: %v", err)
		}
		defer func() {
			common.ReportCleanupError("close GeoIP manager", geoIPManager.Close())
		}()
	}

	// Step 16: Start scheduler per AI.md PART 19
	logger.Info("Initializing scheduler...")
	sched, err := scheduler.New(db)
	if err != nil {
		logger.Errorf("Scheduler initialization failed: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Scheduler initialization failed: %v\n", err)
		os.Exit(1)
	}
	sched.Configure(cfg.Server.Scheduler)
	nvdUpdater := &securitydata.NVDUpdater{Source: cfg.Data.CVE.Source, APIKey: cfg.Data.CVE.APIKey}
	sched.SetCVEUpdate(func(ctx context.Context) error {
		var updateErrors []error
		if err := nvdUpdater.Update(ctx, filepath.Join(appPaths.Security, "cve")); err != nil {
			updateErrors = append(updateErrors, err)
		}
		if bool(cfg.Data.Trivy.Enabled) {
			if err := securitydata.UpdateTrivy(ctx, cfg.Data.Trivy.Source, filepath.Join(appPaths.Security, "trivy"), time.Now().UTC()); err != nil {
				updateErrors = append(updateErrors, err)
			}
		}
		return errors.Join(updateErrors...)
	})
	sched.SetCache(cacheClient)
	if err := sched.ConfigureCustomDomains(cfg.Server.Features.CustomDomains); err != nil {
		logger.Errorf("Custom-domain scheduler configuration failed: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Custom-domain scheduler configuration failed: %v\n", err)
		os.Exit(1)
	}
	if err := sched.ConfigureACME(cfg.Server.SSL.ACMEEmail(), bool(cfg.Server.SSL.ACMEStaging()), cfg.Server.Security.EncryptionKey, cfg.Server.Features.CustomDomains.SSLRenewalDays, !bool(cfg.Server.SSL.Enabled) && cfg.Server.Port != 443); err != nil {
		logger.Errorf("ACME certificate manager initialization failed: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] ACME certificate manager initialization failed: %v\n", err)
		os.Exit(1)
	}
	sched.SetGeoIPManager(geoIPManager)
	sched.SetAppVersion(Version)
	sched.SetPaths(appPaths)
	if isRoot {
		if err := service.ChownApplicationPaths(appPaths); err != nil {
			logger.Errorf("Failed to transfer application files to the service account: %v", err)
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to transfer application files to the service account: %v\n", err)
			os.Exit(1)
		}
	}
	// Step 17: Overlay network initialization is handled by the network manager.

	// Step 18: Start HTTP server
	logger.Info("Starting HTTP server...")
	srv, err := startHTTPServer(cfg, db, appPaths.Log, appPaths.Backup, appPaths.Temp, appPaths, isRoot, geoIPManager)
	if err != nil {
		logger.Errorf("Failed to start server: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to start server: %v\n", err)
		os.Exit(1)
	}
	srv.SetScheduler(sched)
	if startupUpdateNotice != nil {
		values := map[string]string{
			"previous_version": startupUpdateNotice.PreviousVersion,
			"new_version":      startupUpdateNotice.AttemptedVersion,
			"failure_stage":    startupUpdateNotice.FailureStage,
			"error":            startupUpdateNotice.Reason,
		}
		if err := srv.NotifyUpdateRecovery(context.Background(), startupUpdateNotice.Event, values); err != nil {
			logger.Errorf("Failed to notify Server Admins about update recovery: %v", err)
		}
		startupUpdateNotice = nil
	}
	srv.SetCache(cacheClient)
	srv.SetRestoreCoordinator(func(archivePath, password, scheduledPassword, _ string) {
		srv.BeginOnlineRestore()
		go func() {
			logger.Audit("backup.restore_started", "anonymous", map[string]any{"actor_type": "admin", "filename": filepath.Base(archivePath)})
			sched.Stop()
			shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), 30*time.Second)
			shutdownErr := srv.Shutdown(shutdownContext)
			if shutdownErr != nil {
				logger.Errorf("online restore HTTP shutdown failed: %v", shutdownErr)
			}
			cancelShutdown()
			databaseCloseErr := db.Close()
			if databaseCloseErr != nil {
				logger.Errorf("online restore database close failed: %v", databaseCloseErr)
			}
			var restoreErr error
			if shutdownErr != nil {
				restoreErr = fmt.Errorf("stop HTTP writers before restore: %w", shutdownErr)
			} else if databaseCloseErr != nil {
				restoreErr = fmt.Errorf("close database before restore: %w", databaseCloseErr)
			} else {
				restoreErr = restoreBackupArchiveWithScheduledPassword(archivePath, password, scheduledPassword, appPaths, cfg)
			}
			if restoreErr != nil {
				logger.Errorf("online restore failed: %v", restoreErr)
				logger.Audit("backup.restore_failed", "anonymous", map[string]any{"actor_type": "admin", "filename": filepath.Base(archivePath)})
			} else {
				logger.Audit("backup.restored", "anonymous", map[string]any{"actor_type": "admin", "filename": filepath.Base(archivePath)})
			}
			if geoIPManager != nil {
				if err := geoIPManager.Close(); err != nil {
					logger.Warnf("close GeoIP manager before restore restart: %v", err)
				}
			}
			if cfg.Server.PIDFile == nil || bool(*cfg.Server.PIDFile) {
				if !paths.IsContainer() {
					if err := pidfile.Remove(getPIDPath(appPaths)); err != nil {
						logger.Warnf("remove PID file before restore restart: %v", err)
					}
				}
			}
			if err := logger.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "%s: close logger before restore restart: %v\n", binaryName, err)
			}
			if err := restartUpdatedProcess(); err != nil {
				fmt.Fprintf(os.Stderr, "%s: restart after online restore: %v\n", binaryName, err)
				os.Exit(1)
			}
		}()
	})
	sched.SetGlobalSSLRenewal(srv.RenewGlobalCertificate)
	sched.Start()
	if needsStartupGeoIPRefresh(geoIPManager, cfg.Server.Tor.UseNetwork) {
		scheduleStartupTask(sched, "geoip_update")
	}
	scheduleStartupTask(sched, "public_ip_refresh")
	nvdDirectory := filepath.Join(appPaths.Security, "cve")
	needsCVEUpdate := securitydata.DatasetStatus(filepath.Join(nvdDirectory, "nvd.json"), filepath.Join(nvdDirectory, ".last_updated"), time.Now().UTC()) == "error"
	if bool(cfg.Data.Trivy.Enabled) {
		trivyDirectory := filepath.Join(appPaths.Security, "trivy")
		needsCVEUpdate = needsCVEUpdate || securitydata.FileDatasetStatus(filepath.Join(trivyDirectory, "trivy.db"), filepath.Join(trivyDirectory, ".last_updated"), time.Now().UTC()) == "error"
	}
	cveTaskEnabled := true
	if task, configured := cfg.Server.Scheduler.Tasks["cve_update"]; configured && task.Enabled != nil {
		cveTaskEnabled = bool(*task.Enabled)
	}
	if needsCVEUpdate && cveTaskEnabled {
		if err := sched.RunNow("cve_update"); err != nil {
			logger.Warn("initial security database update could not be scheduled")
		}
	}
	defer sched.Stop()
	logger.Info("Scheduler initialized successfully")
	if err := markUpdateReady(cfg, appPaths); err != nil {
		logger.Errorf("Updated server readiness check failed: %v", err)
		fmt.Fprintf(os.Stderr, "[ERROR] Updated server readiness check failed: %v\n", err)
		os.Exit(1)
	}
	if isRoot {
		if err := service.VerifyDirectoryWritable(appPaths.Backup); err != nil {
			logger.Errorf("Backup directory is not writable by service account: %v", err)
		}
	}

	// Step 19: Register signal handlers (handled by srv.WaitForShutdown)

	// Step 20: Log startup details, then print the complete responsive banner atomically.
	logger.Infof("Listening on %s:%d", cfg.Server.Address, cfg.Server.Port)
	logger.Infof("Mode: %s", serverMode(cfg))
	if cfg.Server.HTTPSPort > 0 {
		logger.Infof("HTTPS listening on %s:%d", cfg.Server.Address, cfg.Server.HTTPSPort)
	}
	forceColor := (*bool)(nil)
	switch serverOptions.color {
	case "on":
		force := true
		forceColor = &force
	case "off":
		force := false
		forceColor = &force
	}
	onionAddress, i2pAddress := srv.StartupNetworkAddresses()
	baseURLs := srv.BuildStartupURLs(cfg)
	setupURL := ""
	adminToken := ""
	if cfg.Server.TokenGenerated {
		adminToken = cfg.Server.Token
	}
	if pendingSetupToken != "" {
		if resolvedURL, ok := srv.BuildStartupURL("/server/" + cfg.Server.AdminPath + "/setup"); ok {
			setupURL = resolvedURL
		}
	}
	startedAt := time.Now()
	if location, locationErr := time.LoadLocation(cfg.Server.Timezone); locationErr == nil {
		startedAt = startedAt.In(location)
	}
	info := serverbanner.ServerBannerInfo{
		AppName: cfg.Server.AppName, Version: Version, AppMode: serverMode(cfg),
		StartupDatetime: startedAt.Format("January 02, 2006 at 15:04:05 MST"),
		ListenPort:      cfg.Server.Port,
		URLs:            baseURLs, OnionAddress: onionAddress, I2PAddress: i2pAddress,
		SMTPAddress: smtpBannerAddress(cfg), AdminToken: adminToken, SetupURL: setupURL, ForceColor: forceColor,
		Lang: outputLanguage(serverOptions.language),
	}
	if err := serverbanner.PrintServerStartupBanner(info); err != nil {
		logger.Errorf("Startup banner could not be written: %v", err)
	}
	if pendingSetupToken != "" {
		if setupTokenDisclosureAllowed(term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())), runningUnderServiceManager()) {
			displaySetupToken(pendingSetupToken, cfg)
		}
		pendingSetupToken = ""
	}

	// Step 21: Enter main loop
	srv.WaitForShutdown(ctx)
	if srv.UpdateRestartRequested() || srv.ServiceRestartRequested() {
		serverExitCode = 75
	}

	logger.Info("Server stopped")
	fmt.Println("[INFO] Server stopped")
}

func applyServerModeOptions(cfg *config.Config, options serverCLIOptions) {
	if options.baseURL != "" {
		cfg.Server.BaseURL = options.baseURL
	}
	if options.mode != "" {
		cfg.Server.Mode = options.mode
		debugEnv, set := os.LookupEnv("DEBUG")
		if !set || debugEnv == "" {
			cfg.Server.Debug = config.Boolean(options.mode == "debug")
		}
	}
	if options.debug {
		cfg.Server.Debug = config.Boolean(true)
	}
	appmode.SetAppMode(cfg.Server.Mode)
	appmode.SetDebugEnabled(bool(cfg.Server.Debug))
}

func serverMode(cfg *config.Config) string {
	if bool(cfg.Server.Debug) {
		return "debug"
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Server.Mode))
	if mode == "" {
		return "production"
	}
	return mode
}

func outputLanguage(language string) string {
	language = strings.ToLower(strings.TrimSpace(language))
	if index := strings.IndexAny(language, "-_"); index > 0 {
		language = language[:index]
	}
	if i18n.IsSupported(language) {
		return language
	}
	return "en"
}

func configureOutputPreferences(cfg *config.Config) {
	color, _ := parseOutputPreference(string(cfg.Server.Output.Color))
	emoji := optionalOutputBool(cfg.Server.Output.Emoji)
	if value, present := os.LookupEnv("POSTELYRA_OUTPUT_COLOR"); present {
		if parsed, valid := parseOutputPreference(value); valid {
			color = parsed
		}
	}
	if value, present := os.LookupEnv("POSTELYRA_OUTPUT_EMOJI"); present {
		if parsed, valid := parseOutputPreference(value); valid {
			emoji = parsed
		}
	}
	output.ConfigureColor(color)
	output.ConfigureEmoji(emoji)
}

func parseOutputPreference(value string) (*bool, bool) {
	if strings.EqualFold(strings.TrimSpace(value), "auto") {
		return nil, true
	}
	parsed, err := config.ParseBool(value, false)
	if err != nil {
		return nil, false
	}
	return &parsed, true
}

func optionalOutputBool(value *config.Boolean) *bool {
	if value == nil {
		return nil
	}
	parsed := bool(*value)
	return &parsed
}

func smtpBannerAddress(cfg *config.Config) string {
	settings := cfg.Server.Notifications.Email.SMTP
	if strings.TrimSpace(settings.Host) == "" || settings.Port < 1 {
		return ""
	}
	return net.JoinHostPort(settings.Host, strconv.Itoa(settings.Port))
}

func shouldApplyAIOEnvironment(cfg *config.Config) bool {
	return cfg != nil && !cfg.Server.StandaloneAfterClusterRemoval && cfg.Server.Cluster.ID == ""
}

func applyAIOEnvironment(cfg *config.Config, databaseURL string) error {
	if !shouldApplyAIOEnvironment(cfg) {
		return nil
	}
	databaseURL = strings.TrimSpace(databaseURL)
	if databaseURL == "" {
		return nil
	}
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		cfg.Server.Database.URL = databaseURL
		cfg.Server.Database.URLInvalid = true
		logger.Warn("invalid DATABASE_URL; startup will enter maintenance mode: setting=db.url")
		return nil
	}
	scheme := strings.ToLower(parsed.Scheme)
	driver := ""
	switch scheme {
	case "postgres", "postgresql":
		driver = "pgx"
		if strings.Trim(parsed.Path, "/") == "" {
			cfg.Server.Database.Driver = driver
			cfg.Server.Database.URL = databaseURL
			cfg.Server.Database.URLInvalid = true
			logger.Warn("invalid DATABASE_URL database name; startup will enter maintenance mode: setting=db.url")
			return nil
		}
	case "mysql", "mariadb":
		driver = "mysql"
	case "sqlserver", "mssql":
		driver = "mssql"
	case "libsql", "http", "https":
		driver = "libsql"
	case "sqlite", "file":
		driver = "sqlite"
		if parsed.Path != "" {
			cfg.Server.Database.Name = parsed.Path
		}
	default:
		cfg.Server.Database.URL = databaseURL
		cfg.Server.Database.URLInvalid = true
		logger.Warn("unsupported DATABASE_URL; startup will enter maintenance mode: setting=db.url")
		return nil
	}
	if (scheme == "postgres" || scheme == "postgresql") && parsed.Host == "" {
		socketHost := parsed.Query().Get("host")
		if !filepath.IsAbs(socketHost) || socketHost == "/" {
			cfg.Server.Database.Driver = driver
			cfg.Server.Database.URL = databaseURL
			cfg.Server.Database.URLInvalid = true
			logger.Warn("invalid DATABASE_URL socket address; startup will enter maintenance mode: setting=db.url")
			return nil
		}
	}
	cfg.Server.Database.Driver = driver
	cfg.Server.Database.URL = databaseURL
	cfg.Server.Database.URLInvalid = false
	return nil
}

// getPIDPath returns the PID file path based on privilege level
// Per AI.md PART 8 Step 11: root uses /var/run/, user uses {data_dir}/
func getPIDPath(appPaths *paths.Paths) string {
	return appPaths.PID
}

// loadConfig loads the configuration file
// Per AI.md PART 8: Step 13
func configureLogFormatRuntime(cfg *config.Config) error {
	settings := config.LogFormatSettingsFromConfig(cfg)
	defaults := config.DefaultLogFormatSettings()
	if !containsLogFormat([]string{"apache", "nginx", "json", "custom"}, settings.AccessType) {
		logger.Warnf("unsupported access log type; using Apache; setting=log.access.type")
		settings.AccessType = defaults.AccessType
	}
	if !containsLogFormat([]string{"text", "json"}, settings.ServerType) {
		logger.Warnf("unsupported server log type; using text; setting=log.server.type")
		settings.ServerType = defaults.ServerType
	}
	if !containsLogFormat([]string{"text", "json"}, settings.ErrorType) {
		logger.Warnf("unsupported error log type; using text; setting=log.error.type")
		settings.ErrorType = defaults.ErrorType
	}
	if settings.AuditType != "json" {
		logger.Warnf("unsupported audit log type; using JSON; setting=log.audit.type")
		settings.AuditType = defaults.AuditType
	}
	if !containsLogFormat([]string{"fail2ban", "syslog", "cef", "json", "text"}, settings.SecurityType) {
		logger.Warnf("unsupported security log type; using Fail2ban; setting=log.security.type")
		settings.SecurityType = defaults.SecurityType
	}
	if !containsLogFormat([]string{"text", "json"}, settings.DebugType) {
		logger.Warnf("unsupported debug log type; using text; setting=log.debug.type")
		settings.DebugType = defaults.DebugType
	}
	custom := settings.AccessCustom
	if custom == "" {
		custom = settings.Custom
	}
	if settings.AccessType == "custom" && (custom == "" || config.ValidateCustomLogFormat(custom) != nil) {
		logger.Warn("invalid or empty custom access format; using Apache format")
		settings.AccessType = "apache"
		settings.AccessCustom = ""
		settings.Custom = ""
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	syslog := logger.SyslogConfig{Enabled: settings.SyslogEnabled, Address: settings.SyslogAddress, Transport: settings.SyslogTransport, AppName: settings.SyslogAppName, Facility: settings.SyslogFacility, VerifyPeer: settings.SyslogVerifyPeer, CAFile: settings.SyslogCAFile, ClientCertFile: settings.SyslogClientCertFile, ClientKeyFile: settings.SyslogClientKeyFile, SSLDirectory: filepath.Join(filepath.Dir(config.GetConfigPath()), "ssl"), QueueCapacity: 10000, IncludeDebug: settings.SyslogForwardDebug}
	_, err := logger.ApplyLogFormatConfig(logger.LogFormatConfig{Access: settings.AccessType, AccessCustom: custom, Server: settings.ServerType, Error: settings.ErrorType, Security: settings.SecurityType, Debug: settings.DebugType, Compress: settings.Compress, AuditCompressOverride: settings.AuditCompressSet, AuditCompressValue: settings.AuditCompress, Syslog: syslog})
	return err
}

func loggerFilePolicies(cfg *config.Config) []logger.LogFilePolicy {
	return []logger.LogFilePolicy{
		{Kind: "access", File: cfg.Log.Access.File, Rotate: cfg.Log.Access.Rotate, Keep: cfg.Log.Access.Keep},
		{Kind: "server", File: cfg.Log.Server.File, Rotate: cfg.Log.Server.Rotate, Keep: cfg.Log.Server.Keep},
		{Kind: "error", File: cfg.Log.Error.File, Rotate: cfg.Log.Error.Rotate, Keep: cfg.Log.Error.Keep},
		{Kind: "security", File: cfg.Log.Security.File, Rotate: cfg.Log.Security.Rotate, Keep: cfg.Log.Security.Keep},
		{Kind: "debug", File: cfg.Log.Debug.File, Rotate: cfg.Log.Debug.Rotate, Keep: cfg.Log.Debug.Keep},
	}
}

func containsLogFormat(allowed []string, value string) bool {
	for _, item := range allowed {
		if item == value {
			return true
		}
	}
	return false
}

func loadConfig(appPaths *paths.Paths) (*config.Config, error) {
	configFile := filepath.Join(appPaths.Config, "server.yml")
	config.SetConfigPath(configFile)

	// Check if config file exists
	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		// First run - create default config
		fmt.Println("[INFO] First run detected - creating default configuration")
		cfg := createDefaultConfig(appPaths)
		if err := applyAIOEnvironment(cfg, os.Getenv("DATABASE_URL")); err != nil {
			return nil, fmt.Errorf("invalid first-run database configuration: %w", err)
		}
		firstRunDatabase := cfg.Server.Database

		// Generate one-time setup token per AI.md PART 17.
		setupToken, err := generateSetupToken(appPaths.Config)
		if err != nil {
			return nil, fmt.Errorf("generating setup token: %w", err)
		}
		if err := config.SeedFirstRunEnvironment(cfg, configFile); err != nil {
			_ = os.Remove(filepath.Join(appPaths.Config, "setup_token.txt"))
			return nil, fmt.Errorf("seed first-run environment: %w", err)
		}

		// Save config to file per AI.md PART 5
		if err := saveConfig(cfg, configFile); err != nil {
			_ = os.Remove(filepath.Join(appPaths.Config, "setup_token.txt"))
			return nil, fmt.Errorf("save first-run config: %w", err)
		}

		// Display setup token in console per AI.md PART 17
		pendingSetupToken = setupToken
		cfg, err = config.LoadFiles(configFile)
		if err != nil {
			return nil, fmt.Errorf("load first-run config and initialize secrets: %w", err)
		}
		if firstRunDatabase.URLInvalid {
			cfg.Server.Database = firstRunDatabase
		}
		normalizeSQLiteDatabasePath(cfg, appPaths.DBDir)

		if value, exists := os.LookupEnv("PORT"); exists {
			if httpPort, httpsPort, err := config.ParsePortSpec(value); err == nil {
				cfg.Server.Port, cfg.Server.HTTPSPort = httpPort, httpsPort
			} else {
				logger.Warnf("invalid PORT value %q; using configured listener ports", value)
			}
		}
		return cfg, nil
	}

	// Load existing config from YAML file
	fmt.Printf("[INFO] Loading config from %s\n", configFile)
	cfg, err := config.LoadFiles(configFile)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	// Update database path if it's relative or empty
	if cfg.Server.Database.Driver == "sqlite" && cfg.Server.Database.Name == "" {
		cfg.Server.Database.Name = filepath.Join(appPaths.DBDir, "server.db")
	}
	normalizeSQLiteDatabasePath(cfg, appPaths.DBDir)
	if value, exists := os.LookupEnv("PORT"); exists {
		if httpPort, httpsPort, err := config.ParsePortSpec(value); err == nil {
			cfg.Server.Port, cfg.Server.HTTPSPort = httpPort, httpsPort
		} else {
			logger.Warnf("invalid PORT value %q; using configured listener ports", value)
		}
	}

	return cfg, nil
}

// generateSetupToken generates a one-time setup token per AI.md PART 17
// Format: 32 hexadecimal characters (128-bit random)
func generateSetupToken(configDir string) (string, error) {
	path := filepath.Join(configDir, "setup_token.txt")
	if _, err := os.Stat(path); err == nil {
		return "", nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("checking setup token file: %w", err)
	}
	// Use crypto/rand for secure random bytes per AI.md PART 17
	bytes := make([]byte, 16) // 16 bytes = 32 hex chars
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("reading random bytes: %w", err)
	}
	token := hex.EncodeToString(bytes)
	hash := sha256.Sum256([]byte(token))
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if os.IsExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("creating setup token file: %w", err)
	}
	if _, err := fmt.Fprintf(file, "%x\n", hash); err != nil {
		common.CloseOnReturn(file, "close setup token after write failure")
		common.RemoveOnReturn(path, "remove incomplete setup token")
		return "", fmt.Errorf("writing setup token hash: %w", err)
	}
	if err := file.Sync(); err != nil {
		common.CloseOnReturn(file, "close setup token after sync failure")
		common.RemoveOnReturn(path, "remove incomplete setup token")
		return "", fmt.Errorf("sync setup token hash: %w", err)
	}
	if err := file.Close(); err != nil {
		common.RemoveOnReturn(path, "remove setup token after close failure")
		return "", fmt.Errorf("close setup token hash: %w", err)
	}
	return token, nil
}

// displaySetupToken displays the setup token banner per AI.md PART 17
func displaySetupToken(token string, cfg *config.Config) {
	fmt.Println()
	fmt.Println("┌───────────────────────────────────────────────────────────┐")
	if output.EmojiEnabled() {
		fmt.Println("│  🔑 SETUP REQUIRED                                        │")
	} else {
		fmt.Println("│  SETUP REQUIRED                                           │")
	}
	fmt.Println("├───────────────────────────────────────────────────────────┤")
	fmt.Printf("│  Setup Token: %-42s  │\n", token)
	fmt.Println("│                                                           │")
	fmt.Printf("│  Go to http://%s:%d/server/%s/setup         │\n", cfg.Server.Address, cfg.Server.Port, cfg.Server.AdminPath)
	fmt.Println("│  and enter this token to complete setup.                 │")
	fmt.Println("│                                                           │")
	fmt.Println("│  This token will only be shown ONCE.                      │")
	fmt.Println("└───────────────────────────────────────────────────────────┘")
	fmt.Println()
}

// createDefaultConfig creates default configuration
func createDefaultConfig(appPaths *paths.Paths) *config.Config {
	port := 80
	if !paths.IsContainer() {
		port = config.RandomAvailablePort()
	}
	httpsPort := 0
	if value, exists := os.LookupEnv("PORT"); exists {
		if httpPort, tlsPort, err := config.ParsePortSpec(value); err == nil {
			port, httpsPort = httpPort, tlsPort
		}
	}
	address := strings.TrimSpace(os.Getenv("LISTEN"))
	if address == "" {
		address = "[::]"
	}
	i2pConfig := config.DefaultI2PConfig()
	i2pEnabled := config.Boolean(paths.IsApplicationContainer())
	i2pConfig.Enabled = &i2pEnabled
	cfg := &config.Config{
		Server: config.ServerSettings{
			Address:    address,
			AppName:    "postelyra",
			AdminPath:  "administration",
			APIVersion: "v1",
			Metrics:    config.DefaultMetricsConfig(),
			I2P:        i2pConfig,
			Daemonize:  false,
			Port:       port,
			HTTPSPort:  httpsPort,
			Database: config.DatabaseConfig{
				Driver: "sqlite",
				Name:   filepath.Join(appPaths.DBDir, "server.db"),
			},
		},
	}
	cfg.Server.Security.Blocklists = config.DefaultBlocklistConfig()
	pidfile := config.Boolean(true)
	cfg.Server.PIDFile = &pidfile
	return cfg
}

// saveConfig saves configuration to YAML file
// Per AI.md PART 5: Comments MUST be above settings, never inline
func saveConfig(cfg *config.Config, path string) error {
	sanitized := *cfg
	sanitized.Server.Notifications.Email.SMTP.Password = ""
	data, err := yaml.Marshal(&sanitized)
	if err != nil {
		return fmt.Errorf("encode config YAML: %w", err)
	}
	return os.WriteFile(path, data, 0600)
}

// initDatabase initializes database connection and schema
// Per AI.md PART 8: Step 15
func initDatabase(cfg *config.Config) (*database.DB, error) {
	// Connect to database
	db, err := database.Connect(cfg)
	if err != nil {
		return nil, fmt.Errorf("database connection: %w", err)
	}
	configureDatabaseAuditMirror(db)
	initialized := false
	defer func() {
		if !initialized {
			logger.ConfigureAuditMirror(nil)
		}
	}()

	// Create schema (idempotent per AI.md PART 10)
	if err := db.EnsureSchema(); err != nil {
		common.ReportCleanupError("close database after schema failure", db.Close())
		return nil, fmt.Errorf("schema creation: %w", err)
	}
	expirationDays := cfg.Server.Orgs.Tokens.ExpirationDays
	if expirationDays < 1 || expirationDays > 3650 {
		expirationDays = 90
	}
	migrationContext, cancelMigration := context.WithTimeout(context.Background(), 5*time.Second)
	if err := db.BackfillOrganizationTokenExpiry(migrationContext, expirationDays); err != nil {
		cancelMigration()
		common.ReportCleanupError("close database after organization token migration failure", db.Close())
		return nil, fmt.Errorf("migrate organization token expiry: %w", err)
	}
	cancelMigration()
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if _, err := db.EnsureAppSecret(name); err != nil {
			common.ReportCleanupError("close database after secret initialization failure", db.Close())
			return nil, fmt.Errorf("initialize application secret %q: %w", name, err)
		}
	}

	initialized = true
	return db, nil
}

func configureDatabaseAuditMirror(db *database.DB) {
	logger.ConfigureAuditMirror(func(record logger.AuditRecord) error {
		mirrorCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return db.MirrorAuditRecord(mirrorCtx, record)
	})
}

// startHTTPServer creates and starts the HTTP server
// Per AI.md PART 8: Step 18
func startHTTPServer(cfg *config.Config, db *database.DB, logDirectory, backupDirectory, tempDirectory string, applicationPaths *paths.Paths, dropPrivileges bool, geoManagers ...*geoip.Manager) (*server.Server, error) {
	identity, err := auth.New(db, cfg)
	if err != nil {
		return nil, fmt.Errorf("initialize authentication: %w", err)
	}
	server.SetBuildInfo(Version, CommitID, BuildDate)
	if epoch, err := strconv.ParseInt(BuildEpoch, 10, 64); err == nil {
		server.SetBuildEpoch(epoch)
	}
	srv := server.NewWithDependencies(cfg, db, identity, server.NewSQLPanelStore(db))
	srv.PrepareSAMLSigningFiles()
	srv.SetStartedElevated(dropPrivileges)
	srv.SetLogDirectory(logDirectory)
	srv.SetApplicationPaths(applicationPaths)
	srv.SetCleanupPaths(backupDirectory, tempDirectory)
	if err := srv.InitializeSecurityState(context.Background()); err != nil {
		return nil, fmt.Errorf("initialize security key state: %w", err)
	}
	if len(geoManagers) != 0 {
		srv.SetGeoIPManager(geoManagers[0])
	}
	startupURL, startupURLResolved := srv.BuildStartupURL("")
	if !startupURLResolved {
		startupURL = ""
	}
	if err := db.MigrateCanonicalPasskeysAtStartupURL(startupURL); err != nil {
		return nil, fmt.Errorf("migrate canonical passkeys: %w", err)
	}

	var startErr error
	if dropPrivileges {
		startErr = srv.StartWithPrivilegeDrop()
	} else {
		startErr = srv.Start()
	}
	if startErr != nil {
		return nil, startErr
	}

	return srv, nil
}
