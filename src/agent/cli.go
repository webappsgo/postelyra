package agent

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/webappsgo/postelyra/src/common/banner"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/common/output"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/svcmgr"
)

type cliOptions struct {
	configDir  string
	dataDir    string
	logDir     string
	server     string
	address    string
	port       int
	addressSet bool
	portSet    bool
	tokenFile  string
	org        string
	mode       string
	color      string
	lang       string
	debug      bool
	status     bool
	service    string
	update     string
	shell      string
}

var activeAgentLanguage = "en"

type agentUserError struct {
	key      string
	fallback string
	args     map[string]string
	cause    error
}

func (e *agentUserError) Error() string {
	message := formatAgentError(e.fallback, e.args)
	if e.cause != nil {
		return message + ": " + e.cause.Error()
	}
	return message
}

func (e *agentUserError) localized(lang string) string {
	template := i18n.Translate(lang, e.key)
	if template == e.key {
		template = e.fallback
	}
	message := formatAgentError(template, e.args)
	if e.cause != nil {
		return message + ": " + e.cause.Error()
	}
	return message
}

func formatAgentError(template string, args map[string]string) string {
	for name, value := range args {
		template = strings.ReplaceAll(template, "{"+name+"}", value)
	}
	return template
}

func agentErrorf(key, fallback string, args map[string]string, cause error) error {
	return &agentUserError{key: key, fallback: fallback, args: args, cause: cause}
}

func Run(args []string, stdout, stderr io.Writer, version string) (exitCode int) {
	activeAgentLanguage = languageFromEnvironment()
	for i, arg := range args {
		if strings.HasPrefix(arg, "--lang=") {
			activeAgentLanguage = strings.TrimPrefix(arg, "--lang=")
		} else if arg == "--lang" && i+1 < len(args) {
			activeAgentLanguage = args[i+1]
		}
	}
	if commandFlagHelp(args, "--shell") {
		_, _ = fmt.Fprintln(stdout, agentString(activeAgentLanguage, "agent.cli.shell_help", "Shell actions: completions [bash|zsh|fish|powershell|pwsh], init [bash|zsh|fish|powershell|pwsh|sh|dash|ksh]"))
		return 0
	}
	if commandFlagHelp(args, "--service") {
		_, _ = fmt.Fprintln(stdout, agentString(activeAgentLanguage, "agent.cli.service_help", "Service actions: start, stop, restart, reload, --install, --uninstall, --disable"))
		return 0
	}
	if commandFlagHelp(args, "--update") {
		_, _ = fmt.Fprintln(stdout, agentString(activeAgentLanguage, "agent.cli.update_help", "Update actions: check, yes"))
		return 0
	}
	args = normalizeOptionalUpdate(args)
	dirs := DefaultDirectories()
	opts := cliOptions{}
	flags := flag.NewFlagSet("postelyra-agent", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.configDir, "config", dirs.Config, "configuration directory")
	flags.StringVar(&opts.dataDir, "data", dirs.Data, "data directory")
	flags.StringVar(&opts.logDir, "log", dirs.Log, "log directory")
	flags.StringVar(&opts.server, "server", "", "server URL")
	flags.StringVar(&opts.address, "address", "", "SMTP listener address")
	flags.IntVar(&opts.port, "port", 0, "SMTP listener port")
	flags.StringVar(&opts.tokenFile, "token-file", "", "token file path or - for standard input")
	flags.StringVar(&opts.org, "org", "", "organization slug for an organization token")
	flags.StringVar(&opts.mode, "mode", "", "production, development, or debug")
	flags.BoolVar(&opts.debug, "debug", false, "enable debug mode")
	flags.StringVar(&opts.color, "color", "", "auto, on, or off")
	flags.StringVar(&opts.lang, "lang", "", "output language")
	flags.BoolVar(&opts.status, "status", false, "show health status")
	flags.StringVar(&opts.service, "service", "", "service action")
	flags.StringVar(&opts.update, "update", "", "check or install an update")
	flags.StringVar(&opts.shell, "shell", "", "print shell completions or initialization")
	showHelp := flags.Bool("help", false, "show help")
	flags.BoolVar(showHelp, "h", false, "show help")
	showVersion := flags.Bool("version", false, "show version")
	flags.BoolVar(showVersion, "v", false, "show version")
	if err := flags.Parse(args); err != nil {
		_, _ = fmt.Fprintln(stderr, agentString(activeAgentLanguage, "agent.cli.invalid_flags", "invalid command-line flags"))
		return 2
	}
	flags.Visit(func(value *flag.Flag) {
		switch value.Name {
		case "address":
			opts.addressSet = true
		case "port":
			opts.portSet = true
		}
	})
	if *showHelp {
		_, _ = fmt.Fprintln(stdout, agentString(activeAgentLanguage, "agent.cli.help", agentHelp))
		return 0
	}
	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "postelyra-agent %s\n", version)
		return 0
	}
	if flags.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, agentString(activeAgentLanguage, "agent.cli.too_many_commands", "agent accepts at most one subcommand"))
		return 2
	}
	command := ""
	if flags.NArg() == 1 {
		command = flags.Arg(0)
	}
	if opts.shell != "" {
		parts := strings.Fields(opts.shell)
		if len(parts) == 0 {
			return 2
		}
		if len(parts) == 1 && flags.NArg() == 1 {
			parts = append(parts, flags.Arg(0))
			command = ""
		}
		return printShell(stdout, stderr, parts)
	}
	if opts.service != "" {
		if opts.service == "--help" || opts.service == "help" {
			_, _ = fmt.Fprintln(stdout, agentString(activeAgentLanguage, "agent.cli.service_help", "Service actions: start, stop, restart, reload, --install, --uninstall, --disable"))
			return 0
		}
		binary, err := os.Executable()
		if err != nil {
			return fail(stderr, err)
		}
		if err := NewServiceManager().Action(context.Background(), opts.service, binary, opts.configDir, opts.dataDir, opts.logDir, dirs.PID); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	cfg, err := LoadConfig(opts.configDir)
	if err != nil {
		return fail(stderr, err)
	}
	if opts.server != "" {
		cfg.Server.Primary = opts.server
	}
	if opts.addressSet {
		cfg.SMTP.Address = opts.address
	}
	if opts.portSet {
		cfg.SMTP.Port = opts.port
	}
	if opts.org != "" {
		cfg.Auth.Org = opts.org
	}
	if opts.mode != "" {
		cfg.Mode = opts.mode
	}
	if opts.debug {
		cfg.Debug = true
		cfg.Mode = "debug"
	}
	if opts.color != "" {
		cfg.Output.Color = opts.color
	}
	if opts.lang != "" {
		cfg.Lang = opts.lang
	}
	if cfg.Lang == "auto" {
		cfg.Lang = languageFromEnvironment()
	}
	activeAgentLanguage = cfg.Lang
	if opts.tokenFile != "" {
		token, err := ReadTokenFile(opts.tokenFile, os.Stdin)
		if err != nil {
			return fail(stderr, err)
		}
		cfg.Auth.Token = token
	}
	if err := cfg.Validate(); err != nil {
		return fail(stderr, err)
	}
	if opts.update != "" {
		return runUpdate(cfg, opts.configDir, opts.dataDir, opts.logDir, version, opts.update, stdout, stderr)
	}
	if command == "register" {
		if cfg.Auth.Token == "" {
			return fail(stderr, errors.New("register requires --token-file or POSTELYRA_AGENT_TOKEN"))
		}
		if err := requireRoot(); err != nil {
			return fail(stderr, err)
		}
		return runEnroll(cfg, opts.configDir, opts.dataDir, opts.logDir, version, stdout, stderr)
	}
	if command == "test" {
		return runTest(cfg, stdout, stderr)
	}
	if command != "" && command != "status" {
		_, _ = fmt.Fprintln(stderr, agentFormat(activeAgentLanguage, "agent.cli.unknown_command", "unknown subcommand {command}", map[string]string{"command": command}))
		return 2
	}
	if opts.status {
		return runStatus(cfg, opts.dataDir, stdout, stderr)
	}
	if command == "status" {
		return runDetailedStatus(cfg, opts.dataDir, version, stdout, stderr)
	}
	if cfg.Auth.Token == "" {
		return fail(stderr, errors.New("agent is not enrolled; run register with a scoped token"))
	}
	if err := prepareAgentDirectories(dirs); err != nil {
		return fail(stderr, err)
	}
	state, err := OpenState(opts.dataDir)
	if err != nil {
		return fail(stderr, err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			exitCode = fail(stderr, fmt.Errorf("close agent state: %w", err))
		}
	}()
	pidPath := dirs.PID
	removePID, err := acquirePIDFile(pidPath)
	if err != nil {
		return fail(stderr, err)
	}
	defer removePID()
	logConfig := cfg.Log
	if logConfig.File == "" {
		logConfig.File = filepath.Join(opts.logDir, "agent.log")
	}
	logger, err := OpenAgentLogger(logConfig, opts.logDir)
	if err != nil {
		return fail(stderr, err)
	}
	if err := repairAgentOwnership(dirs); err != nil {
		_ = logger.Close()
		return fail(stderr, err)
	}
	defer func() {
		if err := logger.Close(); err != nil {
			exitCode = fail(stderr, fmt.Errorf("close agent logger: %w", err))
		}
	}()
	runtime := &Runtime{Config: cfg, ConfigDir: opts.configDir, State: state, Version: version, Logger: logger}
	if err := printAgentBanner(cfg, version); err != nil {
		return fail(stderr, err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := runtime.Start(ctx); err != nil && !errors.Is(err, context.Canceled) {
		if errors.Is(err, ErrRestartForUpdate) {
			return 75
		}
		return fail(stderr, err)
	}
	return 0
}

func runEnroll(cfg Config, configDir, dataDir, logDir, version string, stdout, stderr io.Writer) (exitCode int) {
	if err := ensurePrivateDirectory(configDir); err != nil {
		return fail(stderr, err)
	}
	if err := ensurePrivateDirectory(dataDir); err != nil {
		return fail(stderr, err)
	}
	state, err := OpenState(dataDir)
	if err != nil {
		return fail(stderr, err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			exitCode = fail(stderr, fmt.Errorf("close agent state: %w", err))
		}
	}()
	runtime := &Runtime{Config: cfg, ConfigDir: configDir, State: state, Version: version}
	ctx := context.Background()
	if err := runtime.Enroll(ctx, cfg.Auth.Token); err != nil {
		return fail(stderr, err)
	}
	_, _ = fmt.Fprintln(stdout, agentString(cfg.Lang, "agent.cli.registration_completed", "Agent registration completed."))
	binary, err := os.Executable()
	if err != nil {
		return fail(stderr, err)
	}
	dirs := DefaultDirectories()
	if err := NewServiceManager().Action(ctx, "--install", binary, configDir, dataDir, logDir, dirs.PID); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func runTest(cfg Config, stdout, stderr io.Writer) int {
	if cfg.Server.Primary == "" {
		return fail(stderr, errors.New("server.primary is not configured"))
	}
	if cfg.Auth.Token == "" {
		return fail(stderr, errors.New("test requires an enrolled agent token"))
	}
	client, err := NewClient(cfg, cfg.Auth.Token)
	if err != nil {
		return fail(stderr, err)
	}
	_, err = client.Healthz(context.Background(), cfg.Server.Primary)
	if err != nil {
		return fail(stderr, errors.New("server health check failed"))
	}
	if _, err := client.Policy(context.Background(), 0); err != nil {
		return fail(stderr, errors.New("agent authentication or registration check failed"))
	}
	_, _ = fmt.Fprintln(stdout, agentString(cfg.Lang, "agent.cli.connection_healthy", "Server connection, authentication, and registration are healthy."))
	return 0
}

func runStatus(cfg Config, dataDir string, stdout, stderr io.Writer) (exitCode int) {
	state, err := OpenState(dataDir)
	if err != nil {
		return fail(stderr, err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			exitCode = fail(stderr, fmt.Errorf("close agent state: %w", err))
		}
	}()
	if _, err := state.Get("agent_id"); err != nil {
		return fail(stderr, errors.New("agent is not enrolled"))
	}
	runtime := Runtime{Config: cfg, State: state}
	status, err := runtime.Status(context.Background())
	if err != nil {
		return fail(stderr, err)
	}
	queueCount, _ := status["queue_count"].(int64)
	queueBytes, _ := status["queue_bytes"].(int64)
	_, _ = fmt.Fprintln(stdout, agentFormat(cfg.Lang, "agent.cli.mail_spool_status", "Agent mail spool: {count} messages, {bytes} bytes", map[string]string{"count": fmt.Sprint(queueCount), "bytes": fmt.Sprint(queueBytes)}))
	if _, err := state.Get("last_server_connection_at"); err != nil {
		_, _ = fmt.Fprintln(stdout, agentString(cfg.Lang, "agent.cli.waiting_for_server", "Waiting for server"))
		return 1
	}
	_, _ = fmt.Fprintln(stdout, agentString(cfg.Lang, "agent.cli.connected", "Connected"))
	return 0
}

func runDetailedStatus(cfg Config, dataDir, version string, stdout, stderr io.Writer) (result int) {
	state, err := OpenState(dataDir)
	if err != nil {
		return fail(stderr, err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			result = fail(stderr, err)
		}
	}()
	if _, err := state.Get("agent_id"); err != nil {
		return fail(stderr, errors.New("agent is not enrolled"))
	}
	hostname := cfg.Identity.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	spoolStats, spoolErr := state.MailSpoolStats()
	status := "Connected"
	if _, err := state.Get("last_server_connection_at"); err != nil {
		status = agentString(cfg.Lang, "agent.cli.waiting_for_server", "Waiting for server")
	}
	if spoolErr != nil {
		status = agentString(cfg.Lang, "agent.cli.degraded", "Degraded")
	}
	healthy := status == "Connected"
	if status == "Connected" {
		status = agentString(cfg.Lang, "agent.cli.connected", "Connected")
	}
	_, _ = fmt.Fprintln(stdout, agentFormat(cfg.Lang, "agent.cli.detail", "Agent: postelyra-agent {version}\nHostname: {hostname}\nServer: {server}\nStatus: {status}", map[string]string{"version": version, "hostname": hostname, "server": cfg.Server.Primary, "status": status}))
	if value, err := state.Get("last_server_connection_at"); err == nil {
		_, _ = fmt.Fprintln(stdout, agentFormat(cfg.Lang, "agent.cli.last_connection", "Last connection: {time}", map[string]string{"time": value}))
	}
	if value, err := state.Get("last_report_at"); err == nil {
		_, _ = fmt.Fprintln(stdout, agentFormat(cfg.Lang, "agent.cli.last_report", "Last report: {time}", map[string]string{"time": value}))
	} else {
		_, _ = fmt.Fprintln(stdout, agentString(cfg.Lang, "agent.cli.last_report_never", "Last report: never"))
	}
	if spoolErr == nil {
		_, _ = fmt.Fprintln(stdout, agentFormat(cfg.Lang, "agent.cli.mail_spool_status", "Agent mail spool: {count} messages, {bytes} bytes", map[string]string{"count": fmt.Sprint(spoolStats.MessageCount), "bytes": fmt.Sprint(spoolStats.StorageBytes)}))
	} else {
		_, _ = fmt.Fprintln(stderr, agentString(cfg.Lang, "agent.cli.mail_spool_unavailable", "Agent mail spool status is unavailable"))
	}
	if !healthy {
		return 1
	}
	return 0
}

func agentApplicationPaths(dirs Directories) *paths.Paths {
	appPaths := paths.GetDefaultPaths()
	appPaths.Config = dirs.Config
	appPaths.Data = dirs.Data
	appPaths.Log = dirs.Log
	appPaths.PID = dirs.PID
	appPaths.SSL = filepath.Join(dirs.Config, "ssl")
	appPaths.Security = filepath.Join(dirs.Data, "security")
	appPaths.DBDir = filepath.Join(dirs.Data, "db")
	return appPaths
}

func prepareAgentDirectories(dirs Directories) error {
	privileged := os.Geteuid() == 0
	appPaths := agentApplicationPaths(dirs)
	if privileged {
		if err := svcmgr.PrepareSystemAccount(dirs.Config, dirs.Data); err != nil {
			return fmt.Errorf("prepare Agent service identity: %w", err)
		}
	}
	if err := appPaths.EnsureAllDirs(privileged); err != nil {
		return fmt.Errorf("prepare Agent directories: %w", err)
	}
	if privileged {
		if err := svcmgr.ChownApplicationPaths(appPaths); err != nil {
			return fmt.Errorf("repair Agent directory ownership: %w", err)
		}
	}
	return nil
}

func repairAgentOwnership(dirs Directories) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if err := svcmgr.ChownApplicationPaths(agentApplicationPaths(dirs)); err != nil {
		return fmt.Errorf("repair Agent file ownership: %w", err)
	}
	return nil
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("agent registration requires elevated privileges to prepare its service identity")
	}
	return nil
}

func fail(stderr io.Writer, err error) int {
	message := err.Error()
	var localized *agentUserError
	if errors.As(err, &localized) {
		message = localized.localized(activeAgentLanguage)
	} else {
		key := "agent.cli.error." + agentErrorSlug(message)
		if translated := i18n.Translate(activeAgentLanguage, key); translated != key {
			message = translated
		}
	}
	_, _ = fmt.Fprintf(stderr, "postelyra-agent: %s\n", message)
	return 1
}
func agentString(lang, key, fallback string) string {
	value := i18n.Translate(lang, key)
	if value == key {
		return fallback
	}
	return value
}
func agentFormat(lang, key, fallback string, args map[string]string) string {
	if i18n.Translate(lang, key) != key {
		return i18n.TranslateFormat(lang, key, args)
	}
	for name, replacement := range args {
		fallback = strings.ReplaceAll(fallback, "{"+name+"}", replacement)
	}
	return fallback
}
func languageFromEnvironment() string {
	language := strings.TrimSpace(os.Getenv("LANG"))
	if index := strings.IndexAny(language, "_."); index >= 0 {
		language = language[:index]
	}
	if language == "" {
		return "en"
	}
	return language
}
func agentErrorSlug(message string) string {
	var result strings.Builder
	separator := false
	for _, r := range strings.ToLower(message) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if separator && result.Len() > 0 {
				result.WriteByte('_')
			}
			separator = false
			result.WriteRune(r)
		} else {
			separator = true
		}
	}
	return result.String()
}
func printAgentBanner(cfg Config, version string) error {
	hostname := cfg.Identity.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	server := strings.TrimPrefix(strings.TrimPrefix(cfg.Server.Primary, "https://"), "http://")
	mode := cfg.Mode
	if mode == "" {
		mode = "production"
	}
	runningUser, runningGroup := "root", "root"
	if current, err := user.Current(); err == nil {
		runningUser = current.Username
		runningGroup = current.Gid
		if record, err := user.LookupGroupId(current.Gid); err == nil {
			runningGroup = record.Name
		}
	}
	started := time.Now().Format("January 02, 2006 at 15:04:05 MST")
	tags := strings.Join(cfg.Identity.Tags, ", ")
	if tags == "" {
		tags = "none"
	}
	labels := map[string]string{"mode": mode, "user": runningUser, "group": runningGroup, "server": server, "hostname": hostname, "tags": tags, "time": started}
	modeLine := i18n.TranslateFormat(cfg.Lang, "agent.banner.mode", labels)
	runningLine := i18n.TranslateFormat(cfg.Lang, "agent.banner.running_as", labels)
	serverLine := i18n.TranslateFormat(cfg.Lang, "agent.banner.server", labels)
	hostnameLine := i18n.TranslateFormat(cfg.Lang, "agent.banner.hostname", labels)
	tagsLine := i18n.TranslateFormat(cfg.Lang, "agent.banner.tags", labels)
	waitingLine := i18n.Translate(cfg.Lang, "agent.banner.waiting")
	startedLine := i18n.TranslateFormat(cfg.Lang, "agent.banner.started", labels)
	forceColor := (*bool)(nil)
	if cfg.Output.Color != "auto" {
		value, err := config.ParseBool(cfg.Output.Color, false)
		if err == nil {
			forceColor = &value
		}
	}
	output.ConfigureEmoji(cfg.Output.Emoji)
	b := banner.Banner{Groups: [][]banner.Line{
		{{Icon: "🚀", Plain: fmt.Sprintf("postelyra-agent: %s", version)}, {Icon: "🔒", Plain: modeLine}, {Icon: "👤", Plain: runningLine}, {Icon: "📡", Plain: serverLine}},
		{{Icon: "🏷️", Plain: hostnameLine}, {Icon: "🏷️", Plain: tagsLine}},
		{{Icon: "⚠️", Plain: waitingLine}},
	}, Micro: "postelyra-agent " + hostname + " → " + server, After: []string{startedLine}, ForceColor: forceColor}
	return banner.Print(b)
}

func printShell(stdout, stderr io.Writer, args []string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stdout, agentString(languageFromEnvironment(), "agent.cli.shell_usage", "Usage: postelyra-agent --shell completions|init [SHELL]"))
		return 2
	}
	shell := ""
	if len(args) > 1 {
		shell = args[1]
	} else {
		shell = filepath.Base(os.Getenv("SHELL"))
	}
	if args[0] == "init" {
		switch shell {
		case "bash", "zsh":
			_, _ = fmt.Fprintf(stdout, "eval \"$(postelyra-agent --shell completions %s)\"\n", shell)
		case "fish":
			_, _ = fmt.Fprintln(stdout, "postelyra-agent --shell completions fish | source")
		case "powershell", "pwsh":
			_, _ = fmt.Fprintln(stdout, "Invoke-Expression (& postelyra-agent --shell completions powershell)")
		case "sh", "dash", "ksh":
			_, _ = fmt.Fprintln(stdout, "postelyra-agent() { command postelyra-agent \"$@\"; }")
		default:
			_, _ = fmt.Fprintln(stderr, agentString(languageFromEnvironment(), "agent.cli.init_shells", "supported init shells: bash, zsh, fish, powershell, pwsh, sh, dash, ksh"))
			return 2
		}
		return 0
	}
	if args[0] != "completions" {
		_, _ = fmt.Fprintln(stderr, agentString(languageFromEnvironment(), "agent.cli.shell_action_invalid", "expected completions or init"))
		return 2
	}
	switch shell {
	case "bash":
		_, _ = fmt.Fprintln(stdout, "complete -W 'status test register --help --version --config --data --log --server --address --port --token-file --org --mode --debug --color --lang --status --service --update' postelyra-agent")
	case "zsh":
		_, _ = fmt.Fprintln(stdout, "#compdef postelyra-agent\n_arguments '*:command:(status test register --help --version --config --data --log --server --address --port --token-file --org --mode --debug --color --lang --status --service --update)'")
	case "fish":
		_, _ = fmt.Fprintln(stdout, "complete -c postelyra-agent -f -a 'status test register'")
		_, _ = fmt.Fprintln(stdout, "complete -c postelyra-agent -l address -r")
		_, _ = fmt.Fprintln(stdout, "complete -c postelyra-agent -l port -r")
	case "powershell", "pwsh":
		_, _ = fmt.Fprintln(stdout, "Register-ArgumentCompleter -CommandName postelyra-agent -ScriptBlock { param($wordToComplete) @('status','test','register','--help','--version','--config','--data','--log','--server','--address','--port','--token-file','--org','--mode','--debug','--color','--lang','--status','--service','--update') | Where-Object { $_ -like \"$wordToComplete*\" } }")
	default:
		_, _ = fmt.Fprintln(stderr, agentString(languageFromEnvironment(), "agent.cli.completion_shells", "supported completion shells: bash, zsh, fish, powershell, pwsh"))
		return 2
	}
	return 0
}

func commandFlagHelp(args []string, flag string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && (args[i+1] == "--help" || args[i+1] == "-h") {
			return true
		}
	}
	return false
}

func normalizeOptionalUpdate(args []string) []string {
	result := make([]string, 0, len(args)+1)
	for i, value := range args {
		result = append(result, value)
		if value == "--update" && (i+1 == len(args) || strings.HasPrefix(args[i+1], "-")) {
			result[len(result)-1] = "--update=check"
		}
	}
	return result
}

const agentHelp = `Postelyra mail node agent

Usage: postelyra-agent [flags] [status|test|register]

Commands:
  status      Show agent status
  test        Test server connection and authentication
  register    Register with a server using a scoped token

Flags:
  -h, --help
  -v, --version
  --shell completions|init [SHELL]
  --config DIR --data DIR --log DIR
  --server URL --address IP --port PORT
  --token-file PATH|- --org SLUG
  --mode production|development|debug --debug
  --color auto|on|off --lang CODE --status
  --service start|restart|stop|reload|--install|--uninstall|--disable
  --update [check|yes]

Shells: completion bash, zsh, fish, powershell, pwsh; init also supports sh, dash, ksh.
`
