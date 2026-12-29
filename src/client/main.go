package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/common/output"
	"github.com/webappsgo/postelyra/src/common/theme"
	"github.com/webappsgo/postelyra/src/config"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

const projectName = "postelyra"
const internalOrg = "webappsgo"
const internalName = "postelyra"

var (
	Version          = "dev"
	CommitID         = "unknown"
	BuildDate        = "unknown"
	OfficialSite     = ""
	name             = filepath.Base(os.Args[0])
	clientForceColor *bool
	clientLanguage   string
)

type cliConfig struct {
	runtimeServer   string `yaml:"-"`
	addressRejected bool   `yaml:"-"`
	Server          struct {
		Primary       string    `yaml:"primary"`
		Cluster       []string  `yaml:"cluster"`
		AdminPath     string    `yaml:"admin_path"`
		APIVersion    string    `yaml:"api_version"`
		Timeout       string    `yaml:"timeout"`
		LastDiscovery time.Time `yaml:"last_discovery,omitempty"`
	} `yaml:"server"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
	Output struct {
		Format string `yaml:"format"`
		Color  string `yaml:"color"`
		Emoji  string `yaml:"emoji"`
	} `yaml:"output"`
	Update struct {
		Auto bool `yaml:"auto"`
	} `yaml:"update"`
	Display struct {
		Mode string `yaml:"mode"`
	} `yaml:"display"`
	Lang     string `yaml:"lang"`
	Defaults struct {
		Lang string `yaml:"lang"`
	} `yaml:"defaults"`
}

type flags struct {
	server, token, tokenFile, configFile, output, color, language, user string
	admin, adminPath, shell                                             string
	debug                                                               bool
	colorSet, useColor                                                  bool
	update                                                              string
	updateSet                                                           bool
}

type clusterSession struct {
	primaryUnavailableSince time.Time
	preferred               string
	preferredSuccesses      int
}

type responseEnvelope struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error string          `json:"error"`
	Code  string          `json:"code"`
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		language := clientLanguage
		if language == "" {
			language = resolveHelpLanguage(os.Args[1:])
		}
		if output.ColorEnabledForTTY(term.IsTerminal(int(os.Stdout.Fd())) && term.IsTerminal(int(os.Stderr.Fd())), clientForceColor) {
			fmt.Fprintf(os.Stderr, "\x1b[38;5;%sm%s: %v\x1b[0m\n", theme.TerminalPaletteDark.Error, cliTranslate(language, "error_prefix"), err)
		} else {
			fmt.Fprintf(os.Stderr, "%s: %v\n", cliTranslate(language, "error_prefix"), err)
		}
		os.Exit(exitCode(err))
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runWithSession(args, stdin, stdout, stderr, &clusterSession{})
}

func runWithSession(args []string, stdin io.Reader, stdout, stderr io.Writer, session *clusterSession) (resultErr error) {
	language := resolveHelpLanguage(args)
	clientLanguage = language
	defer func() {
		if resultErr != nil {
			resultErr = localizeClientError(resultErr, language)
		}
	}()
	clientForceColor = nil
	output.ConfigureColor(nil)
	output.ConfigureEmoji(nil)
	helpLanguage := resolveHelpLanguage(args)
	if shell, ok := shellHelpRequested(args); ok {
		return printShellHelp(stdout, shell, helpLanguage)
	}
	if help, ok := adminHelpRequested(args); ok {
		return printAdminHelp(stdout, help, helpLanguage)
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f flags
	var showHelp, showVersion bool
	flagLanguage := resolveHelpLanguage(args)
	fs.BoolVar(&showHelp, "help", false, cliTranslate(flagLanguage, "flag_help"))
	fs.BoolVar(&showHelp, "h", false, cliTranslate(flagLanguage, "flag_help"))
	fs.BoolVar(&showVersion, "version", false, cliTranslate(flagLanguage, "flag_version"))
	fs.BoolVar(&showVersion, "v", false, cliTranslate(flagLanguage, "flag_version"))
	fs.StringVar(&f.server, "server", "", cliTranslate(flagLanguage, "flag_server"))
	fs.StringVar(&f.token, "token", "", cliTranslate(flagLanguage, "flag_token"))
	fs.StringVar(&f.tokenFile, "token-file", "", cliTranslate(flagLanguage, "flag_token_file"))
	fs.StringVar(&f.configFile, "config", "", cliTranslate(flagLanguage, "flag_config"))
	fs.StringVar(&f.output, "output", "", cliTranslate(flagLanguage, "flag_output"))
	fs.StringVar(&f.color, "color", "auto", cliTranslate(flagLanguage, "flag_color"))
	fs.StringVar(&f.language, "lang", "", cliTranslate(flagLanguage, "flag_language"))
	fs.StringVar(&f.user, "user", "", cliTranslate(flagLanguage, "flag_user"))
	fs.StringVar(&f.admin, "admin", "", cliTranslate(flagLanguage, "flag_admin"))
	fs.StringVar(&f.adminPath, "admin-path", "", cliTranslate(flagLanguage, "flag_admin_path"))
	fs.StringVar(&f.shell, "shell", "", cliTranslate(flagLanguage, "flag_shell"))
	fs.BoolVar(&f.debug, "debug", false, cliTranslate(flagLanguage, "flag_debug"))
	fs.StringVar(&f.update, "update", "", cliTranslate(flagLanguage, "flag_update"))
	fs.Usage = func() { printHelp(stdout, helpLanguage) }
	if err := fs.Parse(normalizeUpdateArgs(args)); err != nil {
		return usageError{err}
	}
	fs.Visit(func(current *flag.Flag) {
		switch current.Name {
		case "color":
			f.colorSet = true
		case "update":
			f.updateSet = true
		}
	})
	if showVersion {
		if err := writeClientVersion(stdout); err != nil {
			return fmt.Errorf("write client version: %w", err)
		}
		return nil
	}
	if showHelp || helpFlag(args) {
		printHelp(stdout, helpLanguage)
		return nil
	}
	if f.shell != "" {
		return handleShellCommand(f.shell, fs.Args(), stdout)
	}
	if command := fs.Args(); len(command) > 0 && command[0] == "__complete" {
		return printCompletionCandidates(stdout, command[1:])
	}
	if !strings.EqualFold(f.color, "auto") {
		if _, err := config.ParseBool(f.color, false); err != nil {
			language := resolveClientLanguage(f.language, "", os.Getenv("LC_ALL"), os.Getenv("LANG"))
			return usageError{errors.New(cliTranslate(language, "error_color_mode"))}
		}
	}

	cfgPath := f.configFile
	if cfgPath == "" {
		var err error
		cfgPath, err = defaultConfigPath()
		if err != nil {
			return fmt.Errorf("resolve CLI config path: %w", err)
		}
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	previousLogger := slog.Default()
	if f.debug {
		slog.SetDefault(slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_DEBUG")); value != "" {
		if enabled, parseErr := config.ParseBool(value, false); parseErr == nil && enabled {
			slog.SetDefault(slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
		}
	}
	defer slog.SetDefault(previousLogger)
	configuredLanguage := cfg.Defaults.Lang
	if configuredLanguage == "" {
		configuredLanguage = cfg.Lang
	}
	f.language = resolveClientLanguage(f.language, configuredLanguage, os.Getenv("LC_ALL"), os.Getenv("LANG"))
	language = f.language
	clientLanguage = f.language
	environmentColor, hasEnvironmentColor := os.LookupEnv("POSTELYRA_OUTPUT_COLOR")
	configuredColor, forceColor, err := resolveClientColor(f.colorSet, f.color, environmentColor, hasEnvironmentColor, cfg.Output.Color)
	if err != nil {
		return err
	}
	output.ConfigureColor(configuredColor)
	emojiPreference, err := resolveClientEmoji(os.Getenv("POSTELYRA_OUTPUT_EMOJI"), cfg.Output.Emoji)
	if err != nil {
		return err
	}
	output.ConfigureEmoji(emojiPreference)
	clientForceColor = forceColor
	f.useColor = output.ColorEnabledForTTY(writerIsTTY(stdout), forceColor)
	if session == nil {
		session = &clusterSession{}
	}
	commandNeedsServer := len(fs.Args()) > 0 && fs.Args()[0] != "login" && fs.Args()[0] != "logout"
	if f.updateSet {
		commandNeedsServer = true
	}
	if err := resolveServerAddress(f, cfgPath, cfg, session, f.language, commandNeedsServer); err != nil {
		return err
	}
	environmentFormat := strings.TrimSpace(os.Getenv("POSTELYRA_OUTPUT_FORMAT"))
	if f.output == "" && environmentFormat != "" {
		f.output = environmentFormat
	}
	if f.output == "" {
		f.output = cfg.Output.Format
	}
	if f.output == "" {
		f.output = "table"
	}
	if f.output != "json" && f.output != "table" && f.output != "plain" {
		return usageError{errors.New(cliTranslateFormat(f.language, "error_output_format", map[string]string{"format": f.output}))}
	}
	writeResult := func(data []byte) error {
		return writeResponse(stdout, data, f.output, f.useColor)
	}
	command := fs.Args()
	if f.updateSet {
		if f.update != "check" && f.update != "yes" {
			return usageError{fmt.Errorf("unsupported client update command %q; use check or yes", f.update)}
		}
		if err := runClientUpdate(f.update, cfg, cfgPath, f, stdin, stdout, true); err != nil {
			return err
		}
		return nil
	}
	if err := runClientUpdate("", cfg, cfgPath, f, stdin, stdout, false); err != nil {
		return err
	}
	if len(command) == 0 {
		if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			return usageError{errors.New(cliTranslate(f.language, "error_interactive_terminal"))}
		}
		mode := cfg.Display.Mode
		if mode == "" {
			mode = "auto"
		}
		if mode != "auto" && mode != "tui" && mode != "gui" {
			return errors.New(cliTranslateFormat(f.language, "error_display_mode", map[string]string{"mode": mode}))
		}
		if mode == "gui" {
			return errors.New(cliTranslate(f.language, "error_gui_unavailable"))
		}
		width, _, sizeErr := term.GetSize(int(os.Stdout.Fd()))
		if clientPrimary(cfg) == "" && (os.Getenv("TERM") == "dumb" || sizeErr != nil || width < 40) {
			return runInlineWizard(stdin, stdout, cfgPath, cfg, f.configFile != "", f.language)
		}
		return runTUI(cfgPath, cfg, f)
	}
	if command[0] == "logout" {
		cfg.Auth.Token = ""
		if err := saveConfig(cfgPath, cfg); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(filepath.Dir(cfgPath), "token"))
		if _, err := fmt.Fprintln(stdout, cliTranslate(f.language, "tui_logged_out")); err != nil {
			return fmt.Errorf("write logout result: %w", err)
		}
		return nil
	}
	token, err := resolveToken(f, cfg, cfgPath)
	if err != nil {
		return err
	}

	client := apiClient{cfg: cfg, cfgPath: cfgPath, token: token, user: f.user, timeout: configuredTimeout(cfg), language: f.language, session: session}
	if f.admin != "" {
		return runAdminCommand(append([]string{f.admin}, command...), cfg, clientForAdmin(cfg, f, cfgPath, token, session), stdout, f.useColor)
	}
	switch command[0] {
	case "help":
		printHelp(stdout, f.language)
		return nil
	case "login":
		return login(stdin, stdout, stderr, cfgPath, cfg, client, f.language)
	case "status", "test":
		resource := "server/healthz"
		if len(command) == 1 && command[0] == "test" {
			resource = "server/about"
		}
		data, _, err := client.request(context.Background(), http.MethodGet, apiPath(cfg, resource), nil)
		if err != nil {
			return err
		}
		return writeResult(data)
	case "list":
		if len(command) != 2 {
			return usageError{errors.New("usage: list RESOURCE")}
		}
		resource, err := resourcePath(command[1], f.user)
		if err != nil {
			return usageError{err}
		}
		data, _, err := client.request(context.Background(), http.MethodGet, apiPath(cfg, resource), nil)
		if err != nil {
			return err
		}
		return writeResult(data)
	case "get":
		if len(command) != 3 {
			return usageError{errors.New("usage: get RESOURCE ID")}
		}
		resource, err := resourcePath(command[1], f.user)
		if err != nil {
			return usageError{err}
		}
		data, _, err := client.request(context.Background(), http.MethodGet, apiPath(cfg, resource+"/"+url.PathEscape(command[2])), nil)
		if err != nil {
			return err
		}
		return writeResult(data)
	case "create", "update":
		return runWriteCommand(command, f, cfg, client, stdout)
	case "delete":
		if len(command) != 3 {
			return usageError{errors.New("usage: delete RESOURCE ID")}
		}
		resource, err := resourcePath(command[1], f.user)
		if err != nil {
			return usageError{err}
		}
		data, _, err := client.request(context.Background(), http.MethodDelete, apiPath(cfg, resource+"/"+url.PathEscape(command[2])), nil)
		if err != nil {
			return err
		}
		return writeResult(data)
	default:
		return usageError{fmt.Errorf("unknown command %q", command[0])}
	}
}

func writeClientVersion(w io.Writer) error {
	commit := CommitID
	if len(commit) > 7 {
		commit = commit[:7]
	}
	_, err := fmt.Fprintf(w, "%s %s (%s)\nBuilt: %s\nGo: %s\nOS/Arch: %s/%s\n",
		name, Version, commit, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return err
}

func printHelp(w io.Writer, languages ...string) {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	message := i18n.TranslateFormat(language, "cli.help_body", map[string]string{
		"name": name, "version": Version,
	})
	if _, err := fmt.Fprint(w, message); err != nil {
		slog.Error("write client help", "error", err)
	}
}

func clientForAdmin(cfg *cliConfig, f flags, cfgPath, token string, session *clusterSession) apiClient {
	if f.adminPath != "" {
		cfg.Server.AdminPath = f.adminPath
	}
	if cfg.Server.AdminPath == "" {
		cfg.Server.AdminPath = "administration"
	}
	return apiClient{cfg: cfg, cfgPath: cfgPath, token: token, user: f.user, timeout: configuredTimeout(cfg), language: f.language, session: session}
}

func resolveClientLanguage(flagValue, configured, localAll, langEnv string) string {
	for _, value := range []string{flagValue, configured, localAll, langEnv} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		locale := strings.ReplaceAll(strings.SplitN(strings.TrimSpace(value), ".", 2)[0], "_", "-")
		return i18n.ParseAcceptLanguage(locale)
	}
	return "en"
}

func helpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--help" || arg == "-h" {
			return true
		}
	}
	return false
}

func languageFlag(args []string) string {
	for index, arg := range args {
		if strings.HasPrefix(arg, "--lang=") {
			return strings.TrimPrefix(arg, "--lang=")
		}
		if arg == "--lang" && index+1 < len(args) {
			return args[index+1]
		}
	}
	return ""
}

func resolveHelpLanguage(args []string) string {
	return resolveClientLanguage(languageFlag(args), "", os.Getenv("LC_ALL"), os.Getenv("LANG"))
}

type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func exitCode(err error) int {
	var usage usageError
	if errors.As(err, &usage) {
		return 2
	}
	var apiErr apiError
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusUnauthorized || apiErr.Code == "TOKEN_REVOKED" || apiErr.Code == "TOKEN_EXPIRED") {
		return 77
	}
	return 1
}

func resolveClientColor(cliSet bool, cliMode, environmentMode string, hasEnvironmentMode bool, configMode string) (*bool, *bool, error) {
	mode := configMode
	if hasEnvironmentMode {
		mode = environmentMode
	}
	if cliSet {
		mode = cliMode
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "auto"
	}
	if strings.EqualFold(mode, "auto") {
		return nil, nil, nil
	}
	configured, err := config.ParseBool(mode, false)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid output.color %q; choose auto or a truthy/falsey boolean value", mode)
	}
	var forced *bool
	if cliSet {
		forced = &configured
	}
	return &configured, forced, nil
}

func resolveClientEmoji(environmentMode, configMode string) (*bool, error) {
	value := strings.TrimSpace(configMode)
	if strings.TrimSpace(environmentMode) != "" {
		value = strings.TrimSpace(environmentMode)
	}
	if strings.EqualFold(value, "auto") {
		return nil, nil
	}
	if value == "" {
		return nil, nil
	}
	parsed, err := config.ParseBool(value, false)
	if err != nil {
		return nil, fmt.Errorf("invalid output.emoji preference: %w", err)
	}
	return &parsed, nil
}

func writerIsTTY(writer io.Writer) bool {
	file, ok := writer.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func defaultConfigPath() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, internalOrg, internalName, "cli.yml"), nil
}

func loadConfig(path string) (*cliConfig, error) {
	cfg := &cliConfig{}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg.Server.APIVersion = "v1"
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect CLI config permissions: %w", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("CLI config %s has unsafe permissions %04o; run chmod 0600 %q", path, info.Mode().Perm(), path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CLI config: %w", err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse CLI config: %w", err)
	}
	if cfg.Server.APIVersion == "" {
		cfg.Server.APIVersion = "v1"
	}
	return cfg, nil
}

func saveConfig(path string, cfg *cliConfig) error {
	if cfg.Server.APIVersion == "" {
		cfg.Server.APIVersion = "v1"
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode CLI config: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create CLI config directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("protect CLI config directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cli-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create CLI config file: %w", err)
	}
	tmpPath := tmp.Name()
	defer common.RemoveOnReturn(tmpPath, "remove temporary CLI config")
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace CLI config: %w", err)
	}
	return os.Chmod(path, 0600)
}

func resolveToken(f flags, cfg *cliConfig, cfgPath string) (string, error) {
	if f.token != "" {
		return f.token, nil
	}
	if f.tokenFile != "" {
		return readTokenFile(f.tokenFile)
	}
	if token := strings.TrimSpace(os.Getenv(strings.ToUpper(projectName) + "_TOKEN")); token != "" {
		return token, nil
	}
	if cfg.Auth.Token != "" {
		return cfg.Auth.Token, nil
	}
	if cfg.Auth.TokenFile != "" {
		tokenPath := cfg.Auth.TokenFile
		if !filepath.IsAbs(tokenPath) {
			tokenPath = filepath.Join(filepath.Dir(cfgPath), tokenPath)
		}
		return readTokenFile(tokenPath)
	}
	token, err := readTokenFile(filepath.Join(filepath.Dir(cfgPath), "token"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return token, err
}

func readTokenFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("inspect token file: %w", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("token file %s has unsafe permissions %04o; run chmod 0600 %q", path, info.Mode().Perm(), path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("token file is empty")
	}
	return token, nil
}

func validateServerURL(raw string, languages ...string) error {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	parsed, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return errors.New(cliTranslate(language, "error_server_url_absolute"))
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New(cliTranslate(language, "error_server_url_unsafe"))
	}
	return nil
}

func configuredTimeout(cfg *cliConfig) time.Duration {
	configured := cfg.Server.Timeout
	if environment := strings.TrimSpace(os.Getenv("POSTELYRA_SERVER_TIMEOUT")); environment != "" {
		configured = environment
	}
	if configured != "" {
		if timeout, err := time.ParseDuration(configured); err == nil && timeout > 0 && timeout <= 5*time.Minute {
			return timeout
		}
	}
	return 30 * time.Second
}

type apiClient struct {
	cfg      *cliConfig
	cfgPath  string
	token    string
	user     string
	timeout  time.Duration
	language string
	session  *clusterSession
}

type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e apiError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("server returned HTTP %d", e.Status)
}

func (c *apiClient) request(ctx context.Context, method, path string, body []byte) (json.RawMessage, int, error) {
	primary := clientPrimary(c.cfg)
	if primary == "" {
		return nil, 0, errors.New(cliTranslate(c.language, "error_no_server"))
	}
	if !strings.HasSuffix(path, "/server/healthz") {
		c.refreshCluster(ctx)
	}
	baseURLs := append([]string{strings.TrimRight(primary, "/")}, c.cfg.Server.Cluster...)
	if c.session != nil && c.session.preferred != "" {
		baseURLs = append([]string{c.session.preferred}, baseURLs...)
	}
	var lastErr error
	for _, base := range uniqueURLs(baseURLs) {
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			return nil, 0, err
		}
		request.Header.Set("Accept", "application/json")
		if c.language != "" {
			request.Header.Set("Accept-Language", c.language)
		}
		request.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
		if len(body) != 0 {
			request.Header.Set("Content-Type", "application/json")
		}
		if c.token != "" {
			request.Header.Set("Authorization", "Bearer "+c.token)
		}
		client := &http.Client{Timeout: c.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Do(request)
		if err != nil {
			lastErr = err
			c.noteNodeFailure(base)
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 8<<20))
		common.CloseOnReturn(response.Body, "close API response body")
		if readErr != nil {
			lastErr = readErr
			c.noteNodeFailure(base)
			continue
		}
		var envelope responseEnvelope
		_ = json.Unmarshal(data, &envelope)
		if c.token != "" && response.StatusCode == http.StatusUnauthorized && invalidClientTokenCode(envelope.Code) {
			c.clearToken()
			return nil, response.StatusCode, apiError{Status: response.StatusCode, Code: envelope.Code, Message: cliTranslate(c.language, "error_token_revoked")}
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			message := envelope.Error
			if message == "" {
				message = envelope.Code
			}
			if message == "" {
				message = strings.TrimSpace(string(data))
			}
			requestErr := apiError{Status: response.StatusCode, Code: envelope.Code, Message: message}
			if response.StatusCode >= http.StatusInternalServerError {
				lastErr = requestErr
				c.noteNodeFailure(base)
				continue
			}
			return nil, response.StatusCode, requestErr
		}
		c.noteNodeSuccess(base)
		if strings.HasSuffix(path, "/server/healthz") {
			c.updateCluster(data)
		}
		if len(envelope.Data) != 0 {
			return envelope.Data, response.StatusCode, nil
		}
		return json.RawMessage(data), response.StatusCode, nil
	}
	return nil, 0, fmt.Errorf("cannot reach postelyra server at any of %d configured URLs (last error: %v)", len(uniqueURLs(baseURLs)), lastErr)
}

type clusterHealth struct {
	Primary string   `json:"primary"`
	Nodes   []string `json:"nodes"`
}

type clientHealth struct {
	Cluster clusterHealth `json:"cluster"`
}

func (c *apiClient) refreshCluster(ctx context.Context) {
	if c.cfg.Server.LastDiscovery.After(time.Now().Add(-30 * time.Minute)) {
		return
	}
	for _, base := range uniqueURLs(append([]string{clientPrimary(c.cfg)}, c.cfg.Server.Cluster...)) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+apiPath(c.cfg, "server/healthz"), nil)
		if err != nil {
			continue
		}
		request.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
		request.Header.Set("Accept", "application/json")
		if c.language != "" {
			request.Header.Set("Accept-Language", c.language)
		}
		response, err := (&http.Client{Timeout: c.timeout}).Do(request)
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		common.CloseOnReturn(response.Body, "close cluster discovery response")
		if readErr != nil || response.StatusCode < 200 || response.StatusCode >= 300 {
			continue
		}
		c.updateCluster(data)
		return
	}
}

func (c *apiClient) updateCluster(data []byte) {
	clusterData := data
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return
	}
	if _, ok := fields["cluster"]; !ok {
		var envelope responseEnvelope
		if json.Unmarshal(data, &envelope) != nil || len(envelope.Data) == 0 || json.Unmarshal(envelope.Data, &fields) != nil {
			return
		}
		if _, ok := fields["cluster"]; !ok {
			return
		}
		clusterData = envelope.Data
	}
	var health clientHealth
	if err := json.Unmarshal(clusterData, &health); err != nil {
		return
	}
	nodes := make([]string, 0, len(health.Cluster.Nodes))
	for _, node := range health.Cluster.Nodes {
		node = strings.TrimRight(strings.TrimSpace(node), "/")
		if node != "" && validateServerURL(node) == nil && node != strings.TrimRight(clientPrimary(c.cfg), "/") {
			nodes = append(nodes, node)
		}
	}
	c.cfg.Server.Cluster = uniqueURLs(nodes)
	c.cfg.Server.LastDiscovery = time.Now().UTC()
	if c.cfgPath != "" {
		if err := saveConfig(c.cfgPath, c.cfg); err != nil {
			slog.Warn("save discovered cluster nodes", "error", err)
		}
	}
}

func (c *apiClient) noteNodeFailure(base string) {
	if c.session == nil || base != strings.TrimRight(clientPrimary(c.cfg), "/") {
		return
	}
	if c.session.primaryUnavailableSince.IsZero() {
		c.session.primaryUnavailableSince = time.Now()
	}
}

func (c *apiClient) noteNodeSuccess(base string) {
	if c.session == nil {
		return
	}
	primary := strings.TrimRight(clientPrimary(c.cfg), "/")
	if base == primary {
		c.session.primaryUnavailableSince = time.Time{}
		c.session.preferred = ""
		c.session.preferredSuccesses = 0
		return
	}
	if c.session.preferred != base {
		c.session.preferred = base
		c.session.preferredSuccesses = 1
	} else {
		c.session.preferredSuccesses++
	}
	if c.session.primaryUnavailableSince.IsZero() || time.Since(c.session.primaryUnavailableSince) < 5*time.Minute || c.session.preferredSuccesses < 2 {
		return
	}
	if c.healthyNode(base) {
		oldPrimary := primary
		c.cfg.Server.Primary = base
		c.cfg.runtimeServer = ""
		c.cfg.Server.Cluster = uniqueURLs(append(c.cfg.Server.Cluster, oldPrimary))
		if c.cfgPath != "" {
			if err := saveConfig(c.cfgPath, c.cfg); err != nil {
				slog.Warn("save promoted cluster primary", "error", err)
				return
			}
		}
		c.session.primaryUnavailableSince = time.Time{}
		c.session.preferred = ""
		c.session.preferredSuccesses = 0
	}
}

func clientPrimary(cfg *cliConfig) string {
	if cfg == nil {
		return ""
	}
	if cfg.runtimeServer != "" {
		return cfg.runtimeServer
	}
	return cfg.Server.Primary
}

func (c *apiClient) healthyNode(base string) bool {
	request, err := http.NewRequest(http.MethodGet, base+apiPath(c.cfg, "server/healthz"), nil)
	if err != nil {
		return false
	}
	response, err := (&http.Client{Timeout: c.timeout}).Do(request)
	if err != nil {
		return false
	}
	defer common.CloseOnReturn(response.Body, "close cluster health probe")
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return false
	}
	var health map[string]any
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health) != nil {
		return false
	}
	if status, ok := health["status"].(string); ok {
		return strings.EqualFold(status, "healthy") || strings.EqualFold(status, "ok")
	}
	if data, ok := health["data"].(map[string]any); ok {
		if status, ok := data["status"].(string); ok {
			return strings.EqualFold(status, "healthy") || strings.EqualFold(status, "ok")
		}
		if healthy, ok := data["healthy"].(bool); ok {
			return healthy
		}
	}
	return false
}

func invalidClientTokenCode(code string) bool {
	return code == "TOKEN_INVALID" || code == "TOKEN_REVOKED" || code == "TOKEN_EXPIRED"
}

func (c *apiClient) clearToken() {
	c.token = ""
	if c.cfg != nil {
		c.cfg.Auth.Token = ""
		if c.cfgPath != "" {
			if persisted, err := loadConfig(c.cfgPath); err == nil {
				persisted.Auth.Token = ""
				_ = saveConfig(c.cfgPath, persisted)
			}
		}
	}
	if c.cfgPath != "" {
		_ = os.Remove(filepath.Join(filepath.Dir(c.cfgPath), "token"))
	}
}

func uniqueURLs(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimRight(strings.TrimSpace(value), "/")
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func apiPath(cfg *cliConfig, resource string) string {
	version := "v1"
	if cfg != nil && cfg.Server.APIVersion != "" {
		version = strings.Trim(cfg.Server.APIVersion, "/")
	}
	return "/api/" + version + "/" + strings.TrimLeft(resource, "/")
}

func resourcePath(resource, user string) (string, error) {
	resource = strings.Trim(resource, "/")
	if resource == "" || strings.Contains(resource, "..") || strings.ContainsAny(resource, "?#") {
		return "", errors.New("resource path is invalid")
	}
	if user == "" {
		return "users/" + resource, nil
	}
	if strings.HasPrefix(user, "@") {
		return "users/" + url.PathEscape(strings.TrimPrefix(user, "@")) + "/" + resource, nil
	}
	if strings.HasPrefix(user, "+") {
		return "orgs/" + url.PathEscape(strings.TrimPrefix(user, "+")) + "/" + resource, nil
	}
	return "orgs/" + url.PathEscape(user) + "/" + resource, nil
}

func writeResponse(w io.Writer, data []byte, format string, colors ...bool) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		_, writeErr := fmt.Fprintln(w, string(data))
		return writeErr
	}
	switch format {
	case "plain":
		return writePlainResponse(w, value)
	case "table":
		var rendered bytes.Buffer
		if err := writeTableResponse(&rendered, value); err != nil {
			return err
		}
		if len(colors) > 0 && colors[0] {
			return writeColorizedTable(w, rendered.Bytes(), theme.TerminalPaletteDark.Primary)
		}
		_, err := w.Write(rendered.Bytes())
		return err
	default:
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, data, "", "  "); err != nil {
			return err
		}
		_, err := fmt.Fprintln(w, pretty.String())
		return err
	}
}

func writeColorizedTable(w io.Writer, table []byte, color string) error {
	lineEnd := bytes.IndexByte(table, '\n')
	if lineEnd < 0 {
		_, err := w.Write(table)
		return err
	}
	if _, err := fmt.Fprintf(w, "\x1b[38;5;%sm%s\x1b[0m\n", color, table[:lineEnd]); err != nil {
		return err
	}
	_, err := w.Write(table[lineEnd+1:])
	return err
}

func writePlainResponse(w io.Writer, value any) error {
	switch typed := value.(type) {
	case string:
		_, err := fmt.Fprintln(w, typed)
		return err
	case map[string]any:
		keys := sortedKeys(typed)
		for _, key := range keys {
			if _, err := fmt.Fprintf(w, "%s: %s\n", key, formatValue(typed[key])); err != nil {
				return err
			}
		}
	default:
		_, err := fmt.Fprintln(w, formatValue(typed))
		return err
	}
	return nil
}

func writeTableResponse(w io.Writer, value any) error {
	writer := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if rows, ok := value.([]any); ok && len(rows) > 0 {
		columns := make(map[string]bool)
		for _, row := range rows {
			if fields, ok := row.(map[string]any); ok {
				for key := range fields {
					columns[key] = true
				}
			}
		}
		headers := make([]string, 0, len(columns))
		for key := range columns {
			headers = append(headers, key)
		}
		sort.Strings(headers)
		if len(headers) == 0 {
			return writePlainResponse(w, value)
		}
		if _, err := fmt.Fprintln(writer, strings.Join(headers, "\t")); err != nil {
			return err
		}
		for _, row := range rows {
			fields, ok := row.(map[string]any)
			if !ok {
				continue
			}
			values := make([]string, len(headers))
			for index, key := range headers {
				values[index] = formatValue(fields[key])
			}
			if _, err := fmt.Fprintln(writer, strings.Join(values, "\t")); err != nil {
				return err
			}
		}
		return writer.Flush()
	}
	return writePlainResponse(w, value)
}

func sortedKeys(fields map[string]any) []string {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func formatValue(value any) string {
	if text, ok := value.(string); ok {
		return strings.ReplaceAll(strings.ReplaceAll(text, "\t", " "), "\n", " ")
	}
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(data)
}

func runWriteCommand(command []string, f flags, cfg *cliConfig, client apiClient, stdout io.Writer) error {
	if command[0] == "create" && len(command) != 3 {
		return usageError{errors.New("usage: create RESOURCE FILE")}
	}
	if command[0] == "update" && len(command) != 4 {
		return usageError{errors.New("usage: update RESOURCE ID FILE")}
	}
	resource, err := resourcePath(command[1], f.user)
	if err != nil {
		return usageError{err}
	}
	method, target, filename := http.MethodPost, resource, command[2]
	if command[0] == "update" {
		method, target, filename = http.MethodPatch, resource+"/"+url.PathEscape(command[2]), command[3]
	}
	body, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("read request JSON: %w", err)
	}
	if !json.Valid(body) {
		return errors.New("request file is not valid JSON")
	}
	data, _, err := client.request(context.Background(), method, apiPath(cfg, target), body)
	if err != nil {
		return err
	}
	return writeResponse(stdout, data, f.output, f.useColor)
}

func login(stdin io.Reader, stdout, stderr io.Writer, cfgPath string, cfg *cliConfig, client apiClient, language string) error {
	reader := bufio.NewReader(stdin)
	if _, err := fmt.Fprintf(stdout, "%s: ", cliTranslate(language, "wizard_server_url")); err != nil {
		return fmt.Errorf("write login prompt: %w", err)
	}
	server, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	server = strings.TrimSpace(server)
	if server != "" {
		if err := validateServerURL(server, language); err != nil {
			return err
		}
		cfg.Server.Primary = strings.TrimRight(server, "/")
	}
	if cfg.Server.Primary == "" {
		return errors.New(cliTranslate(language, "server_url_required"))
	}
	if _, err := fmt.Fprintf(stdout, "%s: ", cliTranslate(language, "api_token_label")); err != nil {
		return fmt.Errorf("write token prompt: %w", err)
	}
	token, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New(cliTranslate(language, "tui_token_required"))
	}
	client.cfg, client.cfgPath, client.token = cfg, cfgPath, token
	if _, _, err := client.request(context.Background(), http.MethodGet, apiPath(cfg, "server/auth/check"), nil); err != nil {
		return fmt.Errorf("%s: %w", cliTranslate(language, "tui_auth_check_failed"), err)
	}
	cfg.Auth.Token = token
	if err := saveConfig(cfgPath, cfg); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, cliTranslate(language, "tui_login_successful")); err != nil {
		return fmt.Errorf("write login result: %w", err)
	}
	return nil
}
