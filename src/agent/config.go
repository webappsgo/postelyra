package agent

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
	"gopkg.in/yaml.v3"
)

type ServerConfig struct {
	Primary        string   `yaml:"primary"`
	APIVersion     string   `yaml:"api_version"`
	AdminPath      string   `yaml:"admin_path"`
	Timeout        string   `yaml:"timeout"`
	Retry          int      `yaml:"retry"`
	RetryDelay     string   `yaml:"retry_delay"`
	ReconnectDelay string   `yaml:"reconnect_delay"`
	Cluster        []string `yaml:"cluster"`
}

type AuthConfig struct {
	Token     string `yaml:"token"`
	TokenFile string `yaml:"token_file"`
	Org       string `yaml:"org"`
}

type IdentityConfig struct {
	Hostname    string            `yaml:"hostname"`
	DisplayName string            `yaml:"display_name"`
	Tags        []string          `yaml:"tags"`
	Labels      map[string]string `yaml:"labels"`
}

type CollectionConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Interval   string `yaml:"interval"`
	BatchSize  int    `yaml:"batch_size"`
	BufferSize int    `yaml:"buffer_size"`
}

type HealthConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Interval string `yaml:"interval"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	File   string `yaml:"file"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}

type UpdateConfig struct {
	Auto          bool   `yaml:"auto"`
	CheckInterval string `yaml:"check_interval"`
}

type OutputConfig struct {
	Color string `yaml:"color"`
	Emoji *bool  `yaml:"emoji,omitempty"`
}

type MailConfig struct {
	Mode               string   `yaml:"mode"`
	TrustedSources     []string `yaml:"trusted_sources"`
	SpoolMaxBytes      int64    `yaml:"spool_max_bytes"`
	RetryInterval      string   `yaml:"retry_interval"`
	RetryMaxInterval   string   `yaml:"retry_max_interval"`
	RetryJitterPercent int      `yaml:"retry_jitter_percent"`
}

type SMTPTLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type SMTPConfig struct {
	Enabled bool          `yaml:"enabled"`
	Address string        `yaml:"address"`
	Port    int           `yaml:"port"`
	TLS     SMTPTLSConfig `yaml:"tls"`
}

type Config struct {
	Lang       string           `yaml:"lang"`
	Server     ServerConfig     `yaml:"server"`
	Auth       AuthConfig       `yaml:"auth"`
	Identity   IdentityConfig   `yaml:"identity"`
	Mail       MailConfig       `yaml:"mail"`
	SMTP       SMTPConfig       `yaml:"smtp"`
	Collection CollectionConfig `yaml:"collection"`
	Health     HealthConfig     `yaml:"health"`
	Log        LogConfig        `yaml:"log"`
	Update     UpdateConfig     `yaml:"update"`
	Output     OutputConfig     `yaml:"output"`
	Debug      bool             `yaml:"debug"`
	Mode       string           `yaml:"mode"`
}

type Directories struct {
	Config string
	Data   string
	Log    string
	PID    string
}

func DefaultConfig() Config {
	return Config{
		Lang: "auto",
		Server: ServerConfig{
			APIVersion: "v1", AdminPath: "administration", Timeout: "30s",
			Retry: 3, RetryDelay: "5s", ReconnectDelay: "10s", Cluster: []string{},
		},
		Identity: IdentityConfig{Tags: []string{}, Labels: map[string]string{}},
		Mail: MailConfig{
			Mode: "satellite", SpoolMaxBytes: 1 << 30, RetryInterval: "30m",
			RetryMaxInterval: "24h", RetryJitterPercent: 20,
		},
		SMTP:       SMTPConfig{Enabled: true, Address: "[::]", Port: 25},
		Collection: CollectionConfig{Enabled: true, Interval: "60s", BatchSize: 100, BufferSize: 1000},
		Health:     HealthConfig{Enabled: true, Interval: "30s"},
		Log:        LogConfig{Level: "info", Rotate: "weekly,50MB", Keep: "none"},
		Update:     UpdateConfig{Auto: false, CheckInterval: "6h"},
		Output:     OutputConfig{Color: "auto"},
	}
}

func DefaultDirectories() Directories {
	defaults := paths.GetDefaultPaths()
	return Directories{Config: defaults.Config, Data: defaults.Data, Log: defaults.Log, PID: filepath.Join(filepath.Dir(defaults.PID), "postelyra-agent.pid")}
}

func LoadConfig(configDir string) (Config, error) {
	cfg := DefaultConfig()
	if strings.TrimSpace(configDir) == "" {
		return cfg, errors.New("agent config directory is required")
	}
	path := filepath.Join(configDir, "agent.yml")
	if err := secureExistingPrivateFile(path); err != nil {
		return cfg, err
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return cfg, agentErrorf("agent.cli.error.read_agent_config", "read agent config {path}", map[string]string{"path": path}, err)
	}
	if err == nil {
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err := decoder.Decode(&cfg); err != nil {
			return cfg, agentErrorf("agent.cli.error.decode_agent_config", "decode agent config {path}", map[string]string{"path": path}, err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return cfg, agentErrorf("agent.cli.error.agent_config_contains_trailing_yaml_documents", "agent config {path} contains trailing YAML documents", map[string]string{"path": path}, nil)
		}
	}
	if err := applyEnvironment(&cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func applyEnvironment(cfg *Config) error {
	if cfg == nil {
		return errors.New("agent configuration is unavailable")
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_AGENT_SERVER_PRIMARY")); value != "" {
		cfg.Server.Primary = value
	} else if value := strings.TrimSpace(os.Getenv("DOMAIN")); value != "" {
		cfg.Server.Primary = serverURLFromEnvironment(value, os.Getenv("PORT"))
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_AGENT_TOKEN")); value != "" {
		cfg.Auth.Token = value
	} else if value := strings.TrimSpace(os.Getenv("TOKEN")); value != "" {
		cfg.Auth.Token = value
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_AGENT_ORG")); value != "" {
		cfg.Auth.Org = value
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_AGENT_HOSTNAME")); value != "" {
		cfg.Identity.Hostname = value
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_AGENT_COLLECTION_INTERVAL")); value != "" {
		cfg.Collection.Interval = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_PORT")); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("SMTP_PORT must be an integer")
		}
		cfg.SMTP.Port = port
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_OUTPUT_COLOR")); value != "" {
		cfg.Output.Color = value
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_OUTPUT_EMOJI")); value != "" {
		parsed, err := config.ParseBool(value, false)
		if err == nil {
			cfg.Output.Emoji = &parsed
		}
	}
	if value := strings.TrimSpace(os.Getenv("POSTELYRA_DEBUG")); value != "" {
		if parsed, err := config.ParseBool(value, cfg.Debug); err == nil {
			cfg.Debug = parsed
		}
	}
	return nil
}

func serverURLFromEnvironment(domain, port string) string {
	domain = strings.TrimSpace(domain)
	if parsed, err := url.Parse(domain); err == nil && parsed.Scheme != "" && parsed.Hostname() != "" {
		return domain
	}
	host := domain
	scheme := "https"
	if parsedPort, err := net.LookupPort("tcp", port); port != "" && err == nil && parsedPort == 80 {
		scheme = "http"
	}
	if port != "" {
		if parsedPort, err := net.LookupPort("tcp", port); err == nil && parsedPort != 0 {
			host = net.JoinHostPort(strings.Trim(host, "[]"), port)
		}
	}
	return scheme + "://" + host
}

func (cfg Config) Validate() error {
	if cfg.Server.Primary != "" {
		parsed, err := url.Parse(cfg.Server.Primary)
		if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("server.primary must be an absolute HTTP or HTTPS URL without credentials or query")
		}
	}
	if cfg.Server.APIVersion == "" || cfg.Server.APIVersion == "." || cfg.Server.APIVersion == ".." || strings.ContainsAny(cfg.Server.APIVersion, "/?#\r\n") {
		return errors.New("server.api_version is invalid")
	}
	if cfg.Server.AdminPath == "" || cfg.Server.AdminPath == "." || cfg.Server.AdminPath == ".." || strings.ContainsAny(cfg.Server.AdminPath, "/?#\r\n") {
		return errors.New("server.admin_path is invalid")
	}
	if duration, err := time.ParseDuration(cfg.Server.Timeout); err != nil || duration <= 0 {
		return errors.New("server.timeout must be a positive duration")
	}
	if cfg.Server.Retry < 0 || cfg.Server.Retry > 10 {
		return errors.New("server.retry must be between zero and ten")
	}
	for _, value := range []string{cfg.Server.RetryDelay, cfg.Server.ReconnectDelay, cfg.Collection.Interval, cfg.Health.Interval, cfg.Update.CheckInterval} {
		if duration, err := time.ParseDuration(value); err != nil || duration <= 0 {
			return errors.New("agent durations must be valid positive durations")
		}
	}
	if cfg.Collection.BatchSize < 1 || cfg.Collection.BatchSize > 1000 || cfg.Collection.BufferSize < 1 || cfg.Collection.BufferSize > 10000 {
		return errors.New("agent collection limits are invalid")
	}
	if cfg.Log.Level != "debug" && cfg.Log.Level != "info" && cfg.Log.Level != "warn" && cfg.Log.Level != "error" {
		return errors.New("log.level must be debug, info, warn, or error")
	}
	if cfg.Output.Color != "auto" {
		if _, err := config.ParseBool(cfg.Output.Color, false); err != nil {
			return errors.New("output.color must be auto or a truthy or falsey value")
		}
	}
	if cfg.Mode != "" && cfg.Mode != "production" && cfg.Mode != "development" && cfg.Mode != "debug" {
		return errors.New("mode must be production, development, or debug")
	}
	if cfg.Mail.Mode != "satellite" && cfg.Mail.Mode != "backup" {
		return errors.New("mail.mode must be satellite or backup")
	}
	if cfg.SMTP.Port < 1 || cfg.SMTP.Port > 65535 {
		return errors.New("smtp.port must be between 1 and 65535")
	}
	if !cfg.SMTP.Enabled {
		return errors.New("smtp.enabled cannot be false; the Agent requires its SMTP listener")
	}
	address := strings.Trim(cfg.SMTP.Address, "[]")
	if strings.TrimSpace(cfg.SMTP.Address) == "" || strings.ContainsAny(cfg.SMTP.Address, "\r\n\x00") || net.ParseIP(address) == nil {
		return errors.New("smtp.address must be an IP address")
	}
	if strings.HasPrefix(cfg.SMTP.Address, "[") != strings.HasSuffix(cfg.SMTP.Address, "]") {
		return errors.New("smtp.address has mismatched IPv6 brackets")
	}
	if len(cfg.Mail.TrustedSources) > 128 {
		return errors.New("mail.trusted_sources must contain at most 128 entries")
	}
	if cfg.Mail.SpoolMaxBytes < 1 || cfg.Mail.SpoolMaxBytes > 1<<40 {
		return errors.New("mail.spool_max_bytes must be between 1 byte and 1 tebibyte")
	}
	retryInterval, retryIntervalErr := time.ParseDuration(cfg.Mail.RetryInterval)
	retryMaxInterval, retryMaxIntervalErr := time.ParseDuration(cfg.Mail.RetryMaxInterval)
	if retryIntervalErr != nil || retryInterval < 30*time.Minute {
		return errors.New("mail.retry_interval must be at least 30m")
	}
	if retryMaxIntervalErr != nil || retryMaxInterval < retryInterval || retryMaxInterval > 30*24*time.Hour {
		return errors.New("mail.retry_max_interval must be at least mail.retry_interval and no more than 720h")
	}
	if cfg.Mail.RetryJitterPercent < 0 || cfg.Mail.RetryJitterPercent > 50 {
		return errors.New("mail.retry_jitter_percent must be between zero and 50")
	}
	seenSources := make(map[string]bool, len(cfg.Mail.TrustedSources))
	for _, source := range cfg.Mail.TrustedSources {
		source = strings.TrimSpace(source)
		if source == "" || seenSources[source] {
			return errors.New("mail.trusted_sources contains an empty or duplicate entry")
		}
		seenSources[source] = true
		if net.ParseIP(source) == nil {
			if _, _, err := net.ParseCIDR(source); err != nil {
				return errors.New("mail.trusted_sources entries must be IP addresses or CIDRs")
			}
		}
	}
	if (cfg.SMTP.TLS.CertFile == "") != (cfg.SMTP.TLS.KeyFile == "") || strings.ContainsAny(cfg.SMTP.TLS.CertFile+cfg.SMTP.TLS.KeyFile, "\r\n\x00") {
		return errors.New("smtp.tls.cert_file and smtp.tls.key_file must be configured together")
	}
	if cfg.Auth.Token != "" && (!validTokenPrefix(cfg.Auth.Token) || len(cfg.Auth.Token) > 512 || strings.ContainsAny(cfg.Auth.Token, " \t\r\n\x00")) {
		return errors.New("auth.token has an unsupported prefix")
	}
	if strings.HasPrefix(cfg.Auth.Token, "org_") && !validOrganizationSlug(cfg.Auth.Org) {
		return errors.New("auth.org is required for an organization agent token")
	}
	if !strings.HasPrefix(cfg.Auth.Token, "org_") && cfg.Auth.Org != "" {
		return errors.New("auth.org is only valid for an organization agent token")
	}
	return nil
}

func validTokenPrefix(token string) bool {
	return strings.HasPrefix(token, "adm_") || strings.HasPrefix(token, "usr_") || strings.HasPrefix(token, "org_")
}

func validOrganizationSlug(slug string) bool {
	if slug == "" || len(slug) > 63 {
		return false
	}
	for _, r := range slug {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return slug[0] != '-' && slug[len(slug)-1] != '-'
}

func SaveConfig(configDir string, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := ensurePrivateDirectory(configDir); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return agentErrorf("agent.cli.error.encode_agent_config", "encode agent config", nil, err)
	}
	return atomicPrivateWrite(filepath.Join(configDir, "agent.yml"), data)
}

func ReadTokenFile(path string, stdin io.Reader) (string, error) {
	var source io.Reader
	var openedFile *os.File
	if path == "-" {
		if stdin == nil {
			return "", errors.New("token standard input is unavailable")
		}
		source = stdin
	} else {
		info, err := os.Lstat(path)
		if err != nil {
			return "", agentErrorf("agent.cli.error.inspect_token_file", "inspect token file {path}", map[string]string{"path": path}, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return "", agentErrorf("agent.cli.error.token_file_permissions_invalid", "token file {path} must be a regular file with no group or other permissions", map[string]string{"path": path}, nil)
		}
		owned, err := common.FileOwnedByCurrentUser(path)
		if err != nil || !owned {
			return "", agentErrorf("agent.cli.error.token_file_owner_invalid", "token file {path} must be owned by the agent user", map[string]string{"path": path}, err)
		}
		file, err := os.Open(path)
		if err != nil {
			return "", agentErrorf("agent.cli.error.open_token_file", "open token file {path}", map[string]string{"path": path}, err)
		}
		openedFile = file
		source = file
	}
	reader := bufio.NewReader(io.LimitReader(source, 1024))
	line, err := reader.ReadString('\n')
	var closeErr error
	if openedFile != nil {
		closeErr = openedFile.Close()
	}
	if err != nil && err != io.EOF {
		return "", errors.Join(errors.New("read token file"), closeErr)
	}
	if closeErr != nil {
		return "", agentErrorf("agent.cli.error.close_token_file", "close token file", nil, closeErr)
	}
	if len(line) > 512 {
		return "", errors.New("token file contains an oversized token")
	}
	token := strings.TrimSpace(line)
	if token == "" || strings.ContainsAny(token, " \t\r\n\x00") || !validTokenPrefix(token) {
		return "", errors.New("token file does not contain a valid scoped agent token")
	}
	return token, nil
}

func atomicPrivateWrite(path string, contents []byte) error {
	if err := ensurePrivateDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return agentErrorf("agent.cli.error.private_file_is_not_regular", "private file {path} is not a regular file", map[string]string{"path": path}, nil)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".postelyra-agent-*")
	if err != nil {
		return agentErrorf("agent.cli.error.create_private_temporary_file", "create private temporary file for {path}", map[string]string{"path": path}, err)
	}
	tmpPath := tmp.Name()
	remove := true
	defer func() {
		if remove {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(contents); err != nil {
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
		return err
	}
	remove = false
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}

func ensurePrivateDirectory(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("private directory path is required")
	}
	if err := rejectSymlinkPath(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return agentErrorf("agent.cli.error.create_private_directory", "create private directory {path}", map[string]string{"path": path}, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return agentErrorf("agent.cli.error.private_directory_is_not_real", "private directory {path} is not a real directory", map[string]string{"path": path}, nil)
	}
	if err := os.Chmod(path, 0700); err != nil {
		return agentErrorf("agent.cli.error.secure_private_directory", "secure private directory {path}", map[string]string{"path": path}, err)
	}
	return nil
}

func rejectSymlinkPath(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(filepath.Clean(absolute), current), current) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return agentErrorf("agent.cli.error.managed_path_contains_symlink", "managed path {path} contains a symlink", map[string]string{"path": current}, nil)
		}
	}
	return nil
}
