package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/paths"
	"golang.org/x/text/unicode/norm"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"gopkg.in/yaml.v3"
)

// AllowlistConfigEntry is an IP address or CIDR configured as trusted.
type AllowlistConfigEntry struct {
	CIDR        string `yaml:"cidr" json:"cidr"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// PasswordPolicy defines the accepted shape and rotation limits for login passwords.
type PasswordPolicy struct {
	MinLength        int  `yaml:"min_length" json:"min_length"`
	RequireUppercase bool `yaml:"require_uppercase" json:"require_uppercase"`
	RequireLowercase bool `yaml:"require_lowercase" json:"require_lowercase"`
	RequireNumber    bool `yaml:"require_number" json:"require_number"`
	RequireSpecial   bool `yaml:"require_special" json:"require_special"`
	MaxAgeDays       int  `yaml:"max_age_days" json:"max_age_days"`
	HistoryCount     int  `yaml:"history_count" json:"history_count"`
}

type AuthProviderFamily[T any] struct {
	Enabled   Boolean `yaml:"enabled" json:"enabled"`
	Providers []T     `yaml:"providers" json:"providers"`
}

type UsernameResolutionConfig struct {
	Mode                    string   `yaml:"mode" json:"mode"`
	AllowCustomOnFirstLogin *Boolean `yaml:"allow_custom_on_first_login" json:"allow_custom_on_first_login"`
}

type OIDCProviderConfig struct {
	Name                   string                   `yaml:"name" json:"name"`
	DisplayName            string                   `yaml:"display_name" json:"display_name"`
	Enabled                *Boolean                 `yaml:"enabled" json:"enabled"`
	Issuer                 string                   `yaml:"issuer" json:"issuer"`
	ClientID               string                   `yaml:"client_id" json:"client_id"`
	ClientSecret           string                   `yaml:"client_secret" json:"client_secret"`
	Scopes                 []string                 `yaml:"scopes" json:"scopes"`
	AutoRegister           Boolean                  `yaml:"auto_register" json:"auto_register"`
	ClaimsMapping          map[string]string        `yaml:"claims_mapping" json:"claims_mapping"`
	UsernameResolution     UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups            []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping            map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	PKCE                   *Boolean                 `yaml:"pkce" json:"pkce"`
	UseState               *Boolean                 `yaml:"use_state" json:"use_state"`
	UseNonce               *Boolean                 `yaml:"use_nonce" json:"use_nonce"`
	DiscoveryCacheTTL      string                   `yaml:"discovery_cache_ttl" json:"discovery_cache_ttl"`
	ClockSkew              string                   `yaml:"clock_skew" json:"clock_skew"`
	TokenRefreshInterval   string                   `yaml:"token_refresh_interval" json:"token_refresh_interval"`
	RPInitiatedLogout      *Boolean                 `yaml:"rp_initiated_logout" json:"rp_initiated_logout"`
	BackchannelLogout      Boolean                  `yaml:"backchannel_logout" json:"backchannel_logout"`
	RevokeSessionsOnDelete *Boolean                 `yaml:"revoke_sessions_on_delete" json:"revoke_sessions_on_delete"`
}

type LDAPProviderConfig struct {
	Name               string                   `yaml:"name" json:"name"`
	DisplayName        string                   `yaml:"display_name" json:"display_name"`
	Enabled            *Boolean                 `yaml:"enabled" json:"enabled"`
	Server             string                   `yaml:"server" json:"server"`
	BindDN             string                   `yaml:"bind_dn" json:"bind_dn"`
	BindPassword       string                   `yaml:"bind_password" json:"bind_password"`
	BaseDN             string                   `yaml:"base_dn" json:"base_dn"`
	UserFilter         string                   `yaml:"user_filter" json:"user_filter"`
	AutoRegister       Boolean                  `yaml:"auto_register" json:"auto_register"`
	Attributes         map[string]string        `yaml:"attributes" json:"attributes"`
	UsernameResolution UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups        []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping        map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	TLSMode            string                   `yaml:"tls_mode" json:"tls_mode"`
	TLSVerify          *Boolean                 `yaml:"tls_verify" json:"tls_verify"`
	ConnectTimeout     string                   `yaml:"connect_timeout" json:"connect_timeout"`
	RequestTimeout     string                   `yaml:"request_timeout" json:"request_timeout"`
	Pool               LDAPPoolConfig           `yaml:"pool" json:"pool"`
	FailoverServers    []string                 `yaml:"failover_servers" json:"failover_servers"`
	FollowReferrals    Boolean                  `yaml:"follow_referrals" json:"follow_referrals"`
	PageSize           int                      `yaml:"page_size" json:"page_size"`
	NestedGroups       Boolean                  `yaml:"nested_groups" json:"nested_groups"`
	BindFailureBackoff string                   `yaml:"bind_failure_backoff" json:"bind_failure_backoff"`
}

type LDAPPoolConfig struct {
	MaxConns  int      `yaml:"max_conns" json:"max_conns"`
	MaxIdle   int      `yaml:"max_idle" json:"max_idle"`
	Reconnect *Boolean `yaml:"reconnect" json:"reconnect"`
}

type SAMLProviderConfig struct {
	Name               string                   `yaml:"name" json:"name"`
	DisplayName        string                   `yaml:"display_name" json:"display_name"`
	Enabled            *Boolean                 `yaml:"enabled" json:"enabled"`
	IDPMetadataURL     string                   `yaml:"idp_metadata_url" json:"idp_metadata_url"`
	IDPMetadataXML     string                   `yaml:"idp_metadata_xml" json:"idp_metadata_xml"`
	SPEntityID         string                   `yaml:"sp_entity_id" json:"sp_entity_id"`
	ACSURL             string                   `yaml:"acs_url" json:"acs_url"`
	SignRequests       Boolean                  `yaml:"sign_requests" json:"sign_requests"`
	ClockSkew          string                   `yaml:"clock_skew" json:"clock_skew"`
	AutoRegister       Boolean                  `yaml:"auto_register" json:"auto_register"`
	AttributeMapping   map[string]string        `yaml:"attribute_mapping" json:"attribute_mapping"`
	UsernameResolution UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups        []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping        map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	NameIDFormat       string                   `yaml:"nameid_format" json:"nameid_format"`
	AutoGenerateCert   *Boolean                 `yaml:"auto_generate_cert" json:"auto_generate_cert"`
	SPCertPath         string                   `yaml:"sp_cert_path" json:"sp_cert_path"`
	SPKeyPath          string                   `yaml:"sp_key_path" json:"sp_key_path"`
	RuntimeError       string                   `yaml:"-" json:"-"`
	CertExpiryDays     int                      `yaml:"cert_expiry_days" json:"cert_expiry_days"`
	SLOEnabled         *Boolean                 `yaml:"slo_enabled" json:"slo_enabled"`
	IDPSLOURL          string                   `yaml:"idp_slo_url" json:"idp_slo_url"`
	AllowIDPInitiated  Boolean                  `yaml:"allow_idp_initiated" json:"allow_idp_initiated"`
}

type AuthConfig struct {
	PasswordResetTTL  string                                 `yaml:"password_reset_ttl"`
	EmailVerifyTTL    string                                 `yaml:"email_verify_ttl"`
	PartialSessionTTL string                                 `yaml:"partial_session_ttl"`
	OIDC              AuthProviderFamily[OIDCProviderConfig] `yaml:"oidc"`
	LDAP              AuthProviderFamily[LDAPProviderConfig] `yaml:"ldap"`
	SAML              AuthProviderFamily[SAMLProviderConfig] `yaml:"saml"`
}

type SchedulerConfig struct {
	Timezone      string                         `yaml:"timezone"`
	CatchUpWindow string                         `yaml:"catch_up_window"`
	Tasks         map[string]SchedulerTaskConfig `yaml:"tasks"`
}

type SchedulerTaskConfig struct {
	Enabled     *Boolean `yaml:"enabled"`
	Schedule    string   `yaml:"schedule"`
	RetryOnFail *Boolean `yaml:"retry_on_fail"`
	RetryDelay  string   `yaml:"retry_delay"`
	Timeout     string   `yaml:"timeout"`
}

// UserRolesConfig defines configured regular-user roles. Built-in roles remain immutable.
type UserRolesConfig struct {
	Available   []string            `yaml:"available" json:"available"`
	Default     string              `yaml:"default" json:"default"`
	Permissions map[string][]string `yaml:"permissions" json:"permissions"`
}

// NormalizePasswordPolicy applies safe defaults and compliance minimums.
func NormalizePasswordPolicy(policy PasswordPolicy, compliance map[string]bool) PasswordPolicy {
	if policy.MinLength < 8 || policy.MinLength > 1024 {
		if policy.MinLength != 0 {
			slog.Warn("invalid configuration value, using default", "setting", "security.password.min_length", "default", 8)
		}
		policy.MinLength = 8
	}
	if policy.MaxAgeDays < 0 || policy.MaxAgeDays > 3650 {
		slog.Warn("invalid configuration value, using default", "setting", "security.password.max_age_days", "default", 0)
		policy.MaxAgeDays = 0
	}
	if policy.HistoryCount < 0 || policy.HistoryCount > 100 {
		slog.Warn("invalid configuration value, using default", "setting", "security.password.history_count", "default", 0)
		policy.HistoryCount = 0
	}
	if compliance["hipaa"] || compliance["soc2"] || compliance["pci_dss"] {
		policy.MinLength = max(policy.MinLength, 12)
		policy.RequireUppercase = true
		policy.RequireNumber = true
		policy.RequireSpecial = true
		if policy.MaxAgeDays < 90 {
			policy.MaxAgeDays = 90
		}
		if policy.HistoryCount < 12 {
			policy.HistoryCount = 12
		}
	}
	return policy
}

func ValidatePassword(password string, policy PasswordPolicy) error {
	policy = NormalizePasswordPolicy(policy, nil)
	if strings.TrimSpace(password) != password {
		return fmt.Errorf("password must not start or end with whitespace")
	}
	runes := []rune(password)
	if len(runes) < policy.MinLength {
		return fmt.Errorf("password must contain at least %d characters", policy.MinLength)
	}
	var uppercase, lowercase, number, special bool
	for _, char := range runes {
		uppercase = uppercase || unicode.IsUpper(char)
		lowercase = lowercase || unicode.IsLower(char)
		number = number || unicode.IsNumber(char)
		special = special || unicode.IsPunct(char) || unicode.IsSymbol(char)
	}
	if policy.RequireUppercase && !uppercase {
		return fmt.Errorf("password must contain an uppercase letter")
	}
	if policy.RequireLowercase && !lowercase {
		return fmt.Errorf("password must contain a lowercase letter")
	}
	if policy.RequireNumber && !number {
		return fmt.Errorf("password must contain a number")
	}
	if policy.RequireSpecial && !special {
		return fmt.Errorf("password must contain a special character")
	}
	return nil
}

// UnmarshalYAML accepts the documented mapping form and legacy scalar entries.
func (entry *AllowlistConfigEntry) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		entry.CIDR = node.Value
		return nil
	}
	var value struct {
		CIDR        string `yaml:"cidr"`
		Description string `yaml:"description"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	entry.CIDR = value.CIDR
	entry.Description = value.Description
	return nil
}

// NormalizeAllowlistCIDR canonicalizes an IP or CIDR and rejects overbroad prefixes.
func NormalizeAllowlistCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		if address.Zone() != "" {
			return "", fmt.Errorf("IP zones are not supported")
		}
		address = address.Unmap()
		bits := 128
		if address.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(address, bits).String(), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", fmt.Errorf("enter a valid IPv4 address, IPv6 address, or CIDR")
	}
	if prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
		return "", fmt.Errorf("IPv4-mapped or zone-scoped prefixes are not supported")
	}
	if (prefix.Addr().Is4() && prefix.Bits() < 8) || (prefix.Addr().Is6() && prefix.Bits() < 16) {
		return "", fmt.Errorf("prefix is too broad; IPv4 prefixes must be /8 or narrower and IPv6 prefixes /16 or narrower")
	}
	return prefix.Masked().String(), nil
}

func normalizeAllowlistEntries(entries []AllowlistConfigEntry) []AllowlistConfigEntry {
	valid := make([]AllowlistConfigEntry, 0, len(entries))
	for _, entry := range entries {
		cidr, err := NormalizeAllowlistCIDR(entry.CIDR)
		if err != nil {
			slog.Warn("ignoring invalid allowlist entry", "setting", "security.allowlist", "cidr", entry.CIDR, "reason", err.Error())
			continue
		}
		entry.CIDR = cidr
		entry.Description = strings.TrimSpace(entry.Description)
		if entry.Description == "" {
			entry.Description = "(no description)"
		}
		valid = append(valid, entry)
	}
	return valid
}

// UpdateAllowlistConfig writes the configured allowlist to the security drop-in.
func UpdateAllowlistConfig(entries []AllowlistConfigEntry) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	entries = normalizeAllowlistEntries(entries)
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create security configuration directory: %w", err)
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("security configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure security configuration directory: %w", err)
	}
	path := filepath.Join(directory, "security.yml")
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return fmt.Errorf("security configuration file is not a supported regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read security configuration: %w", err)
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse security configuration: %w", err)
		}
		if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("security configuration root must be a YAML mapping")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect security configuration: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server security configuration must be a YAML mapping")
	}
	serverNode := ensureMapping(root, "server")
	if node := mappingValue(serverNode, "security"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("security configuration must be a YAML mapping")
	}
	securityNode := ensureMapping(serverNode, "security")
	allowlistNode, err := yamlValueNode(entries)
	if err != nil {
		return fmt.Errorf("encode allowlist configuration: %w", err)
	}
	setMappingNode(securityNode, "allowlist", allowlistNode)
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode security configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save security configuration: %w", err)
	}
	return nil
}

func UpdatePasswordPolicy(policy PasswordPolicy) (PasswordPolicy, error) {
	if policy.MinLength < 8 || policy.MinLength > 1024 || policy.MaxAgeDays < 0 || policy.MaxAgeDays > 3650 || policy.HistoryCount < 0 || policy.HistoryCount > 100 {
		return PasswordPolicy{}, fmt.Errorf("password policy values are outside their supported ranges")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return PasswordPolicy{}, fmt.Errorf("configuration path is not initialized")
	}
	var compliance map[string]bool
	if current := Get(); current != nil {
		compliance = current.Server.Compliance
	}
	policy = NormalizePasswordPolicy(policy, compliance)
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return PasswordPolicy{}, fmt.Errorf("create security configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return PasswordPolicy{}, fmt.Errorf("security configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return PasswordPolicy{}, fmt.Errorf("secure security configuration directory: %w", err)
	}
	path := filepath.Join(directory, "security.yml")
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return PasswordPolicy{}, fmt.Errorf("security configuration file is not a supported regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return PasswordPolicy{}, fmt.Errorf("read security configuration: %w", err)
		}
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return PasswordPolicy{}, fmt.Errorf("security configuration must be a YAML mapping")
		}
	} else if !os.IsNotExist(err) {
		return PasswordPolicy{}, fmt.Errorf("inspect security configuration: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return PasswordPolicy{}, fmt.Errorf("server security configuration must be a YAML mapping")
	}
	serverNode := ensureMapping(root, "server")
	if node := mappingValue(serverNode, "security"); node != nil && node.Kind != yaml.MappingNode {
		return PasswordPolicy{}, fmt.Errorf("security configuration must be a YAML mapping")
	}
	securityNode := ensureMapping(serverNode, "security")
	if node := mappingValue(securityNode, "password"); node != nil && node.Kind != yaml.MappingNode {
		return PasswordPolicy{}, fmt.Errorf("password configuration must be a YAML mapping")
	}
	passwordNode := ensureMapping(securityNode, "password")
	for _, setting := range []struct {
		key, value, tag string
	}{
		{"min_length", strconv.Itoa(policy.MinLength), "!!int"},
		{"require_uppercase", strconv.FormatBool(policy.RequireUppercase), "!!bool"},
		{"require_lowercase", strconv.FormatBool(policy.RequireLowercase), "!!bool"},
		{"require_number", strconv.FormatBool(policy.RequireNumber), "!!bool"},
		{"require_special", strconv.FormatBool(policy.RequireSpecial), "!!bool"},
		{"max_age_days", strconv.Itoa(policy.MaxAgeDays), "!!int"},
		{"history_count", strconv.Itoa(policy.HistoryCount), "!!int"},
	} {
		setMappingScalar(passwordNode, setting.key, setting.value, setting.tag)
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return PasswordPolicy{}, fmt.Errorf("encode security configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return PasswordPolicy{}, fmt.Errorf("save security configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Security.Password = policy
	}
	configStateMu.Unlock()
	return policy, nil
}

// Config is retained for callers that load file-backed configuration.
type Config = ServerConfig

// OutputConfig holds terminal-only presentation preferences.
type OutputConfig struct {
	Color OutputColor `yaml:"color"`
	Emoji *Boolean    `yaml:"emoji"`
}

// ServerConfig is the complete runtime configuration passed to app.Run.
type ServerConfig struct {
	Server               ServerSettings   `yaml:"server"`
	Database             DatabaseConfig   `yaml:"db"`
	Security             SecuritySettings `yaml:"security"`
	Page                 PageConfig       `yaml:"page"`
	Log                  LogConfig        `yaml:"log"`
	Tor                  TorConfig        `yaml:"tor"`
	I2P                  I2PConfig        `yaml:"i2p"`
	Web                  WebConfig        `yaml:"web"`
	Data                 DataConfig       `yaml:"data"`
	CLI                  CLIOptions       `yaml:"-"`
	Paths                paths.Paths      `yaml:"-"`
	ConfigFile           string           `yaml:"-"`
	SecretsUnreadable    bool             `yaml:"-"`
	SecretsStale         bool             `yaml:"-"`
	OperatorTokenInvalid bool             `yaml:"-"`
	Version              string           `yaml:"-"`
	CommitID             string           `yaml:"-"`
	BuildEpoch           string           `yaml:"-"`
	OfficialSite         string           `yaml:"-"`
}

// LogConfig contains process-wide logging options.
type LogConfig struct {
	Custom   string               `yaml:"custom"`
	Rotate   string               `yaml:"rotate"`
	Keep     string               `yaml:"keep"`
	Compress bool                 `yaml:"compress"`
	Access   LogAccessConfig      `yaml:"access"`
	Server   LogFormatKindConfig  `yaml:"server"`
	Error    LogFormatKindConfig  `yaml:"error"`
	Audit    AuditLogConfig       `yaml:"audit"`
	Security LogFormatKindConfig  `yaml:"security"`
	Debug    LogDebugFormatConfig `yaml:"debug"`
	Syslog   LogSyslogConfig      `yaml:"syslog"`
}

type LogAccessConfig struct {
	Type   string `yaml:"type"`
	Custom string `yaml:"custom"`
	File   string `yaml:"file"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}
type LogFormatKindConfig struct {
	Type   string `yaml:"type"`
	File   string `yaml:"file"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}
type LogDebugFormatConfig struct {
	Enabled bool   `yaml:"enabled"`
	Type    string `yaml:"type"`
	File    string `yaml:"file"`
	Rotate  string `yaml:"rotate"`
	Keep    string `yaml:"keep"`
}
type LogSyslogConfig struct {
	Enabled           bool     `yaml:"enabled"`
	ForwardDebug      bool     `yaml:"forward_debug"`
	Address           string   `yaml:"address"`
	Transport         string   `yaml:"transport"`
	AppName           string   `yaml:"app_name"`
	Facility          string   `yaml:"facility"`
	TLSVerifyPeer     *Boolean `yaml:"tls_verify_peer"`
	TLSCAFile         string   `yaml:"tls_ca_file"`
	TLSClientCertFile string   `yaml:"tls_client_cert_file"`
	TLSClientKeyFile  string   `yaml:"tls_client_key_file"`
}

// AuditLogConfig selects the append-only audit log and its optional reader group.
type AuditLogConfig struct {
	Enabled     bool   `yaml:"enabled"`
	File        string `yaml:"file"`
	Type        string `yaml:"type"`
	Group       string `yaml:"group"`
	Rotate      string `yaml:"rotate"`
	Keep        string `yaml:"keep"`
	KeepSet     bool   `yaml:"-"`
	Compress    bool   `yaml:"compress"`
	CompressSet bool   `yaml:"-"`
}

func (c *AuditLogConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain AuditLogConfig
	value := plain(*c)
	if err := node.Decode(&value); err != nil {
		return err
	}
	*c = AuditLogConfig(value)
	c.CompressSet = mappingHasKey(node, "compress")
	c.KeepSet = mappingHasKey(node, "keep")
	return nil
}
func mappingHasKey(node *yaml.Node, key string) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return true
		}
	}
	return false
}

// ServerSettings contains the file-backed server settings.
type ServerSettings struct {
	Output                        OutputConfig          `yaml:"output"`
	Token                         string                `yaml:"-" json:"-"`
	TokenGenerated                bool                  `yaml:"-" json:"-"`
	Cluster                       ClusterIdentityConfig `yaml:"cluster"`
	StandaloneAfterClusterRemoval bool                  `yaml:"standalone_after_cluster_removal"`
	Contact                       ContactConfig         `yaml:"contact"`
	Pages                         PagesConfig           `yaml:"pages"`
	Users                         struct {
		Enabled      Boolean `yaml:"enabled"`
		Registration struct {
			Mode                     string   `yaml:"mode"`
			RequireEmailVerification *Boolean `yaml:"require_email_verification"`
			AllowedDomains           []string `yaml:"allowed_domains"`
			BlockedDomains           []string `yaml:"blocked_domains"`
		} `yaml:"registration"`
		Tokens struct {
			Enabled        *Boolean `yaml:"enabled"`
			MaxPerUser     int      `yaml:"max_per_user"`
			ExpirationDays int      `yaml:"expiration_days"`
		} `yaml:"tokens"`
		Roles UserRolesConfig `yaml:"roles" json:"roles"`
	} `yaml:"users"`
	Orgs struct {
		Creation struct {
			Mode string `yaml:"mode"`
		} `yaml:"creation"`
		InviteExpiration string `yaml:"invite_expiration"`
		Tokens           struct {
			ExpirationDays int `yaml:"expiration_days"`
			MaxExpiryDays  int `yaml:"max_expiry_days"`
		} `yaml:"tokens"`
	} `yaml:"orgs"`
	Database      DatabaseConfig      `yaml:"-" json:"-"`
	Cache         CacheConfig         `yaml:"cache"`
	Update        UpdateConfig        `yaml:"update"`
	Tor           TorConfig           `yaml:"-"`
	I2P           I2PConfig           `yaml:"-"`
	Restore       RestoreConfig       `yaml:"restore"`
	AppName       string              `yaml:"app_name"`
	Branding      BrandingConfig      `yaml:"branding"`
	SEO           SEOConfig           `yaml:"seo"`
	Mode          string              `yaml:"mode"`
	Timezone      string              `yaml:"timezone"`
	Scheduler     SchedulerConfig     `yaml:"scheduler"`
	SSL           SSLConfig           `yaml:"ssl"`
	Email         EmailConfig         `yaml:"email"`
	Notifications NotificationsConfig `yaml:"notifications" json:"notifications"`
	Notify        NotifyConfig        `yaml:"notify" json:"notify"`
	SMTP          SMTPListenersConfig `yaml:"smtp" json:"smtp"`
	Metrics       MetricsConfig       `yaml:"metrics"`
	Port          int                 `yaml:"port"`
	HTTPSPort     int                 `yaml:"-"`
	portInput     string
	portError     string
	Address       string             `yaml:"address"`
	PublicOrigin  string             `yaml:"public_origin"`
	URLDetection  URLDetectionConfig `yaml:"url_detection"`
	BaseURL       string             `yaml:"baseurl"`
	FQDN          string             `yaml:"fqdn"`
	AdminPath     string             `yaml:"admin_path"`
	APIVersion    string             `yaml:"api_version"`
	Features      struct {
		CustomDomains CustomDomainsConfig `yaml:"custom_domains"`
	} `yaml:"features"`
	Healthz struct {
		Root struct {
			Enabled Boolean `yaml:"enabled"`
		} `yaml:"root"`
	} `yaml:"healthz"`
	PIDFile        *Boolean          `yaml:"pidfile"`
	Daemonize      Boolean           `yaml:"daemonize"`
	Maintenance    MaintenanceConfig `yaml:"maintenance"`
	Debug          Boolean           `yaml:"-"`
	TrustedProxies []string          `yaml:"trusted_proxies"`
	Security       SecuritySettings  `yaml:"-" json:"-"`
	GeoIP          struct {
		DenyCountries       []string            `yaml:"deny_countries"`
		AllowCountries      []string            `yaml:"allow_countries"`
		UnknownBehavior     string              `yaml:"unknown_behavior"`
		TorBehavior         string              `yaml:"tor_behavior"`
		ContentRestrictions map[string][]string `yaml:"content_restrictions"`
		Presets             map[string][]string `yaml:"presets"`
	} `yaml:"geoip"`
	Logs LogsConfig `yaml:"logs"`

	Limits struct {
		MaxBodySize       string `yaml:"max_body_size"`
		MaxActiveRequests int    `yaml:"max_active_requests"`
		ReadTimeout       string `yaml:"read_timeout"`
		WriteTimeout      string `yaml:"write_timeout"`
		IdleTimeout       string `yaml:"idle_timeout"`
	} `yaml:"limits"`

	Session struct {
		Admin struct {
			CookieName       string  `yaml:"cookie_name"`
			MaxAge           string  `yaml:"max_age"`
			IdleTimeout      string  `yaml:"idle_timeout"`
			ExtendOnActivity Boolean `yaml:"extend_on_activity"`
		} `yaml:"admin"`
		User struct {
			CookieName       string  `yaml:"cookie_name"`
			MaxAge           string  `yaml:"max_age"`
			IdleTimeout      string  `yaml:"idle_timeout"`
			ExtendOnActivity Boolean `yaml:"extend_on_activity"`
		} `yaml:"user"`
		Secure   string  `yaml:"secure"`
		HTTPOnly Boolean `yaml:"http_only"`
		SameSite string  `yaml:"same_site"`
	} `yaml:"session"`
	Auth AuthConfig `yaml:"auth"`

	RateLimit struct {
		Read struct {
			Requests int `yaml:"requests"`
			Window   int `yaml:"window"`
		} `yaml:"read"`
		Write struct {
			Requests int `yaml:"requests"`
			Window   int `yaml:"window"`
		} `yaml:"write"`
		Health struct {
			Requests int `yaml:"requests"`
			Window   int `yaml:"window"`
		} `yaml:"health"`
		Strict struct {
			Requests int `yaml:"requests"`
			Window   int `yaml:"window"`
		} `yaml:"strict"`
		AuthFailures struct {
			Requests       int `yaml:"requests"`
			Window         int `yaml:"window"`
			PrefixRequests int `yaml:"prefix_requests"`
			GlobalRequests int `yaml:"global_requests"`
		} `yaml:"auth_failures"`
		FileUpload struct {
			Requests int `yaml:"requests"`
			Window   int `yaml:"window"`
		} `yaml:"file_upload"`
		Auth struct {
			Login struct {
				Requests int `yaml:"requests"`
				Window   int `yaml:"window"`
			} `yaml:"login"`
			PasswordReset struct {
				Requests int `yaml:"requests"`
				Window   int `yaml:"window"`
			} `yaml:"password_reset"`
			Registration struct {
				Requests int `yaml:"requests"`
				Window   int `yaml:"window"`
			} `yaml:"registration"`
		} `yaml:"auth"`
		GlobalBurst int `yaml:"global_burst"`
	} `yaml:"rate_limit"`

	I18n struct {
		DefaultLanguage string   `yaml:"default_language"`
		Supported       []string `yaml:"supported"`
	} `yaml:"i18n"`

	Tracking struct {
		Type string `yaml:"type"`
		ID   string `yaml:"id"`
		URL  string `yaml:"url"`
	} `yaml:"tracking"`

	Compliance map[string]bool `yaml:"compliance"`

	Privacy PrivacySettings `yaml:"privacy"`
}

type SecuritySettings struct {
	Tokens struct {
		DefaultExpiry    string `yaml:"default_expiry"`
		MaxExpiry        string `yaml:"max_expiry"`
		RotationReminder string `yaml:"rotation_reminder"`
	} `yaml:"tokens"`
	Allowlist              []AllowlistConfigEntry `yaml:"allowlist"`
	Blocklists             BlocklistConfig        `yaml:"blocklists" json:"blocklists"`
	Password               PasswordPolicy         `yaml:"password" json:"password"`
	EncryptionKey          string                 `yaml:"-" json:"-"`
	EncryptionKeyVersion   int                    `yaml:"-" json:"-"`
	EncryptionKeyRotatedAt string                 `yaml:"-" json:"-"`
	IPBlock                struct {
		Enabled              *Boolean `yaml:"enabled"`
		Escalation           *Boolean `yaml:"escalation"`
		FirstDuration        string   `yaml:"first_duration"`
		MaxDuration          string   `yaml:"max_duration"`
		HistoryRetentionDays int      `yaml:"history_retention_days"`
	} `yaml:"ip_block"`
	AccountLockout struct {
		SoftLockAttempts      int    `yaml:"soft_lock_attempts"`
		SoftLockWindow        string `yaml:"soft_lock_window"`
		SoftLockDuration      string `yaml:"soft_lock_duration"`
		HardLockAttempts      int    `yaml:"hard_lock_attempts"`
		HardLockWindow        string `yaml:"hard_lock_window"`
		HardLockDuration      string `yaml:"hard_lock_duration"`
		PermanentLockAttempts int    `yaml:"permanent_lock_attempts"`
		PermanentLockWindow   string `yaml:"permanent_lock_window"`
	} `yaml:"account_lockout"`
	Reports struct {
		RetentionDays int `yaml:"retention_days"`
	} `yaml:"reports"`
}

// URLDetectionConfig controls trusted-proxy host learning and its sampling policy.
type URLDetectionConfig struct {
	Learning     Boolean `yaml:"learning" json:"learning"`
	MinSamples   int     `yaml:"min_samples" json:"min_samples"`
	SampleWindow string  `yaml:"sample_window" json:"sample_window"`
	LogChanges   Boolean `yaml:"log_changes" json:"log_changes"`
	LiveReload   Boolean `yaml:"live_reload" json:"live_reload"`
}

// UpdateComplianceStandard atomically writes one supported compliance control.
func UpdateComplianceStandard(standard string, enabled bool) error {
	allowed := map[string]bool{"gdpr": true, "ccpa": true, "hipaa": true, "soc2": true, "pci_dss": true, "iso27001": true, "fedramp": true, "lgpd": true, "pipeda": true, "appi": true, "pdpa": true}
	if !allowed[standard] {
		return fmt.Errorf("unsupported compliance standard")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create privacy configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("privacy configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure privacy configuration directory: %w", err)
	}
	path := filepath.Join(directory, "privacy.yml")
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return fmt.Errorf("privacy configuration file is not a supported regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read privacy configuration: %w", err)
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse privacy configuration: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect privacy configuration: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("privacy configuration root must be a YAML mapping")
	}
	if node := mappingValue(document.Content[0], "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a YAML mapping")
	}
	serverNode := ensureMapping(document.Content[0], "server")
	if node := mappingValue(serverNode, "compliance"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("compliance configuration must be a YAML mapping")
	}
	complianceNode := ensureMapping(serverNode, "compliance")
	setMappingScalar(complianceNode, standard, fmt.Sprint(enabled), "!!bool")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode privacy configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save privacy configuration: %w", err)
	}
	return nil
}

// ClusterIdentityConfig stores node-local identity for cluster membership.
type ClusterIdentityConfig struct {
	ID          string `yaml:"id"`
	DisplayName string `yaml:"display_name"`
	PublicURL   string `yaml:"public_url"`
	ClusterID   string `yaml:"cluster_id"`
	PruneAfter  string `yaml:"prune_after"`
}

// UpdateConfig contains the server release channel and scheduled update policy.
type UpdateConfig struct {
	Branch          string  `yaml:"branch"`
	AutoInstall     Boolean `yaml:"auto_install"`
	DeferDays       int     `yaml:"defer_days"`
	CLIMinVersion   string  `yaml:"cli_min_version"`
	AgentMinVersion string  `yaml:"agent_min_version"`
}

// NormalizeUpdateBranch canonicalizes accepted release-channel names.
func NormalizeUpdateBranch(branch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "", "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("update branch must be stable, beta, or devel")
	}
}

type ContactConfig struct {
	Admin    ContactRoleConfig `yaml:"admin"`
	General  ContactRoleConfig `yaml:"general"`
	Abuse    ContactRoleConfig `yaml:"abuse"`
	Security ContactRoleConfig `yaml:"security"`
	DPO      ContactDPOConfig  `yaml:"dpo"`
}

type ContactRoleConfig struct {
	Email string `yaml:"email"`
}

type ContactDPOConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

type PagesConfig struct {
	Contact ContactPageConfig `yaml:"contact"`
}

// PageConfig contains public content pages configured in the merged config.
type PageConfig struct {
	Help HelpPageConfig `yaml:"help"`
}

// HelpPageConfig contains operator-maintained public help content.
type HelpPageConfig struct {
	Content string `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

type ContactPageConfig struct {
	Enabled          *Boolean              `yaml:"enabled"`
	Captcha          string                `yaml:"captcha"`
	CaptchaSiteKey   string                `yaml:"captcha_site_key"`
	CaptchaSecretKey string                `yaml:"captcha_secret_key"`
	Antispam         ContactAntispamConfig `yaml:"antispam"`
	SuccessMessage   string                `yaml:"success_message"`
}

type ContactAntispamConfig struct {
	Honeypot             *Boolean `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               string   `yaml:"window"`
	MaxLinks             int      `yaml:"max_links"`
	RejectMarkup         *Boolean `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
}

type MaintenanceConfig struct {
	SelfHealing struct {
		RetryInterval string `yaml:"retry_interval"`
		MaxAttempts   int    `yaml:"max_attempts"`
	} `yaml:"self_healing"`
	Cleanup struct {
		DiskThreshold    int `yaml:"disk_threshold"`
		LogRetentionDays int `yaml:"log_retention_days"`
	} `yaml:"cleanup"`
	Notify struct {
		OnEnter *Boolean `yaml:"on_enter"`
		OnExit  *Boolean `yaml:"on_exit"`
	} `yaml:"notify"`
}

// RestoreConfig defines the server-side disaster-recovery archive limits.
type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxPathLength   int    `yaml:"max_path_length"`
}

// BrandingConfig contains the user-visible application identity stored in branding.yml.
type BrandingConfig struct {
	Title       string `yaml:"title" json:"title"`
	Tagline     string `yaml:"tagline" json:"tagline"`
	Description string `yaml:"description" json:"description"`
	Favicon     string `yaml:"favicon" json:"favicon"`
	Logo        string `yaml:"logo" json:"logo"`
	Content     struct {
		Privacy string `yaml:"privacy" json:"privacy"`
	} `yaml:"content" json:"content"`
}

// SEOConfig contains the public metadata generated from branding.yml.
type SEOConfig struct {
	Keywords       []string           `yaml:"keywords" json:"keywords"`
	Author         string             `yaml:"author" json:"author"`
	OGImage        string             `yaml:"og_image" json:"og_image"`
	TwitterHandle  string             `yaml:"twitter_handle" json:"twitter_handle"`
	TitleSeparator string             `yaml:"title_separator" json:"title_separator"`
	MetaTags       map[string]string  `yaml:"meta_tags" json:"meta_tags"`
	Canonical      string             `yaml:"canonical" json:"canonical"`
	NoIndex        bool               `yaml:"noindex" json:"noindex"`
	OpenGraph      OpenGraphConfig    `yaml:"opengraph" json:"opengraph"`
	Twitter        TwitterCardConfig  `yaml:"twitter" json:"twitter"`
	Verification   VerificationConfig `yaml:"verification" json:"verification"`
}

type VerificationConfig struct {
	Google    string             `yaml:"google" json:"google"`
	Bing      string             `yaml:"bing" json:"bing"`
	Yandex    string             `yaml:"yandex" json:"yandex"`
	Baidu     string             `yaml:"baidu" json:"baidu"`
	Pinterest string             `yaml:"pinterest" json:"pinterest"`
	Facebook  string             `yaml:"facebook" json:"facebook"`
	Custom    []VerificationMeta `yaml:"custom" json:"custom"`
}

type VerificationMeta struct {
	Name     string `yaml:"name,omitempty" json:"name,omitempty"`
	Property string `yaml:"property,omitempty" json:"property,omitempty"`
	Content  string `yaml:"content" json:"content"`
}

// OpenGraphConfig holds the optional OpenGraph tag group.
type OpenGraphConfig struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Type     string `yaml:"type" json:"type"`
	SiteName string `yaml:"site_name" json:"site_name"`
}

// TwitterCardConfig holds the optional Twitter card tag group.
type TwitterCardConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Card    string `yaml:"card" json:"card"`
	Creator string `yaml:"creator" json:"creator"`
}

// WebConfig holds public web presentation settings.
type WebConfig struct {
	UI       UIConfig          `yaml:"ui" json:"ui"`
	CORS     *string           `yaml:"cors" json:"cors"`
	CSP      CSPConfig         `yaml:"csp" json:"csp"`
	HSTS     HSTSConfig        `yaml:"hsts" json:"hsts"`
	Headers  WebHeadersConfig  `yaml:"headers" json:"headers"`
	Robots   RobotsConfig      `yaml:"robots" json:"robots"`
	Security WebSecurityConfig `yaml:"security" json:"security"`
}

type CSPConfig struct {
	Enabled *Boolean `yaml:"enabled" json:"enabled"`
}

type HSTSConfig struct {
	Enabled           *Boolean `yaml:"enabled" json:"enabled"`
	MaxAgeSeconds     *int     `yaml:"max_age_seconds" json:"max_age_seconds"`
	IncludeSubdomains *Boolean `yaml:"include_subdomains" json:"include_subdomains"`
	Preload           *Boolean `yaml:"preload" json:"preload"`
}

type WebHeadersConfig struct {
	ClearSiteDataOnLogout            *Boolean `yaml:"clear_site_data_on_logout" json:"clear_site_data_on_logout"`
	ClearSiteDataOnAccountDelete     *Boolean `yaml:"clear_site_data_on_account_delete" json:"clear_site_data_on_account_delete"`
	ClearSiteDataOnConsentWithdrawal *Boolean `yaml:"clear_site_data_on_consent_withdrawal" json:"clear_site_data_on_consent_withdrawal"`
	NELEnabled                       *Boolean `yaml:"nel_enabled" json:"nel_enabled"`
	NELMaxAgeSeconds                 *int     `yaml:"nel_max_age_seconds" json:"nel_max_age_seconds"`
	NELIncludeSubdomains             *Boolean `yaml:"nel_include_subdomains" json:"nel_include_subdomains"`
	NELSampleRate                    *float64 `yaml:"nel_sample_rate" json:"nel_sample_rate"`
}

func (c WebHeadersConfig) ShouldClearSiteDataOnLogout() bool {
	return c.ClearSiteDataOnLogout == nil || bool(*c.ClearSiteDataOnLogout)
}

func (c WebHeadersConfig) ShouldClearSiteDataOnAccountDelete() bool {
	return c.ClearSiteDataOnAccountDelete == nil || bool(*c.ClearSiteDataOnAccountDelete)
}

func (c WebHeadersConfig) ShouldClearSiteDataOnConsentWithdrawal() bool {
	return c.ClearSiteDataOnConsentWithdrawal == nil || bool(*c.ClearSiteDataOnConsentWithdrawal)
}

type RobotsConfig struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

type WebSecurityConfig struct {
	ReportURL  string   `yaml:"report_url" json:"report_url"`
	Expires    string   `yaml:"expires" json:"expires"`
	Keyservers []string `yaml:"keyservers" json:"keyservers"`
	Policy     string   `yaml:"policy" json:"policy"`
}

// UIConfig holds default theme and accent color.
type UIConfig struct {
	Theme  string `yaml:"theme" json:"theme"`
	Accent string `yaml:"accent" json:"accent"`
}

func (c *ServerSettings) UnmarshalYAML(node *yaml.Node) error {
	type serverConfigAlias ServerSettings
	decoded := serverConfigAlias(*c)
	filtered := *node
	filtered.Content = make([]*yaml.Node, 0, len(node.Content))
	var portNode, legacyHTTPSNode *yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		switch key.Value {
		case "port":
			portNode = value
		case "https_port":
			legacyHTTPSNode = value
		default:
			filtered.Content = append(filtered.Content, key, value)
		}
	}
	if err := filtered.Decode(&decoded); err != nil {
		return err
	}
	*c = ServerSettings(decoded)
	if portNode == nil || portNode.Tag == "!!null" {
		if legacyHTTPSNode != nil {
			if err := legacyHTTPSNode.Decode(&c.HTTPSPort); err != nil {
				c.portError = "legacy HTTPS port is invalid"
			}
		}
		return nil
	}
	raw := strings.TrimSpace(portNode.Value)
	c.portInput = raw
	httpPort, httpsPort, err := ParsePortSpec(raw)
	if err != nil {
		c.Port = 0
		c.HTTPSPort = 0
		c.portError = err.Error()
		return nil
	}
	c.Port = httpPort
	c.HTTPSPort = httpsPort
	if c.HTTPSPort == 0 && legacyHTTPSNode != nil {
		if err := legacyHTTPSNode.Decode(&c.HTTPSPort); err != nil {
			c.portError = "legacy HTTPS port is invalid"
		}
	}
	c.portError = ""
	return nil
}

func (c ServerSettings) MarshalYAML() (any, error) {
	type serverConfigAlias ServerSettings
	data, err := yaml.Marshal(serverConfigAlias(c))
	if err != nil {
		return nil, err
	}
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return nil, err
	}
	if len(node.Content) != 1 {
		return nil, fmt.Errorf("encode server configuration: invalid YAML mapping")
	}
	mapping := node.Content[0]
	if c.HTTPSPort > 0 {
		setMappingScalar(mapping, "port", fmt.Sprintf("%d,%d", c.Port, c.HTTPSPort), "!!str")
		mappingValue(mapping, "port").Style = yaml.DoubleQuotedStyle
	}
	return mapping, nil
}

// ParsePortSpec accepts one listener port or an HTTP,HTTPS port pair.
func ParsePortSpec(raw string) (httpPort, httpsPort int, err error) {
	parts := strings.Split(strings.TrimSpace(raw), ",")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, fmt.Errorf("port must contain one or two ports")
	}
	ports := make([]int, len(parts))
	for i, part := range parts {
		port, parseErr := strconv.Atoi(strings.TrimSpace(part))
		if parseErr != nil || port < 1 || port > 65535 {
			return 0, 0, fmt.Errorf("port %q must be between 1 and 65535", strings.TrimSpace(part))
		}
		ports[i] = port
	}
	if len(ports) == 2 && ports[0] == ports[1] {
		return 0, 0, fmt.Errorf("HTTP and HTTPS ports must be different")
	}
	if len(ports) == 1 {
		return ports[0], 0, nil
	}
	return ports[0], ports[1], nil
}

// CustomDomainsConfig controls Org and user panel-domain enrollment.
type CustomDomainsConfig struct {
	MaxDomainsPerUser *int     `yaml:"max_domains_per_user"`
	MaxDomainsPerOrg  *int     `yaml:"max_domains_per_org"`
	RequireSSL        *Boolean `yaml:"require_ssl"`
	AllowApex         *Boolean `yaml:"allow_apex"`
	AllowSubdomain    *Boolean `yaml:"allow_subdomain"`
	AllowWildcard     *Boolean `yaml:"allow_wildcard"`
	VerificationTTL   string   `yaml:"verification_ttl"`
	SSLRenewalDays    int      `yaml:"ssl_renewal_days"`
	Reserved          []string `yaml:"reserved"`
	BlockedPatterns   []string `yaml:"blocked_patterns"`
}

// DatabaseConfig holds database connection settings
type DatabaseConfig struct {
	Driver     string `yaml:"driver"`
	DBDir      string `yaml:"-" json:"-"`
	Host       string `yaml:"host"`
	Port       int    `yaml:"port"`
	Name       string `yaml:"name"`
	Username   string `yaml:"username"`
	Password   string `yaml:"password"`
	URL        string `yaml:"url"`
	Token      string `yaml:"token"`
	SSLMode    string `yaml:"sslmode"`
	SSLCA      string `yaml:"ssl_ca"`
	SSLCert    string `yaml:"ssl_cert"`
	SSLKey     string `yaml:"ssl_key"`
	URLInvalid bool   `yaml:"-" json:"-"`

	Pool DatabasePoolConfig `yaml:"pool"`
}

// DatabasePoolConfig defines per-driver database connection pool limits.
type DatabasePoolConfig struct {
	MaxOpen     int    `yaml:"max_open"`
	MaxIdle     int    `yaml:"max_idle"`
	MaxLifetime string `yaml:"max_lifetime"`
	MaxIdleTime string `yaml:"max_idle_time"`
}

// CacheConfig controls the local or shared Valkey/Redis cache.
type CacheConfig struct {
	Type          string   `yaml:"type"`
	URL           string   `yaml:"url"`
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port"`
	Username      string   `yaml:"username"`
	Password      string   `yaml:"password"`
	DB            int      `yaml:"db"`
	TLS           Boolean  `yaml:"tls"`
	TLSSkipVerify *Boolean `yaml:"tls_skip_verify"`
	TLSCA         string   `yaml:"tls_ca"`
	TLSCert       string   `yaml:"tls_cert"`
	TLSKey        string   `yaml:"tls_key"`
	PoolSize      int      `yaml:"pool_size"`
	MinIdle       int      `yaml:"min_idle"`
	Timeout       string   `yaml:"timeout"`
	Prefix        string   `yaml:"prefix"`
	TTL           string   `yaml:"ttl"`
	Cluster       Boolean  `yaml:"cluster"`
	ClusterNodes  []string `yaml:"cluster_nodes"`
}

// SSLConfig holds SSL/TLS and Let's Encrypt settings
type SSLConfig struct {
	Enabled             Boolean            `yaml:"enabled"`
	CertFile            string             `yaml:"cert_file"`
	KeyFile             string             `yaml:"key_file"`
	LetsEncrypt         Boolean            `yaml:"lets_encrypt"`
	Email               string             `yaml:"email"`
	Staging             Boolean            `yaml:"staging"`
	LetsEncryptSettings *LetsEncryptConfig `yaml:"letsencrypt"`
}

// LetsEncryptConfig holds the challenge settings for the global server FQDN.
type LetsEncryptConfig struct {
	Enabled        Boolean           `yaml:"enabled"`
	Email          string            `yaml:"email"`
	Challenge      string            `yaml:"challenge"`
	Staging        Boolean           `yaml:"staging"`
	Domains        []string          `yaml:"domains"`
	DNSProvider    string            `yaml:"dns_provider"`
	DNSCredentials map[string]string `yaml:"dns_credentials" json:"-"`
}

func (c LetsEncryptConfig) DecryptedDNSCredentials(encryptionKey string) (map[string]string, error) {
	credentials := make(map[string]string, len(c.DNSCredentials))
	for name, encrypted := range c.DNSCredentials {
		value, err := DecryptSecret(encryptionKey, encrypted)
		if err != nil {
			return nil, fmt.Errorf("decrypt DNS credential %s: %w", name, err)
		}
		credentials[name] = value
	}
	return credentials, nil
}

func (c SSLConfig) ACMEEnabled() Boolean {
	if c.LetsEncryptSettings != nil {
		return c.LetsEncryptSettings.Enabled
	}
	return c.LetsEncrypt
}

func (c SSLConfig) ACMEEmail() string {
	if c.LetsEncryptSettings != nil {
		return strings.TrimSpace(c.LetsEncryptSettings.Email)
	}
	return strings.TrimSpace(c.Email)
}

func (c SSLConfig) ACMEStaging() Boolean {
	if c.LetsEncryptSettings != nil {
		return c.LetsEncryptSettings.Staging
	}
	return c.Staging
}

func (c SSLConfig) ACMEChallenge() string {
	if c.LetsEncryptSettings != nil && strings.TrimSpace(c.LetsEncryptSettings.Challenge) != "" {
		return strings.TrimSpace(c.LetsEncryptSettings.Challenge)
	}
	if bool(c.Enabled) {
		return "tls-alpn-01"
	}
	return "http-01"
}

// EmailConfig holds SMTP settings for outgoing mail
type EmailConfig struct {
	Enabled  Boolean `yaml:"enabled"`
	Host     string  `yaml:"host"`
	Port     int     `yaml:"port"`
	Username string  `yaml:"username"`
	Password string  `yaml:"password"`
	From     string  `yaml:"from"`
	UseTLS   Boolean `yaml:"use_tls"`
}

type NotificationsConfig struct {
	WebUI  NotificationWebUIConfig  `yaml:"webui" json:"webui"`
	Email  NotificationEmailConfig  `yaml:"email" json:"email"`
	Policy NotificationPolicyConfig `yaml:",inline" json:"policy"`
}

type NotificationPolicyConfig struct {
	BackupSuccess     Boolean `yaml:"backup_success" json:"backup_success"`
	BackupFailure     Boolean `yaml:"backup_failure" json:"backup_failure"`
	SSLExpiring       Boolean `yaml:"ssl_expiring" json:"ssl_expiring"`
	SSLExpiringDays   int     `yaml:"ssl_expiring_days" json:"ssl_expiring_days"`
	SSLRenewalFailure Boolean `yaml:"ssl_renewal_failure" json:"ssl_renewal_failure"`
	SecurityAlerts    Boolean `yaml:"security_alerts" json:"security_alerts"`
	UpdateAvailable   Boolean `yaml:"update_available" json:"update_available"`
}

type NotifyConfig struct {
	RetentionDays int                              `yaml:"retention_days" json:"retention_days"`
	Email         NotificationCanonicalEmailConfig `yaml:"email" json:"email"`
	DatabaseError NotificationDatabaseErrorConfig  `yaml:"database_error" json:"database_error"`
	DiskLow       NotificationDiskLowConfig        `yaml:"disk_low" json:"disk_low"`
}

type NotificationCanonicalEmailConfig struct {
	SSLExpiringDays int                `yaml:"ssl_expiring_days" json:"ssl_expiring_days"`
	SMTPHost        string             `yaml:"smtp_host" json:"smtp_host"`
	SMTPPort        int                `yaml:"smtp_port" json:"smtp_port"`
	SMTPUsername    string             `yaml:"smtp_username" json:"smtp_username"`
	SMTPTLS         string             `yaml:"smtp_tls" json:"smtp_tls"`
	FromName        string             `yaml:"from_name" json:"from_name"`
	FromEmail       string             `yaml:"from_email" json:"from_email"`
	Events          map[string]Boolean `yaml:"-" json:"-"`
	Present         map[string]bool    `yaml:"-" json:"-"`
}

func (c *NotificationCanonicalEmailConfig) UnmarshalYAML(node *yaml.Node) error {
	type canonicalEmailAlias NotificationCanonicalEmailConfig
	var decoded canonicalEmailAlias
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	events := make(map[string]Boolean)
	present := make(map[string]bool)
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("notification email configuration must be a mapping")
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		present[key.Value] = true
		if !strings.HasPrefix(key.Value, "events_") {
			continue
		}
		var enabled Boolean
		if err := value.Decode(&enabled); err != nil {
			return fmt.Errorf("%s: %w", key.Value, err)
		}
		events[strings.TrimPrefix(key.Value, "events_")] = enabled
	}
	decoded.Events = events
	decoded.Present = present
	*c = NotificationCanonicalEmailConfig(decoded)
	return nil
}

type NotificationDatabaseErrorConfig struct {
	Enabled  *Boolean `yaml:"enabled" json:"enabled"`
	Failures int      `yaml:"failures" json:"failures"`
	Repeat   string   `yaml:"repeat" json:"repeat"`
}

type NotificationDiskLowConfig struct {
	Enabled          *Boolean `yaml:"enabled" json:"enabled"`
	ThresholdPercent int      `yaml:"threshold_percent" json:"threshold_percent"`
	Repeat           string   `yaml:"repeat" json:"repeat"`
}

type NotificationWebUIConfig struct {
	Position        string `yaml:"position" json:"position"`
	Duration        int    `yaml:"duration" json:"duration"`
	WarningDuration int    `yaml:"warning_duration" json:"warning_duration"`
}

type NotificationEmailConfig struct {
	// Enabled is a runtime-only mirror of SMTP transport availability.
	Enabled Boolean                `yaml:"-" json:"-"`
	SMTP    NotificationSMTPConfig `yaml:"smtp" json:"smtp"`
	From    NotificationFromConfig `yaml:"from" json:"from"`
	Events  map[string]Boolean     `yaml:"events" json:"events"`
}

type NotificationSMTPConfig struct {
	Host     string `yaml:"host" json:"host"`
	Port     int    `yaml:"port" json:"port"`
	Username string `yaml:"username" json:"username"`
	Password string `yaml:"password" json:"-"`
	TLS      string `yaml:"tls" json:"tls"`
}

type NotificationFromConfig struct {
	Name  string `yaml:"name" json:"name"`
	Email string `yaml:"email" json:"email"`
}

var (
	// Global config instance
	globalConfig           *Config
	configPath             string
	configStateMu          sync.RWMutex
	configWriteMu          sync.Mutex
	adminPathPattern       = regexp.MustCompile(`^[a-z0-9_-]+(?:/[a-z0-9_-]+)*$`)
	apiVersionPattern      = regexp.MustCompile(`^v[1-9][0-9]*$`)
	dnsVariableRE          = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	metaTagNameRE          = regexp.MustCompile(`^[a-z0-9:_.-]+$`)
	reservedAdminUsernames = map[string]struct{}{
		"admins": {}, "agents": {}, "announcements": {}, "backup": {}, "branding": {}, "breaches": {},
		"cluster": {}, "compliance": {}, "database": {}, "domains": {}, "email": {}, "footer": {},
		"info": {}, "logs": {}, "maintenance": {}, "metrics": {}, "moderation": {}, "network": {},
		"nodes": {}, "notifications": {}, "notify": {}, "orgs": {}, "pages": {}, "privacy": {},
		"reports": {}, "restart": {}, "roles": {}, "scheduler": {}, "security": {}, "seo": {},
		"mail": {}, "search": {}, "settings": {}, "setup": {}, "ssl": {}, "stats": {}, "status": {}, "tracking": {},
		"update": {}, "updates": {}, "url": {}, "users": {}, "web": {},
	}
	reservedIdentityNames   = map[string]struct{}{}
	privilegedIdentityNames = map[string]struct{}{
		"admin": {}, "administrator": {}, "administration": {}, "root": {}, "superuser": {}, "sysadmin": {}, "sysop": {}, "system": {}, "sys": {}, "operator": {}, "owner": {}, "staff": {}, "moderator": {}, "mod": {}, "manager": {}, "management": {}, "manage": {}, "console": {}, "panel": {}, "cpanel": {}, "backend": {}, "config": {}, "configuration": {}, "wp-admin": {}, "wp-login": {}, "phpmyadmin": {}, "adminer": {}, "webmaster": {}, "postmaster": {}, "hostmaster": {}, "abuse": {}, "noreply": {}, "no-reply": {}, "bot": {}, "bots": {}, "anonymous": {}, "guest": {}, "everyone": {}, "nobody": {}, "me": {}, "self": {}, "www": {}, "mail": {}, "ftp": {}, "smtp": {}, "imap": {}, "pop": {}, "ns": {}, "ns1": {}, "ns2": {}, "localhost": {},
	}
)

func init() {
	for _, name := range strings.Fields(`api server static assets healthz health status metrics version webhook webhooks internal private public well-known cgi-bin tmp temp backup backups debug test dev staging null undefined nil true false default index home main admin administrator administration root superuser sysadmin sysop system sys operator owner staff moderator mod manager management manage console panel cpanel backend config configuration wp-admin wp-login phpmyadmin adminer webmaster postmaster hostmaster abuse noreply no-reply bot bots anonymous guest everyone nobody me self www mail ftp smtp imap pop ns ns1 ns2 localhost login logout register signup signin signout auth oauth callback account accounts profile settings dashboard user users org orgs organization organizations team teams group groups password reset verify invite invites preferences search explore discover trending help support docs documentation about contact terms privacy legal security info new edit delete create update all download downloads upload billing sales hello graphql mcp swagger rest rpc ws websocket cdn media uploads files images css js fonts img .well-known robots.txt sitemap.xml feed.xml rss.xml atom.xml favicon.ico manifest.json humans.txt security.txt llms.txt ads.txt feed rss atom sitemap robots favicon manifest browserconfig.xml sw.js service-worker.js`) {
		reservedIdentityNames[name] = struct{}{}
	}
}

// IsReservedAdminUsername reports whether a username collides with a fixed
// first-level Server Admin section from the route hierarchy.
func IsReservedAdminUsername(username string) bool {
	_, reserved := reservedAdminUsernames[strings.ToLower(strings.TrimSpace(username))]
	return reserved
}

// IsReservedIdentityName implements the shared reserved-name rules for user,
// organization, and administrator identities.
func IsReservedIdentityName(value string) bool {
	name := norm.NFKC.String(strings.ToLower(strings.TrimSpace(value)))
	name = strings.TrimPrefix(name, "@")
	if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	if _, reserved := reservedIdentityNames[name]; reserved {
		return true
	}
	if _, reserved := reservedAdminUsernames[name]; reserved {
		return true
	}
	if dot := strings.LastIndex(name, "."); dot >= 0 {
		switch name[dot:] {
		case ".xml", ".txt", ".json", ".ico", ".html", ".htm", ".php", ".js", ".css", ".map", ".webmanifest", ".png", ".jpg", ".svg", ".zip":
			return true
		}
	}
	for privileged := range privilegedIdentityNames {
		if !strings.HasPrefix(name, privileged) || len(name) == len(privileged) {
			continue
		}
		suffix := name[len(privileged):]
		if strings.Trim(suffix, "0123456789") == "" {
			return true
		}
	}
	return false
}

type inlineSecretsConfig struct {
	Security struct {
		EncryptionKey          string `yaml:"encryption_key"`
		EncryptionKeyVersion   int    `yaml:"encryption_key_version"`
		EncryptionKeyRotatedAt string `yaml:"encryption_key_rotated_at"`
	} `yaml:"security"`
	Server struct {
		Security struct {
			EncryptionKey          string `yaml:"encryption_key"`
			EncryptionKeyVersion   int    `yaml:"encryption_key_version"`
			EncryptionKeyRotatedAt string `yaml:"encryption_key_rotated_at"`
		} `yaml:"security"`
		Backup struct {
			EncryptionPassword string `yaml:"encryption_password"`
		} `yaml:"backup"`
		SSL struct {
			LetsEncrypt struct {
				DNSCredentials map[string]string `yaml:"dns_credentials"`
			} `yaml:"letsencrypt"`
		} `yaml:"ssl"`
		Cache struct {
			Password string `yaml:"password"`
			URL      string `yaml:"url"`
		} `yaml:"cache"`
	} `yaml:"server"`
	Data struct {
		CVE struct {
			APIKey string `yaml:"api_key"`
		} `yaml:"cve"`
	} `yaml:"data"`
}

// Load loads configuration from YAML file with environment variable expansion
func LoadFiles(path string) (*Config, error) {
	configStateMu.Lock()
	configPath = path
	configStateMu.Unlock()

	// Read and merge the base configuration with ordered area files.
	var data []byte
	preserveBaseFile := false
	if err := ensurePrivateFile(path); err != nil {
		if paths.IsPrivatePathError(err) {
			return nil, err
		}
		data = lastKnownGoodBaseConfig(path)
		preserveBaseFile = true
		slog.Error("base configuration is unavailable; using its last good copy or built-in defaults", "file", filepath.Base(path), "error", err)
	} else if fileData, err := os.ReadFile(path); err != nil {
		data = lastKnownGoodBaseConfig(path)
		preserveBaseFile = true
		slog.Error("base configuration is unavailable; using its last good copy or built-in defaults", "file", filepath.Base(path), "error", err)
	} else {
		data = fileData
	}
	if len(data) == 0 {
		data = []byte("{}\n")
	}
	data = normalizeBaseConfig(path, data)

	// Expand environment variables in the base file before inspecting legacy secrets.
	expanded := os.ExpandEnv(string(data))
	var inlineSecrets inlineSecretsConfig
	if err := yaml.Unmarshal([]byte(expanded), &inlineSecrets); err != nil {
		slog.Warn("invalid inline configuration values; using defaults", "file", filepath.Base(path), "error", err)
		inlineSecrets = inlineSecretsConfig{}
	}

	merged, err := mergedConfigDocumentWithBaseState(path, []byte(expanded), preserveBaseFile)
	if err != nil {
		return nil, fmt.Errorf("parse config YAML: %w", err)
	}
	encoded, err := yaml.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("encode merged config: %w", err)
	}
	// Parse YAML
	cfg := defaultConfig()
	decodeConfigWithDefaults(encoded, cfg, path)
	cfg.Server.Database = cfg.Database
	cfg.Server.Security = cfg.Security
	NormalizeLogConfig(cfg)
	if !IsValidAuditFileName(cfg.Log.Audit.File) {
		slog.Warn("invalid configuration value, using default", "setting", "log.audit.file", "default", "audit.log")
		cfg.Log.Audit.File = "audit.log"
	}
	if cfg.Log.Audit.Type != "json" {
		slog.Warn("invalid configuration value, using default", "setting", "log.audit.type", "default", "json")
		cfg.Log.Audit.Type = "json"
	}
	if cfg.Data.CVE.Source == "" {
		cfg.Data.CVE.Source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if cfg.Data.Trivy.Source == "" {
		cfg.Data.Trivy.Source = "ghcr.io/aquasecurity/trivy-db:2"
	}
	if cfg.Server.Scheduler.Tasks == nil {
		cfg.Server.Scheduler.Tasks = make(map[string]SchedulerTaskConfig)
	}
	cveTask := cfg.Server.Scheduler.Tasks["cve_update"]
	if cveTask.RetryOnFail == nil {
		retry := Boolean(true)
		cveTask.RetryOnFail = &retry
	}
	if cveTask.RetryDelay == "" {
		cveTask.RetryDelay = "5m"
	}
	cfg.Server.Scheduler.Tasks["cve_update"] = cveTask
	cfg.Server.BaseURL, err = NormalizeBaseURL(cfg.Server.BaseURL)
	if err != nil {
		slog.Warn("invalid configuration value, using default", "setting", "server.baseurl", "default", "/")
		cfg.Server.BaseURL = "/"
	}
	if cfg.Server.URLDetection.MinSamples < 1 || cfg.Server.URLDetection.MinSamples > 1000 {
		slog.Warn("invalid configuration value, using default", "setting", "url_detection.min_samples", "default", 3)
		cfg.Server.URLDetection.MinSamples = 3
	}
	if sampleWindow, parseErr := time.ParseDuration(cfg.Server.URLDetection.SampleWindow); parseErr != nil || sampleWindow < time.Second || sampleWindow > 30*24*time.Hour {
		slog.Warn("invalid configuration value, using default", "setting", "url_detection.sample_window", "default", "5m")
		cfg.Server.URLDetection.SampleWindow = "5m"
	}
	if err := ValidatePublicOriginForMode(cfg.Server.PublicOrigin, effectiveModeForValidation(cfg.Server.Mode)); err != nil {
		slog.Warn("invalid configuration value, treating as unset", "setting", "server.public_origin", "error", err)
		cfg.Server.PublicOrigin = ""
	}
	if cfg.Server.Orgs.InviteExpiration == "" {
		cfg.Server.Orgs.InviteExpiration = "7d"
	}
	if cfg.Server.Orgs.Tokens.MaxExpiryDays < 1 || cfg.Server.Orgs.Tokens.MaxExpiryDays > 3650 {
		slog.Warn("invalid configuration value, using default", "setting", "server.orgs.tokens.max_expiry_days", "default", 365)
		cfg.Server.Orgs.Tokens.MaxExpiryDays = 365
	}
	if cfg.Server.Orgs.Tokens.ExpirationDays < 1 || cfg.Server.Orgs.Tokens.ExpirationDays > cfg.Server.Orgs.Tokens.MaxExpiryDays {
		slog.Warn("invalid configuration value, using default", "setting", "server.orgs.tokens.expiration_days", "default", 90)
		cfg.Server.Orgs.Tokens.ExpirationDays = 90
		if cfg.Server.Orgs.Tokens.ExpirationDays > cfg.Server.Orgs.Tokens.MaxExpiryDays {
			cfg.Server.Orgs.Tokens.ExpirationDays = cfg.Server.Orgs.Tokens.MaxExpiryDays
		}
	}
	if cfg.Server.Orgs.Creation.Mode == "" {
		cfg.Server.Orgs.Creation.Mode = "open"
	}
	if cfg.Server.Orgs.Creation.Mode != "open" && cfg.Server.Orgs.Creation.Mode != "invite" && cfg.Server.Orgs.Creation.Mode != "admin_only" && cfg.Server.Orgs.Creation.Mode != "disabled" {
		slog.Warn("invalid configuration value, using default", "setting", "server.orgs.creation.mode", "default", "open")
		cfg.Server.Orgs.Creation.Mode = "open"
	}
	if cfg.Server.Orgs.InviteExpiration != "1d" && cfg.Server.Orgs.InviteExpiration != "7d" && cfg.Server.Orgs.InviteExpiration != "14d" && cfg.Server.Orgs.InviteExpiration != "30d" {
		slog.Warn("invalid configuration value, using default", "setting", "server.orgs.invite_expiration", "default", "7d")
		cfg.Server.Orgs.InviteExpiration = "7d"
	}
	branch, err := NormalizeUpdateBranch(cfg.Server.Update.Branch)
	if err != nil {
		slog.Warn("invalid configuration value, using default", "setting", "server.update.branch", "default", "stable")
		branch = "stable"
	}
	cfg.Server.Update.Branch = branch
	if cfg.Server.Update.DeferDays < 0 || cfg.Server.Update.DeferDays > 365 {
		slog.Warn("invalid configuration value, using default", "setting", "server.update.defer_days", "default", 0)
		cfg.Server.Update.DeferDays = 0
	}
	if err := ValidateBlocklistConfig(cfg.Server.Security.Blocklists); err != nil {
		slog.Warn("invalid configuration value, using defaults", "setting", "security.blocklists", "error", err)
		cfg.Server.Security.Blocklists = DefaultBlocklistConfig()
	}
	if err := validateMetricsBuckets(cfg.Server.Metrics.DurationBuckets, cfg.Server.Metrics.SizeBuckets); err != nil {
		slog.Warn("invalid configuration value, using defaults", "setting", "server.metrics.buckets", "error", err)
		defaults := DefaultMetricsConfig()
		cfg.Server.Metrics.DurationBuckets = defaults.DurationBuckets
		cfg.Server.Metrics.SizeBuckets = defaults.SizeBuckets
	}
	cfg.Server.Security.Allowlist = normalizeAllowlistEntries(cfg.Server.Security.Allowlist)
	if err := validateUserRolesConfig(&cfg.Server.Users.Roles); err != nil {
		slog.Warn("invalid configuration value, using defaults", "setting", "server.users.roles", "error", err)
		cfg.Server.Users.Roles = UserRolesConfig{Available: []string{"admin", "moderator", "user"}, Default: "user", Permissions: map[string][]string{}}
	}
	cfg.Server.Security.Password = NormalizePasswordPolicy(cfg.Server.Security.Password, cfg.Server.Compliance)
	cfg.Web.Security = normalizeWebSecurity(cfg.Web.Security)
	if cfg.Server.Security.IPBlock.Enabled == nil {
		enabled := Boolean(true)
		cfg.Server.Security.IPBlock.Enabled = &enabled
	}
	if cfg.Server.Security.IPBlock.Escalation == nil {
		enabled := Boolean(true)
		cfg.Server.Security.IPBlock.Escalation = &enabled
	}
	if cfg.Server.Security.IPBlock.HistoryRetentionDays < 1 || cfg.Server.Security.IPBlock.HistoryRetentionDays > 3650 {
		cfg.Server.Security.IPBlock.HistoryRetentionDays = 90
	}
	if cfg.Server.Security.IPBlock.FirstDuration == "" {
		cfg.Server.Security.IPBlock.FirstDuration = "1h"
	}
	if _, err := time.ParseDuration(cfg.Server.Security.IPBlock.FirstDuration); err != nil {
		cfg.Server.Security.IPBlock.FirstDuration = "1h"
	}
	if cfg.Server.Security.IPBlock.MaxDuration == "" {
		cfg.Server.Security.IPBlock.MaxDuration = "168h"
	}
	if _, err := time.ParseDuration(cfg.Server.Security.IPBlock.MaxDuration); err != nil {
		cfg.Server.Security.IPBlock.MaxDuration = "168h"
	}
	if cfg.Server.Security.AccountLockout.SoftLockAttempts < 1 {
		cfg.Server.Security.AccountLockout.SoftLockAttempts = 5
	}
	if cfg.Server.Security.AccountLockout.SoftLockWindow == "" {
		cfg.Server.Security.AccountLockout.SoftLockWindow = "15m"
	}
	if cfg.Server.Security.AccountLockout.SoftLockDuration == "" {
		cfg.Server.Security.AccountLockout.SoftLockDuration = "15m"
	}
	if cfg.Server.Security.AccountLockout.HardLockAttempts < 1 {
		cfg.Server.Security.AccountLockout.HardLockAttempts = 10
	}
	if cfg.Server.Security.AccountLockout.HardLockWindow == "" {
		cfg.Server.Security.AccountLockout.HardLockWindow = "1h"
	}
	if cfg.Server.Security.AccountLockout.HardLockDuration == "" {
		cfg.Server.Security.AccountLockout.HardLockDuration = "1h"
	}
	if cfg.Server.Security.AccountLockout.PermanentLockAttempts < 1 {
		cfg.Server.Security.AccountLockout.PermanentLockAttempts = 15
	}
	if cfg.Server.Security.AccountLockout.PermanentLockWindow == "" {
		cfg.Server.Security.AccountLockout.PermanentLockWindow = "24h"
	}
	if cfg.Server.Security.Reports.RetentionDays < 1 {
		slog.Warn("invalid configuration value, using default", "setting", "security.reports.retention_days", "default", 365)
		cfg.Server.Security.Reports.RetentionDays = 365
	}
	if cfg.Server.Security.Tokens.DefaultExpiry == "" {
		cfg.Server.Security.Tokens.DefaultExpiry = "0"
	}
	if cfg.Server.Security.Tokens.DefaultExpiry != "0" {
		if duration, parseErr := ParseTokenPolicyDuration(cfg.Server.Security.Tokens.DefaultExpiry); parseErr != nil || duration <= 0 {
			slog.Warn("invalid configuration value, using default", "setting", "security.tokens.default_expiry", "default", "0")
			cfg.Server.Security.Tokens.DefaultExpiry = "0"
		}
	}
	if cfg.Server.Security.Tokens.MaxExpiry == "" {
		cfg.Server.Security.Tokens.MaxExpiry = "365d"
	}
	if duration, parseErr := ParseTokenPolicyDuration(cfg.Server.Security.Tokens.MaxExpiry); parseErr != nil || duration <= 0 {
		slog.Warn("invalid configuration value, using default", "setting", "security.tokens.max_expiry", "default", "365d")
		cfg.Server.Security.Tokens.MaxExpiry = "365d"
	}
	if cfg.Server.Security.Tokens.RotationReminder == "" {
		cfg.Server.Security.Tokens.RotationReminder = "90d"
	}
	if duration, parseErr := ParseTokenPolicyDuration(cfg.Server.Security.Tokens.RotationReminder); parseErr != nil || duration <= 0 {
		slog.Warn("invalid configuration value, using default", "setting", "security.tokens.rotation_reminder", "default", "90d")
		cfg.Server.Security.Tokens.RotationReminder = "90d"
	}
	maxTokenExpiry, _ := ParseTokenPolicyDuration(cfg.Server.Security.Tokens.MaxExpiry)
	if cfg.Server.Users.Tokens.MaxPerUser < 1 {
		cfg.Server.Users.Tokens.MaxPerUser = 5
	}
	if cfg.Server.Users.Tokens.ExpirationDays < 0 || int64(cfg.Server.Users.Tokens.ExpirationDays) > int64(maxTokenExpiry/(24*time.Hour)) {
		slog.Warn("invalid configuration value, using default", "setting", "server.users.tokens.expiration_days", "default", 0)
		cfg.Server.Users.Tokens.ExpirationDays = 0
	}
	cfg.Server.Security.EncryptionKey = inlineSecrets.Security.EncryptionKey
	cfg.Server.Security.EncryptionKeyVersion = inlineSecrets.Security.EncryptionKeyVersion
	cfg.Server.Security.EncryptionKeyRotatedAt = inlineSecrets.Security.EncryptionKeyRotatedAt
	if cfg.Server.Security.EncryptionKey == "" {
		cfg.Server.Security.EncryptionKey = inlineSecrets.Server.Security.EncryptionKey
	}
	if cfg.Server.Security.EncryptionKeyVersion == 0 {
		cfg.Server.Security.EncryptionKeyVersion = inlineSecrets.Server.Security.EncryptionKeyVersion
	}
	if cfg.Server.Security.EncryptionKeyRotatedAt == "" {
		cfg.Server.Security.EncryptionKeyRotatedAt = inlineSecrets.Server.Security.EncryptionKeyRotatedAt
	}
	cfg.Security.EncryptionKey = cfg.Server.Security.EncryptionKey
	cfg.Security.EncryptionKeyVersion = cfg.Server.Security.EncryptionKeyVersion
	cfg.Security.EncryptionKeyRotatedAt = cfg.Server.Security.EncryptionKeyRotatedAt
	if inlineSecrets.Data.CVE.APIKey != "" {
		cfg.Data.CVE.APIKey = inlineSecrets.Data.CVE.APIKey
	}
	if err := mergeSecrets(filepath.Join(filepath.Dir(path), "secrets.yml"), cfg, inlineSecrets.Server.Backup.EncryptionPassword); err != nil {
		return nil, fmt.Errorf("load secrets file: %w", err)
	}
	if !preserveBaseFile && !cfg.SecretsUnreadable && !cfg.SecretsStale {
		if err := migrateDatabaseURLSecret(path, cfg); err != nil {
			return nil, fmt.Errorf("migrate database URL credentials: %w", err)
		}
		if err := loadLibSQLSettings(path, cfg, false); err != nil {
			return nil, fmt.Errorf("load libSQL settings: %w", err)
		}
		if err := migrateCVESecrets(path); err != nil {
			return nil, fmt.Errorf("move NVD API key to secrets file: %w", err)
		}
		if err := migrateCacheSecrets(filepath.Dir(path)); err != nil {
			return nil, fmt.Errorf("move cache credentials to secrets file: %w", err)
		}
		if err := loadMetricsTokens(filepath.Dir(path), cfg); err != nil {
			return nil, fmt.Errorf("load metrics tokens: %w", err)
		}
		if err := loadRemoteLogSecrets(filepath.Dir(path), cfg); err != nil {
			return nil, fmt.Errorf("load remote logging credentials: %w", err)
		}
	}
	if !preserveBaseFile && !cfg.SecretsUnreadable {
		if err := loadOperatorToken(filepath.Dir(path), cfg); err != nil {
			return nil, fmt.Errorf("load operator token: %w", err)
		}
	}
	if err := cfg.Server.Logs.Remote.Validate(); err != nil {
		slog.Warn("invalid configuration value, using defaults", "setting", "server.logs.remote", "error", err)
		cfg.Server.Logs.Remote = DefaultRemoteLogsConfig()
	}
	if !preserveBaseFile && !cfg.SecretsUnreadable && !cfg.SecretsStale && (inlineSecrets.Security.EncryptionKey != "" || inlineSecrets.Security.EncryptionKeyVersion != 0 || inlineSecrets.Security.EncryptionKeyRotatedAt != "" || inlineSecrets.Server.Security.EncryptionKey != "" || inlineSecrets.Server.Security.EncryptionKeyVersion != 0 || inlineSecrets.Server.Security.EncryptionKeyRotatedAt != "" || inlineSecrets.Server.Backup.EncryptionPassword != "" || inlineSecrets.Server.Cache.Password != "" || cacheURLHasCredentials(inlineSecrets.Server.Cache.URL) || len(inlineSecrets.Server.SSL.LetsEncrypt.DNSCredentials) > 0) {
		if err := removeInlineSecrets(path, []byte(expanded)); err != nil {
			return nil, fmt.Errorf("move server secrets to secrets file: %w", err)
		}
	}
	// A rejected connection URL is retained for startup maintenance; it is never
	// replaced with a default database. URL changes take effect after restart.
	var rejectedDatabaseURL *DatabaseConfig
	if rawURL := strings.TrimSpace(cfg.Server.Database.URL); rawURL != "" {
		driver, driverErr := DatabaseURLDriver(rawURL)
		if driverErr == nil && strings.TrimSpace(cfg.Server.Database.Driver) == "" {
			cfg.Server.Database.Driver = driver
		}
		validationErr := driverErr
		if validationErr == nil {
			validationErr = ValidateDatabaseURL(cfg.Server.Database.Driver, rawURL)
		}
		if driver == "sqlite" && driverErr == nil {
			parsed, _ := url.Parse(rawURL)
			if parsed != nil && parsed.Path != "" {
				cfg.Server.Database.Name = parsed.Path
			}
		}
		if validationErr != nil {
			invalid := cfg.Server.Database
			invalid.URLInvalid = true
			rejectedDatabaseURL = &invalid
			slog.Warn("invalid database URL; startup will enter maintenance mode", "setting", "db.url", "reason", validationErr.Error())
			cfg.Server.Database.Driver = "sqlite"
			cfg.Server.Database.URL = ""
		}
	}
	// Validate and set defaults.
	if err := normalizeExternalAuth(&cfg.Server.Auth); err != nil {
		slog.Warn("invalid external authentication configuration; disabling external providers", "setting", "server.auth", "error", err)
		cfg.Server.Auth.OIDC.Providers = nil
		cfg.Server.Auth.LDAP.Providers = nil
		cfg.Server.Auth.SAML.Providers = nil
	}
	if err := cfg.validate(); err != nil {
		slog.Warn("invalid configuration value, using defaults", "setting", "configuration", "error", err)
		cfg.Data.CVE.FilterByCPE = false
		if cfg.Server.SSL.LetsEncryptSettings != nil {
			settings := cfg.Server.SSL.LetsEncryptSettings
			settings.Domains = nil
			settings.Challenge = "http-01"
			settings.DNSProvider = ""
		}
		if err := cfg.validate(); err != nil {
			return nil, fmt.Errorf("configuration cannot run safely: %w", err)
		}
	}
	if rejectedDatabaseURL != nil {
		cfg.Server.Database = *rejectedDatabaseURL
	}
	cfg.Database = cfg.Server.Database
	cfg.Security = cfg.Server.Security
	warnIgnoredInitializationEnvironment(cfg)

	configStateMu.Lock()
	globalConfig = cfg
	configStateMu.Unlock()
	return cfg, nil
}

func defaultConfig() *Config {
	cfg := &Config{}
	cfg.Log.Rotate = "weekly,50MB"
	cfg.Log.Keep = "none"
	cfg.Log.Access.File = "access.log"
	cfg.Log.Access.Rotate = "monthly"
	cfg.Log.Server.File = "server.log"
	cfg.Log.Error.File = "error.log"
	cfg.Log.Security.File = "security.log"
	cfg.Log.Debug.File = "debug.log"
	cfg.Log.Audit.Enabled = true
	cfg.Log.Audit.File = "audit.log"
	cfg.Log.Audit.Type = "json"
	cfg.Log.Audit.Rotate = "daily"
	cfg.Log.Audit.Keep = "none"
	clearSiteDataOnLogout := Boolean(true)
	clearSiteDataOnAccountDelete := Boolean(true)
	clearSiteDataOnConsentWithdraw := Boolean(true)
	hstsIncludeSubdomains := Boolean(true)
	hstsPreload := Boolean(true)
	nelEnabled := Boolean(true)
	nelIncludeSubdomains := Boolean(true)
	nelMaxAgeSeconds := 2592000
	nelSampleRate := 1.0
	cfg.Web.HSTS.IncludeSubdomains = &hstsIncludeSubdomains
	cfg.Web.HSTS.Preload = &hstsPreload
	cfg.Web.Headers.NELEnabled = &nelEnabled
	cfg.Web.Headers.NELMaxAgeSeconds = &nelMaxAgeSeconds
	cfg.Web.Headers.NELIncludeSubdomains = &nelIncludeSubdomains
	cfg.Web.Headers.NELSampleRate = &nelSampleRate
	cfg.Web.Headers = WebHeadersConfig{
		ClearSiteDataOnLogout:            &clearSiteDataOnLogout,
		ClearSiteDataOnAccountDelete:     &clearSiteDataOnAccountDelete,
		ClearSiteDataOnConsentWithdrawal: &clearSiteDataOnConsentWithdraw,
	}
	cfg.Server.I2P = defaultI2PConfig(paths.IsApplicationContainer())
	cfg.I2P = cfg.Server.I2P
	cfg.Tor = DefaultTorConfig()
	cfg.Server.URLDetection = URLDetectionConfig{Learning: Boolean(true), MinSamples: 3, SampleWindow: "5m", LogChanges: Boolean(true), LiveReload: Boolean(true)}
	cfg.Security.Blocklists = DefaultBlocklistConfig()
	cfg.Server.Security = cfg.Security
	cfg.Server.Metrics = DefaultMetricsConfig()
	cfg.Server.Logs.Remote = DefaultRemoteLogsConfig()
	cfg.Data.CVE.Source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	cfg.Data.Trivy.Source = "ghcr.io/aquasecurity/trivy-db:2"
	cfg.Server.SEO.OpenGraph.Enabled = true
	cfg.Server.SEO.Twitter.Enabled = true
	cfg.Server.RateLimit.Read.Requests, cfg.Server.RateLimit.Read.Window = 120, 60
	cfg.Server.RateLimit.Write.Requests, cfg.Server.RateLimit.Write.Window = 10, 60
	cfg.Server.RateLimit.Health.Requests, cfg.Server.RateLimit.Health.Window = 120, 60
	cfg.Server.RateLimit.Strict.Requests, cfg.Server.RateLimit.Strict.Window = 10, 900
	cfg.Server.RateLimit.AuthFailures.Requests, cfg.Server.RateLimit.AuthFailures.Window = 5, 900
	cfg.Server.RateLimit.AuthFailures.PrefixRequests, cfg.Server.RateLimit.AuthFailures.GlobalRequests = 20, 1000
	cfg.Server.RateLimit.FileUpload.Requests, cfg.Server.RateLimit.FileUpload.Window = 10, 3600
	cfg.Server.RateLimit.Auth.Login.Requests, cfg.Server.RateLimit.Auth.Login.Window = 5, 900
	cfg.Server.RateLimit.Auth.PasswordReset.Requests, cfg.Server.RateLimit.Auth.PasswordReset.Window = 3, 3600
	cfg.Server.RateLimit.Auth.Registration.Requests, cfg.Server.RateLimit.Auth.Registration.Window = 5, 3600
	cfg.Server.Auth.PasswordResetTTL = "1h"
	cfg.Server.Auth.EmailVerifyTTL = "48h"
	cfg.Server.Auth.PartialSessionTTL = "5m"
	cfg.Server.Notifications.WebUI = NotificationWebUIConfig{Position: "top-right", Duration: 3, WarningDuration: 5}
	cfg.Server.Notifications.Policy = NotificationPolicyConfig{BackupFailure: Boolean(true), SSLExpiring: Boolean(true), SSLExpiringDays: 7, SSLRenewalFailure: Boolean(true), SecurityAlerts: Boolean(true)}
	databaseNotifyEnabled := Boolean(true)
	diskNotifyEnabled := Boolean(true)
	cfg.Server.Notify = NotifyConfig{
		RetentionDays: 30,
		DatabaseError: NotificationDatabaseErrorConfig{Enabled: &databaseNotifyEnabled, Failures: 3, Repeat: "24h"},
		DiskLow:       NotificationDiskLowConfig{Enabled: &diskNotifyEnabled, ThresholdPercent: 85, Repeat: "24h"},
	}
	cfg.Server.Users.Registration.Mode = "open"
	cfg.Server.Users.Roles = UserRolesConfig{Available: []string{"admin", "moderator", "user"}, Default: "user", Permissions: map[string][]string{}}
	cfg.Server.Orgs.InviteExpiration = "7d"
	cfg.Server.Orgs.Creation.Mode = "open"
	cfg.Server.Orgs.Tokens.ExpirationDays = 90
	cfg.Server.Orgs.Tokens.MaxExpiryDays = 365
	cfg.Server.Users.Tokens.MaxPerUser = 5
	cfg.Server.RateLimit.GlobalBurst = 240
	cfg.Server.Limits.MaxBodySize = "10MB"
	cfg.Server.Limits.MaxActiveRequests = defaultMaxActiveRequests()
	cfg.Server.Limits.ReadTimeout = "30s"
	cfg.Server.Limits.WriteTimeout = "30s"
	cfg.Server.Limits.IdleTimeout = "120s"
	cfg.Server.Security.Reports.RetentionDays = 365
	cfg.Server.Security.Tokens.DefaultExpiry = "0"
	cfg.Server.Security.Tokens.MaxExpiry = "365d"
	cfg.Server.Security.Tokens.RotationReminder = "90d"
	cfg.Web.Security.ReportURL = "https://github.com/webappsgo/postelyra/security/advisories/new"
	cfg.Web.Security.Keyservers = []string{"keys.openpgp.org"}
	return cfg
}

// IsValidAuditFileName reports whether name is a simple permitted audit log filename.
func IsValidAuditFileName(name string) bool {
	if len(name) < 1 || len(name) > 64 || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", rune(name[0])) {
		return false
	}
	for _, char := range name {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func removeInlineSecrets(path string, data []byte) error {
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	securityValues, _ := values["security"].(map[string]any)
	delete(securityValues, "encryption_key")
	delete(securityValues, "encryption_key_version")
	delete(securityValues, "encryption_key_rotated_at")
	serverValues, _ := values["server"].(map[string]any)
	legacySecurityValues, _ := serverValues["security"].(map[string]any)
	delete(legacySecurityValues, "encryption_key")
	delete(legacySecurityValues, "encryption_key_version")
	delete(legacySecurityValues, "encryption_key_rotated_at")
	backupValues, _ := serverValues["backup"].(map[string]any)
	delete(backupValues, "encryption_password")
	cacheValues, _ := serverValues["cache"].(map[string]any)
	delete(cacheValues, "password")
	sslValues, _ := serverValues["ssl"].(map[string]any)
	letsencryptValues, _ := sslValues["letsencrypt"].(map[string]any)
	delete(letsencryptValues, "dns_credentials")
	if cacheURL, ok := cacheValues["url"].(string); ok && cacheURLHasCredentials(cacheURL) {
		delete(cacheValues, "url")
	}
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writePrivateConfig(path, encoded)
}

func cacheURLHasCredentials(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if parsed.User != nil {
		if _, hasPassword := parsed.User.Password(); hasPassword || parsed.User.Username() != "" {
			return true
		}
	}
	query := parsed.Query()
	for _, key := range []string{"password", "pwd", "token", "authToken"} {
		if strings.TrimSpace(query.Get(key)) != "" {
			return true
		}
	}
	return false
}

func migrateCacheSecrets(configDirectory string) error {
	paths := []string{filepath.Join(configDirectory, "server.yml")}
	dropIns, err := filepath.Glob(filepath.Join(configAreaDirectory(configDirectory), "*.yml"))
	if err != nil {
		return err
	}
	paths = append(paths, dropIns...)
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("cache credential source %s is not a regular file", filepath.Base(path))
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		values := make(map[string]any)
		if err := yaml.Unmarshal(data, &values); err != nil {
			slog.Warn("invalid configuration file; skipping cache-secret migration", "file", filepath.Base(path), "error", err)
			continue
		}
		serverValues, _ := values["server"].(map[string]any)
		cacheValues, _ := serverValues["cache"].(map[string]any)
		if cacheValues == nil {
			continue
		}
		changed := false
		if _, exists := cacheValues["password"]; exists {
			delete(cacheValues, "password")
			changed = true
		}
		if cacheURL, ok := cacheValues["url"].(string); ok && cacheURLHasCredentials(cacheURL) {
			delete(cacheValues, "url")
			changed = true
		}
		if !changed {
			continue
		}
		encoded, err := yaml.Marshal(values)
		if err != nil {
			return err
		}
		if err := writePrivateConfig(path, encoded); err != nil {
			return fmt.Errorf("remove cache credentials from %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func mergeSecrets(path string, cfg *Config, inlineBackupPassword ...string) error {
	var data []byte
	var err error
	preserveUnreadableFile := false
	info, statErr := os.Stat(path)
	dirty := os.IsNotExist(statErr)
	if statErr == nil {
		if !info.Mode().IsRegular() {
			var ok bool
			data, ok = preserveLastGoodSecrets(path, cfg, errors.New("secrets file is not a regular file"))
			if !ok {
				return nil
			}
			preserveUnreadableFile = true
		} else if secureErr := ensurePrivateFile(path); secureErr != nil {
			if paths.IsPrivatePathError(secureErr) {
				return secureErr
			}
			var ok bool
			data, ok = preserveLastGoodSecrets(path, cfg, secureErr)
			if !ok {
				return nil
			}
			preserveUnreadableFile = true
		} else {
			data, err = os.ReadFile(path)
			if err != nil {
				var ok bool
				data, ok = preserveLastGoodSecrets(path, cfg, err)
				if !ok {
					return nil
				}
				preserveUnreadableFile = true
			}
		}
	} else if !dirty {
		var ok bool
		data, ok = preserveLastGoodSecrets(path, cfg, statErr)
		if !ok {
			return nil
		}
		preserveUnreadableFile = true
	}
	var secrets struct {
		Server struct {
			Security struct {
				EncryptionKey          string `yaml:"encryption_key"`
				EncryptionKeyVersion   int    `yaml:"encryption_key_version"`
				EncryptionKeyRotatedAt string `yaml:"encryption_key_rotated_at"`
			} `yaml:"security"`
			Cache struct {
				Password string `yaml:"password"`
				URL      string `yaml:"url"`
			} `yaml:"cache"`
			Notifications struct {
				Email struct {
					SMTP struct {
						Password string `yaml:"password"`
					} `yaml:"smtp"`
				} `yaml:"email"`
			} `yaml:"notifications"`
			Notify struct {
				Email struct {
					SMTPPassword string `yaml:"smtp_password"`
				} `yaml:"email"`
			} `yaml:"notify"`
			Backup struct {
				EncryptionPassword string `yaml:"encryption_password"`
			} `yaml:"backup"`
			SSL struct {
				LetsEncrypt struct {
					DNSCredentials map[string]string `yaml:"dns_credentials"`
				} `yaml:"letsencrypt"`
			} `yaml:"ssl"`
			Auth AuthConfig `yaml:"auth"`
		} `yaml:"server"`
		Security struct {
			EncryptionKey          string `yaml:"encryption_key"`
			EncryptionKeyVersion   int    `yaml:"encryption_key_version"`
			EncryptionKeyRotatedAt string `yaml:"encryption_key_rotated_at"`
		} `yaml:"security"`
		Database struct {
			Password string `yaml:"password"`
			URL      string `yaml:"url"`
			Token    string `yaml:"token"`
		} `yaml:"db"`
		Data struct {
			CVE struct {
				APIKey string `yaml:"api_key"`
			} `yaml:"cve"`
		} `yaml:"data"`
	}
	var document yaml.Node
	if len(data) > 0 {
		expandedSecrets := []byte(os.ExpandEnv(string(data)))
		parseErr := yaml.Unmarshal(expandedSecrets, &document)
		if parseErr != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			previous, ok := cachedSecrets(path)
			slog.Error("secrets file is unparseable; preserving it", "file", filepath.Base(path), "line", yamlErrorLine(parseErr))
			if !ok {
				cfg.SecretsUnreadable = true
				return nil
			}
			preserveUnreadableFile = true
			cfg.SecretsStale = true
			expandedSecrets = []byte(os.ExpandEnv(string(previous)))
			data = previous
			parseErr = yaml.Unmarshal(expandedSecrets, &document)
			if parseErr != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
				cfg.SecretsUnreadable = true
				return nil
			}
			if decodeErr := document.Decode(&secrets); decodeErr != nil {
				cfg.SecretsUnreadable = true
				return nil
			}
			dirty = false
		} else {
			decoded := false
			var decodeErr error
			for attempts := 0; attempts < 256; attempts++ {
				err := document.Decode(&secrets)
				if err == nil {
					decoded = true
					break
				}
				decodeErr = err
				typeErr, ok := err.(*yaml.TypeError)
				if !ok {
					break
				}
				changed := false
				for _, issue := range typeErr.Errors {
					fields := strings.Fields(issue)
					if len(fields) < 2 || fields[0] != "line" {
						continue
					}
					line, parseErr := strconv.Atoi(strings.TrimSuffix(fields[1], ":"))
					if parseErr != nil {
						continue
					}
					if key, removed := removeInvalidConfigLine(document.Content[0], line, ""); removed {
						changed = true
						dirty = true
						slog.Warn("invalid secret configuration value; using default", "file", filepath.Base(path), "setting", key, "line", line)
					}
				}
				if !changed {
					break
				}
			}
			if decoded {
				if dirty {
					data, _ = yaml.Marshal(&document)
				}
			} else {
				previous, ok := cachedSecrets(path)
				slog.Error("secrets file has invalid typed values; preserving it", "file", filepath.Base(path), "line", yamlErrorLine(decodeErr))
				if !ok {
					cfg.SecretsUnreadable = true
					return nil
				}
				preserveUnreadableFile = true
				cfg.SecretsStale = true
				data = previous
				if cachedErr := yaml.Unmarshal(data, &secrets); cachedErr != nil {
					cfg.SecretsUnreadable = true
					return nil
				}
				dirty = false
			}
		}
		if !cfg.SecretsUnreadable && !dirty {
			rememberGoodSecrets(path, data)
		}
	}
	if secrets.Security.EncryptionKey == "" && secrets.Server.Security.EncryptionKey != "" {
		secrets.Security.EncryptionKey = secrets.Server.Security.EncryptionKey
		dirty = true
	}
	if secrets.Security.EncryptionKeyVersion == 0 && secrets.Server.Security.EncryptionKeyVersion != 0 {
		secrets.Security.EncryptionKeyVersion = secrets.Server.Security.EncryptionKeyVersion
		dirty = true
	}
	if secrets.Security.EncryptionKeyRotatedAt == "" && secrets.Server.Security.EncryptionKeyRotatedAt != "" {
		secrets.Security.EncryptionKeyRotatedAt = secrets.Server.Security.EncryptionKeyRotatedAt
		dirty = true
	}
	if len(document.Content) == 1 && document.Content[0].Kind == yaml.MappingNode {
		serverNode := mappingValue(document.Content[0], "server")
		legacySecurity := mappingValue(serverNode, "security")
		if legacySecurity != nil {
			for _, key := range []string{"encryption_key", "encryption_key_version", "encryption_key_rotated_at"} {
				if mappingValue(legacySecurity, key) != nil {
					removeMappingKey(legacySecurity, key)
					dirty = true
				}
			}
			if len(legacySecurity.Content) == 0 {
				removeMappingKey(serverNode, "security")
			}
		}
	}
	savedCacheURL := cfg.Server.Cache.URL
	if secrets.Server.Cache.URL != "" {
		savedCacheURL = secrets.Server.Cache.URL
	}
	if savedCacheURL != "" {
		cfg.Server.Cache.URL = savedCacheURL
	}
	if secrets.Security.EncryptionKey == "" {
		dirty = true
		secrets.Security.EncryptionKey = cfg.Server.Security.EncryptionKey
	}
	if secrets.Data.CVE.APIKey != "" {
		cfg.Data.CVE.APIKey = secrets.Data.CVE.APIKey
	}
	if secrets.Security.EncryptionKey == "" {
		dirty = true
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return fmt.Errorf("generate server encryption key: %w", err)
		}
		secrets.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	}
	if secrets.Security.EncryptionKeyVersion == 0 {
		dirty = true
		secrets.Security.EncryptionKeyVersion = cfg.Server.Security.EncryptionKeyVersion
	}
	if secrets.Security.EncryptionKeyVersion == 0 {
		dirty = true
		secrets.Security.EncryptionKeyVersion = 1
	}
	if secrets.Security.EncryptionKeyRotatedAt == "" && cfg.Server.Security.EncryptionKeyRotatedAt != "" {
		secrets.Security.EncryptionKeyRotatedAt = cfg.Server.Security.EncryptionKeyRotatedAt
		dirty = true
	}
	keyBytes, decodeErr := base64.StdEncoding.DecodeString(secrets.Security.EncryptionKey)
	if decodeErr != nil || len(keyBytes) != 32 {
		slog.Warn("invalid secret configuration value; generating a default encryption key", "file", filepath.Base(path), "setting", "security.encryption_key")
		keyBytes = make([]byte, 32)
		if _, err := rand.Read(keyBytes); err != nil {
			return fmt.Errorf("generate server encryption key: %w", err)
		}
		secrets.Security.EncryptionKey = base64.StdEncoding.EncodeToString(keyBytes)
		secrets.Server.Backup.EncryptionPassword = ""
		secrets.Server.SSL.LetsEncrypt.DNSCredentials = nil
		dirty = true
	}
	if secrets.Security.EncryptionKeyVersion < 1 {
		slog.Warn("invalid secret configuration value; using default", "file", filepath.Base(path), "setting", "security.encryption_key_version", "default", 1)
		secrets.Security.EncryptionKeyVersion = 1
		dirty = true
	}
	if cfg.Server.SSL.LetsEncryptSettings != nil && len(cfg.Server.SSL.LetsEncryptSettings.DNSCredentials) > 0 {
		if secrets.Server.SSL.LetsEncrypt.DNSCredentials == nil {
			secrets.Server.SSL.LetsEncrypt.DNSCredentials = make(map[string]string)
		}
		for name, value := range cfg.Server.SSL.LetsEncryptSettings.DNSCredentials {
			dirty = true
			if _, exists := secrets.Server.SSL.LetsEncrypt.DNSCredentials[name]; exists {
				return fmt.Errorf("legacy DNS credential collides with secrets.yml entry %s", name)
			}
			if !dnsVariableRE.MatchString(name) || value == "" || len(value) > 4096 || strings.IndexByte(value, 0) >= 0 {
				return fmt.Errorf("legacy DNS credential %s is invalid", name)
			}
			if !strings.HasPrefix(value, "enc:v1:") {
				value, err = EncryptSecret(secrets.Security.EncryptionKey, value)
				if err != nil {
					return fmt.Errorf("encrypt legacy DNS credential %s: %w", name, err)
				}
				dirty = true
			}
			secrets.Server.SSL.LetsEncrypt.DNSCredentials[name] = value
		}
	}
	if secrets.Server.Backup.EncryptionPassword == "" && len(inlineBackupPassword) > 0 {
		secrets.Server.Backup.EncryptionPassword = inlineBackupPassword[0]
		if secrets.Server.Backup.EncryptionPassword != "" {
			dirty = true
		}
	}
	cfg.Server.Security.EncryptionKey = secrets.Security.EncryptionKey
	cfg.Server.Security.EncryptionKeyVersion = secrets.Security.EncryptionKeyVersion
	cfg.Server.Security.EncryptionKeyRotatedAt = secrets.Security.EncryptionKeyRotatedAt
	cfg.Security.EncryptionKey = secrets.Security.EncryptionKey
	cfg.Security.EncryptionKeyVersion = secrets.Security.EncryptionKeyVersion
	cfg.Security.EncryptionKeyRotatedAt = secrets.Security.EncryptionKeyRotatedAt
	if secrets.Database.Password != "" {
		cfg.Server.Database.Password = secrets.Database.Password
	}
	if secrets.Database.URL != "" {
		cfg.Server.Database.URL = secrets.Database.URL
	}
	if secrets.Database.Token != "" {
		cfg.Server.Database.Token = secrets.Database.Token
	}
	if secrets.Server.Cache.Password != "" {
		cfg.Server.Cache.Password = secrets.Server.Cache.Password
	}
	if secrets.Server.Cache.URL != "" {
		cfg.Server.Cache.URL = secrets.Server.Cache.URL
	}
	if secrets.Server.Notify.Email.SMTPPassword != "" {
		cfg.Server.Notifications.Email.SMTP.Password = secrets.Server.Notify.Email.SMTPPassword
	} else if secrets.Server.Notifications.Email.SMTP.Password != "" {
		cfg.Server.Notifications.Email.SMTP.Password = secrets.Server.Notifications.Email.SMTP.Password
	}
	if len(secrets.Server.SSL.LetsEncrypt.DNSCredentials) > 0 {
		if cfg.Server.SSL.LetsEncryptSettings == nil {
			cfg.Server.SSL.LetsEncryptSettings = &LetsEncryptConfig{}
		}
		cfg.Server.SSL.LetsEncryptSettings.DNSCredentials = secrets.Server.SSL.LetsEncrypt.DNSCredentials
	}
	for _, secretProvider := range secrets.Server.Auth.OIDC.Providers {
		for index := range cfg.Server.Auth.OIDC.Providers {
			if cfg.Server.Auth.OIDC.Providers[index].Name == secretProvider.Name && secretProvider.ClientSecret != "" {
				cfg.Server.Auth.OIDC.Providers[index].ClientSecret = secretProvider.ClientSecret
			}
		}
	}
	for _, secretProvider := range secrets.Server.Auth.LDAP.Providers {
		for index := range cfg.Server.Auth.LDAP.Providers {
			if cfg.Server.Auth.LDAP.Providers[index].Name == secretProvider.Name && secretProvider.BindPassword != "" {
				cfg.Server.Auth.LDAP.Providers[index].BindPassword = secretProvider.BindPassword
			}
		}
	}
	var values map[string]any
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	}
	if values == nil {
		values = map[string]any{}
	}
	serverValues, _ := values["server"].(map[string]any)
	if serverValues == nil {
		serverValues = map[string]any{}
		values["server"] = serverValues
	}
	if cfg.Data.CVE.APIKey != "" {
		if secrets.Data.CVE.APIKey == "" {
			dirty = true
		}
		dataValues, _ := values["data"].(map[string]any)
		if dataValues == nil {
			dataValues = map[string]any{}
			values["data"] = dataValues
		}
		cveValues, _ := dataValues["cve"].(map[string]any)
		if cveValues == nil {
			cveValues = map[string]any{}
			dataValues["cve"] = cveValues
		}
		cveValues["api_key"] = cfg.Data.CVE.APIKey
	}
	securityValues, _ := values["security"].(map[string]any)
	if securityValues == nil {
		securityValues = map[string]any{}
		values["security"] = securityValues
	}
	securityValues["encryption_key"] = secrets.Security.EncryptionKey
	securityValues["encryption_key_version"] = secrets.Security.EncryptionKeyVersion
	if secrets.Server.Backup.EncryptionPassword != "" {
		encrypted := secrets.Server.Backup.EncryptionPassword
		if !strings.HasPrefix(encrypted, "enc:v1:") {
			dirty = true
			encrypted, err = EncryptSecret(secrets.Security.EncryptionKey, encrypted)
			if err != nil {
				return fmt.Errorf("encrypt stored backup password: %w", err)
			}
		}
		backupValues, _ := serverValues["backup"].(map[string]any)
		if backupValues == nil {
			backupValues = map[string]any{}
			serverValues["backup"] = backupValues
		}
		backupValues["encryption_password"] = encrypted
	}
	if len(secrets.Server.SSL.LetsEncrypt.DNSCredentials) > 0 {
		sslValues, _ := serverValues["ssl"].(map[string]any)
		if sslValues == nil {
			sslValues = map[string]any{}
			serverValues["ssl"] = sslValues
		}
		letsencryptValues, _ := sslValues["letsencrypt"].(map[string]any)
		if letsencryptValues == nil {
			letsencryptValues = map[string]any{}
			sslValues["letsencrypt"] = letsencryptValues
		}
		credentials := make(map[string]any, len(secrets.Server.SSL.LetsEncrypt.DNSCredentials))
		for name, value := range secrets.Server.SSL.LetsEncrypt.DNSCredentials {
			credentials[name] = value
		}
		letsencryptValues["dns_credentials"] = credentials
	}
	cacheValues, _ := serverValues["cache"].(map[string]any)
	if cacheValues == nil {
		cacheValues = map[string]any{}
		serverValues["cache"] = cacheValues
	}
	if cfg.Server.Cache.Password != "" {
		if secrets.Server.Cache.Password == "" {
			dirty = true
		}
		cacheValues["password"] = cfg.Server.Cache.Password
	}
	if cacheURLHasCredentials(cfg.Server.Cache.URL) {
		if secrets.Server.Cache.URL == "" {
			dirty = true
		}
		cacheValues["url"] = cfg.Server.Cache.URL
	}
	if dirty && !preserveUnreadableFile {
		encoded, err := yaml.Marshal(values)
		if err != nil {
			return err
		}
		if err := writePrivateConfig(path, encoded); err != nil {
			return fmt.Errorf("persist server encryption key: %w", err)
		}
		rememberGoodSecrets(path, encoded)
	} else if !preserveUnreadableFile && !os.IsNotExist(err) {
		rememberGoodSecrets(path, data)
	}
	return nil
}

func preserveLastGoodSecrets(path string, cfg *Config, cause error) ([]byte, bool) {
	previous, ok := cachedSecrets(path)
	slog.Error("secrets file is unreadable; preserving it", "file", filepath.Base(path), "error", cause)
	if !ok {
		cfg.SecretsUnreadable = true
		return nil, false
	}
	cfg.SecretsStale = true
	return previous, true
}

// EncryptSecret protects a secret with the configured server encryption key.
func EncryptSecret(encodedKey, plaintext string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("server encryption key must be base64-encoded 32-byte key material")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decrypts a secret stored in the enc:v1 format.
func DecryptSecret(encodedKey, encrypted string) (string, error) {
	if !strings.HasPrefix(encrypted, "enc:v1:") {
		return "", fmt.Errorf("secret is not encrypted with enc:v1")
	}
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("server encryption key must be base64-encoded 32-byte key material")
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encrypted, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(data) < aead.NonceSize() {
		return "", fmt.Errorf("encrypted secret is truncated")
	}
	nonce, ciphertext := data[:aead.NonceSize()], data[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plaintext), nil
}

func writePrivateConfig(path string, data []byte) error {
	if parent := filepath.Base(filepath.Dir(path)); parent == "server.d" || parent == "yaml.d" {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration drop-in %s is read-only because it is a nested symlink", path)
		}
	}
	target, err := paths.ResolveManagedPath(path)
	if err != nil {
		return fmt.Errorf("resolve configuration path %s: %w", path, err)
	}
	path = target
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".secrets-*")
	if err != nil {
		return err
	}
	defer common.RemoveOnReturn(temp.Name(), "remove temporary secrets file")
	if err := temp.Chmod(0600); err != nil {
		common.CloseOnReturn(temp, "close secrets file after chmod failure")
		return err
	}
	if _, err := temp.Write(data); err != nil {
		common.CloseOnReturn(temp, "close secrets file after write failure")
		return err
	}
	if err := temp.Sync(); err != nil {
		common.CloseOnReturn(temp, "close secrets file after sync failure")
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(directory, "sync configuration directory")
	return directory.Sync()
}

// validate validates and sets defaults for configuration
func (c *Config) validate() error {
	if bool(c.Data.CVE.FilterByCPE) {
		slog.Warn("invalid configuration value; using default", "setting", "data.cve.filter_by_cpe", "default", false)
		c.Data.CVE.FilterByCPE = false
	}
	webUI := &c.Server.Notifications.WebUI
	if webUI.Position == "" {
		webUI.Position = "top-right"
	}
	switch webUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		slog.Warn("invalid configuration value, using default", "setting", "server.notifications.webui.position", "default", "top-right")
		webUI.Position = "top-right"
	}
	if webUI.Duration < 0 {
		slog.Warn("invalid configuration value, using default", "setting", "server.notifications.webui.duration", "default", 3)
		webUI.Duration = 3
	}
	if webUI.WarningDuration < 0 {
		slog.Warn("invalid configuration value, using default", "setting", "server.notifications.webui.warning_duration", "default", 5)
		webUI.WarningDuration = 5
	}
	if days := c.Server.Notify.Email.SSLExpiringDays; c.Server.Notify.Email.Present["ssl_expiring_days"] {
		c.Server.Notifications.Policy.SSLExpiringDays = days
	}
	if len(c.Server.Notify.Email.Events) > 0 {
		if c.Server.Notifications.Email.Events == nil {
			c.Server.Notifications.Email.Events = make(map[string]Boolean)
		}
		for event, enabled := range c.Server.Notify.Email.Events {
			c.Server.Notifications.Email.Events[event] = enabled
		}
	}
	canonicalEmail := c.Server.Notify.Email
	if canonicalEmail.Present["smtp_host"] {
		c.Server.Notifications.Email.SMTP.Host = canonicalEmail.SMTPHost
	}
	if canonicalEmail.Present["smtp_port"] {
		c.Server.Notifications.Email.SMTP.Port = canonicalEmail.SMTPPort
	}
	if canonicalEmail.Present["smtp_username"] {
		c.Server.Notifications.Email.SMTP.Username = canonicalEmail.SMTPUsername
	}
	if canonicalEmail.Present["smtp_tls"] {
		c.Server.Notifications.Email.SMTP.TLS = canonicalEmail.SMTPTLS
	}
	if canonicalEmail.Present["from_name"] {
		c.Server.Notifications.Email.From.Name = canonicalEmail.FromName
	}
	if canonicalEmail.Present["from_email"] {
		c.Server.Notifications.Email.From.Email = canonicalEmail.FromEmail
	}
	if days := c.Server.Notifications.Policy.SSLExpiringDays; days != 0 && days != 7 && days != 3 && days != 1 {
		slog.Warn("invalid configuration value, using default", "setting", "server.notifications.ssl_expiring_days", "default", 7)
		c.Server.Notifications.Policy.SSLExpiringDays = 7
	} else if days == 0 {
		c.Server.Notifications.Policy.SSLExpiringDays = 7
	}
	c.Server.Notify.Email.SSLExpiringDays = c.Server.Notifications.Policy.SSLExpiringDays
	if c.Server.Notify.RetentionDays < 1 || c.Server.Notify.RetentionDays > 3650 {
		slog.Warn("invalid configuration value, using default", "setting", "server.notify.retention_days", "default", 30)
		c.Server.Notify.RetentionDays = 30
	}
	databaseNotice := &c.Server.Notify.DatabaseError
	if databaseNotice.Enabled == nil {
		enabled := Boolean(true)
		databaseNotice.Enabled = &enabled
	}
	if databaseNotice.Failures < 1 || databaseNotice.Failures > 1000 {
		slog.Warn("invalid configuration value, using default", "setting", "server.notify.database_error.failures", "default", 3)
		databaseNotice.Failures = 3
	}
	if repeat, err := time.ParseDuration(databaseNotice.Repeat); err != nil || repeat < time.Minute || repeat > 365*24*time.Hour {
		slog.Warn("invalid configuration value, using default", "setting", "server.notify.database_error.repeat", "default", "24h")
		databaseNotice.Repeat = "24h"
	}
	diskNotice := &c.Server.Notify.DiskLow
	if diskNotice.Enabled == nil {
		enabled := Boolean(true)
		diskNotice.Enabled = &enabled
	}
	if diskNotice.ThresholdPercent < 1 || diskNotice.ThresholdPercent > 100 {
		slog.Warn("invalid configuration value, using default", "setting", "server.notify.disk_low.threshold_percent", "default", 85)
		diskNotice.ThresholdPercent = 85
	}
	if repeat, err := time.ParseDuration(diskNotice.Repeat); err != nil || repeat < time.Minute || repeat > 365*24*time.Hour {
		slog.Warn("invalid configuration value, using default", "setting", "server.notify.disk_low.repeat", "default", "24h")
		diskNotice.Repeat = "24h"
	}
	if settings := c.Server.SSL.LetsEncryptSettings; settings != nil {
		domains, err := normalizeCertificateDomainsForMode(settings.Domains, effectiveModeForValidation(c.Server.Mode))
		if err != nil {
			slog.Warn("invalid configuration value; using default", "setting", "server.ssl.letsencrypt.domains", "default", "empty", "error", err)
			settings.Domains = nil
		} else {
			settings.Domains = domains
		}
		settings.Challenge = strings.ToLower(strings.TrimSpace(settings.Challenge))
		if settings.Challenge == "" {
			settings.Challenge = "http-01"
		} else if settings.Challenge != "http-01" && settings.Challenge != "tls-alpn-01" && settings.Challenge != "dns-01" {
			slog.Warn("invalid configuration value; using default", "setting", "server.ssl.letsencrypt.challenge", "default", "http-01")
			settings.Challenge = "http-01"
		}
		if settings.Challenge == "dns-01" && strings.TrimSpace(settings.DNSProvider) == "" {
			slog.Warn("invalid configuration value; using default", "setting", "server.ssl.letsencrypt.challenge", "default", "http-01", "reason", "DNS-01 requires a provider")
			settings.Challenge = "http-01"
		}
	}
	// Server defaults
	if c.Server.AppName == "" {
		c.Server.AppName = "postelyra"
	}
	if !validSMTPHost(c.Server.Notifications.Email.SMTP.Host) {
		slog.Warn("invalid configuration value, using local SMTP autodetection", "setting", "server.notifications.email.smtp.host")
		c.Server.Notifications.Email.SMTP.Host = ""
	}
	if c.Server.Branding.Title == "" {
		c.Server.Branding.Title = c.Server.AppName
	}
	if c.Server.Notifications.Email.SMTP.Port == 0 {
		c.Server.Notifications.Email.SMTP.Port = 587
	}
	if c.Server.Notifications.Email.SMTP.Port < 1 || c.Server.Notifications.Email.SMTP.Port > 65535 {
		slog.Warn("invalid configuration value, using default", "setting", "server.notifications.email.smtp.port", "default", 587)
		c.Server.Notifications.Email.SMTP.Port = 587
	}
	c.Server.Notifications.Email.SMTP.TLS = strings.ToLower(strings.TrimSpace(c.Server.Notifications.Email.SMTP.TLS))
	if c.Server.Notifications.Email.SMTP.TLS == "" {
		c.Server.Notifications.Email.SMTP.TLS = "auto"
	}
	switch c.Server.Notifications.Email.SMTP.TLS {
	case "auto", "starttls", "tls", "none":
	default:
		slog.Warn("invalid configuration value, using default", "setting", "server.notifications.email.smtp.tls", "default", "auto")
		c.Server.Notifications.Email.SMTP.TLS = "auto"
	}
	if c.Server.Notifications.Email.From.Name == "" {
		c.Server.Notifications.Email.From.Name = c.Server.Branding.Title
	}
	if c.Server.Notifications.Email.From.Email == "" && c.Server.FQDN != "" {
		c.Server.Notifications.Email.From.Email = "no-reply@" + c.Server.FQDN
	}
	if c.Server.Notifications.Email.From.Email != "" {
		if address, err := mail.ParseAddress(c.Server.Notifications.Email.From.Email); err != nil || address.Address != c.Server.Notifications.Email.From.Email {
			slog.Warn("invalid configuration value, using default", "setting", "server.notifications.email.from.email", "default", "empty")
			c.Server.Notifications.Email.From.Email = ""
		}
	}
	for _, image := range []struct {
		key   string
		value *string
	}{{"server.branding.logo", &c.Server.Branding.Logo}, {"server.branding.favicon", &c.Server.Branding.Favicon}, {"server.seo.og_image", &c.Server.SEO.OGImage}} {
		if err := ValidateBrandingImageReference(*image.value); err != nil {
			slog.Warn("invalid configuration value, using embedded default", "setting", image.key)
			*image.value = ""
		}
	}
	if c.Server.SEO.TitleSeparator == "" {
		c.Server.SEO.TitleSeparator = " - "
	}
	if c.Server.SEO.OpenGraph.Type == "" {
		c.Server.SEO.OpenGraph.Type = "website"
	}
	if c.Server.SEO.Twitter.Card == "" {
		c.Server.SEO.Twitter.Card = "summary_large_image"
	}
	if c.Server.SEO.MetaTags == nil {
		c.Server.SEO.MetaTags = make(map[string]string)
	}
	if c.Server.SEO.Verification.Custom == nil {
		c.Server.SEO.Verification.Custom = []VerificationMeta{}
	}
	for key, value := range map[string]*string{"google": &c.Server.SEO.Verification.Google, "bing": &c.Server.SEO.Verification.Bing, "yandex": &c.Server.SEO.Verification.Yandex, "baidu": &c.Server.SEO.Verification.Baidu, "pinterest": &c.Server.SEO.Verification.Pinterest, "facebook": &c.Server.SEO.Verification.Facebook} {
		if *value != "" && !validVerificationCode(key, *value) {
			slog.Warn("invalid site verification code; ignoring it", "provider", key)
			*value = ""
		}
	}
	validCustom := make([]VerificationMeta, 0, len(c.Server.SEO.Verification.Custom))
	for _, tag := range c.Server.SEO.Verification.Custom {
		if validCustomVerificationTag(tag) {
			validCustom = append(validCustom, tag)
		}
	}
	c.Server.SEO.Verification.Custom = validCustom
	if c.Web.UI.Theme == "" {
		c.Web.UI.Theme = "dark"
	}
	if c.Web.UI.Theme != "dark" && c.Web.UI.Theme != "light" && c.Web.UI.Theme != "auto" {
		slog.Warn("invalid configuration value, using default", "setting", "web.ui.theme", "default", "dark")
		c.Web.UI.Theme = "dark"
	}
	if c.Web.UI.Accent != "" && !regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`).MatchString(c.Web.UI.Accent) {
		slog.Warn("invalid configuration value, using default", "setting", "web.ui.accent", "default", "built-in")
		c.Web.UI.Accent = ""
	}
	if len(c.Server.SEO.TitleSeparator) > 8 {
		slog.Warn("invalid configuration value, using default", "setting", "server.seo.title_separator", "default", " - ")
		c.Server.SEO.TitleSeparator = " - "
	}
	if len(c.Server.SEO.MetaTags) > 20 {
		slog.Warn("invalid configuration value, using default", "setting", "server.seo.meta_tags", "default", "empty")
		c.Server.SEO.MetaTags = make(map[string]string)
	}
	for name := range c.Server.SEO.MetaTags {
		if !metaTagNameRE.MatchString(name) || name == "description" || name == "keywords" || name == "author" || name == "robots" || name == "viewport" {
			slog.Warn("invalid configuration value ignored", "setting", "server.seo.meta_tags", "name", name)
			delete(c.Server.SEO.MetaTags, name)
		}
	}
	if !c.Server.SEO.OpenGraph.Enabled && c.Server.SEO.OpenGraph.Type == "" {
		c.Server.SEO.OpenGraph.Type = "website"
	}
	for _, countries := range []*[]string{&c.Server.GeoIP.DenyCountries, &c.Server.GeoIP.AllowCountries} {
		valid := (*countries)[:0]
		for _, country := range *countries {
			country = strings.ToUpper(strings.TrimSpace(country))
			if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
				slog.Warn("invalid GeoIP country code ignored", "setting", "server.geoip", "value", country)
				continue
			}
			valid = append(valid, country)
		}
		*countries = valid
	}
	if c.Server.GeoIP.UnknownBehavior == "" {
		c.Server.GeoIP.UnknownBehavior = "allow"
	}
	if c.Server.GeoIP.TorBehavior == "" {
		c.Server.GeoIP.TorBehavior = "allow"
	}
	if c.Server.GeoIP.UnknownBehavior != "allow" && c.Server.GeoIP.UnknownBehavior != "block" {
		slog.Warn("invalid configuration value, using default", "setting", "server.geoip.unknown_behavior", "default", "allow")
		c.Server.GeoIP.UnknownBehavior = "allow"
	}
	if c.Server.GeoIP.TorBehavior != "allow" && c.Server.GeoIP.TorBehavior != "block" {
		slog.Warn("invalid configuration value, using default", "setting", "server.geoip.tor_behavior", "default", "allow")
		c.Server.GeoIP.TorBehavior = "allow"
	}
	if c.Server.GeoIP.ContentRestrictions == nil {
		c.Server.GeoIP.ContentRestrictions = map[string][]string{}
	}
	if c.Server.GeoIP.Presets == nil {
		c.Server.GeoIP.Presets = map[string][]string{}
	}
	for name, countries := range c.Server.GeoIP.Presets {
		if strings.TrimSpace(name) == "" {
			delete(c.Server.GeoIP.Presets, name)
			continue
		}
		valid := countries[:0]
		for _, country := range countries {
			country = strings.ToUpper(strings.TrimSpace(country))
			if len(country) == 2 && country[0] >= 'A' && country[0] <= 'Z' && country[1] >= 'A' && country[1] <= 'Z' {
				valid = append(valid, country)
			}
		}
		c.Server.GeoIP.Presets[name] = valid
	}
	if mode, exists := os.LookupEnv("MODE"); exists {
		c.Server.Mode = mode
	}
	if c.Server.Mode == "" {
		c.Server.Mode = "production"
	}
	if c.Server.Mode != "production" && c.Server.Mode != "development" && c.Server.Mode != "debug" {
		slog.Warn("invalid configuration value, using default", "setting", "server.mode", "default", "production")
		c.Server.Mode = "production"
	}
	if debugValue, exists := os.LookupEnv("DEBUG"); exists {
		c.Server.Debug = Boolean(ParseBoolOrDefault("DEBUG", debugValue, c.Server.Mode == "debug"))
	} else {
		c.Server.Debug = Boolean(c.Server.Mode == "debug")
	}
	if c.Server.Timezone == "" {
		c.Server.Timezone = os.Getenv("TZ")
		if c.Server.Timezone == "" {
			c.Server.Timezone = "America/New_York"
		}
	}
	if _, err := time.LoadLocation(c.Server.Timezone); err != nil {
		slog.Warn("invalid configuration value, using default", "setting", "server.timezone", "default", "America/New_York")
		c.Server.Timezone = "America/New_York"
	}
	if c.Server.Scheduler.Timezone == "" {
		c.Server.Scheduler.Timezone = "America/New_York"
	}
	if _, err := time.LoadLocation(c.Server.Scheduler.Timezone); err != nil {
		slog.Warn("invalid scheduler timezone, using default", "setting", "server.scheduler.timezone", "value", c.Server.Scheduler.Timezone, "default", "America/New_York")
		c.Server.Scheduler.Timezone = "America/New_York"
	}
	if c.Server.Scheduler.CatchUpWindow == "" {
		c.Server.Scheduler.CatchUpWindow = "1h"
	}
	if !isPositiveDuration(c.Server.Scheduler.CatchUpWindow) {
		slog.Warn("invalid scheduler catch-up window, using default", "setting", "server.scheduler.catch_up_window", "default", "1h")
		c.Server.Scheduler.CatchUpWindow = "1h"
	}
	if c.Server.Scheduler.Tasks == nil {
		c.Server.Scheduler.Tasks = make(map[string]SchedulerTaskConfig)
	}
	for id, task := range c.Server.Scheduler.Tasks {
		if task.Schedule != "" && !validSchedulerSchedule(task.Schedule) {
			slog.Warn("invalid scheduler task schedule ignored", "setting", "server.scheduler.tasks."+id+".schedule")
			task.Schedule = ""
		}
		if task.Timeout == "" {
			task.Timeout = "1h"
		}
		if !isPositiveDuration(task.Timeout) {
			slog.Warn("invalid scheduler task timeout, using default", "setting", "server.scheduler.tasks."+id+".timeout", "default", "1h")
			task.Timeout = "1h"
		}
		if task.RetryDelay != "" {
			if !isPositiveDuration(task.RetryDelay) {
				slog.Warn("invalid scheduler task retry delay; ignoring it", "setting", "server.scheduler.tasks."+id+".retry_delay")
				task.RetryDelay = ""
			}
		}
		c.Server.Scheduler.Tasks[id] = task
	}
	if c.Server.portError != "" || c.Server.Port <= 0 || c.Server.Port > 65535 || c.Server.HTTPSPort < 0 || c.Server.HTTPSPort > 65535 || c.Server.HTTPSPort == c.Server.Port {
		if c.Server.portError != "" || c.Server.portInput != "" {
			slog.Warn("invalid configuration value, using default", "setting", "server.port", "value", c.Server.portInput, "default", "random port")
		}
		c.Server.Port = getRandomAvailablePort()
		c.Server.HTTPSPort = 0
		c.Server.portError = ""
	}
	if c.Server.Address == "" {
		c.Server.Address = "[::]" // IPv6 any (includes IPv4)
	}
	if err := normalizeSMTPListeners(&c.Server.SMTP, c.Server.Address); err != nil {
		return fmt.Errorf("invalid SMTP listener configuration: %w", err)
	}
	if c.Server.AdminPath == "" {
		c.Server.AdminPath = "administration"
	}
	if c.Server.APIVersion == "" {
		c.Server.APIVersion = "v1"
	}
	if c.Server.PIDFile == nil {
		pidfile := Boolean(true)
		c.Server.PIDFile = &pidfile
	}

	// Normalize admin path and reject unsafe route segments.
	c.Server.AdminPath = strings.Trim(c.Server.AdminPath, "/")
	if len(c.Server.AdminPath) > 2048 || strings.Contains(c.Server.AdminPath, "..") || !adminPathPattern.MatchString(c.Server.AdminPath) || strings.EqualFold(c.Server.AdminPath, "preferences") {
		slog.Warn("invalid configuration value, using default", "setting", "server.admin_path", "default", "administration")
		c.Server.AdminPath = "administration"
	}
	if !apiVersionPattern.MatchString(c.Server.APIVersion) {
		slog.Warn("invalid configuration value, using default", "setting", "server.api_version", "default", "v1")
		c.Server.APIVersion = "v1"
	}
	customDomains := &c.Server.Features.CustomDomains
	if customDomains.MaxDomainsPerUser == nil {
		maximum := 5
		customDomains.MaxDomainsPerUser = &maximum
	}
	if *customDomains.MaxDomainsPerUser < 0 {
		*customDomains.MaxDomainsPerUser = 5
	}
	if customDomains.MaxDomainsPerOrg == nil {
		maximum := 20
		customDomains.MaxDomainsPerOrg = &maximum
	}
	if *customDomains.MaxDomainsPerOrg < 0 {
		*customDomains.MaxDomainsPerOrg = 20
	}
	if customDomains.RequireSSL == nil {
		enabled := Boolean(true)
		customDomains.RequireSSL = &enabled
	}
	if customDomains.AllowApex == nil {
		enabled := Boolean(true)
		customDomains.AllowApex = &enabled
	}
	if customDomains.AllowSubdomain == nil {
		enabled := Boolean(true)
		customDomains.AllowSubdomain = &enabled
	}
	if customDomains.AllowWildcard == nil {
		enabled := Boolean(false)
		customDomains.AllowWildcard = &enabled
	}
	if ttl, err := time.ParseDuration(customDomains.VerificationTTL); err != nil || ttl <= 0 {
		customDomains.VerificationTTL = "24h"
	}
	if customDomains.SSLRenewalDays < 1 || customDomains.SSLRenewalDays > 30 {
		customDomains.SSLRenewalDays = 7
	}
	if customDomains.Reserved == nil {
		customDomains.Reserved = []string{"localhost", "*.local", "*.test", "*.example", "*.invalid"}
	}
	if customDomains.BlockedPatterns == nil {
		customDomains.BlockedPatterns = []string{`.*\.(gov|mil|edu)$`}
	}
	if err := applyTorDefaults(&c.Server.Tor); err != nil {
		return err
	}
	if err := applyI2PDefaults(&c.Server.I2P, paths.IsApplicationContainer()); err != nil {
		return err
	}
	c.Tor = c.Server.Tor
	c.I2P = c.Server.I2P

	// Database defaults
	if c.Server.Database.Driver == "" {
		c.Server.Database.Driver = "sqlite"
	}

	// Normalize database driver
	c.Server.Database.Driver = normalizeDriver(c.Server.Database.Driver)
	if c.Server.Database.Driver == "libsql" {
		if err := validateLibSQLURL(c.Server.Database.URL); err != nil {
			return err
		}
	}

	// Pool defaults
	if c.Server.Database.Pool.MaxOpen <= 0 {
		c.Server.Database.Pool.MaxOpen = 25
	}
	if c.Server.Database.Pool.MaxIdle <= 0 {
		c.Server.Database.Pool.MaxIdle = 5
	}
	if c.Server.Database.Pool.MaxLifetime == "" {
		c.Server.Database.Pool.MaxLifetime = "5m"
	}
	if c.Server.Database.Pool.MaxIdleTime == "" {
		c.Server.Database.Pool.MaxIdleTime = "1m"
	}
	cacheScheme := strings.ToLower(strings.TrimSpace(strings.SplitN(c.Server.Cache.URL, ":", 2)[0]))
	switch cacheScheme {
	case "valkey", "valkeys", "unix":
		if c.Server.Cache.Type != "" && c.Server.Cache.Type != "valkey" {
			slog.Warn("cache URL scheme overrides server.cache.type", "setting", "server.cache.type")
		}
		c.Server.Cache.Type = "valkey"
	case "redis", "rediss":
		if c.Server.Cache.Type != "" && c.Server.Cache.Type != "redis" {
			slog.Warn("cache URL scheme overrides server.cache.type", "setting", "server.cache.type")
		}
		c.Server.Cache.Type = "redis"
	default:
		if strings.TrimSpace(c.Server.Cache.Type) == "" {
			c.Server.Cache.Type = "memory"
		}
	}
	c.Server.Cache.Type = strings.ToLower(strings.TrimSpace(c.Server.Cache.Type))
	if strings.HasPrefix(strings.ToLower(c.Server.Cache.URL), "valkeys://") || strings.HasPrefix(strings.ToLower(c.Server.Cache.URL), "rediss://") {
		c.Server.Cache.TLS = Boolean(true)
	}
	if parsed, err := url.Parse(c.Server.Cache.URL); err == nil && strings.EqualFold(parsed.Query().Get("tls"), "true") {
		c.Server.Cache.TLS = Boolean(true)
	}
	if c.Server.Cache.Host == "" {
		c.Server.Cache.Host = "localhost"
	}
	if c.Server.Cache.Port <= 0 {
		c.Server.Cache.Port = 6379
	}
	if c.Server.Cache.PoolSize <= 0 {
		c.Server.Cache.PoolSize = 10
	}
	if c.Server.Cache.MinIdle < 0 {
		c.Server.Cache.MinIdle = 0
	}
	if c.Server.Cache.MinIdle == 0 {
		c.Server.Cache.MinIdle = 2
	}
	if c.Server.Cache.Timeout == "" {
		c.Server.Cache.Timeout = "5s"
	}
	if c.Server.Cache.Prefix == "" {
		c.Server.Cache.Prefix = "postelyra:"
	}
	if c.Server.Cache.TTL == "" {
		c.Server.Cache.TTL = "1h"
	}
	if c.Server.Cache.TLSSkipVerify == nil {
		defaultSkipVerify := Boolean(true)
		c.Server.Cache.TLSSkipVerify = &defaultSkipVerify
	}
	if c.Server.Maintenance.SelfHealing.RetryInterval == "" {
		c.Server.Maintenance.SelfHealing.RetryInterval = "30s"
	} else if interval, err := ParseDuration(c.Server.Maintenance.SelfHealing.RetryInterval); err != nil || interval <= 0 {
		slog.Warn("invalid configuration value, using default", "setting", "server.maintenance.self_healing.retry_interval", "default", "30s")
		c.Server.Maintenance.SelfHealing.RetryInterval = "30s"
	}
	if c.Server.Maintenance.Cleanup.DiskThreshold <= 0 {
		c.Server.Maintenance.Cleanup.DiskThreshold = 90
	}
	if c.Server.Maintenance.Cleanup.LogRetentionDays <= 0 {
		c.Server.Maintenance.Cleanup.LogRetentionDays = 7
	}
	if c.Server.Maintenance.Notify.OnEnter == nil {
		enabled := Boolean(true)
		c.Server.Maintenance.Notify.OnEnter = &enabled
	}
	if c.Server.Maintenance.Notify.OnExit == nil {
		enabled := Boolean(true)
		c.Server.Maintenance.Notify.OnExit = &enabled
	}

	// Session defaults
	if c.Server.Session.Admin.CookieName == "" {
		c.Server.Session.Admin.CookieName = "admin_session"
	}
	if c.Server.Session.Admin.MaxAge == "" {
		c.Server.Session.Admin.MaxAge = "30d"
	}
	if c.Server.Session.Admin.IdleTimeout == "" {
		c.Server.Session.Admin.IdleTimeout = "24h"
	}
	if c.Server.Session.User.CookieName == "" {
		c.Server.Session.User.CookieName = "user_session"
	}
	if c.Server.Session.User.MaxAge == "" {
		c.Server.Session.User.MaxAge = "7d"
	}
	if c.Server.Session.User.IdleTimeout == "" {
		c.Server.Session.User.IdleTimeout = "24h"
	}
	setRateLimitDefaults(&c.Server.RateLimit.Read.Requests, &c.Server.RateLimit.Read.Window, 120, 60, "limit.read")
	setRateLimitDefaults(&c.Server.RateLimit.Write.Requests, &c.Server.RateLimit.Write.Window, 10, 60, "limit.write")
	setRateLimitDefaults(&c.Server.RateLimit.Health.Requests, &c.Server.RateLimit.Health.Window, 120, 60, "limit.health")
	setRateLimitDefaults(&c.Server.RateLimit.Strict.Requests, &c.Server.RateLimit.Strict.Window, 10, 900, "limit.strict")
	setRateLimitDefaults(&c.Server.RateLimit.AuthFailures.Requests, &c.Server.RateLimit.AuthFailures.Window, 5, 900, "limit.auth_failures")
	setRateLimitDefaults(&c.Server.RateLimit.FileUpload.Requests, &c.Server.RateLimit.FileUpload.Window, 10, 3600, "limit.file_upload")
	setRateLimitDefaults(&c.Server.RateLimit.Auth.Login.Requests, &c.Server.RateLimit.Auth.Login.Window, 5, 900, "limit.auth.login")
	setRateLimitDefaults(&c.Server.RateLimit.Auth.PasswordReset.Requests, &c.Server.RateLimit.Auth.PasswordReset.Window, 3, 3600, "limit.auth.password_reset")
	setRateLimitDefaults(&c.Server.RateLimit.Auth.Registration.Requests, &c.Server.RateLimit.Auth.Registration.Window, 5, 3600, "limit.auth.registration")
	if c.Server.RateLimit.GlobalBurst <= 0 {
		slog.Warn("invalid configuration value, using default", "setting", "server.rate_limit.global_burst", "default", 240)
		c.Server.RateLimit.GlobalBurst = 240
	}
	if c.Server.RateLimit.AuthFailures.PrefixRequests < 1 || c.Server.RateLimit.AuthFailures.PrefixRequests > 1_000_000 {
		slog.Warn("invalid configuration value, using default", "setting", "limit.auth_failures.prefix_requests", "default", 20)
		c.Server.RateLimit.AuthFailures.PrefixRequests = 20
	}
	if c.Server.RateLimit.AuthFailures.GlobalRequests < 1 || c.Server.RateLimit.AuthFailures.GlobalRequests > 1_000_000 {
		slog.Warn("invalid configuration value, using default", "setting", "limit.auth_failures.global_requests", "default", 1000)
		c.Server.RateLimit.AuthFailures.GlobalRequests = 1000
	}
	if c.Server.RateLimit.GlobalBurst > 1_000_000 {
		slog.Warn("invalid configuration value, using default", "setting", "limit.global_burst", "default", 240)
		c.Server.RateLimit.GlobalBurst = 240
	}
	if _, err := ParseByteSize(c.Server.Limits.MaxBodySize); err != nil {
		slog.Warn("invalid configuration value, using default", "setting", "limit.max_body_size", "default", "10MB")
		c.Server.Limits.MaxBodySize = "10MB"
	}
	if c.Server.Limits.MaxActiveRequests < 1 || c.Server.Limits.MaxActiveRequests > 65_536 {
		slog.Warn("invalid configuration value, using default", "setting", "limit.max_active_requests", "default", defaultMaxActiveRequests())
		c.Server.Limits.MaxActiveRequests = defaultMaxActiveRequests()
	}
	for _, setting := range []struct {
		name  string
		value *string
		def   string
	}{
		{name: "limit.read_timeout", value: &c.Server.Limits.ReadTimeout, def: "30s"},
		{name: "limit.write_timeout", value: &c.Server.Limits.WriteTimeout, def: "30s"},
		{name: "limit.idle_timeout", value: &c.Server.Limits.IdleTimeout, def: "120s"},
	} {
		if duration, err := time.ParseDuration(*setting.value); err != nil || duration <= 0 {
			slog.Warn("invalid configuration value, using default", "setting", setting.name, "default", setting.def)
			*setting.value = setting.def
		}
	}

	// i18n defaults
	if c.Server.I18n.DefaultLanguage == "" {
		c.Server.I18n.DefaultLanguage = "en"
	}
	if len(c.Server.I18n.Supported) == 0 {
		c.Server.I18n.Supported = i18n.DefaultLanguages()
	}
	if c.Web.CORS == nil {
		defaultCORS := "*"
		c.Web.CORS = &defaultCORS
	}
	if c.Web.CSP.Enabled == nil {
		enabled := Boolean(true)
		c.Web.CSP.Enabled = &enabled
	}
	if c.Web.HSTS.Enabled == nil {
		enabled := Boolean(true)
		c.Web.HSTS.Enabled = &enabled
	}
	if c.Web.HSTS.IncludeSubdomains == nil {
		includeSubdomains := Boolean(true)
		c.Web.HSTS.IncludeSubdomains = &includeSubdomains
	}
	if c.Web.HSTS.Preload == nil {
		preload := Boolean(true)
		c.Web.HSTS.Preload = &preload
	}
	if c.Web.Headers.NELEnabled == nil {
		enabled := Boolean(true)
		c.Web.Headers.NELEnabled = &enabled
	}
	if c.Web.Headers.NELMaxAgeSeconds == nil || *c.Web.Headers.NELMaxAgeSeconds < 0 {
		age := 2592000
		c.Web.Headers.NELMaxAgeSeconds = &age
	}
	if c.Web.Headers.NELIncludeSubdomains == nil {
		includeSubdomains := Boolean(true)
		c.Web.Headers.NELIncludeSubdomains = &includeSubdomains
	}
	if c.Web.Headers.NELSampleRate == nil || *c.Web.Headers.NELSampleRate < 0 || *c.Web.Headers.NELSampleRate > 1 {
		rate := 1.0
		c.Web.Headers.NELSampleRate = &rate
	}
	if c.Web.HSTS.MaxAgeSeconds == nil || *c.Web.HSTS.MaxAgeSeconds < 0 {
		slog.Warn("invalid configuration value, using default", "setting", "web.hsts.max_age_seconds", "default", 63072000)
		age := 63072000
		c.Web.HSTS.MaxAgeSeconds = &age
	}
	if privacySettingsEmpty(c.Server.Privacy) {
		c.Server.Privacy = DefaultPrivacySettings()
	} else if err := ValidatePrivacySettings(c.Server.Privacy); err != nil {
		slog.Warn("invalid privacy configuration; using defaults", "setting", "server.privacy", "reason", err.Error())
		c.Server.Privacy = DefaultPrivacySettings()
	}

	return nil
}

func applySMTPEnvironment(c *Config) {
	settings := &c.Server.Notifications.Email
	if value := strings.TrimSpace(os.Getenv("SMTP_HOST")); value != "" {
		settings.SMTP.Host = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_PORT")); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port >= 1 && port <= 65535 {
			settings.SMTP.Port = port
		}
	}
	if value := os.Getenv("SMTP_USERNAME"); value != "" {
		settings.SMTP.Username = value
	}
	if value := os.Getenv("SMTP_PASSWORD"); value != "" {
		settings.SMTP.Password = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_TLS")); value != "" {
		settings.SMTP.TLS = strings.ToLower(value)
	}
	if value := os.Getenv("SMTP_FROM_NAME"); value != "" {
		settings.From.Name = value
	}
	if value := os.Getenv("SMTP_FROM_EMAIL"); value != "" {
		settings.From.Email = value
	}
	canonical := &c.Server.Notify.Email
	canonical.SMTPHost = settings.SMTP.Host
	canonical.SMTPPort = settings.SMTP.Port
	canonical.SMTPUsername = settings.SMTP.Username
	canonical.SMTPTLS = settings.SMTP.TLS
	canonical.FromName = settings.From.Name
	canonical.FromEmail = settings.From.Email
	canonical.Present = map[string]bool{
		"smtp_host": true, "smtp_port": true, "smtp_username": true,
		"smtp_tls": true, "from_name": true, "from_email": true,
	}
}

func setRateLimitDefaults(requests, window *int, requestsDefault, windowDefault int, name string) {
	if requests == nil || window == nil {
		return
	}
	if *requests <= 0 || *requests > 1_000_000 {
		slog.Warn("invalid configuration value, using default", "setting", name+".requests", "default", requestsDefault)
		*requests = requestsDefault
	}
	if *window <= 0 || *window > 86_400 {
		slog.Warn("invalid configuration value, using default", "setting", name+".window", "default", windowDefault)
		*window = windowDefault
	}
}

// normalizeDriver normalizes database driver names per AI.md PART 3
func normalizeDriver(driver string) string {
	switch strings.ToLower(driver) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql":
		return "sqlserver"
	case "mongodb", "mongo":
		return "mongodb"
	default:
		return driver
	}
}

// getRandomAvailablePort returns a random port in 64000-64999 range
func getRandomAvailablePort() int {
	for range 200 {
		offset, err := rand.Int(rand.Reader, big.NewInt(1000))
		if err != nil {
			break
		}
		port := 64000 + int(offset.Int64())
		listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
		if err == nil {
			_ = listener.Close()
			return port
		}
	}
	return 64580
}

// RandomAvailablePort chooses and probes a random port in the application range.
func RandomAvailablePort() int {
	return getRandomAvailablePort()
}

// Get returns the global config instance
func Get() *Config {
	configStateMu.RLock()
	defer configStateMu.RUnlock()
	return globalConfig
}

// ParseDuration parses duration string (e.g., "30s", "5m", "24h")
func ParseDuration(s string) (time.Duration, error) {
	return time.ParseDuration(s)
}

func isPositiveDuration(value string) bool {
	duration, err := time.ParseDuration(value)
	return err == nil && duration > 0
}

// ParseTokenPolicyDuration parses Go durations and whole-day token policy values.
func ParseTokenPolicyDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if strings.HasSuffix(value, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(value, "d"), 10, 64)
		if err != nil || days < 0 || days > int64((1<<63-1)/int64(24*time.Hour)) {
			return 0, errors.New("invalid token policy duration")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(value)
}

func validSchedulerSchedule(value string) bool {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "@every ") {
		return isPositiveDuration(strings.TrimSpace(strings.TrimPrefix(value, "@every ")))
	}
	switch value {
	case "@hourly", "@daily", "@weekly", "@monthly":
		return true
	}
	fields := strings.Fields(value)
	if len(fields) != 5 {
		return false
	}
	for index, field := range fields {
		minimum, maximum := 0, 59
		switch index {
		case 1:
			maximum = 23
		case 2:
			minimum, maximum = 1, 31
		case 3:
			minimum, maximum = 1, 12
		case 4:
			maximum = 7
		}
		if !validSchedulerCronField(field, minimum, maximum) {
			return false
		}
	}
	return true
}

func validSchedulerCronField(value string, minimum, maximum int) bool {
	for _, part := range strings.Split(value, ",") {
		base, stepText, hasStep := strings.Cut(part, "/")
		if part == "" || strings.Contains(stepText, "/") {
			return false
		}
		if hasStep {
			step, err := strconv.Atoi(stepText)
			if err != nil || step < 1 {
				return false
			}
		}
		start, end := minimum, maximum
		if base != "*" {
			bounds := strings.SplitN(base, "-", 2)
			parsed, err := strconv.Atoi(bounds[0])
			if err != nil {
				return false
			}
			start, end = parsed, parsed
			if len(bounds) == 2 {
				end, err = strconv.Atoi(bounds[1])
				if err != nil {
					return false
				}
			}
		}
		if start < minimum || end > maximum || start > end {
			return false
		}
	}
	return true
}

// GetConfigPath returns the current config file path
func GetConfigPath() string {
	configStateMu.RLock()
	defer configStateMu.RUnlock()
	return configPath
}

// SetConfigPath records the active config file for first-run and reload flows.
func SetConfigPath(path string) {
	configStateMu.Lock()
	defer configStateMu.Unlock()
	configPath = path
}

// AdminSettings contains the non-secret general settings editable from the
// Server Admin panel.
type AdminSettings struct {
	AppName   string `json:"app_name"`
	FQDN      string `json:"fqdn"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	HTTPSPort int    `json:"https_port,omitempty"`
	Mode      string `json:"mode"`
	Timezone  string `json:"timezone"`
	Daemonize bool   `json:"daemonize"`
	PIDFile   bool   `json:"pidfile"`
}

// UpdateAdminSettings validates and atomically saves general settings while
// preserving unrelated YAML settings and comments. It returns whether a
// process restart is required for the listener or runtime mode changes.
func UpdateAdminSettings(settings AdminSettings) (bool, error) {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	settings.AppName = strings.TrimSpace(settings.AppName)
	settings.FQDN = strings.ToLower(strings.TrimSpace(settings.FQDN))
	settings.Address = strings.TrimSpace(settings.Address)
	settings.Mode = strings.ToLower(strings.TrimSpace(settings.Mode))
	settings.Timezone = strings.TrimSpace(settings.Timezone)
	if len(settings.AppName) < 2 || len(settings.AppName) > 100 {
		return false, fmt.Errorf("application name must be between 2 and 100 characters")
	}
	if settings.FQDN != "" && !validFQDN(settings.FQDN) {
		return false, fmt.Errorf("fully qualified domain name is invalid")
	}
	if settings.Port < 1 || settings.Port > 65535 || settings.HTTPSPort < 0 || settings.HTTPSPort > 65535 || (settings.HTTPSPort > 0 && settings.HTTPSPort == settings.Port) {
		return false, fmt.Errorf("ports must be between 1 and 65535 and must be different")
	}
	if settings.Address == "" || strings.ContainsAny(settings.Address, " \t\r\n") || net.ParseIP(strings.Trim(settings.Address, "[]")) == nil {
		return false, fmt.Errorf("listen address must be an IP address")
	}
	if settings.Mode != "production" && settings.Mode != "development" && settings.Mode != "debug" {
		return false, fmt.Errorf("mode must be production, development, or debug")
	}
	if _, err := time.LoadLocation(settings.Timezone); err != nil {
		return false, fmt.Errorf("timezone is not a valid IANA location")
	}
	path := GetConfigPath()
	if path == "" {
		return false, fmt.Errorf("configuration path is not initialized")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, fmt.Errorf("read configuration metadata: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("configuration path must be a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > 2<<20 {
		return false, fmt.Errorf("configuration file exceeds the supported size")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return false, fmt.Errorf("parse configuration: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return false, fmt.Errorf("configuration root must be a YAML mapping")
	}
	root := document.Content[0]
	serverNode := mappingValue(root, "server")
	if serverNode == nil {
		serverNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, serverNode)
	}
	if serverNode.Kind != yaml.MappingNode {
		return false, fmt.Errorf("server configuration must be a YAML mapping")
	}
	current := Get()
	oldAddress, oldPort, oldHTTPSPort, oldMode := "", 0, 0, ""
	oldDaemonize, oldPIDFile := false, true
	if current != nil {
		oldAddress, oldPort, oldHTTPSPort, oldMode = current.Server.Address, current.Server.Port, current.Server.HTTPSPort, current.Server.Mode
		oldDaemonize = bool(current.Server.Daemonize)
		oldPIDFile = current.Server.PIDFile == nil || bool(*current.Server.PIDFile)
	}
	for _, setting := range []struct {
		key, value, tag string
	}{
		{"app_name", settings.AppName, "!!str"},
		{"fqdn", settings.FQDN, "!!str"},
		{"address", settings.Address, "!!str"},
		{"port", strconv.Itoa(settings.Port), "!!int"},
		{"mode", settings.Mode, "!!str"},
		{"timezone", settings.Timezone, "!!str"},
		{"daemonize", strconv.FormatBool(settings.Daemonize), "!!bool"},
		{"pidfile", strconv.FormatBool(settings.PIDFile), "!!bool"},
	} {
		setMappingScalar(serverNode, setting.key, setting.value, setting.tag)
	}
	removeMappingKey(serverNode, "https_port")
	if settings.HTTPSPort > 0 {
		setMappingScalar(serverNode, "port", fmt.Sprintf("%d,%d", settings.Port, settings.HTTPSPort), "!!str")
		mappingValue(serverNode, "port").Style = yaml.DoubleQuotedStyle
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return false, fmt.Errorf("encode configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return false, fmt.Errorf("save configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.AppName = settings.AppName
		globalConfig.Server.FQDN = settings.FQDN
		globalConfig.Server.Address = settings.Address
		globalConfig.Server.Port = settings.Port
		globalConfig.Server.HTTPSPort = settings.HTTPSPort
		globalConfig.Server.Mode = settings.Mode
		globalConfig.Server.Timezone = settings.Timezone
		globalConfig.Server.Daemonize = Boolean(settings.Daemonize)
		pidfile := Boolean(settings.PIDFile)
		globalConfig.Server.PIDFile = &pidfile
	}
	configStateMu.Unlock()
	return oldAddress != settings.Address || oldPort != settings.Port || oldHTTPSPort != settings.HTTPSPort || oldMode != settings.Mode || oldDaemonize != settings.Daemonize || oldPIDFile != settings.PIDFile, nil
}

// UpdateACMESettings atomically persists encrypted global Let's Encrypt settings.
func UpdateACMESettings(settings LetsEncryptConfig) error {
	settings.Email = strings.TrimSpace(settings.Email)
	domains, err := normalizeCertificateDomains(settings.Domains)
	if err != nil {
		return fmt.Errorf("domains: %w", err)
	}
	settings.Domains = domains
	settings.DNSProvider = strings.ToLower(strings.TrimSpace(settings.DNSProvider))
	settings.Challenge = strings.ToLower(strings.TrimSpace(settings.Challenge))
	if settings.Challenge != "http-01" && settings.Challenge != "tls-alpn-01" && settings.Challenge != "dns-01" {
		return fmt.Errorf("challenge must be http-01, tls-alpn-01, or dns-01")
	}
	if bool(settings.Enabled) && settings.Email == "" {
		return fmt.Errorf("a contact email is required when Let's Encrypt is enabled")
	}
	global := Get()
	if global == nil || global.Server.Security.EncryptionKey == "" {
		return fmt.Errorf("server encryption key is not available")
	}
	if settings.Challenge == "dns-01" && settings.DNSProvider == "" {
		return fmt.Errorf("DNS-01 requires a provider")
	}
	if len(settings.DNSCredentials) > 64 {
		return fmt.Errorf("at most 64 DNS provider credentials are allowed")
	}
	if bool(settings.Enabled) {
		mode := ""
		if global := Get(); global != nil {
			mode = global.Server.Mode
		}
		if len(CertificateDomainsForMode(&settings, mode)) == 0 {
			return fmt.Errorf("at least one certificate domain is required when Let's Encrypt is enabled")
		}
	}
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("configuration path must be a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("configuration root must be a mapping")
	}
	serverNode := ensureMapping(document.Content[0], "server")
	sslNode := ensureMapping(serverNode, "ssl")
	letsEncryptNode := ensureMapping(sslNode, "letsencrypt")
	setMappingScalar(letsEncryptNode, "enabled", strconv.FormatBool(bool(settings.Enabled)), "!!bool")
	setMappingScalar(letsEncryptNode, "email", settings.Email, "!!str")
	setMappingScalar(letsEncryptNode, "challenge", settings.Challenge, "!!str")
	setMappingScalar(letsEncryptNode, "staging", strconv.FormatBool(bool(settings.Staging)), "!!bool")
	setMappingScalar(letsEncryptNode, "dns_provider", settings.DNSProvider, "!!str")
	domainsNode, err := yamlValueNode(settings.Domains)
	if err != nil {
		return err
	}
	setMappingNode(letsEncryptNode, "domains", domainsNode)
	removeMappingKey(letsEncryptNode, "dns_credentials")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return writePrivateConfig(path, encoded)
}

func normalizeCertificateDomains(values []string) ([]string, error) {
	mode := ""
	if current := Get(); current != nil {
		mode = current.Server.Mode
	}
	return normalizeCertificateDomainsForMode(values, mode)
}

func normalizeCertificateDomainsForMode(values []string, mode string) ([]string, error) {
	if len(values) > 100 {
		return nil, fmt.Errorf("at most 100 certificate domains are allowed")
	}
	seen := make(map[string]struct{}, len(values))
	domains := make([]string, 0, len(values))
	for _, value := range values {
		host := strings.ToLower(strings.TrimSpace(value))
		if !validFQDN(host) || !IsValidHost(host, isDevelopmentMode(mode), "postelyra") {
			return nil, fmt.Errorf("certificate domain %q is invalid", value)
		}
		if _, exists := seen[host]; exists {
			return nil, fmt.Errorf("certificate domain %q is duplicated", host)
		}
		seen[host] = struct{}{}
		domains = append(domains, host)
	}
	return domains, nil
}

// CertificateDomains returns the configured SAN list or its environment-based default.
func CertificateDomains(settings *LetsEncryptConfig, _ string) []string {
	mode := ""
	if current := Get(); current != nil {
		mode = current.Server.Mode
	}
	return CertificateDomainsForMode(settings, mode)
}

// CertificateDomainsForMode returns configured SANs or the resolved-host and DOMAIN defaults.
func CertificateDomainsForMode(settings *LetsEncryptConfig, mode string) []string {
	if settings != nil && len(settings.Domains) > 0 {
		return append([]string(nil), settings.Domains...)
	}
	values := strings.Split(os.Getenv("DOMAIN"), ",")
	seen := make(map[string]struct{}, len(values))
	domains := make([]string, 0, len(values))
	if strings.TrimSpace(os.Getenv("DOMAIN")) == "" {
		resolvedHost, _ := os.Hostname()
		if strings.TrimSpace(resolvedHost) == "" {
			resolvedHost = os.Getenv("HOSTNAME")
		}
		if host, ok := NormalizeDomainEntryForMode(resolvedHost, mode); ok && validFQDN(host) {
			seen[host] = struct{}{}
			domains = append(domains, host)
		}
	}
	for _, value := range values {
		host, ok := NormalizeDomainEntryForMode(value, mode)
		if !ok || !validFQDN(host) {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		domains = append(domains, host)
	}
	return domains
}

// UpdateDNSCredentials stores encrypted DNS provider credentials in secrets.yml.
func UpdateDNSCredentials(credentials map[string]string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	global := Get()
	if configPath == "" || global == nil || global.Server.Security.EncryptionKey == "" {
		return fmt.Errorf("configuration or encryption key is unavailable")
	}
	if len(credentials) > 64 {
		return fmt.Errorf("at most 64 DNS provider credentials are allowed")
	}
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return err
	}
	server := ensureMapping(document.Content[0], "server")
	ssl := ensureMapping(server, "ssl")
	letsEncrypt := ensureMapping(ssl, "letsencrypt")
	credentialNode := ensureMapping(letsEncrypt, "dns_credentials")
	credentialNode.Content = nil
	for name, value := range credentials {
		if !dnsVariableRE.MatchString(name) || strings.TrimSpace(value) == "" || len(value) > 4096 || strings.IndexByte(value, 0) >= 0 {
			return fmt.Errorf("DNS provider credential %s is invalid", name)
		}
		encrypted, err := EncryptSecret(global.Server.Security.EncryptionKey, value)
		if err != nil {
			return err
		}
		credentialNode.Content = append(credentialNode.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encrypted})
	}
	data, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return writePrivateConfig(path, data)
}

// BrandingSettings is the editable branding and SEO configuration stored in branding.yml.
type BrandingSettings struct {
	Branding BrandingConfig `json:"branding"`
	SEO      SEOConfig      `json:"seo"`
	UI       UIConfig       `json:"ui"`
}

// UpdateBrandingSettings validates and atomically writes branding fields to server.d/branding.yml.
func UpdateBrandingSettings(settings BrandingSettings) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	settings.Branding.Title = strings.TrimSpace(settings.Branding.Title)
	settings.Branding.Tagline = strings.TrimSpace(settings.Branding.Tagline)
	settings.Branding.Description = strings.TrimSpace(settings.Branding.Description)
	settings.Branding.Logo = strings.TrimSpace(settings.Branding.Logo)
	settings.Branding.Favicon = strings.TrimSpace(settings.Branding.Favicon)
	settings.SEO.Author = strings.TrimSpace(settings.SEO.Author)
	settings.SEO.OGImage = strings.TrimSpace(settings.SEO.OGImage)
	settings.SEO.TwitterHandle = strings.TrimSpace(settings.SEO.TwitterHandle)
	settings.SEO.Canonical = strings.TrimRight(strings.TrimSpace(settings.SEO.Canonical), "/")
	settings.SEO.OpenGraph.Type = strings.ToLower(strings.TrimSpace(settings.SEO.OpenGraph.Type))
	settings.SEO.OpenGraph.SiteName = strings.TrimSpace(settings.SEO.OpenGraph.SiteName)
	settings.SEO.Twitter.Card = strings.ToLower(strings.TrimSpace(settings.SEO.Twitter.Card))
	settings.SEO.Twitter.Creator = strings.TrimSpace(settings.SEO.Twitter.Creator)
	settings.SEO.Verification.Google = strings.TrimSpace(settings.SEO.Verification.Google)
	settings.SEO.Verification.Bing = strings.ToUpper(strings.TrimSpace(settings.SEO.Verification.Bing))
	settings.SEO.Verification.Yandex = strings.ToLower(strings.TrimSpace(settings.SEO.Verification.Yandex))
	settings.SEO.Verification.Baidu = strings.TrimSpace(settings.SEO.Verification.Baidu)
	settings.SEO.Verification.Pinterest = strings.ToLower(strings.TrimSpace(settings.SEO.Verification.Pinterest))
	settings.SEO.Verification.Facebook = strings.ToLower(strings.TrimSpace(settings.SEO.Verification.Facebook))
	settings.UI.Theme = strings.ToLower(strings.TrimSpace(settings.UI.Theme))
	settings.UI.Accent = strings.TrimSpace(settings.UI.Accent)
	if settings.SEO.Keywords == nil {
		settings.SEO.Keywords = []string{}
	}
	if settings.SEO.MetaTags == nil {
		settings.SEO.MetaTags = map[string]string{}
	}
	if settings.SEO.Verification.Custom == nil {
		settings.SEO.Verification.Custom = []VerificationMeta{}
	}
	if settings.Branding.Title == "" || len(settings.Branding.Title) > 100 || len(settings.Branding.Tagline) > 200 || len(settings.Branding.Description) > 2000 {
		return fmt.Errorf("title is required; title, tagline, or description exceeds its size limit")
	}
	if settings.UI.Theme != "dark" && settings.UI.Theme != "light" && settings.UI.Theme != "auto" {
		return fmt.Errorf("theme must be dark, light, or auto")
	}
	if settings.UI.Accent != "" && !regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`).MatchString(settings.UI.Accent) {
		return fmt.Errorf("accent must be a six-digit hexadecimal color")
	}
	if len(settings.SEO.Keywords) > 50 || len(settings.SEO.Author) > 100 || len(settings.SEO.TwitterHandle) > 64 || len(settings.SEO.TitleSeparator) > 8 {
		return fmt.Errorf("SEO settings exceed their size limits")
	}
	for _, keyword := range settings.SEO.Keywords {
		if keyword = strings.TrimSpace(keyword); keyword == "" || len(keyword) > 100 || strings.ContainsAny(keyword, "\r\n\x00") {
			return fmt.Errorf("keyword is invalid")
		}
	}
	if settings.SEO.TitleSeparator == "" {
		settings.SEO.TitleSeparator = " - "
	}
	if len(settings.SEO.MetaTags) > 20 {
		return fmt.Errorf("at most 20 extra meta tags are allowed")
	}
	verification := settings.SEO.Verification
	for name, value := range map[string]string{"google": verification.Google, "bing": verification.Bing, "yandex": verification.Yandex, "baidu": verification.Baidu, "pinterest": verification.Pinterest, "facebook": verification.Facebook} {
		if value != "" && !validVerificationCode(name, value) {
			return fmt.Errorf("%s verification code is invalid", name)
		}
	}
	if len(verification.Custom) > 20 {
		return fmt.Errorf("at most 20 custom verification tags are allowed")
	}
	for _, tag := range verification.Custom {
		if !validCustomVerificationTag(tag) {
			return fmt.Errorf("custom verification tag is invalid")
		}
	}
	for name, value := range settings.SEO.MetaTags {
		if !metaTagNameRE.MatchString(name) || name == "description" || name == "keywords" || name == "author" || name == "robots" || name == "viewport" || len(value) > 2048 || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("meta tag %q is invalid", name)
		}
	}
	if settings.SEO.Canonical != "" && !validCanonicalOrigin(settings.SEO.Canonical) {
		return fmt.Errorf("canonical must be an HTTPS origin without credentials, query, or fragment")
	}
	if settings.SEO.OpenGraph.Type == "" {
		settings.SEO.OpenGraph.Type = "website"
	}
	if settings.SEO.Twitter.Card == "" {
		settings.SEO.Twitter.Card = "summary_large_image"
	}
	if !regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`).MatchString(settings.SEO.OpenGraph.Type) {
		return fmt.Errorf("open graph type is invalid")
	}
	if settings.SEO.Twitter.Card != "summary" && settings.SEO.Twitter.Card != "summary_large_image" {
		return fmt.Errorf("twitter card must be summary or summary_large_image")
	}
	for name, value := range map[string]string{"logo": settings.Branding.Logo, "favicon": settings.Branding.Favicon, "seo.og_image": settings.SEO.OGImage} {
		if err := ValidateBrandingImageReference(value); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	configDir := filepath.Dir(path)
	areaDir := configAreaDirectory(configDir)
	if info, err := os.Lstat(areaDir); err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("server.d must be a real directory")
	}
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		return fmt.Errorf("create server.d: %w", err)
	}
	if err := os.Chmod(areaDir, 0700); err != nil {
		return fmt.Errorf("secure server.d: %w", err)
	}
	brandingPath := filepath.Join(areaDir, "branding.yml")
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if info, err := os.Lstat(brandingPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("branding.yml must be a regular file")
		}
		data, err := os.ReadFile(brandingPath)
		if err != nil {
			return fmt.Errorf("read branding.yml: %w", err)
		}
		if len(data) > 1<<20 {
			return fmt.Errorf("branding.yml exceeds the supported size")
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse branding.yml: %w", err)
		}
		if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("branding.yml root must be a YAML mapping")
		}
	}
	root := document.Content[0]
	for _, path := range [][]string{{"server"}, {"server", "branding"}, {"server", "seo"}, {"web"}, {"web", "ui"}} {
		if node := configPathNode(root, path); node != nil && node.Kind != yaml.MappingNode {
			return fmt.Errorf("branding.yml setting %s must be a YAML mapping", strings.Join(path, "."))
		}
	}
	serverNode := ensureMapping(root, "server")
	brandingNode := ensureMapping(serverNode, "branding")
	seoNode := ensureMapping(serverNode, "seo")
	var previousVerification VerificationConfig
	if verificationNode := configPathNode(seoNode, []string{"verification"}); verificationNode != nil {
		if err := verificationNode.Decode(&previousVerification); err != nil {
			return fmt.Errorf("decode existing verification settings: %w", err)
		}
	}
	mergeVerificationSettings(&settings.SEO.Verification, previousVerification)
	webNode := ensureMapping(root, "web")
	uiNode := ensureMapping(webNode, "ui")
	for key, value := range map[string]string{"title": settings.Branding.Title, "tagline": settings.Branding.Tagline, "description": settings.Branding.Description, "logo": settings.Branding.Logo, "favicon": settings.Branding.Favicon} {
		setMappingScalar(brandingNode, key, value, "!!str")
	}
	for key, value := range map[string]string{"author": settings.SEO.Author, "og_image": settings.SEO.OGImage, "twitter_handle": settings.SEO.TwitterHandle, "title_separator": settings.SEO.TitleSeparator, "canonical": settings.SEO.Canonical} {
		setMappingScalar(seoNode, key, value, "!!str")
	}
	for key, value := range map[string]bool{"noindex": settings.SEO.NoIndex, "opengraph.enabled": settings.SEO.OpenGraph.Enabled, "twitter.enabled": settings.SEO.Twitter.Enabled} {
		parts := strings.Split(key, ".")
		target := seoNode
		if len(parts) == 2 {
			target = ensureMapping(seoNode, parts[0])
		}
		setMappingScalar(target, parts[len(parts)-1], strconv.FormatBool(value), "!!bool")
	}
	for section, values := range map[string]map[string]string{"opengraph": {"type": settings.SEO.OpenGraph.Type, "site_name": settings.SEO.OpenGraph.SiteName}, "twitter": {"card": settings.SEO.Twitter.Card, "creator": settings.SEO.Twitter.Creator}} {
		target := ensureMapping(seoNode, section)
		for key, value := range values {
			setMappingScalar(target, key, value, "!!str")
		}
	}
	for key, value := range map[string]string{"theme": settings.UI.Theme, "accent": settings.UI.Accent} {
		setMappingScalar(uiNode, key, value, "!!str")
	}
	for key, value := range map[string]any{"keywords": settings.SEO.Keywords, "meta_tags": settings.SEO.MetaTags, "verification": settings.SEO.Verification} {
		node, err := yamlValueNode(value)
		if err != nil {
			return fmt.Errorf("encode SEO setting %s: %w", key, err)
		}
		setMappingNode(seoNode, key, node)
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode branding.yml: %w", err)
	}
	if err := writePrivateConfig(brandingPath, encoded); err != nil {
		return fmt.Errorf("save branding.yml: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Branding = settings.Branding
		globalConfig.Server.SEO = settings.SEO
		globalConfig.Web.UI = settings.UI
	}
	configStateMu.Unlock()
	return nil
}

func mergeVerificationSettings(settings *VerificationConfig, previous VerificationConfig) {
	if settings.Google == "" {
		settings.Google = previous.Google
	}
	if settings.Bing == "" {
		settings.Bing = previous.Bing
	}
	if settings.Yandex == "" {
		settings.Yandex = previous.Yandex
	}
	if settings.Baidu == "" {
		settings.Baidu = previous.Baidu
	}
	if settings.Pinterest == "" {
		settings.Pinterest = previous.Pinterest
	}
	if settings.Facebook == "" {
		settings.Facebook = previous.Facebook
	}
	if len(settings.Custom) == 0 {
		settings.Custom = previous.Custom
	}
}

func validVerificationCode(provider, value string) bool {
	patterns := map[string]string{"google": `^[A-Za-z0-9_-]{43}$`, "bing": `^[A-F0-9]{32}$`, "yandex": `^[a-f0-9]{32}$`, "baidu": `^[A-Za-z0-9]{32}$`, "pinterest": `^[a-f0-9]{32}$`, "facebook": `^[a-z0-9]{64}$`}
	pattern, ok := patterns[provider]
	return ok && regexp.MustCompile(pattern).MatchString(value)
}

func validCustomVerificationTag(tag VerificationMeta) bool {
	name := strings.TrimSpace(tag.Name)
	property := strings.TrimSpace(tag.Property)
	content := strings.TrimSpace(tag.Content)
	return (name == "") != (property == "") && regexp.MustCompile(`^[A-Za-z0-9_:-]+$`).MatchString(name+property) && content != "" && len(content) <= 256 && !strings.ContainsAny(content, "\r\n\x00")
}

// ValidateBrandingImageReference accepts safe remote URLs, bounded image data URIs, and asset filenames.
func ValidateBrandingImageReference(value string) error {
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "https://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return fmt.Errorf("image URL is invalid")
		}
		return nil
	}
	if strings.HasPrefix(value, "data:") {
		if len(value) > 1<<20 {
			return fmt.Errorf("data URI exceeds the encoded size limit")
		}
		comma := strings.IndexByte(value, ',')
		if comma < 0 {
			return fmt.Errorf("data URI is malformed")
		}
		header := strings.Split(value[5:comma], ";")
		mediaType := header[0]
		switch mediaType {
		case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
		default:
			return fmt.Errorf("data URI media type is unsupported")
		}
		payload := value[comma+1:]
		if len(header) == 2 && header[1] == "base64" {
			decoded, err := base64.StdEncoding.DecodeString(payload)
			if err != nil {
				return fmt.Errorf("data URI payload is not valid base64")
			}
			if len(decoded) > 256<<10 {
				return fmt.Errorf("data URI exceeds 256 KiB decoded")
			}
		} else if len(header) == 1 {
			decoded, err := url.PathUnescape(payload)
			if err != nil {
				return fmt.Errorf("data URI payload is malformed")
			}
			if len(decoded) > 256<<10 {
				return fmt.Errorf("data URI exceeds 256 KiB decoded")
			}
		} else {
			return fmt.Errorf("data URI parameters are unsupported")
		}
		return nil
	}
	if value == "." || value == ".." || strings.ContainsAny(value, `/\\`) || filepath.Base(value) != value {
		return fmt.Errorf("asset reference must be a file name")
	}
	extension := strings.ToLower(filepath.Ext(value))
	switch extension {
	case ".svg", ".png", ".ico", ".webp", ".jpg":
		return nil
	default:
		return fmt.Errorf("asset file type is unsupported")
	}
}

func validCanonicalOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == ""
}

func yamlValueNode(value any) (*yaml.Node, error) {
	data, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 {
		return nil, fmt.Errorf("value did not produce one YAML node")
	}
	return document.Content[0], nil
}

func configPathNode(root *yaml.Node, path []string) *yaml.Node {
	current := root
	for _, key := range path {
		if current == nil || current.Kind != yaml.MappingNode {
			return nil
		}
		current = mappingValue(current, key)
	}
	return current
}

func ensureMapping(mapping *yaml.Node, key string) *yaml.Node {
	if value := mappingValue(mapping, key); value != nil && value.Kind == yaml.MappingNode {
		return value
	}
	value := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setMappingNode(mapping, key, value)
	return value
}

func setMappingNode(mapping *yaml.Node, key string, value *yaml.Node) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content[index+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func setMappingScalar(mapping *yaml.Node, key, value, tag string) {
	if node := mappingValue(mapping, key); node != nil {
		node.Kind, node.Tag, node.Value = yaml.ScalarNode, tag, value
		return
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value})
}

func removeMappingKey(mapping *yaml.Node, key string) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
	}
}

func validFQDN(value string) bool {
	if len(value) > 253 || strings.Contains(value, "..") {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || !isASCIIAlphanumeric(label[0]) || !isASCIIAlphanumeric(label[len(label)-1]) {
			return false
		}
		for _, character := range label {
			if !isASCIIAlphanumeric(byte(character)) && character != '-' {
				return false
			}
		}
	}
	return true
}

func normalizeWebSecurity(settings WebSecurityConfig) WebSecurityConfig {
	if !utf8.ValidString(settings.Policy) || len([]byte(settings.Policy)) > 65536 {
		slog.Warn("invalid configuration value, using default", "setting", "web.security.policy", "default", "built-in disclosure policy")
		settings.Policy = ""
	}
	settings.ReportURL = strings.TrimSpace(settings.ReportURL)
	parsed, err := url.Parse(settings.ReportURL)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Hostname(), "github.com") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasSuffix(strings.TrimSuffix(parsed.Path, "/"), "/security/advisories/new") {
		slog.Warn("invalid configuration value, using default", "setting", "web.security.report_url", "default", "GitHub private vulnerability reporting")
		settings.ReportURL = "https://github.com/webappsgo/postelyra/security/advisories/new"
	}
	if settings.Expires != "" && settings.Expires != "{1year}" {
		if _, err := time.Parse(time.RFC3339, settings.Expires); err != nil {
			if _, dateErr := time.Parse("2006-01-02", settings.Expires); dateErr != nil {
				slog.Warn("invalid configuration value, using default", "setting", "web.security.expires", "default", "one year")
				settings.Expires = ""
			}
		}
	}
	keyservers := make([]string, 0, len(settings.Keyservers))
	seen := make(map[string]struct{}, len(settings.Keyservers))
	for _, host := range settings.Keyservers {
		host = strings.ToLower(strings.TrimSpace(host))
		if !validFQDN(host) {
			slog.Warn("invalid keyserver host ignored", "setting", "web.security.keyservers")
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		keyservers = append(keyservers, host)
	}
	settings.Keyservers = keyservers
	return settings
}

func isASCIIAlphanumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

func mysqlURLDSN(username, password, address, database string, options url.Values) string {
	connection := mysqlDriver.Config{
		User: username, Passwd: password, Net: "tcp", Addr: address, DBName: database,
		Params: map[string]string{"charset": "utf8mb4"}, ParseTime: true, Loc: time.Local,
	}
	for key, values := range options {
		if len(values) == 0 {
			continue
		}
		if strings.EqualFold(key, "tls") {
			value := strings.ToLower(strings.TrimSpace(values[len(values)-1]))
			if value == "true" {
				connection.TLSConfig = "skip-verify"
			} else if value != "false" && value != "" {
				connection.TLSConfig = value
			}
			continue
		}
		connection.Params[key] = values[len(values)-1]
	}
	return connection.FormatDSN()
}

// DSN generates a database connection string based on driver type
func (d *DatabaseConfig) DSN() string {
	switch d.Driver {
	case "sqlite":
		if d.URL != "" {
			return d.URL
		}
		if d.Name != "" {
			return d.Name
		}
		return filepath.Join(paths.GetDefaultPaths().DBDir, "server.db")

	case "libsql":
		normalized, _, _, err := normalizeLibSQLURL(d.URL)
		if err != nil {
			return ""
		}
		return normalized

	case "pgx":
		if d.URL != "" {
			return d.URL
		}
		sslMode := d.SSLMode
		if sslMode == "" {
			sslMode = "prefer"
			if filepath.IsAbs(d.Host) {
				sslMode = "disable"
			}
		}
		connection := &url.URL{Scheme: "postgres", Path: "/" + d.Name}
		query := url.Values{}
		query.Set("sslmode", sslMode)
		if d.SSLCA != "" {
			query.Set("sslrootcert", d.SSLCA)
		}
		if d.SSLCert != "" {
			query.Set("sslcert", d.SSLCert)
		}
		if d.SSLKey != "" {
			query.Set("sslkey", d.SSLKey)
		}
		if filepath.IsAbs(d.Host) {
			query.Set("host", d.Host)
			query.Set("user", d.Username)
			query.Set("password", d.Password)
		} else {
			connection.Host = net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
			connection.User = url.UserPassword(d.Username, d.Password)
		}
		connection.RawQuery = query.Encode()
		return connection.String()

	case "mysql":
		if d.URL != "" {
			connection, err := url.Parse(d.URL)
			if err != nil {
				return d.URL
			}
			port := connection.Port()
			if port == "" {
				port = "3306"
			}
			username, password := "", ""
			if connection.User != nil {
				username = connection.User.Username()
				password, _ = connection.User.Password()
			}
			return mysqlURLDSN(username, password, net.JoinHostPort(connection.Hostname(), port), strings.TrimPrefix(connection.Path, "/"), connection.Query())
		}
		if filepath.IsAbs(d.Host) {
			return fmt.Sprintf("%s:%s@unix(%s)/%s?charset=utf8mb4&parseTime=True&loc=Local", d.Username, d.Password, d.Host, d.Name)
		}
		return fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=True&loc=Local",
			d.Username, d.Password, d.Host, d.Port, d.Name)

	case "sqlserver":
		if d.URL != "" {
			connection, err := url.Parse(d.URL)
			if err != nil {
				return d.URL
			}
			if strings.EqualFold(connection.Scheme, "mssql") {
				connection.Scheme = "sqlserver"
			}
			return connection.String()
		}
		port := d.Port
		if port <= 0 {
			port = 1433
		}
		connection := &url.URL{Scheme: "sqlserver", Host: net.JoinHostPort(d.Host, strconv.Itoa(port)), User: url.UserPassword(d.Username, d.Password)}
		query := url.Values{}
		if d.Name != "" {
			query.Set("database", d.Name)
		}
		switch strings.ToLower(strings.TrimSpace(d.SSLMode)) {
		case "disable":
			query.Set("encrypt", "disable")
		case "require":
			query.Set("encrypt", "true")
			query.Set("TrustServerCertificate", "true")
		case "verify-full":
			query.Set("encrypt", "true")
			query.Set("TrustServerCertificate", "false")
		}
		connection.RawQuery = query.Encode()
		return connection.String()

	default:
		return ""
	}
}
