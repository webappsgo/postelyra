package agent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

type SignedEnvelope struct {
	KeyID   string `json:"kid"`
	Alg     string `json:"alg"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

type Instruction struct {
	AgentID   string          `json:"agent_id"`
	Sequence  int64           `json:"seq"`
	IssuedAt  time.Time       `json:"issued_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	Type      string          `json:"type"`
	Body      json.RawMessage `json:"body"`
}

type BackupMXConfig struct {
	Domains      []string        `json:"domains"`
	Mail         AgentMailConfig `json:"mail"`
	PrimaryHost  string          `json:"primary_host"`
	PrimaryPort  int             `json:"primary_port"`
	MXPriority   int             `json:"mx_priority"`
	RelayMode    string          `json:"relay_mode"`
	SMTPUsername string          `json:"smtp_username,omitempty"`
	SMTPPassword string          `json:"smtp_password,omitempty"`
}

type AgentMailConfig struct {
	Mode           string   `json:"mode"`
	TrustedSources []string `json:"trusted_sources"`
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func VerifyInstruction(raw []byte, publicKey ed25519.PublicKey, expectedKeyID, expectedAgentID string, lastSequence int64, now time.Time) (Instruction, BackupMXConfig, error) {
	var envelope SignedEnvelope
	if len(raw) == 0 || len(raw) > 1<<20 || decodeClosedBody(raw, &envelope) != nil {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction envelope is malformed")
	}
	if envelope.Alg != "ed25519" || envelope.KeyID == "" || envelope.KeyID != expectedKeyID || len(publicKey) != ed25519.PublicKeySize {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction signing key is unknown")
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil || len(payload) > 1<<18 {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction payload is malformed")
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Sig)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, payload, signature) {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction signature is invalid")
	}
	var instruction Instruction
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&instruction); err != nil {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction payload has an unsupported schema")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction payload has trailing JSON")
	}
	if instruction.AgentID == "" || instruction.AgentID != expectedAgentID || instruction.Sequence <= lastSequence || instruction.Sequence < 1 {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction identity or sequence is invalid")
	}
	if instruction.IssuedAt.IsZero() || instruction.ExpiresAt.IsZero() || instruction.ExpiresAt.Before(instruction.IssuedAt) || instruction.IssuedAt.After(now.Add(5*time.Minute)) || !instruction.ExpiresAt.After(now.Add(-5*time.Minute)) {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction is outside its validity period")
	}
	_, issuedOffset := instruction.IssuedAt.Zone()
	_, expiryOffset := instruction.ExpiresAt.Zone()
	if issuedOffset != 0 || expiryOffset != 0 {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction timestamps must be UTC")
	}
	if instruction.Type == "key_rollover" {
		var body KeyRollover
		if err := decodeClosedBody(instruction.Body, &body); err != nil || body.KeyID == "" {
			return Instruction{}, BackupMXConfig{}, errors.New("key rollover body is invalid")
		}
		key, err := base64.RawURLEncoding.DecodeString(body.PublicKey)
		digest := sha256.Sum256(key)
		if err != nil || len(key) != ed25519.PublicKeySize || body.KeyID != hex.EncodeToString(digest[:])[:16] {
			return Instruction{}, BackupMXConfig{}, errors.New("key rollover public key or id is invalid")
		}
		return instruction, BackupMXConfig{}, nil
	}
	if instruction.Type == "key_revoke" {
		var body KeyRevoke
		if err := decodeClosedBody(instruction.Body, &body); err != nil || body.KeyID == "" || body.KeyID == expectedKeyID {
			return Instruction{}, BackupMXConfig{}, errors.New("key revoke body is invalid or revokes its own signer")
		}
		return instruction, BackupMXConfig{}, nil
	}
	if instruction.Type != "backup_mx_config" {
		return Instruction{}, BackupMXConfig{}, errors.New("instruction type is not enabled for this agent")
	}
	var body BackupMXConfig
	if err := decodeClosedBody(instruction.Body, &body); err != nil {
		return Instruction{}, BackupMXConfig{}, errors.New("backup MX configuration has an unsupported schema")
	}
	if err := body.Validate(); err != nil {
		return Instruction{}, BackupMXConfig{}, err
	}
	return instruction, body, nil
}

type KeyRollover struct {
	KeyID     string `json:"kid"`
	PublicKey string `json:"public_key"`
}
type KeyRevoke struct {
	KeyID string `json:"kid"`
}

func decodeClosedBody(raw []byte, target any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("trailing JSON in policy body")
	}
	return nil
}

func (cfg BackupMXConfig) Validate() error {
	if cfg.Mail.Mode == "" {
		cfg.Mail.Mode = "satellite"
	}
	if cfg.Mail.Mode != "backup" && cfg.Mail.Mode != "satellite" {
		return errors.New("agent mail mode is invalid")
	}
	if len(cfg.Mail.TrustedSources) > 128 {
		return errors.New("agent trusted-source list is too large")
	}
	seenSources := make(map[string]bool, len(cfg.Mail.TrustedSources))
	for _, source := range cfg.Mail.TrustedSources {
		source = strings.TrimSpace(source)
		if source == "" || seenSources[source] {
			return errors.New("agent trusted-source list contains an empty or duplicate value")
		}
		seenSources[source] = true
		if net.ParseIP(source) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(source); err != nil {
			return errors.New("agent trusted source must be an IP address or CIDR")
		}
	}
	if len(cfg.Domains) == 0 || len(cfg.Domains) > 500 {
		return errors.New("backup MX requires between one and 500 assigned domains")
	}
	seen := map[string]bool{}
	for i, domain := range cfg.Domains {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, "\r\n\x00 /:@") {
			return agentErrorf("agent.cli.error.assigned_domain_is_invalid", "assigned domain {index} is invalid", map[string]string{"index": fmt.Sprint(i + 1)}, nil)
		}
		for _, label := range strings.Split(domain, ".") {
			if !dnsLabel.MatchString(label) {
				return agentErrorf("agent.cli.error.assigned_domain_is_invalid", "assigned domain {index} is invalid", map[string]string{"index": fmt.Sprint(i + 1)}, nil)
			}
		}
		if seen[domain] {
			return errors.New("assigned domains contain duplicates")
		}
		seen[domain] = true
	}
	if strings.TrimSpace(cfg.PrimaryHost) == "" || len(cfg.PrimaryHost) > 253 || strings.ContainsAny(cfg.PrimaryHost, "\r\n\x00 /@") || cfg.PrimaryPort < 1 || cfg.PrimaryPort > 65535 || cfg.MXPriority < 1 || cfg.MXPriority > 65535 {
		return errors.New("backup MX primary or priority is invalid")
	}
	if net.ParseIP(strings.Trim(cfg.PrimaryHost, "[]")) == nil {
		for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(cfg.PrimaryHost), "."), ".") {
			if !dnsLabel.MatchString(label) {
				return errors.New("backup MX primary hostname is invalid")
			}
		}
	}
	if cfg.RelayMode != "trusted_ip" && cfg.RelayMode != "smtp_auth" {
		return errors.New("backup MX relay mode is invalid")
	}
	if cfg.RelayMode == "smtp_auth" {
		if cfg.SMTPUsername == "" || len(cfg.SMTPUsername) > 255 || cfg.SMTPPassword == "" || len(cfg.SMTPPassword) > 4096 || strings.ContainsAny(cfg.SMTPUsername+cfg.SMTPPassword, "\r\n\x00") {
			return errors.New("SMTP relay credentials are invalid")
		}
	} else if cfg.SMTPUsername != "" || cfg.SMTPPassword != "" {
		return errors.New("trusted-IP relay instructions cannot contain credentials")
	}
	return nil
}

func (cfg BackupMXConfig) ValidateStored() error {
	if cfg.RelayMode == "smtp_auth" && cfg.SMTPUsername == "" && cfg.SMTPPassword == "" {
		cfg.SMTPUsername = "encrypted"
		cfg.SMTPPassword = "encrypted"
	}
	return cfg.Validate()
}
