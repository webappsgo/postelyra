package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/svcmgr"
)

type Runtime struct {
	Config          Config
	ConfigDir       string
	State           *State
	Client          *Client
	Version         string
	Started         time.Time
	Logger          *AgentLogger
	DropPrivileges  func() error
	lastPrimary     time.Time
	lastCollection  time.Time
	activeServer    string
	updateAvailable string
	updateRequired  string
	nextUpdate      time.Time
	lastErrors      []string
}

func (r *Runtime) Enroll(ctx context.Context, token string) error {
	if token == "" {
		return errors.New("agent token is required for registration")
	}
	r.Config.Auth.Token = token
	client, err := NewClient(r.Config, token)
	if err != nil {
		return err
	}
	r.Client = client
	enrollment, err := client.Register(ctx, r.Version)
	if err != nil {
		return err
	}
	if err := r.State.PinRegistration(enrollment); err != nil {
		return err
	}
	if strings.HasPrefix(token, "org_") && r.Config.Auth.Org == "" {
		return errors.New("organization registration requires an organization slug")
	}
	if err := SaveConfig(r.ConfigDir, r.Config); err != nil {
		return err
	}
	return nil
}

func (r *Runtime) Start(ctx context.Context) error {
	if r.Config.Auth.Token == "" {
		return errors.New("agent is not enrolled; use register with a scoped token")
	}
	if _, err := r.State.Get("agent_id"); err != nil {
		return errors.New("agent token has not been enrolled on this host; run register")
	}
	client, err := NewClient(r.Config, r.Config.Auth.Token)
	if err != nil {
		return err
	}
	r.Client = client
	if r.Started.IsZero() {
		r.Started = time.Now().UTC()
	}
	mailWake := make(chan struct{}, 1)
	var smtpErrors <-chan error
	server, err := newAgentSMTPServer(r.Config, r.State, r.Logger, mailWake)
	if err != nil {
		return err
	}
	address := net.JoinHostPort(strings.Trim(r.Config.SMTP.Address, "[]"), strconv.Itoa(r.Config.SMTP.Port))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return errors.New("agent SMTP listener could not bind its configured address")
	}
	serveErrors := make(chan error, 1)
	smtpErrors = serveErrors
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
			serveErrors <- err
		}
	}()
	defer func() { _ = server.Close() }()
	dropPrivileges := r.DropPrivileges
	if dropPrivileges == nil {
		dropPrivileges = svcmgr.DropPrivileges
	}
	if err := dropPrivileges(); err != nil {
		return fmt.Errorf("agent could not drop to its service identity: %w", err)
	}
	for {
		select {
		case err := <-smtpErrors:
			return errors.New("agent SMTP listener stopped unexpectedly: " + err.Error())
		default:
		}
		active, health, err := r.connectCluster(ctx)
		if err != nil {
			if r.Logger != nil {
				r.Logger.Warn("agent could not connect to a configured server")
			}
			r.activeServer = ""
			if !sleepContext(ctx, durationOr(r.Config.Server.ReconnectDelay, 10*time.Second)) {
				return ctx.Err()
			}
			continue
		}
		reconnected := active != r.activeServer
		r.activeServer = active
		if reconnected {
			if err := r.State.WakePendingMail(time.Now().UTC()); err != nil {
				return err
			}
		}
		if reconnected && r.Logger != nil {
			r.Logger.Info("agent connected to server")
		}
		r.Config.Server.Primary = active
		if health.Cluster.Primary != "" {
			r.Config.Server.Primary = normalizeServerURL(health.Cluster.Primary)
		}
		r.Config.Server.Cluster = normalizeCluster(health.Cluster.Nodes, r.Config.Server.Primary)
		r.Client.Config.Server.Primary = active
		if err := SaveConfig(r.ConfigDir, r.Config); err != nil {
			return err
		}
		if err := r.State.Set(map[string]string{"last_server_connection_at": time.Now().UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
		updateErr := r.checkAutoUpdate(ctx, reconnected)
		if errors.Is(updateErr, ErrRestartForUpdate) {
			return updateErr
		}
		if updateErr != nil && r.Logger != nil {
			r.Logger.Warn("agent update check failed", "event", "agent.update_failed", "reason", "discovery")
		}
		if err := r.cycle(ctx, health); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.activeServer = ""
			r.lastErrors = []string{"agent_cycle_failed"}
			if r.Logger != nil {
				r.Logger.Warn("agent runtime cycle failed")
			}
		}
		select {
		case err := <-smtpErrors:
			return errors.New("agent SMTP listener stopped unexpectedly: " + err.Error())
		default:
		}
		interval := durationOr(r.Config.Health.Interval, 30*time.Second)
		if !sleepContextOrMailWake(ctx, interval, mailWake) {
			return ctx.Err()
		}
	}
}

func sleepContextOrMailWake(ctx context.Context, delay time.Duration, mailWake <-chan struct{}) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	case <-mailWake:
		return true
	}
}

func (r *Runtime) connectCluster(ctx context.Context) (string, HealthResponse, error) {
	candidates := []string{r.Config.Server.Primary}
	candidates = append(candidates, r.Config.Server.Cluster...)
	seen := map[string]bool{}
	var last error
	for _, candidate := range candidates {
		candidate = normalizeServerURL(candidate)
		if candidate == "" || seen[candidate] {
			continue
		}
		seen[candidate] = true
		health, err := r.Client.Healthz(ctx, candidate)
		if err == nil {
			if sameServer(candidate, r.Config.Server.Primary) {
				r.lastPrimary = time.Now().UTC()
			}
			return candidate, health, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("no valid server candidates are configured")
	}
	return "", HealthResponse{}, last
}

func (r *Runtime) cycle(ctx context.Context, health HealthResponse) error {
	if r.State == nil {
		return errors.New("agent state is unavailable")
	}
	var sequence int64
	if text, err := r.State.Get("last_sequence"); err == nil {
		sequence, _ = strconv.ParseInt(text, 10, 64)
	}
	items, err := r.Client.Policy(ctx, sequence)
	if err != nil {
		return errors.Join(err, r.forwardSpooledMail(ctx))
	}
	policyState := "ok"
	policyRejected := false
	for _, raw := range items {
		var envelope SignedEnvelope
		if err := json.Unmarshal(raw, &envelope); err != nil {
			policyState = "key_unknown"
			policyRejected = true
			continue
		}
		publicKey, last, err := r.State.Pin(envelope.KeyID, "")
		if err != nil {
			policyState = "key_unknown"
			policyRejected = true
			continue
		}
		instruction, body, err := VerifyInstruction(raw, publicKey, envelope.KeyID, mustState(r.State, "agent_id"), last, time.Now().UTC())
		if err != nil {
			policyState = "key_unknown"
			policyRejected = true
			continue
		}
		if instruction.Type == "key_rollover" {
			var rollover KeyRollover
			if err := json.Unmarshal(instruction.Body, &rollover); err != nil {
				policyState = "key_unknown"
				policyRejected = true
				continue
			}
			if err := r.State.TrustKey(rollover.KeyID, rollover.PublicKey); err != nil {
				policyState = "key_unknown"
				policyRejected = true
				continue
			}
			if err := r.State.RecordSequence(instruction.Sequence); err != nil {
				return err
			}
			sequence = instruction.Sequence
			continue
		}
		if instruction.Type == "key_revoke" {
			var revoke KeyRevoke
			if err := json.Unmarshal(instruction.Body, &revoke); err != nil {
				policyState = "key_unknown"
				policyRejected = true
				continue
			}
			if err := r.State.RevokeKey(revoke.KeyID); err != nil {
				policyState = "key_unknown"
				policyRejected = true
				continue
			}
			if err := r.State.RecordSequence(instruction.Sequence); err != nil {
				return err
			}
			sequence = instruction.Sequence
			continue
		}
		body = r.applyLocalMailDefaults(body)
		secrets, err := LoadLocalSecrets(r.ConfigDir)
		if err != nil {
			return err
		}
		if body.RelayMode == "smtp_auth" {
			if err := secrets.SetSMTPCredentials(r.ConfigDir, body.SMTPUsername, body.SMTPPassword); err != nil {
				return err
			}
		} else {
			if err := secrets.ClearSMTPCredentials(r.ConfigDir); err != nil {
				return err
			}
			body.SMTPPassword = ""
			body.SMTPUsername = ""
		}
		if err := r.State.SaveBackupConfig(body); err != nil {
			return err
		}
		if err := r.State.Set(map[string]string{"relay_mode": body.RelayMode, "primary_host": body.PrimaryHost, "primary_port": strconv.Itoa(body.PrimaryPort)}); err != nil {
			return err
		}
		if err := r.State.RecordSequence(instruction.Sequence); err != nil {
			return err
		}
		sequence = instruction.Sequence
	}
	if err := r.forwardSpooledMail(ctx); err != nil {
		return err
	}
	if primaryConnected(ctx, r.State) {
		r.lastPrimary = time.Now().UTC()
		if err := r.State.Set(map[string]string{"last_primary_connection_at": r.lastPrimary.Format(time.RFC3339)}); err != nil {
			return err
		}
	}
	heartbeat := map[string]any{"uptime_seconds": int64(time.Since(r.Started).Seconds()), "interval_seconds": durationSeconds(r.Config.Health.Interval), "version": r.Version, "update_available": r.updateAvailable, "update_required": r.updateRequired, "policy_state": policyState}
	if r.Config.Health.Enabled {
		if err := r.Client.Heartbeat(ctx, heartbeat); err != nil {
			return err
		}
	}
	spoolStats, err := r.State.MailSpoolStats()
	if err != nil {
		return err
	}
	errorsList := append([]string(nil), r.lastErrors...)
	if policyRejected {
		errorsList = append(errorsList, "agent_policy_rejected")
	}
	if len(errorsList) > 16 {
		errorsList = errorsList[:16]
	}
	metrics := map[string]any{
		"queue_count": spoolStats.MessageCount, "queue_bytes": spoolStats.StorageBytes,
		"last_primary_connection_at": "", "applied_instruction_seq": sequence,
		"relay_mode": "trusted_ip", "errors": errorsList, "applied_mail_mode": "unknown",
	}
	if applied, err := r.State.BackupConfig(); err == nil {
		mode := applied.Mail.Mode
		if mode == "" {
			mode = "satellite"
		}
		metrics["applied_mail_mode"] = mode
	}
	if r.lastPrimary.IsZero() {
		metrics["last_primary_connection_at"] = ""
	} else {
		metrics["last_primary_connection_at"] = r.lastPrimary.Format(time.RFC3339)
	}
	if value, err := r.State.Get("relay_mode"); err == nil && (value == "trusted_ip" || value == "smtp_auth") {
		metrics["relay_mode"] = value
	}
	custom, _ := json.Marshal(metrics)
	sample, _ := json.Marshal(map[string]any{"recorded_at": time.Now().UTC(), "custom_metrics": json.RawMessage(custom)})
	if r.Config.Collection.Enabled && r.updateRequired == "" && (r.lastCollection.IsZero() || time.Since(r.lastCollection) >= durationOr(r.Config.Collection.Interval, 60*time.Second)) {
		r.lastCollection = time.Now()
		if err := r.State.QueueSample(sample, r.Config.Collection.BufferSize); err != nil {
			return err
		}
	}
	if r.updateRequired == "" {
		return r.flushSamples(ctx)
	}
	return nil
}

func (r *Runtime) applyLocalMailDefaults(cfg BackupMXConfig) BackupMXConfig {
	if cfg.Mail.Mode == "" {
		cfg.Mail.Mode = r.Config.Mail.Mode
	}
	if cfg.Mail.Mode == "" {
		cfg.Mail.Mode = "satellite"
	}
	if cfg.Mail.TrustedSources == nil {
		cfg.Mail.TrustedSources = append([]string(nil), r.Config.Mail.TrustedSources...)
	}
	return cfg
}

func (r *Runtime) flushSamples(ctx context.Context) error {
	items, err := r.State.PendingSamples(r.Config.Collection.BatchSize)
	if err != nil || len(items) == 0 {
		return err
	}
	if err := r.Client.Report(ctx, items); err != nil {
		return err
	}
	if err := r.State.DeleteSamples(len(items)); err != nil {
		return err
	}
	if err := r.State.Set(map[string]string{"last_report_at": time.Now().UTC().Format(time.RFC3339)}); err != nil {
		return err
	}
	r.lastErrors = nil
	return nil
}

func (r *Runtime) checkAutoUpdate(ctx context.Context, reconnect bool) error {
	if !reconnect && time.Now().Before(r.nextUpdate) {
		return nil
	}
	discovery, err := r.Client.Discover(ctx)
	if err != nil {
		r.nextUpdate = time.Now().Add(durationOr(r.Config.Update.CheckInterval, 6*time.Hour))
		return err
	}
	r.nextUpdate = time.Now().Add(durationOr(r.Config.Update.CheckInterval, 6*time.Hour))
	release := discovery.Data.AgentVersions[runtimeOS()+"-"+runtimeArch()]
	target := release["version"]
	r.updateAvailable = ""
	r.updateRequired = ""
	if target != "" && newerVersion(r.Version, target) {
		r.updateAvailable = target
	}
	minimum := discovery.Data.AgentMinVersion
	if minimum != "" && newerVersion(r.Version, minimum) {
		r.updateRequired = minimum
	}
	if r.updateRequired != "" && r.Logger != nil {
		r.Logger.Warn("agent.update_forced", "event", "agent.update_forced", "minimum_version", minimum)
	}
	if r.updateAvailable != "" && r.Config.Update.Auto {
		if minimum != "" && newerVersion(target, minimum) {
			if r.Logger != nil {
				r.Logger.Error("agent.update_failed", "event", "agent.update_failed", "reason", "release_below_minimum")
			}
			return errors.New("published agent release is below the required minimum")
		}
		if r.Logger != nil {
			r.Logger.Info("agent.update_started", "event", "agent.update_started", "version", target)
		}
		if err := r.flushSamples(ctx); err != nil {
			if r.Logger != nil {
				r.Logger.Error("agent.update_failed", "event", "agent.update_failed", "reason", "buffer_flush")
			}
			return errors.New("offline report buffer could not be flushed before update")
		}
		binary, err := r.Client.DownloadAgent(ctx, runtimeOS()+"-"+runtimeArch())
		if err != nil {
			if r.Logger != nil {
				r.Logger.Error("agent.update_failed", "event", "agent.update_failed", "reason", "download")
			}
			return err
		}
		checksum := strings.ToLower(release["sha256"])
		if !validAgentChecksum(binary, checksum) {
			if r.Logger != nil {
				r.Logger.Warn("agent.update_checksum_invalid", "event", "agent.update_checksum_invalid")
			}
			return errors.New("downloaded agent checksum does not match server manifest")
		}
		if err := replaceAgentBinary(binary); err != nil {
			if r.Logger != nil {
				r.Logger.Error("agent.update_failed", "event", "agent.update_failed", "reason", "replace")
			}
			return err
		}
		if r.Logger != nil {
			r.Logger.Info("agent.update_completed", "event", "agent.update_completed", "version", target)
		}
		return ErrRestartForUpdate
	}
	return nil
}

var ErrRestartForUpdate = errors.New("agent update installed; restart required")

func (r *Runtime) Status(_ context.Context) (map[string]any, error) {
	stats, err := r.State.MailSpoolStats()
	if err != nil {
		return nil, err
	}
	return map[string]any{"queue_count": stats.MessageCount, "queue_bytes": stats.StorageBytes}, nil
}

func (r *Runtime) ApplyInstruction(raw []byte) error {
	var envelope SignedEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return errors.New("instruction envelope is malformed")
	}
	publicKey, last, err := r.State.Pin(envelope.KeyID, "")
	if err != nil {
		return err
	}
	instruction, body, err := VerifyInstruction(raw, publicKey, envelope.KeyID, mustState(r.State, "agent_id"), last, time.Now().UTC())
	if err != nil {
		return err
	}
	if instruction.Type == "key_rollover" {
		var rollover KeyRollover
		if err := json.Unmarshal(instruction.Body, &rollover); err != nil {
			return err
		}
		if err := r.State.TrustKey(rollover.KeyID, rollover.PublicKey); err != nil {
			return err
		}
		return r.State.RecordSequence(instruction.Sequence)
	}
	if instruction.Type == "key_revoke" {
		var revoke KeyRevoke
		if err := json.Unmarshal(instruction.Body, &revoke); err != nil {
			return err
		}
		if err := r.State.RevokeKey(revoke.KeyID); err != nil {
			return err
		}
		return r.State.RecordSequence(instruction.Sequence)
	}
	body = r.applyLocalMailDefaults(body)
	secrets, err := LoadLocalSecrets(r.ConfigDir)
	if err != nil {
		return err
	}
	if body.RelayMode == "smtp_auth" {
		if err := secrets.SetSMTPCredentials(r.ConfigDir, body.SMTPUsername, body.SMTPPassword); err != nil {
			return err
		}
	} else {
		if err := secrets.ClearSMTPCredentials(r.ConfigDir); err != nil {
			return err
		}
		body.SMTPUsername, body.SMTPPassword = "", ""
	}
	if err := r.State.SaveBackupConfig(body); err != nil {
		return err
	}
	return r.State.RecordSequence(instruction.Sequence)
}

func mustState(state *State, key string) string { value, _ := state.Get(key); return value }
func durationOr(value string, fallback time.Duration) time.Duration {
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
func sleepContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
func normalizeServerURL(value string) string { return strings.TrimRight(strings.TrimSpace(value), "/") }
func normalizeCluster(values []string, primary string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{primary: true}
	for _, value := range values {
		value = normalizeServerURL(value)
		if value != "" && !seen[value] {
			out = append(out, value)
			seen[value] = true
		}
	}
	return out
}
func sameServer(a, b string) bool {
	return strings.EqualFold(normalizeServerURL(a), normalizeServerURL(b))
}

func primaryConnected(ctx context.Context, state *State) bool {
	host := mustState(state, "primary_host")
	port := mustState(state, "primary_port")
	if host == "" || port == "" {
		return false
	}
	connection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}
	_ = connection.Close()
	return true
}
