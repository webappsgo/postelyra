package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestVerifiedAgentAssetsRequirePublishedPlatformAndChecksum(t *testing.T) {
	directory := t.TempDir()
	filename := "postelyra-agent-linux-amd64"
	binary := []byte("agent release")
	digest := sha256.Sum256(binary)
	if err := os.WriteFile(filepath.Join(directory, filename), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checksum := hex.EncodeToString(digest[:])
	manifest := checksum + "  " + filename + "\n" + checksum + "  postelyra-agent-darwin-amd64\n"
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	assets := verifiedAgentAssets(directory)
	if len(assets) != 1 || assets["linux-amd64"].Version != "1.2.3" || assets["linux-amd64"].SHA256 != checksum {
		t.Fatalf("verified assets = %#v", assets)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(hex.EncodeToString(make([]byte, sha256.Size))+"  "+filename+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if assets := verifiedAgentAssets(directory); len(assets) != 0 {
		t.Fatalf("checksum mismatch published assets: %#v", assets)
	}
}

func TestVerifiedAgentAssetsRejectSymlinkAndMalformedManifest(t *testing.T) {
	directory := t.TempDir()
	outside := filepath.Join(t.TempDir(), "release")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	filename := "postelyra-agent-freebsd-arm64"
	digest := sha256.Sum256([]byte("outside"))
	if err := os.Symlink(outside, filepath.Join(directory, filename)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := hex.EncodeToString(digest[:]) + "  ../" + filename + "\n"
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if assets := verifiedAgentAssets(directory); len(assets) != 0 {
		t.Fatalf("unsafe asset was published: %#v", assets)
	}
}

func TestBuildAgentInstructionSignsExactPayloadAndClosedBody(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	body := map[string]any{"domains": []string{"example.test"}, "primary_host": "mx.example.test", "primary_port": 25, "mx_priority": 20, "relay_mode": "trusted_ip", "smtp_username": ""}
	keyID := instructionKeyID(publicKey)
	raw, err := buildAgentInstruction(privateKey, keyID, "agent-id", 4, "backup_mx_config", body, now)
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]string
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope["payload"])
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope["sig"])
	if err != nil || !ed25519.Verify(publicKey, payload, signature) {
		t.Fatal("signature did not verify over the exact encoded payload")
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["agent_id"] != "agent-id" || decoded["seq"] != float64(4) || decoded["type"] != "backup_mx_config" {
		t.Fatalf("signed payload = %#v", decoded)
	}
	if validBackupMXCustomMetrics(json.RawMessage(`{"recipient":"user@example.test"}`)) {
		t.Fatal("report validator accepted recipient data")
	}
	if validBackupMXCustomMetrics(json.RawMessage(`{"errors":["recipient user@example.test rejected"]}`)) {
		t.Fatal("report validator accepted free-form error text")
	}
}

func TestAgentKeyTransitionInstructionsRequireDistinctValidKeys(t *testing.T) {
	currentPublic, currentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nextPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	currentID := instructionKeyID(currentPublic)
	nextID := instructionKeyID(nextPublic)
	rollover := keyRolloverInstruction{KeyID: nextID, PublicKey: base64.RawURLEncoding.EncodeToString(nextPublic)}
	if err := validateAgentInstructionBody("key_rollover", rollover, currentID); err != nil {
		t.Fatalf("valid key rollover rejected: %v", err)
	}
	if err := validateAgentInstructionBody("key_rollover", rollover, nextID); err == nil {
		t.Fatal("key rollover accepted a replacement key identical to the signer")
	}
	if err := validateAgentInstructionBody("key_revoke", keyRevokeInstruction{KeyID: currentID}, currentID); err == nil {
		t.Fatal("key revocation accepted a signer revoking itself")
	}
	if err := validateAgentInstructionBody("key_revoke", keyRevokeInstruction{KeyID: nextID}, currentID); err != nil {
		t.Fatalf("valid distinct-key revocation rejected: %v", err)
	}
	if _, err := buildAgentInstruction(currentPrivate, currentID, "agent-id", 5, "run_command", map[string]string{"command": "id"}, time.Now().UTC()); err == nil {
		t.Fatal("unknown instruction type was signed")
	}
}

func TestAgentManagementDoesNotExposeEncryptedSMTPPassword(t *testing.T) {
	configuration := safeAgentConfiguration(`{"relay_mode":"smtp_auth","smtp_username":"relay-user","smtp_password_encrypted":"enc:v1:secret","domains":["example.test"]}`)
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(configuration, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, exists := decoded["smtp_password_encrypted"]; exists {
		t.Fatalf("agent response exposed encrypted SMTP credential: %s", configuration)
	}
	if _, exists := decoded["smtp_username"]; exists {
		t.Fatalf("agent response exposed SMTP credential username: %s", configuration)
	}
	if _, exists := decoded["domains"]; !exists {
		t.Fatalf("safe agent configuration lost non-secret values: %s", configuration)
	}
}

func TestAgentMailSettingsAcceptModesAndTrustedCIDRsOnly(t *testing.T) {
	valid := scopedAgentCreateRequest{MailMode: "satellite", TrustedSources: []string{"192.0.2.10", "2001:db8::/32"}}
	if err := validateAgentMailSettings(valid); err != nil {
		t.Fatalf("valid agent mail settings rejected: %v", err)
	}
	for _, input := range []scopedAgentCreateRequest{
		{MailMode: "primary"},
		{MailMode: "backup", TrustedSources: []string{"smtp.example.test"}},
		{MailMode: "satellite", TrustedSources: []string{"192.0.2.0/24", "192.0.2.0/24"}},
	} {
		if err := validateAgentMailSettings(input); err == nil {
			t.Fatalf("invalid agent mail settings accepted: %#v", input)
		}
	}
}

func TestSignedAgentMailConfigurationRejectsUntrustedSourceSyntax(t *testing.T) {
	body := map[string]any{
		"domains": []string{"example.test"}, "primary_host": "mx.example.test", "primary_port": 25,
		"mx_priority": 20, "relay_mode": "trusted_ip", "smtp_username": "",
		"mail": map[string]any{"mode": "satellite", "trusted_sources": []string{"198.51.100.7/32"}},
	}
	if err := validateAgentInstructionBody("backup_mx_config", body, "key-id"); err != nil {
		t.Fatalf("valid signed mail settings rejected: %v", err)
	}
	body["mail"] = map[string]any{"mode": "primary", "trusted_sources": []string{"198.51.100.7/32"}}
	if err := validateAgentInstructionBody("backup_mx_config", body, "key-id"); err == nil {
		t.Fatal("invalid signed mail mode accepted")
	}
}

func TestCreateScopedAgentStoresSatelliteDefaultsAndOnlyHashedToken(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	configDir := t.TempDir()
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(filepath.Join(configDir, "server.yml"))
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := usersExec(context.Background(), db, `INSERT INTO mail_domains(org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES(1,?,?,?,?,?)`, "example.test", "org", 1, true, "verified"); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/agents", nil)
	input := scopedAgentCreateRequest{
		Name: "relay-one", Domains: []string{"Example.Test."}, PrimaryHost: "mx.example.test",
		PrimaryPort: 25, MXPriority: 20, RelayMode: "trusted_ip", RegistrationExpiresIn: "never",
	}
	token, err := s.createScopedAgentRecord(request.Context(), request, "admin", "", Principal{ID: 1, Kind: "admin"}, input)
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	var storedHash, rawConfig string
	if err := usersRow(context.Background(), db, `SELECT t.token_hash,a.config_json FROM agents a JOIN tokens t ON t.id=a.token_id WHERE a.name=?`, "relay-one").Scan(&storedHash, &rawConfig); err != nil {
		t.Fatal(err)
	}
	if storedHash != hashAgentBearerToken(token) || storedHash == token {
		t.Fatal("agent token was not stored as a hash")
	}
	var configuration map[string]any
	if err := json.Unmarshal([]byte(rawConfig), &configuration); err != nil {
		t.Fatal(err)
	}
	mail, ok := configuration["mail"].(map[string]any)
	if !ok || mail["mode"] != "satellite" {
		t.Fatalf("agent mail defaults = %#v", configuration["mail"])
	}
	domains, ok := configuration["domains"].([]any)
	if !ok || len(domains) != 1 || domains[0] != "example.test" {
		t.Fatalf("normalized hosted domains = %#v", configuration["domains"])
	}
	var agentID string
	var tokenID int64
	if err := usersRow(context.Background(), db, `SELECT a.id,a.token_id FROM agents a WHERE a.name=?`, "relay-one").Scan(&agentID, &tokenID); err != nil {
		t.Fatal(err)
	}
	registration := `{"hostname":"mx.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60}`
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/agents/register", bytes.NewBufferString(registration))
	response := httptest.NewRecorder()
	s.registerScopedAgent(context.Background(), response, request, tokenID, agentID)
	if response.Code != http.StatusOK {
		t.Fatalf("agent registration status = %d, body=%s", response.Code, response.Body.String())
	}
	var registeredAt sql.NullInt64
	var sequence int64
	if err := usersRow(context.Background(), db, `SELECT registered_at,instruction_seq FROM agents WHERE id=?`, agentID).Scan(&registeredAt, &sequence); err != nil {
		t.Fatal(err)
	}
	if !registeredAt.Valid || sequence != 1 {
		t.Fatalf("registration state = registered %v, instruction sequence %d", registeredAt.Valid, sequence)
	}
	heartbeat := `{"uptime_seconds":30,"interval_seconds":60,"version":"1.0.0","policy_state":"ok"}`
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/agents/heartbeat", bytes.NewBufferString(heartbeat))
	response = httptest.NewRecorder()
	s.heartbeatScopedAgent(context.Background(), response, request, agentID)
	if response.Code != http.StatusOK {
		t.Fatalf("agent heartbeat status = %d, body=%s", response.Code, response.Body.String())
	}
	metrics, err := json.Marshal(map[string]any{"applied_mail_mode": "satellite", "applied_instruction_seq": 1, "postfix_running": true, "queue_count": 0})
	if err != nil {
		t.Fatal(err)
	}
	sample, err := json.Marshal(map[string]any{"recorded_at": time.Now().UTC(), "custom_metrics": json.RawMessage(metrics)})
	if err != nil {
		t.Fatal(err)
	}
	requestBody, err := json.Marshal(map[string]any{"samples": []json.RawMessage{sample}})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/agents/report", bytes.NewReader(requestBody))
	response = httptest.NewRecorder()
	s.reportScopedAgent(context.Background(), response, request, agentID)
	if response.Code != http.StatusAccepted {
		t.Fatalf("agent report status = %d, body=%s", response.Code, response.Body.String())
	}
	var storedMetrics string
	if err := usersRow(context.Background(), db, `SELECT custom_metrics FROM agent_metrics WHERE agent_id=? ORDER BY id DESC LIMIT 1`, agentID).Scan(&storedMetrics); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(storedMetrics, `"applied_mail_mode":"satellite"`) {
		t.Fatalf("stored agent metrics omitted applied mode: %s", storedMetrics)
	}
	listResponse := httptest.NewRecorder()
	s.listScopedAgents(context.Background(), listResponse, "admin", "")
	var listed struct {
		Data []scopedAgentRecord `json:"data"`
	}
	if listResponse.Code != http.StatusOK || json.Unmarshal(listResponse.Body.Bytes(), &listed) != nil || len(listed.Data) != 1 || listed.Data[0].Name != "relay-one" {
		t.Fatalf("scoped agent list = %d %s", listResponse.Code, listResponse.Body.String())
	}
	getResponse := httptest.NewRecorder()
	s.getScopedAgent(context.Background(), getResponse, "admin", "", "relay-one")
	if getResponse.Code != http.StatusOK {
		t.Fatalf("scoped agent detail = %d %s", getResponse.Code, getResponse.Body.String())
	}
	missingResponse := httptest.NewRecorder()
	s.getScopedAgent(context.Background(), missingResponse, "admin", "", "missing-agent")
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing scoped agent status = %d", missingResponse.Code)
	}
	metricsResponse := httptest.NewRecorder()
	s.listScopedAgentMetrics(context.Background(), metricsResponse, "admin", "", "relay-one")
	var metricList struct {
		Data []scopedAgentSample `json:"data"`
	}
	if metricsResponse.Code != http.StatusOK || json.Unmarshal(metricsResponse.Body.Bytes(), &metricList) != nil || len(metricList.Data) != 1 {
		t.Fatalf("scoped agent metrics = %d %s", metricsResponse.Code, metricsResponse.Body.String())
	}
	mode, sources := "backup", []string{"198.51.100.9"}
	previousKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	wrappedPreviousKey, err := config.EncryptSecret(cfg.Server.Security.EncryptionKey, previousKey)
	if err != nil {
		t.Fatal(err)
	}
	rotationNow := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrappedPreviousKey,
		"encryption_key_previous_until": rotationNow.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(context.Background(), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, rotationNow.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	const agentSMTPPassword = "agent-private-password"
	configuration["smtp_username"] = "relay-agent"
	configuration["relay_mode"] = "smtp_auth"
	configuration["smtp_password_encrypted"], err = config.EncryptSecret(previousKey, agentSMTPPassword)
	if err != nil {
		t.Fatalf("encrypt agent SMTP password with previous key: %v", err)
	}
	previousConfig, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usersExec(context.Background(), db, `UPDATE agents SET config_json=? WHERE id=?`, string(previousConfig), agentID); err != nil {
		t.Fatalf("stage previous-key agent credential: %v", err)
	}
	if err := s.updateScopedAgentMailConfiguration(context.Background(), agentID, &mode, &sources); err != nil {
		t.Fatalf("update signed Agent mail configuration: %v", err)
	}
	var currentEnvelope string
	if err := usersRow(context.Background(), db, `SELECT envelope FROM agent_instructions WHERE agent_id=? AND seq=?`, agentID, 2).Scan(&currentEnvelope); err != nil {
		t.Fatal(err)
	}
	instructionPlaintext, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, currentEnvelope)
	if err != nil {
		t.Fatalf("decrypt current instruction before rotation: %v", err)
	}
	previousEnvelope, err := config.EncryptSecret(previousKey, instructionPlaintext)
	if err != nil {
		t.Fatalf("encrypt instruction with previous key: %v", err)
	}
	if _, err := usersExec(context.Background(), db, `UPDATE agent_instructions SET envelope=? WHERE agent_id=? AND seq=?`, previousEnvelope, agentID, 2); err != nil {
		t.Fatalf("stage previous-key instruction: %v", err)
	}
	policyRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/agents/policy?after_seq=1", nil)
	policyRequest.Header.Set("Authorization", "Bearer "+token)
	policyResponse := httptest.NewRecorder()
	s.pollScopedAgentPolicy(context.Background(), policyResponse, policyRequest, "admin", "")
	var policy struct {
		Data []json.RawMessage `json:"data"`
	}
	if policyResponse.Code != http.StatusOK || json.Unmarshal(policyResponse.Body.Bytes(), &policy) != nil || len(policy.Data) != 1 {
		t.Fatalf("scoped agent policy = %d %s", policyResponse.Code, policyResponse.Body.String())
	}
	var envelope struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(policy.Data[0], &envelope); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var instruction struct {
		Sequence int64 `json:"seq"`
		Body     struct {
			SMTPPassword string `json:"smtp_password"`
			Mail         struct {
				Mode string `json:"mode"`
			} `json:"mail"`
		} `json:"body"`
	}
	if err := json.Unmarshal(payload, &instruction); err != nil || instruction.Sequence != 2 || instruction.Body.Mail.Mode != "backup" || instruction.Body.SMTPPassword != agentSMTPPassword {
		t.Fatalf("signed Agent policy = %s, error=%v", payload, err)
	}
	var migratedConfigJSON string
	if err := usersRow(context.Background(), db, `SELECT config_json FROM agents WHERE id=?`, agentID).Scan(&migratedConfigJSON); err != nil {
		t.Fatal(err)
	}
	var migratedConfig map[string]any
	if err := json.Unmarshal([]byte(migratedConfigJSON), &migratedConfig); err != nil {
		t.Fatal(err)
	}
	if migrated, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, migratedConfig["smtp_password_encrypted"].(string)); err != nil || migrated != agentSMTPPassword {
		t.Fatalf("Agent SMTP credential was not migrated to the current key: %v", err)
	}
	var migratedEnvelope string
	if err := usersRow(context.Background(), db, `SELECT envelope FROM agent_instructions WHERE agent_id=? AND seq=?`, agentID, 2).Scan(&migratedEnvelope); err != nil {
		t.Fatal(err)
	}
	if migrated, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, migratedEnvelope); err != nil || migrated != instructionPlaintext {
		t.Fatalf("agent instruction was not migrated to the current key: err=%v", err)
	}
	invalidPolicyRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/agents/policy?after_seq=-1", nil)
	invalidPolicyRequest.Header.Set("Authorization", "Bearer "+token)
	invalidPolicyResponse := httptest.NewRecorder()
	s.pollScopedAgentPolicy(context.Background(), invalidPolicyResponse, invalidPolicyRequest, "admin", "")
	if invalidPolicyResponse.Code != http.StatusBadRequest {
		t.Fatalf("negative policy sequence status = %d", invalidPolicyResponse.Code)
	}
	withName := func(r *http.Request) *http.Request {
		route := chi.NewRouteContext()
		route.URLParams.Add("name", "relay-one")
		return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
	}
	rotateRequest := withName(httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/agents/relay-one/token", nil))
	rotateResponse := httptest.NewRecorder()
	s.rotateScopedAgentToken(context.Background(), rotateResponse, rotateRequest, "admin", "", Principal{})
	var rotated struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if rotateResponse.Code != http.StatusCreated || json.Unmarshal(rotateResponse.Body.Bytes(), &rotated) != nil || rotated.Data.Token == "" || rotated.Data.Token == token {
		t.Fatalf("rotated Agent credential = %d %s", rotateResponse.Code, rotateResponse.Body.String())
	}
	oldTokenRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/agents/policy", nil)
	oldTokenRequest.Header.Set("Authorization", "Bearer "+token)
	if _, _, err := s.scopedAgentTokenIdentity(context.Background(), oldTokenRequest); err == nil {
		t.Fatal("rotated Agent credential remained valid")
	}
	newTokenRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/agents/policy", nil)
	newTokenRequest.Header.Set("Authorization", "Bearer "+rotated.Data.Token)
	if _, gotAgentID, err := s.scopedAgentTokenIdentity(context.Background(), newTokenRequest); err != nil || gotAgentID != agentID {
		t.Fatalf("replacement Agent credential identity = %q, %v", gotAgentID, err)
	}
	deleteResponse := httptest.NewRecorder()
	s.deleteScopedAgent(context.Background(), deleteResponse, withName(httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/agents/relay-one", nil)), "admin", "")
	if deleteResponse.Code != http.StatusNoContent {
		t.Fatalf("delete scoped Agent = %d %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	var remaining int
	if err := usersRow(context.Background(), db, `SELECT COUNT(*) FROM agents WHERE id=?`, agentID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("deleted Agent rows = %d, %v", remaining, err)
	}
}

func TestScopedAgentMailHandoffDurablyQueuesVerifiedRecipientsAndDeduplicates(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "agent-handoff.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg.Server.Security.EncryptionKeyVersion = 2
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := usersExec(context.Background(), db, `INSERT INTO mail_domains(org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES(1,?,'org',1,1,'verified')`, "example.test"); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	createRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/agents", nil)
	token, err := s.createScopedAgentRecord(createRequest.Context(), createRequest, "admin", "", Principal{ID: 1, Kind: "admin"}, scopedAgentCreateRequest{
		Name: "relay-handoff", Domains: []string{"example.test"}, PrimaryHost: "mx.example.test", PrimaryPort: 25,
		MXPriority: 20, RelayMode: "trusted_ip", RegistrationExpiresIn: "never",
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentID string
	if err := usersRow(context.Background(), db, `SELECT id FROM agents WHERE name=?`, "relay-handoff").Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := usersExec(context.Background(), db, `UPDATE agents SET registered_at=? WHERE id=?`, time.Now().UTC().Unix(), agentID); err != nil {
		t.Fatal(err)
	}
	queueID := "queue_" + base64.RawURLEncoding.EncodeToString(make([]byte, 24))
	message := []byte("Received: by mx.example.test with ESMTP id queue_test; Tue, 16 Dec 2026 12:00:00 +0000\r\nFrom: sender@example.net\r\nTo: user@example.test\r\n\r\nbody\r\n")
	request := func(body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/agents/mail/handoff", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "message/rfc822")
		r.Header.Set("X-Postelyra-Agent-ID", agentID)
		r.Header.Set("X-Postelyra-Queue-ID", queueID)
		r.Header.Set("X-Postelyra-Envelope-From", "sender@example.net")
		r.Header.Add("X-Postelyra-Envelope-To", "user@example.test")
		r.Header.Add("X-Postelyra-Envelope-To", "other@example.test")
		response := httptest.NewRecorder()
		s.handleScopedAgentProtocolAPI(r.Context(), response, r, "admin", "", Principal{Kind: "admin", Scope: "agent"})
		return response
	}
	for index := 0; index < 2; index++ {
		response := request(message)
		var acknowledgement struct {
			OK   bool `json:"ok"`
			Data struct {
				AgentID     string `json:"agent_id"`
				QueueID     string `json:"queue_id"`
				Disposition string `json:"disposition"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &acknowledgement); err != nil {
			t.Fatalf("decode durable handoff attempt %d acknowledgement: %v", index+1, err)
		}
		if response.Code != http.StatusAccepted || !acknowledgement.OK || acknowledgement.Data.AgentID != agentID || acknowledgement.Data.QueueID != queueID || acknowledgement.Data.Disposition != "accepted" {
			t.Fatalf("durable handoff attempt %d = %d %s", index+1, response.Code, response.Body.String())
		}
	}
	var queueCount, eventCount, handoffCount int
	if err := usersRow(context.Background(), db, `SELECT COUNT(*) FROM mail_native_queue`).Scan(&queueCount); err != nil {
		t.Fatal(err)
	}
	if err := usersRow(context.Background(), db, `SELECT COUNT(*) FROM mail_delivery_events WHERE type='accepted'`).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if err := usersRow(context.Background(), db, `SELECT COUNT(*) FROM mail_agent_handoffs`).Scan(&handoffCount); err != nil {
		t.Fatal(err)
	}
	if queueCount != 1 || eventCount != 1 || handoffCount != 1 {
		t.Fatalf("handoff persistence counts = queue %d event %d handoff %d", queueCount, eventCount, handoffCount)
	}
	changed := append([]byte(nil), message...)
	changed = append(changed, []byte("X-Retry-Change: true\r\n")...)
	if response := request(changed); response.Code != http.StatusConflict {
		t.Fatalf("queue ID content conflict = %d %s", response.Code, response.Body.String())
	}
	if _, err := usersExec(context.Background(), db, `UPDATE mail_domains SET verification_status='pending' WHERE domain=?`, "example.test"); err != nil {
		t.Fatal(err)
	}
	if response := request(message); response.Code != http.StatusAccepted {
		t.Fatalf("deduplicated acknowledgement after policy change = %d %s", response.Code, response.Body.String())
	}
}

func TestAgentMailHandoffRequiresRecordedClusterPrimary(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "agent-primary.db")
	cfg.Server.Cluster = config.ClusterIdentityConfig{ID: "node-member", ClusterID: "cluster-test"}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(t.Context(), `CREATE TABLE srv_cluster_state (key VARCHAR(255) NOT NULL,node_id VARCHAR(255) NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(t.Context(), `CREATE TABLE nodes (id TEXT PRIMARY KEY,status VARCHAR(16) NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(t.Context(), `INSERT INTO nodes(id,status) VALUES('node-primary','healthy')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateClusterPrimary(t.Context(), "node-primary"); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, nil, nil)
	if s.agentMailHandoffDurable(t.Context()) {
		t.Fatal("cluster member was allowed to durably acknowledge Agent mail")
	}
	cfg.Server.Cluster.ID = "node-primary"
	if !s.agentMailHandoffDurable(t.Context()) {
		t.Fatal("recorded healthy primary could not durably acknowledge Agent mail")
	}
}

func TestScopedAgentMetricsAndHealthValidation(t *testing.T) {
	validPercent := 99.5
	tooHigh := 100.1
	negative := -1.0
	nan := math.NaN()
	infinite := math.Inf(1)
	if !validAgentPercent(nil) || !validAgentPercent(&validPercent) || validAgentPercent(&tooHigh) || validAgentPercent(&negative) || validAgentPercent(&nan) || validAgentPercent(&infinite) {
		t.Fatal("agent percentage validation returned an unexpected result")
	}
	if !validAgentLoads(nil, &validPercent) || validAgentLoads(&negative) || validAgentLoads(&nan) || validAgentLoads(&infinite) {
		t.Fatal("agent load validation returned an unexpected result")
	}
	zero := int64(0)
	negativeCount := int64(-1)
	if !validAgentCounters(nil, &zero) || validAgentCounters(&negativeCount) {
		t.Fatal("agent counter validation returned an unexpected result")
	}
	for _, test := range []struct {
		name   string
		agent  scopedAgentRecord
		sample *scopedAgentSample
		want   string
	}{
		{name: "offline", agent: scopedAgentRecord{Status: "offline"}, want: "Error"},
		{name: "unknown key", agent: scopedAgentRecord{Status: "online", PolicyState: "key_unknown"}, sample: &scopedAgentSample{}, want: "Warn"},
		{name: "missing sample", agent: scopedAgentRecord{Status: "online"}, want: "Warn"},
		{name: "healthy", agent: scopedAgentRecord{Status: "online"}, sample: &scopedAgentSample{}, want: "Good"},
		{name: "high CPU", agent: scopedAgentRecord{Status: "online"}, sample: &scopedAgentSample{CPUPercent: &validPercent}, want: "Error"},
		{name: "elevated disk", agent: scopedAgentRecord{Status: "online"}, sample: &scopedAgentSample{DiskPercent: &tooHigh}, want: "Error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := scopedAgentHealth(test.agent, test.sample); got != test.want {
				t.Fatalf("scopedAgentHealth() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestBackupMXCustomMetricsAcceptOnlyBoundedTypedValues(t *testing.T) {
	valid := []string{
		"null",
		`{"queue_count":0,"queue_bytes":1024,"applied_instruction_seq":4,"relay_mode":"trusted_ip","applied_mail_mode":"satellite","errors":[]}`,
		`{"last_primary_connection_at":"2026-12-14T12:00:00Z"}`,
	}
	for _, value := range valid {
		if !validBackupMXCustomMetrics(json.RawMessage(value)) {
			t.Errorf("valid metrics rejected: %s", value)
		}
	}
	futureTimestamp, err := json.Marshal(map[string]string{"last_primary_connection_at": time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	invalid := []string{
		`[]`, `{"recipient":"user@example.test"}`, `{"queue_count":-1}`, `{"queue_bytes":-1}`, `{"postfix_running":"yes"}`,
		`{"relay_mode":"open_relay"}`, `{"applied_mail_mode":"primary"}`, `{"errors":["arbitrary message"]}`,
		string(futureTimestamp),
		`{"postfix_running":true,"queue_count":1,"applied_instruction_seq":1,"relay_mode":"trusted_ip","errors":[],"extra":true}`,
	}
	for _, value := range invalid {
		if validBackupMXCustomMetrics(json.RawMessage(value)) {
			t.Errorf("invalid metrics accepted: %s", value)
		}
	}
}
