package server

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
)

type scopedAgentCreateRequest struct {
	Name                  string   `json:"name"`
	MailMode              string   `json:"mail_mode"`
	TrustedSources        []string `json:"trusted_sources"`
	RegistrationExpiresIn string   `json:"registration_expires_in"`
	Tags                  []string `json:"tags"`
	Domains               []string `json:"domains"`
	PrimaryHost           string   `json:"primary_host"`
	PrimaryPort           int      `json:"primary_port"`
	MXPriority            int      `json:"mx_priority"`
	RelayMode             string   `json:"relay_mode"`
	SMTPUsername          string   `json:"smtp_username"`
	SMTPPassword          string   `json:"smtp_password"`
}

type scopedAgentRecord struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Scope           string          `json:"scope"`
	OwnerID         string          `json:"owner_id,omitempty"`
	Hostname        string          `json:"hostname,omitempty"`
	OS              string          `json:"os,omitempty"`
	Arch            string          `json:"arch,omitempty"`
	Version         string          `json:"version,omitempty"`
	Tags            []string        `json:"tags"`
	Status          string          `json:"status"`
	Health          string          `json:"health"`
	UptimeSeconds   *int64          `json:"uptime_seconds,omitempty"`
	IntervalSeconds int             `json:"interval_seconds"`
	PolicyState     string          `json:"policy_state"`
	UpdateAvailable string          `json:"update_available,omitempty"`
	UpdateRequired  string          `json:"update_required,omitempty"`
	LastSeenAt      *time.Time      `json:"last_seen_at,omitempty"`
	Configuration   json.RawMessage `json:"configuration"`
	LatestReport    json.RawMessage `json:"latest_report"`
}

var safeAgentErrorCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,79}$`)
var agentDNSLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var errScopedAgentRegistrationConflict = errors.New("agent has already registered")

type scopedAgentRegistration struct {
	Hostname        string   `json:"hostname"`
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	Version         string   `json:"version"`
	Tags            []string `json:"tags"`
	IntervalSeconds int      `json:"interval_seconds"`
	DisplayName     string   `json:"display_name"`
}

type scopedAgentHeartbeat struct {
	UptimeSeconds   int64  `json:"uptime_seconds"`
	IntervalSeconds int    `json:"interval_seconds"`
	Version         string `json:"version"`
	UpdateAvailable string `json:"update_available"`
	UpdateRequired  string `json:"update_required"`
	PolicyState     string `json:"policy_state"`
}

type scopedAgentSample struct {
	RecordedAt       time.Time       `json:"recorded_at"`
	CPUPercent       *float64        `json:"cpu_percent"`
	MemoryPercent    *float64        `json:"memory_percent"`
	MemoryUsedBytes  *int64          `json:"memory_used_bytes"`
	MemoryTotalBytes *int64          `json:"memory_total_bytes"`
	DiskPercent      *float64        `json:"disk_percent"`
	DiskUsedBytes    *int64          `json:"disk_used_bytes"`
	DiskTotalBytes   *int64          `json:"disk_total_bytes"`
	NetworkRXBytes   *int64          `json:"network_rx_bytes"`
	NetworkTXBytes   *int64          `json:"network_tx_bytes"`
	Load1            *float64        `json:"load_1"`
	Load5            *float64        `json:"load_5"`
	Load15           *float64        `json:"load_15"`
	CustomMetrics    json.RawMessage `json:"custom_metrics"`
}

func registerScopedAgentAPIRoutes(registry *api.Registry, s *Server) {
	scopes := []struct {
		name string
		base string
	}{
		{name: "Admin", base: "/api/{api_version}/server/{admin_path}/agents"},
		{name: "User", base: "/api/{api_version}/users/agents"},
		{name: "Organization", base: "/api/{api_version}/orgs/{slug}/agents"},
	}
	for _, scope := range scopes {
		for _, route := range []struct {
			method string
			suffix string
			verb   string
		}{
			{http.MethodGet, "", "list"},
			{http.MethodPost, "", "create"},
			{http.MethodGet, "/{name}", "get"},
			{http.MethodPatch, "/{name}", "update"},
			{http.MethodDelete, "/{name}", "delete"},
			{http.MethodPost, "/{name}/token", "regenerateToken"},
			{http.MethodGet, "/{name}/metrics", "metrics"},
			{http.MethodPost, "/register", "register"},
			{http.MethodPost, "/heartbeat", "heartbeat"},
			{http.MethodPost, "/report", "report"},
			{http.MethodPost, "/mail/handoff", "mailHandoff"},
			{http.MethodGet, "/policy", "policy"},
			{http.MethodGet, "/agent/binaries/{project_name}-agent-{os}-{arch}", "binary"},
		} {
			apiRoute := api.Route{
				Method: route.method, Path: scope.base + route.suffix,
				OperationID: "" + strings.ToLower(scope.name[:1]) + scope.name[1:] + "Agent" + strings.ToUpper(route.verb[:1]) + route.verb[1:],
				Summary:     "Manage and report scoped Postelyra mail node Agents", Auth: "token", Listed: true,
				Request: map[string]any{}, Response: map[string]any{"ok": true, "data": map[string]any{}},
				MountedWhen: "PART 33 Agent enabled", Handler: s.handleScopedAgentAPI,
			}
			if route.verb == "mailHandoff" {
				apiRoute.Request = map[string]any{"content_type": "message/rfc822", "agent_id": "string header", "queue_id": "string header", "envelope_from": "string header", "envelope_to": "repeated string header", "message": "RFC 5322 message bytes"}
				apiRoute.Response = map[string]any{"agent_id": "string", "queue_id": "string", "disposition": "accepted"}
				apiRoute.SuccessStatus = http.StatusAccepted
			}
			addAPIRoute(registry, apiRoute)
		}
	}
}

func (s *Server) handleScopedAgentAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "TOKEN_INVALID", "The agent token is invalid or expired.", `Bearer realm="postelyra"`)
		return
	}
	timeout := 10 * time.Second
	if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/mail/handoff") {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	scope, ownerID, err := s.agentRouteOwner(ctx, r, principal)
	if err != nil {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "The token cannot access agents in this scope.", "")
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	isAgent := strings.HasSuffix(path, "/register") || strings.HasSuffix(path, "/heartbeat") || strings.HasSuffix(path, "/report") || strings.HasSuffix(path, "/policy") || strings.HasSuffix(path, "/mail/handoff") || strings.Contains(path, "/agent/binaries/")
	if (isAgent && principal.Scope != "agent") || (!isAgent && principal.Scope == "agent") {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The API token scope does not allow this agent operation.", "")
		return
	}
	if isAgent {
		s.handleScopedAgentProtocolAPI(ctx, w, r, scope, ownerID, principal)
		return
	}
	s.handleScopedAgentManagementAPI(ctx, w, r, scope, ownerID, principal)
}

func (s *Server) agentRouteOwner(ctx context.Context, r *http.Request, principal Principal) (string, string, error) {
	if strings.Contains(r.URL.Path, "/server/") && strings.Contains(r.URL.Path, "/agents") {
		if principal.Kind != "admin" {
			return "", "", errors.New("administrator scope required")
		}
		return "admin", "", nil
	}
	if strings.Contains(r.URL.Path, "/users/agents") {
		if principal.Kind != "user" {
			return "", "", errors.New("user scope required")
		}
		return "user", strconv.FormatInt(principal.ID, 10), nil
	}
	if strings.Contains(r.URL.Path, "/orgs/") && strings.Contains(r.URL.Path, "/agents") {
		slug := chi.URLParam(r, "slug")
		var orgID int64
		if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM orgs WHERE slug=?`), slug).Scan(&orgID); err != nil {
			return "", "", err
		}
		if principal.Scope == "agent" {
			if principal.Kind != "org" || principal.OrgID != orgID {
				return "", "", errors.New("agent organization mismatch")
			}
			return "org", strconv.FormatInt(orgID, 10), nil
		}
		if principal.Kind == "org" && principal.OrgID == orgID {
			return "org", strconv.FormatInt(orgID, 10), nil
		}
		if principal.Kind == "user" {
			var role string
			if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), orgID, principal.ID).Scan(&role); err == nil && (role == "owner" || role == "admin") {
				return "org", strconv.FormatInt(orgID, 10), nil
			}
		}
		return "", "", errors.New("organization scope required")
	}
	return "", "", errors.New("unknown agent scope")
}

func (s *Server) handleScopedAgentManagementAPI(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string, principal Principal) {
	if r.Method == http.MethodGet {
		name := chi.URLParam(r, "name")
		if name == "" {
			s.listScopedAgents(ctx, w, scope, ownerID)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/metrics") {
			s.listScopedAgentMetrics(ctx, w, scope, ownerID, name)
			return
		}
		s.getScopedAgent(ctx, w, scope, ownerID, name)
		return
	}
	if principal.Scope == "read" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A read-write account token is required.", "")
		return
	}
	switch r.Method {
	case http.MethodPost:
		if chi.URLParam(r, "name") != "" {
			s.rotateScopedAgentToken(ctx, w, r, scope, ownerID, principal)
			return
		}
		s.createScopedAgent(ctx, w, r, scope, ownerID, principal)
	case http.MethodPatch:
		s.updateScopedAgent(ctx, w, r, scope, ownerID)
	case http.MethodDelete:
		s.deleteScopedAgent(ctx, w, r, scope, ownerID)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
	}
}

func (s *Server) handleScopedAgentProtocolAPI(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string, principal Principal) {
	if principal.Scope != "agent" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An agent token is required.", "")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/policy") {
		s.pollScopedAgentPolicy(ctx, w, r, scope, ownerID)
		return
	}
	if strings.Contains(r.URL.Path, "/agent/binaries/") {
		tokenID, agentID, err := s.scopedAgentTokenIdentity(ctx, r)
		if err != nil || !s.scopedAgentOwns(ctx, agentID, scope, ownerID) {
			writeBearerError(w, http.StatusUnauthorized, "TOKEN_INVALID", "The agent token is invalid or expired.", `Bearer realm="postelyra"`)
			return
		}
		if _, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE tokens SET last_used_at=? WHERE id=?`), time.Now().UTC().Unix(), tokenID); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent token activity could not be recorded.", "")
			return
		}
		s.serveScopedAgentBinary(w, r)
		return
	}
	tokenID, agentID, err := s.scopedAgentTokenIdentity(ctx, r)
	if err != nil {
		writeBearerError(w, http.StatusUnauthorized, "TOKEN_INVALID", "The agent token is invalid or expired.", `Bearer realm="postelyra"`)
		return
	}
	if !s.scopedAgentOwns(ctx, agentID, scope, ownerID) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The agent was not found.", "")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/register") {
		s.registerScopedAgent(ctx, w, r, tokenID, agentID)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/heartbeat") {
		s.heartbeatScopedAgent(ctx, w, r, agentID)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/report") {
		s.reportScopedAgent(ctx, w, r, agentID)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/mail/handoff") {
		s.handleAgentMailHandoff(ctx, w, r, scope, ownerID, tokenID, agentID)
		return
	}
	writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The agent protocol route was not found.", "")
}

func (s *Server) scopedAgentTokenIdentity(ctx context.Context, r *http.Request) (int64, string, error) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) < 32 || len(parts[1]) > 128 {
		return 0, "", errors.New("invalid bearer token")
	}
	digest := sha256.Sum256([]byte(parts[1]))
	var tokenID int64
	var agentID string
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id,agent_id FROM tokens WHERE token_hash=? AND scope='agent' AND agent_id<>'' AND (expires_at IS NULL OR expires_at>?)`), hex.EncodeToString(digest[:]), time.Now().UTC().Unix()).Scan(&tokenID, &agentID)
	return tokenID, agentID, err
}

func (s *Server) scopedAgentOwns(ctx context.Context, id, scope, ownerID string) bool {
	var count int
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT COUNT(*) FROM agents WHERE id=? AND scope=? AND COALESCE(owner_id,'')=?`), id, scope, ownerID).Scan(&count)
	return err == nil && count == 1
}

func (s *Server) listScopedAgents(ctx context.Context, w http.ResponseWriter, scope, ownerID string) {
	items, err := s.loadScopedAgents(ctx, scope, ownerID, "")
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agents could not be loaded.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
}

func (s *Server) getScopedAgent(ctx context.Context, w http.ResponseWriter, scope, ownerID, name string) {
	items, err := s.loadScopedAgents(ctx, scope, ownerID, name)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The agent could not be loaded.", "")
		return
	}
	if len(items) == 0 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The agent was not found.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items[0]})
}

func (s *Server) loadScopedAgents(ctx context.Context, scope, ownerID, name string) ([]scopedAgentRecord, error) {
	query := `SELECT id,name,scope,COALESCE(owner_id,''),COALESCE(hostname,''),COALESCE(os,''),COALESCE(arch,''),COALESCE(version,''),COALESCE(tags,'[]'),status,uptime_seconds,interval_seconds,policy_state,COALESCE(update_available,''),COALESCE(update_required,''),last_seen_at,config_json,report_json FROM agents WHERE scope=? AND COALESCE(owner_id,'')=?`
	args := []any{scope, ownerID}
	if name != "" {
		query += ` AND name=?`
		args = append(args, name)
	}
	query += ` ORDER BY created_at DESC,id DESC`
	items := make([]scopedAgentRecord, 0)
	err := usersRows(ctx, s.db, s.sqlPanelQuery(query), args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item scopedAgentRecord
			var rawTags, rawConfig, rawReport string
			var uptime, lastSeen sql.NullInt64
			if err := rows.Scan(&item.ID, &item.Name, &item.Scope, &item.OwnerID, &item.Hostname, &item.OS, &item.Arch, &item.Version, &rawTags, &item.Status, &uptime, &item.IntervalSeconds, &item.PolicyState, &item.UpdateAvailable, &item.UpdateRequired, &lastSeen, &rawConfig, &rawReport); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(rawTags), &item.Tags); err != nil {
				return err
			}
			item.Configuration = safeAgentConfiguration(rawConfig)
			item.LatestReport = json.RawMessage(rawReport)
			if uptime.Valid {
				value := uptime.Int64
				item.UptimeSeconds = &value
			}
			if lastSeen.Valid {
				value := time.Unix(lastSeen.Int64, 0).UTC()
				item.LastSeenAt = &value
			}
			item.Health = scopedAgentHealth(item, nil)
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func safeAgentConfiguration(raw string) json.RawMessage {
	var values map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &values) != nil || values == nil {
		return json.RawMessage(`{}`)
	}
	delete(values, "smtp_password_encrypted")
	delete(values, "smtp_username")
	encoded, err := json.Marshal(values)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return encoded
}

func scopedAgentHealth(agent scopedAgentRecord, sample *scopedAgentSample) string {
	if agent.Status == "offline" {
		return "Error"
	}
	if agent.PolicyState == "key_unknown" || sample == nil {
		return "Warn"
	}
	for _, value := range []*float64{sample.CPUPercent, sample.MemoryPercent, sample.DiskPercent} {
		if value != nil && *value >= 95 {
			return "Error"
		}
		if value != nil && *value >= 80 {
			return "Warn"
		}
	}
	return "Good"
}

func remoteIP(r *http.Request) string {
	return profileClientIP(r)
}

func uniqueAgentName(ctx context.Context, s *Server, scope, ownerID, preferred, agentID string) string {
	base := strings.TrimSpace(preferred)
	if base == "" || len(base) > 80 || strings.ContainsAny(base, "\r\n\x00") {
		base = "agent-" + strings.SplitN(agentID, "-", 2)[0]
	}
	for suffix := 1; suffix < 10000; suffix++ {
		candidate := base
		if suffix > 1 {
			ending := "-" + strconv.Itoa(suffix)
			candidate = base
			if len(candidate)+len(ending) > 80 {
				candidate = candidate[:80-len(ending)]
			}
			candidate += ending
		}
		var count int
		if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT COUNT(*) FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=? AND id<>?`), scope, ownerID, candidate, agentID).Scan(&count); err != nil || count == 0 {
			return candidate
		}
	}
	return "agent-" + strings.SplitN(agentID, "-", 2)[0]
}

func (s *Server) backupMXInstructionBody(ctx context.Context, tx *sql.Tx, agentID, raw string, configuration map[string]any) (map[string]any, error) {
	body := map[string]any{
		"domains": configuration["domains"], "primary_host": configuration["primary_host"],
		"primary_port": configuration["primary_port"], "mx_priority": configuration["mx_priority"],
		"relay_mode": configuration["relay_mode"], "smtp_username": configuration["smtp_username"],
		"mail": configuration["mail"],
	}
	if encrypted, ok := configuration["smtp_password_encrypted"].(string); ok && encrypted != "" {
		password, err := s.decryptStoredSecret(ctx, encrypted, "agents", agentID, func(ctx context.Context, expected, replacement string) error {
			if configuration["smtp_password_encrypted"] != expected {
				return errors.New("agent SMTP credential changed during key migration")
			}
			configuration["smtp_password_encrypted"] = replacement
			encoded, err := json.Marshal(configuration)
			if err != nil {
				return err
			}
			result, err := tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE agents SET config_json=? WHERE id=? AND config_json=?`), string(encoded), agentID, raw)
			if err != nil {
				return err
			}
			updated, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if updated != 1 {
				return errors.New("agent configuration changed during key migration")
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("read backup MX SMTP credential: %w", err)
		}
		body["smtp_password"] = password
	}
	return body, nil
}

func validAgentPercent(value *float64) bool {
	return value == nil || (!math.IsNaN(*value) && !math.IsInf(*value, 0) && *value >= 0 && *value <= 100)
}

func validAgentLoads(values ...*float64) bool {
	for _, value := range values {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0) {
			return false
		}
	}
	return true
}

func validAgentCounters(values ...*int64) bool {
	for _, value := range values {
		if value != nil && *value < 0 {
			return false
		}
	}
	return true
}

func validBackupMXCustomMetrics(data json.RawMessage) bool {
	if len(data) == 0 || string(data) == "null" {
		return true
	}
	var values map[string]json.RawMessage
	if json.Unmarshal(data, &values) != nil || values == nil || len(values) > 8 {
		return false
	}
	allowed := map[string]bool{"postfix_running": true, "queue_count": true, "queue_bytes": true, "last_primary_connection_at": true, "applied_instruction_seq": true, "relay_mode": true, "applied_mail_mode": true, "errors": true}
	for key, value := range values {
		if !allowed[key] {
			return false
		}
		switch key {
		case "postfix_running":
			var boolean bool
			if json.Unmarshal(value, &boolean) != nil {
				return false
			}
		case "queue_count", "queue_bytes", "applied_instruction_seq":
			var number int64
			if json.Unmarshal(value, &number) != nil || number < 0 {
				return false
			}
		case "last_primary_connection_at":
			var text string
			if json.Unmarshal(value, &text) != nil {
				return false
			}
			if text != "" {
				parsed, err := time.Parse(time.RFC3339, text)
				if err != nil || parsed.After(time.Now().UTC().Add(5*time.Minute)) {
					return false
				}
			}
		case "relay_mode":
			var text string
			if json.Unmarshal(value, &text) != nil || (text != "trusted_ip" && text != "smtp_auth") {
				return false
			}
		case "applied_mail_mode":
			var text string
			if json.Unmarshal(value, &text) != nil || (text != "unknown" && text != "backup" && text != "satellite") {
				return false
			}
		case "errors":
			var list []string
			if json.Unmarshal(value, &list) != nil || len(list) > 16 {
				return false
			}
			for _, item := range list {
				if !safeAgentErrorCode.MatchString(item) {
					return false
				}
			}
		}
	}
	return true
}

func (s *Server) listScopedAgentMetrics(ctx context.Context, w http.ResponseWriter, scope, ownerID, name string) {
	var agentID string
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=?`), scope, ownerID, name).Scan(&agentID); err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The agent was not found.", "")
		return
	}
	items := make([]scopedAgentSample, 0)
	err := usersRows(ctx, s.db, s.sqlPanelQuery(`SELECT recorded_at,cpu_percent,memory_percent,memory_used_bytes,memory_total_bytes,disk_percent,disk_used_bytes,disk_total_bytes,network_rx_bytes,network_tx_bytes,load_1,load_5,load_15,custom_metrics FROM agent_metrics WHERE agent_id=? ORDER BY recorded_at DESC,id DESC LIMIT 1000`), []any{agentID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item scopedAgentSample
			var recorded int64
			var custom sql.NullString
			if err := rows.Scan(&recorded, &item.CPUPercent, &item.MemoryPercent, &item.MemoryUsedBytes, &item.MemoryTotalBytes, &item.DiskPercent, &item.DiskUsedBytes, &item.DiskTotalBytes, &item.NetworkRXBytes, &item.NetworkTXBytes, &item.Load1, &item.Load5, &item.Load15, &custom); err != nil {
				return err
			}
			item.RecordedAt = time.Unix(recorded, 0).UTC()
			if custom.Valid {
				item.CustomMetrics = json.RawMessage(custom.String)
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent metrics could not be loaded.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
}

func (s *Server) createScopedAgent(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string, principal Principal) {
	var input scopedAgentCreateRequest
	if !decodeMailFeatureJSON(w, r, &input) {
		return
	}
	if err := validateScopedAgentConfig(input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), "")
		return
	}
	token, err := s.createScopedAgentRecord(ctx, r, scope, ownerID, principal, input)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The mail node Agent could not be created.", "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"token": token}})
}

func validateScopedAgentConfig(input scopedAgentCreateRequest) error {
	if input.MailMode != "" && input.MailMode != "backup" && input.MailMode != "satellite" {
		return errors.New("mail mode must be backup or satellite")
	}
	if len(input.TrustedSources) > 128 {
		return errors.New("trusted source list must contain at most 128 IP addresses or CIDRs")
	}
	seenSources := make(map[string]bool, len(input.TrustedSources))
	for _, source := range input.TrustedSources {
		source = strings.TrimSpace(source)
		if source == "" || seenSources[source] {
			return errors.New("trusted source list contains an empty or duplicate value")
		}
		seenSources[source] = true
		if net.ParseIP(source) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(source); err != nil {
			return errors.New("trusted sources must be IP addresses or CIDRs")
		}
	}
	name := strings.TrimSpace(input.Name)
	if len(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
		return errors.New("agent name must be at most 80 characters")
	}
	if input.MailMode == "" {
		input.MailMode = "satellite"
	}
	if len(input.Domains) == 0 || len(input.Domains) > 100 {
		return errors.New("select one or more hosted mail domains")
	}
	if !validAgentHost(input.PrimaryHost) || input.PrimaryPort < 1 || input.PrimaryPort > 65535 {
		return errors.New("provide a valid primary SMTP host and port")
	}
	if input.MXPriority < 2 || input.MXPriority > 1000 {
		return errors.New("backup MX priority must be greater than the primary MX priority")
	}
	if input.RelayMode != "trusted_ip" && input.RelayMode != "smtp_auth" {
		return errors.New("choose trusted_ip or smtp_auth relay mode")
	}
	if input.RelayMode == "smtp_auth" && (input.SMTPUsername == "" || input.SMTPPassword == "") {
		return errors.New("SMTP authentication requires a username and password")
	}
	if input.RelayMode == "smtp_auth" && (len(input.SMTPUsername) > 255 || len(input.SMTPPassword) > 4096 || strings.ContainsAny(input.SMTPUsername+input.SMTPPassword, "\r\n\x00")) {
		return errors.New("SMTP credentials exceed their permitted length or contain line breaks")
	}
	if input.RelayMode == "trusted_ip" && (input.SMTPUsername != "" || input.SMTPPassword != "") {
		return errors.New("SMTP credentials are only accepted in smtp_auth mode")
	}
	return nil
}

func validateAgentMailSettings(input scopedAgentCreateRequest) error {
	if input.MailMode == "" {
		input.MailMode = "satellite"
	}
	if input.MailMode != "backup" && input.MailMode != "satellite" {
		return errors.New("mail mode must be backup or satellite")
	}
	if len(input.TrustedSources) > 128 {
		return errors.New("trusted source list must contain at most 128 entries")
	}
	seen := make(map[string]bool, len(input.TrustedSources))
	for _, source := range input.TrustedSources {
		source = strings.TrimSpace(source)
		if source == "" || seen[source] {
			return errors.New("trusted source list contains an empty or duplicate entry")
		}
		seen[source] = true
		if net.ParseIP(source) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(source); err != nil {
			return errors.New("trusted sources must be IP addresses or CIDRs")
		}
	}
	return nil
}

func (s *Server) createScopedAgentRecord(ctx context.Context, r *http.Request, scope, ownerID string, principal Principal, input scopedAgentCreateRequest) (string, error) {
	id, err := newScopedAgentID()
	if err != nil {
		return "", fmt.Errorf("generate agent ID: %w", err)
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = "pending-" + strings.SplitN(id, "-", 2)[0]
	}
	if input.MailMode == "" {
		input.MailMode = "satellite"
	}
	tags, err := json.Marshal(cleanAgentTags(input.Tags))
	if err != nil {
		return "", fmt.Errorf("encode agent tags: %w", err)
	}
	domains, err := s.validateAgentDomains(ctx, scope, ownerID, input.Domains)
	if err != nil {
		return "", err
	}
	secret := ""
	if input.SMTPPassword != "" {
		secret, err = config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, input.SMTPPassword)
		if err != nil {
			return "", fmt.Errorf("encrypt agent SMTP credential: %w", err)
		}
	}
	trustedSources := make([]string, 0, len(input.TrustedSources))
	for _, source := range input.TrustedSources {
		trustedSources = append(trustedSources, strings.TrimSpace(source))
	}
	configuration, err := json.Marshal(map[string]any{
		"preferred_name": name, "domains": domains, "primary_host": strings.TrimSpace(input.PrimaryHost),
		"primary_port": input.PrimaryPort, "mx_priority": input.MXPriority,
		"relay_mode": input.RelayMode, "smtp_username": input.SMTPUsername,
		"smtp_password_encrypted": secret,
		"mail":                    map[string]any{"mode": input.MailMode, "trusted_sources": trustedSources},
	})
	if err != nil {
		return "", fmt.Errorf("encode backup MX configuration: %w", err)
	}
	token, err := createAgentBearerToken(scope)
	if err != nil {
		return "", fmt.Errorf("generate agent token: %w", err)
	}
	var expires any
	now := time.Now().UTC()
	switch input.RegistrationExpiresIn {
	case "", "24h":
		expires = now.Add(24 * time.Hour).Unix()
	case "1h":
		expires = now.Add(time.Hour).Unix()
	case "7d":
		expires = now.Add(7 * 24 * time.Hour).Unix()
	case "never":
	default:
		return "", errors.New("invalid agent registration window")
	}
	ownerType := map[string]string{"admin": "admin", "user": "user", "org": "org"}[scope]
	if ownerType == "" {
		return "", errors.New("invalid agent owner scope")
	}
	tokenOwnerID := principal.ID
	if scope == "org" {
		parsed, parseErr := strconv.ParseInt(ownerID, 10, 64)
		if parseErr != nil || parsed < 1 {
			return "", errors.New("invalid organization owner")
		}
		tokenOwnerID = parsed
	}
	_, err = usersExec(ctx, s.db, s.sqlPanelQuery(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,agent_id,expires_at,created_at) VALUES(?,?,?,?,?,?,'agent',?,?,?)`), ownerType, tokenOwnerID, "agent:"+id, hashAgentBearerToken(token), token[:8], token[len(token)-4:], id, expires, now.Unix())
	if err != nil {
		return "", fmt.Errorf("store agent token: %w", err)
	}
	var tokenID int64
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM tokens WHERE token_hash=?`), hashAgentBearerToken(token)).Scan(&tokenID); err != nil {
		_, _ = usersExec(ctx, s.db, s.sqlPanelQuery(`DELETE FROM tokens WHERE token_hash=?`), hashAgentBearerToken(token))
		return "", fmt.Errorf("read agent token identity: %w", err)
	}
	_, err = usersExec(ctx, s.db, s.sqlPanelQuery(`INSERT INTO agents(id,name,scope,owner_id,token_id,tags,status,interval_seconds,config_json,created_at,updated_at) VALUES(?,?,?,?,?,?, 'pending',60,?,?,?)`), id, name, scope, nullableAgentOwner(scope, ownerID), tokenID, string(tags), string(configuration), now.Unix(), now.Unix())
	if err != nil {
		_, _ = usersExec(ctx, s.db, s.sqlPanelQuery(`DELETE FROM tokens WHERE id=?`), tokenID)
		return "", fmt.Errorf("store backup MX agent: %w", err)
	}
	s.auditRequest(r, "agent.created", id, map[string]any{"scope": scope, "owner_id": ownerID, "relay_mode": input.RelayMode})
	return token, nil
}

func (s *Server) validateAgentDomains(ctx context.Context, scope, ownerID string, input []string) ([]string, error) {
	unique := make(map[string]struct{}, len(input))
	domains := make([]string, 0, len(input))
	for _, raw := range input {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if !validAgentDomain(domain) {
			return nil, errors.New("one or more backup MX domains are invalid")
		}
		if _, found := unique[domain]; found {
			continue
		}
		unique[domain] = struct{}{}
		var count int
		query := `SELECT COUNT(*) FROM mail_domains WHERE lower(domain)=lower(?) AND enabled=1 AND verification_status='verified'`
		args := []any{domain}
		switch scope {
		case "org":
			query += ` AND org_id=?`
			args = append(args, ownerID)
		case "user":
			query += ` AND EXISTS (SELECT 1 FROM org_members m WHERE m.org_id=mail_domains.org_id AND m.user_id=?)`
			args = append(args, ownerID)
		}
		if err := usersRow(ctx, s.db, s.sqlPanelQuery(query), args...).Scan(&count); err != nil {
			return nil, fmt.Errorf("verify backup MX domain scope: %w", err)
		}
		if count != 1 {
			return nil, fmt.Errorf("backup MX domain %q is not an enabled domain in this scope", domain)
		}
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		return nil, errors.New("select at least one enabled hosted mail domain")
	}
	return domains, nil
}

func validAgentDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, "\r\n\x00 /:@") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if !agentDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validAgentHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "\r\n\x00 /@") {
		return false
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return true
	}
	return validAgentDomain(strings.ToLower(strings.TrimSuffix(host, ".")))
}

func cleanAgentTags(input []string) []string {
	tags := make([]string, 0, len(input))
	seen := map[string]struct{}{}
	for _, raw := range input {
		tag := strings.TrimSpace(raw)
		if tag == "" || len(tag) > 40 || strings.ContainsAny(tag, "\r\n\x00") {
			continue
		}
		key := strings.ToLower(tag)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		tags = append(tags, tag)
		if len(tags) == 32 {
			break
		}
	}
	return tags
}

func nullableAgentOwner(scope, ownerID string) any {
	if scope == "admin" || ownerID == "" {
		return nil
	}
	return ownerID
}

func (s *Server) updateScopedAgent(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string) {
	var input struct {
		Name *string  `json:"name"`
		Tags []string `json:"tags"`
		Mail *struct {
			Mode           *string   `json:"mode"`
			TrustedSources *[]string `json:"trusted_sources"`
		} `json:"mail"`
	}
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	name := chi.URLParam(r, "name")
	var agentID string
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=?`), scope, ownerID, name).Scan(&agentID); err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The agent was not found.", "")
		return
	}
	if input.Name == nil && input.Tags == nil && input.Mail == nil {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Provide an agent name or tags to update.", "")
		return
	}
	if input.Name != nil {
		updated := strings.TrimSpace(*input.Name)
		if updated == "" || len(updated) > 80 || strings.ContainsAny(updated, "\r\n\x00") {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The agent name is invalid.", "")
			return
		}
		if _, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE agents SET name=?,updated_at=? WHERE id=?`), updated, time.Now().UTC().Unix(), agentID); err != nil {
			writeBearerError(w, http.StatusConflict, "CONFLICT", "An agent with that name already exists in this scope.", "")
			return
		}
		name = updated
	}
	if input.Tags != nil {
		encoded, err := json.Marshal(cleanAgentTags(input.Tags))
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The agent tags are invalid.", "")
			return
		}
		if _, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE agents SET tags=?,updated_at=? WHERE id=?`), string(encoded), time.Now().UTC().Unix(), agentID); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The agent tags could not be updated.", "")
			return
		}
	}
	if input.Mail != nil {
		if input.Mail.Mode == nil && input.Mail.TrustedSources == nil {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Provide a mail mode or trusted source list to update.", "")
			return
		}
		if err := s.updateScopedAgentMailConfiguration(ctx, agentID, input.Mail.Mode, input.Mail.TrustedSources); err != nil {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The mail mode or trusted source list is invalid.", "")
			return
		}
		fields := map[string]any{"trusted_sources_updated": input.Mail.TrustedSources != nil}
		if input.Mail.Mode != nil {
			fields["mode"] = *input.Mail.Mode
		}
		if input.Mail.TrustedSources != nil {
			fields["trusted_source_count"] = len(*input.Mail.TrustedSources)
		}
		s.auditRequest(r, "agent.mail_settings_updated", agentID, fields)
	}
	s.getScopedAgent(ctx, w, scope, ownerID, name)
}

func (s *Server) updateScopedAgentMailConfiguration(ctx context.Context, agentID string, mode *string, sources *[]string) error {
	privateKey, keyID, _, err := s.ensureAgentSigningKey()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var raw string
		var sequence int64
		var registered sql.NullInt64
		if err := tx.QueryRowContext(ctx, s.sqlPanelQuery(`SELECT config_json,instruction_seq,registered_at FROM agents WHERE id=?`), agentID).Scan(&raw, &sequence, &registered); err != nil {
			return err
		}
		var configuration map[string]any
		if err := json.Unmarshal([]byte(raw), &configuration); err != nil || configuration == nil {
			return errors.New("agent configuration is invalid")
		}
		mail, _ := configuration["mail"].(map[string]any)
		if mail == nil {
			mail = map[string]any{"mode": "satellite", "trusted_sources": []string{}}
		}
		if mode != nil {
			mail["mode"] = strings.TrimSpace(*mode)
		}
		if sources != nil {
			mail["trusted_sources"] = *sources
		}
		modeValue, _ := mail["mode"].(string)
		sourceValues, _ := mail["trusted_sources"].([]string)
		if sourceValues == nil {
			if rawSources, ok := mail["trusted_sources"].([]any); ok {
				for _, value := range rawSources {
					text, ok := value.(string)
					if !ok {
						return errors.New("agent trusted source is invalid")
					}
					sourceValues = append(sourceValues, text)
				}
			}
		}
		input := scopedAgentCreateRequest{MailMode: modeValue, TrustedSources: sourceValues}
		if err := validateAgentMailSettings(input); err != nil {
			return err
		}
		for i := range input.TrustedSources {
			input.TrustedSources[i] = strings.TrimSpace(input.TrustedSources[i])
		}
		mail["mode"] = input.MailMode
		mail["trusted_sources"] = input.TrustedSources
		configuration["mail"] = mail
		if !registered.Valid {
			encoded, err := json.Marshal(configuration)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE agents SET config_json=?,updated_at=? WHERE id=?`), string(encoded), now.Unix(), agentID)
			return err
		}
		body, err := s.backupMXInstructionBody(ctx, tx, agentID, raw, configuration)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(configuration)
		if err != nil {
			return err
		}
		sequence++
		envelope, err := buildAgentInstruction(privateKey, keyID, agentID, sequence, "backup_mx_config", body, now)
		if err != nil {
			return err
		}
		encryptedEnvelope, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, string(envelope))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE agents SET config_json=?,instruction_seq=?,updated_at=? WHERE id=?`), string(encoded), sequence, now.Unix(), agentID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.sqlPanelQuery(`INSERT INTO agent_instructions(agent_id,seq,envelope,expires_at,created_at) VALUES(?,?,?,?,?)`), agentID, sequence, encryptedEnvelope, now.Add(30*24*time.Hour).Unix(), now.Unix())
		return err
	})
}

func (s *Server) rotateScopedAgentToken(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string, principal Principal) {
	name := chi.URLParam(r, "name")
	var agentID string
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=?`), scope, ownerID, name).Scan(&agentID); err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The agent was not found.", "")
		return
	}
	var ownerType string
	var tokenOwnerID int64
	var oldTokenID int64
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT t.owner_type,t.owner_id,t.id FROM agents a JOIN tokens t ON t.id=a.token_id WHERE a.id=?`), agentID).Scan(&ownerType, &tokenOwnerID, &oldTokenID); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The agent credential could not be loaded.", "")
		return
	}
	token, err := createAgentBearerToken(scope)
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "UNAVAILABLE", "A replacement agent credential could not be created.", "")
		return
	}
	now := time.Now().UTC()
	_, err = usersExec(ctx, s.db, s.sqlPanelQuery(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,agent_id,created_at) VALUES(?,?,?,?,?,?,'agent',?,?)`), ownerType, tokenOwnerID, "agent:"+agentID+":"+strconv.FormatInt(now.UnixNano(), 10), hashAgentBearerToken(token), token[:8], token[len(token)-4:], agentID, now.Unix())
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "A replacement agent credential could not be stored.", "")
		return
	}
	var newTokenID int64
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM tokens WHERE token_hash=?`), hashAgentBearerToken(token)).Scan(&newTokenID); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "A replacement agent credential could not be loaded.", "")
		return
	}
	if _, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE agents SET token_id=?,status='offline',updated_at=? WHERE id=?`), newTokenID, now.Unix(), agentID); err != nil {
		_, _ = usersExec(ctx, s.db, s.sqlPanelQuery(`DELETE FROM tokens WHERE id=?`), newTokenID)
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The agent credential could not be rotated.", "")
		return
	}
	if _, err := usersExec(ctx, s.db, s.sqlPanelQuery(`DELETE FROM tokens WHERE id=?`), oldTokenID); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The old agent credential could not be revoked.", "")
		return
	}
	s.auditRequest(r, "agent.token_rotated", agentID, map[string]any{"scope": scope})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]string{"token": token}})
}

func (s *Server) deleteScopedAgent(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string) {
	name := chi.URLParam(r, "name")
	var agentID string
	var tokenID int64
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id,token_id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=?`), scope, ownerID, name).Scan(&agentID, &tokenID); err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The agent was not found.", "")
		return
	}
	if err := s.removeScopedAgent(ctx, agentID, tokenID); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The agent credential could not be revoked.", "")
		return
	}
	s.auditRequest(r, "agent.deleted", agentID, map[string]any{"scope": scope})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) removeScopedAgent(ctx context.Context, agentID string, tokenID int64) error {
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, operation := range []struct {
			statement string
			args      []any
		}{
			{statement: `DELETE FROM agent_metrics WHERE agent_id=?`, args: []any{agentID}},
			{statement: `DELETE FROM agent_instructions WHERE agent_id=?`, args: []any{agentID}},
			{statement: `DELETE FROM agents WHERE id=?`, args: []any{agentID}},
			{statement: `DELETE FROM tokens WHERE id=? AND scope='agent' AND agent_id=?`, args: []any{tokenID, agentID}},
		} {
			if _, err := tx.ExecContext(ctx, s.sqlPanelQuery(operation.statement), operation.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) registerScopedAgent(ctx context.Context, w http.ResponseWriter, r *http.Request, tokenID int64, agentID string) {
	var input scopedAgentRegistration
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	input.Hostname = strings.TrimSpace(input.Hostname)
	input.OS = strings.ToLower(strings.TrimSpace(input.OS))
	input.Arch = strings.ToLower(strings.TrimSpace(input.Arch))
	input.Version = strings.TrimSpace(input.Version)
	if input.Hostname == "" || len(input.Hostname) > 253 || strings.ContainsAny(input.Hostname, "\r\n\x00 /") || (input.OS != "linux" && input.OS != "freebsd") || (input.Arch != "amd64" && input.Arch != "arm64") || input.IntervalSeconds < 1 || input.IntervalSeconds > 86400 || len(input.Version) > 64 || len(input.Tags) > 32 {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The agent registration details are invalid.", "")
		return
	}
	tags, err := json.Marshal(cleanAgentTags(input.Tags))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The agent tags are invalid.", "")
		return
	}
	var configJSON string
	var name, scope, ownerID string
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT name,scope,COALESCE(owner_id,''),config_json FROM agents WHERE id=? AND token_id=? AND registered_at IS NULL`), agentID, tokenID).Scan(&name, &scope, &ownerID, &configJSON); err != nil {
		writeBearerError(w, http.StatusConflict, "CONFLICT", "This agent credential has already been registered or was revoked.", "")
		return
	}
	var configValues map[string]any
	if err := json.Unmarshal([]byte(configJSON), &configValues); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The agent configuration could not be loaded.", "")
		return
	}
	name = strings.TrimSpace(fmt.Sprint(configValues["preferred_name"]))
	if name == "" || strings.HasPrefix(name, "pending-") {
		name = strings.TrimSpace(input.DisplayName)
	}
	if name == "" || strings.HasPrefix(name, "pending-") {
		name = strings.SplitN(input.Hostname, ".", 2)[0]
	}
	name = uniqueAgentName(ctx, s, scope, ownerID, name, agentID)
	privateKey, keyID, publicKey, err := s.ensureAgentSigningKey()
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent instruction signing is not available.", "")
		return
	}
	now := time.Now().UTC()
	ipAddress := remoteIP(r)
	var sequence int64
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE agents SET name=?,hostname=?,os=?,arch=?,version=?,tags=?,status='online',interval_seconds=?,ip_address=?,connected_at=?,last_seen_at=?,registered_at=?,updated_at=? WHERE id=? AND token_id=? AND registered_at IS NULL`), name, input.Hostname, input.OS, input.Arch, input.Version, string(tags), input.IntervalSeconds, ipAddress, now.Unix(), now.Unix(), now.Unix(), now.Unix(), agentID, tokenID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errScopedAgentRegistrationConflict
		}
		if err := tx.QueryRowContext(ctx, s.sqlPanelQuery(`SELECT instruction_seq FROM agents WHERE id=?`), agentID).Scan(&sequence); err != nil {
			return err
		}
		sequence++
		body, err := s.backupMXInstructionBody(ctx, tx, agentID, configJSON, configValues)
		if err != nil {
			return err
		}
		envelope, err := buildAgentInstruction(privateKey, keyID, agentID, sequence, "backup_mx_config", body, now)
		if err != nil {
			return err
		}
		encryptedEnvelope, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, string(envelope))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE agents SET instruction_seq=? WHERE id=?`), sequence, agentID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.sqlPanelQuery(`INSERT INTO agent_instructions(agent_id,seq,envelope,expires_at,created_at) VALUES(?,?,?,?,?)`), agentID, sequence, encryptedEnvelope, now.Add(30*24*time.Hour).Unix(), now.Unix())
		if err != nil {
			return err
		}
		tokenResult, err := tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE tokens SET expires_at=NULL WHERE id=? AND scope='agent' AND agent_id=?`), tokenID, agentID)
		if err != nil {
			return err
		}
		tokenCount, err := tokenResult.RowsAffected()
		if err != nil || tokenCount != 1 {
			return errors.New("registered agent token could not be made non-expiring")
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errScopedAgentRegistrationConflict) || errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusConflict, "CONFLICT", "This agent credential has already been registered or was revoked.", "")
		} else {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The agent registration could not be completed.", "")
		}
		return
	}
	s.auditRequest(r, "agent.registered", agentID, map[string]any{"scope": scope, "owner_id": ownerID, "instruction_seq": sequence})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"agent_id": agentID, "name": name, "scope": scope, "kid": keyID, "public_key": publicKey, "server_time": now.Format(time.RFC3339)}})
}

func (s *Server) heartbeatScopedAgent(ctx context.Context, w http.ResponseWriter, r *http.Request, agentID string) {
	var input scopedAgentHeartbeat
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	if input.UptimeSeconds < 0 || input.IntervalSeconds < 1 || input.IntervalSeconds > 86400 || len(input.Version) > 64 || len(input.UpdateAvailable) > 64 || len(input.UpdateRequired) > 64 || (input.PolicyState != "" && input.PolicyState != "ok" && input.PolicyState != "key_unknown") {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The agent heartbeat is invalid.", "")
		return
	}
	if input.PolicyState == "" {
		input.PolicyState = "ok"
	}
	now := time.Now().UTC().Unix()
	result, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE agents SET status='online',uptime_seconds=?,interval_seconds=?,version=?,update_available=NULLIF(?,''),update_required=NULLIF(?,''),policy_state=?,ip_address=?,last_seen_at=?,updated_at=? WHERE id=? AND registered_at IS NOT NULL`), input.UptimeSeconds, input.IntervalSeconds, input.Version, input.UpdateAvailable, input.UpdateRequired, input.PolicyState, remoteIP(r), now, now, agentID)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent heartbeat could not be stored.", "")
		return
	}
	count, _ := result.RowsAffected()
	if count != 1 {
		writeBearerError(w, http.StatusConflict, "NOT_REGISTERED", "The agent must register before sending a heartbeat.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"status": "online", "last_seen_at": time.Unix(now, 0).UTC()}})
}

func (s *Server) reportScopedAgent(ctx context.Context, w http.ResponseWriter, r *http.Request, agentID string) {
	var input struct {
		Samples []scopedAgentSample `json:"samples"`
	}
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	if len(input.Samples) > 1000 {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "A report cannot contain more than 1000 samples.", "")
		return
	}
	for _, sample := range input.Samples {
		if sample.RecordedAt.IsZero() || sample.RecordedAt.After(time.Now().UTC().Add(5*time.Minute)) || !sample.RecordedAt.Equal(sample.RecordedAt.UTC()) || !validAgentPercent(sample.CPUPercent) || !validAgentPercent(sample.MemoryPercent) || !validAgentPercent(sample.DiskPercent) || !validAgentLoads(sample.Load1, sample.Load5, sample.Load15) || !validAgentCounters(sample.MemoryUsedBytes, sample.MemoryTotalBytes, sample.DiskUsedBytes, sample.DiskTotalBytes, sample.NetworkRXBytes, sample.NetworkTXBytes) || !validBackupMXCustomMetrics(sample.CustomMetrics) {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "One or more agent samples are invalid.", "")
			return
		}
	}
	now := time.Now().UTC()
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, sample := range input.Samples {
			var custom any
			if len(sample.CustomMetrics) > 0 && string(sample.CustomMetrics) != "null" {
				custom = string(sample.CustomMetrics)
			}
			_, err := tx.ExecContext(ctx, s.sqlPanelQuery(`INSERT INTO agent_metrics(agent_id,cpu_percent,memory_percent,memory_used_bytes,memory_total_bytes,disk_percent,disk_used_bytes,disk_total_bytes,network_rx_bytes,network_tx_bytes,load_1,load_5,load_15,custom_metrics,recorded_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`), agentID, sample.CPUPercent, sample.MemoryPercent, sample.MemoryUsedBytes, sample.MemoryTotalBytes, sample.DiskPercent, sample.DiskUsedBytes, sample.DiskTotalBytes, sample.NetworkRXBytes, sample.NetworkTXBytes, sample.Load1, sample.Load5, sample.Load15, custom, sample.RecordedAt.UTC().Unix())
			if err != nil {
				return err
			}
			if len(sample.CustomMetrics) > 0 && string(sample.CustomMetrics) != "null" {
				if _, err := tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE agents SET report_json=?,status='online',last_seen_at=?,ip_address=?,updated_at=? WHERE id=?`), string(sample.CustomMetrics), now.Unix(), remoteIP(r), now.Unix(), agentID); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, s.sqlPanelQuery(`UPDATE agents SET status='online',last_seen_at=?,ip_address=?,updated_at=? WHERE id=? AND registered_at IS NOT NULL`), now.Unix(), remoteIP(r), now.Unix(), agentID)
		return err
	})
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent samples could not be stored.", "")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"accepted": len(input.Samples)}})
}

func (s *Server) pollScopedAgentPolicy(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string) {
	tokenID, agentID, err := s.scopedAgentTokenIdentity(ctx, r)
	if err != nil || !s.scopedAgentOwns(ctx, agentID, scope, ownerID) {
		writeBearerError(w, http.StatusUnauthorized, "TOKEN_INVALID", "The agent token is invalid or expired.", `Bearer realm="postelyra"`)
		return
	}
	if _, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE tokens SET last_used_at=? WHERE id=?`), time.Now().UTC().Unix(), tokenID); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent token activity could not be recorded.", "")
		return
	}
	after, err := strconv.ParseInt(r.URL.Query().Get("after_seq"), 10, 64)
	if r.URL.Query().Get("after_seq") == "" {
		after = 0
	}
	if err != nil || after < 0 {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "after_seq must be a non-negative integer.", "")
		return
	}
	type storedEnvelope struct {
		Seq      int64
		Envelope string
	}
	items := make([]storedEnvelope, 0)
	err = usersRows(ctx, s.db, s.sqlPanelQuery(`SELECT seq,envelope FROM agent_instructions WHERE agent_id=? AND seq>? AND expires_at>? ORDER BY seq ASC`), []any{agentID, after, time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item storedEnvelope
			if err := rows.Scan(&item.Seq, &item.Envelope); err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent instructions could not be loaded.", "")
		return
	}
	envelopes := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		rowID := fmt.Sprintf("%s:%d", agentID, item.Seq)
		plaintext, decryptErr := s.decryptStoredSecret(ctx, item.Envelope, "agent_instructions", rowID, func(ctx context.Context, expected, replacement string) error {
			result, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE agent_instructions SET envelope=? WHERE agent_id=? AND seq=? AND envelope=?`), replacement, agentID, item.Seq, expected)
			if err != nil {
				return err
			}
			updated, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if updated != 1 {
				return errors.New("agent instruction changed during migration")
			}
			return nil
		})
		if decryptErr != nil || !json.Valid([]byte(plaintext)) {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "An agent instruction could not be read.", "")
			return
		}
		envelopes = append(envelopes, json.RawMessage(plaintext))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": envelopes})
}

func (s *Server) handleScopedAgentPage(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || s.db == nil || s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mail node Agent storage is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to manage mail node Agents.")
		return
	}
	if strings.Contains(r.URL.Path, "/server/") && principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "A server administrator is required to manage these mail node Agents.")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/users/agents") && principal.Kind != "user" {
		s.writeFailure(w, r, http.StatusForbidden, "A user account is required to manage these mail node Agents.")
		return
	}
	root := "/users/agents"
	scope, ownerID := "user", strconv.FormatInt(principal.ID, 10)
	if strings.Contains(r.URL.Path, "/server/") {
		root = "/server/" + s.cfg.Server.AdminPath + "/agents"
		scope, ownerID = "admin", ""
	} else if slug := chi.URLParam(r, "slug"); slug != "" {
		root = "/orgs/" + slug + "/agents"
		org, err := s.store.GetOrganization(r.Context(), principal, slug)
		if err != nil || (org.Role != "owner" && org.Role != "admin") {
			s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins can manage mail node Agents.")
			return
		}
		scope, ownerID = "org", strconv.FormatInt(org.ID, 10)
	}
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/agents/remove") {
			name := strings.TrimSpace(r.FormValue("name"))
			if name == "" || r.FormValue("confirm") != "yes" {
				s.writeFailure(w, r, http.StatusBadRequest, "Confirm removal of the selected mail node Agent.")
				return
			}
			var agentID string
			var tokenID int64
			if err := usersRow(r.Context(), s.db, s.sqlPanelQuery(`SELECT id,token_id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=?`), scope, ownerID, name).Scan(&agentID, &tokenID); err != nil {
				s.writeFailure(w, r, http.StatusNotFound, "The mail node Agent was not found.")
				return
			}
			if err := s.removeScopedAgent(r.Context(), agentID, tokenID); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The mail node Agent could not be removed.")
				return
			}
			http.Redirect(w, r, root+"?removed=1", http.StatusSeeOther)
			return
		}
		if name := chi.URLParam(r, "name"); name != "" {
			mode := strings.TrimSpace(r.FormValue("mail_mode"))
			sources := strings.FieldsFunc(r.FormValue("trusted_sources"), func(character rune) bool { return character == '\n' || character == '\r' || character == ',' })
			if err := validateAgentMailSettings(scopedAgentCreateRequest{MailMode: mode, TrustedSources: sources}); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "The mail mode or trusted source IP/CIDR list is invalid.")
				return
			}
			var agentID string
			if err := usersRow(r.Context(), s.db, s.sqlPanelQuery(`SELECT id FROM agents WHERE scope=? AND COALESCE(owner_id,'')=? AND name=?`), scope, ownerID, name).Scan(&agentID); err != nil {
				s.writeFailure(w, r, http.StatusNotFound, "The Agent was not found.")
				return
			}
			if err := s.updateScopedAgentMailConfiguration(r.Context(), agentID, &mode, &sources); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The signed Agent settings could not be saved.")
				return
			}
			s.auditRequest(r, "agent.mail_settings_updated", agentID, map[string]any{"mode": mode, "trusted_source_count": len(sources)})
			http.Redirect(w, r, root+"/"+url.PathEscape(name)+"?updated=1", http.StatusSeeOther)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/agents/add") {
			s.writeFailure(w, r, http.StatusMethodNotAllowed, "This agent page does not accept form submissions.")
			return
		}
		port, portErr := strconv.Atoi(r.FormValue("primary_port"))
		priority, priorityErr := strconv.Atoi(r.FormValue("mx_priority"))
		input := scopedAgentCreateRequest{
			Name: r.FormValue("name"), RegistrationExpiresIn: r.FormValue("registration_expires_in"),
			MailMode: r.FormValue("mail_mode"), TrustedSources: strings.FieldsFunc(r.FormValue("trusted_sources"), func(character rune) bool { return character == '\n' || character == '\r' || character == ',' }),
			Domains: strings.FieldsFunc(r.FormValue("domains"), func(character rune) bool { return character == '\n' || character == '\r' || character == ',' }), PrimaryHost: r.FormValue("primary_host"), PrimaryPort: port,
			MXPriority: priority, RelayMode: r.FormValue("relay_mode"),
			SMTPUsername: r.FormValue("smtp_username"), SMTPPassword: r.FormValue("smtp_password"),
			Tags: strings.Split(r.FormValue("tags"), ","),
		}
		if portErr != nil || priorityErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Provide valid SMTP port and backup MX priority values.")
			return
		}
		if err := validateScopedAgentConfig(input); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		token, err := s.createScopedAgentRecord(r.Context(), r, scope, ownerID, principal, input)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The mail node Agent could not be created: "+err.Error())
			return
		}
		if !s.storeDeliveryView(w, r, principal.Kind, principal.ID, r.URL.Path, token) {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The Agent token could not be delivered. Remove the Agent and create it again.")
			return
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	items, err := s.loadScopedAgents(r.Context(), scope, ownerID, chi.URLParam(r, "name"))
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mail node Agents could not be loaded.")
		return
	}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		rows = append(rows, []string{item.Name, item.Status, item.Health, item.Hostname, item.Version})
	}
	data := adminPageData{Title: "Mail node Agents", Lead: "Review enrolled Postelyra mail nodes, their policy, and their latest status.", SectionTitle: "Mail node Agents", Headers: []string{"Name", "Status", "Health", "Host", "Version"}, Rows: rows}
	if strings.HasSuffix(r.URL.Path, "/agents/remove") {
		data.Title = "Remove mail node Agent"
	}
	if strings.HasSuffix(r.URL.Path, "/add") {
		data.Title = "Add mail node Agent"
		data.Form = &adminForm{Action: r.URL.Path, Submit: "Create agent", Fields: []adminFormField{
			{Name: "name", Label: "Agent name"},
			{Name: "mail_mode", Label: "Mail mode", Type: "select", Options: []formOption{{Value: "satellite", Label: "Satellite (default)", Selected: true}, {Value: "backup", Label: "Backup"}}},
			{Name: "trusted_sources", Label: "Additional trusted source IP addresses or CIDRs", Type: "textarea", Help: "Satellite mode accepts RFC1918 IPv4 and IPv6 ULA sources by default."},
			{Name: "registration_expires_in", Label: "Registration window", Type: "select", Options: []formOption{{Value: "24h", Label: "24 hours", Selected: true}, {Value: "1h", Label: "1 hour"}, {Value: "7d", Label: "7 days"}, {Value: "never", Label: "No limit"}}},
			{Name: "domains", Label: "Hosted domains (one per line)", Type: "textarea", Required: true, Help: "Only verified domains in your permitted scope can be assigned."},
			{Name: "primary_host", Label: "Primary SMTP hostname", Required: true},
			{Name: "primary_port", Label: "Primary SMTP port", Type: "number", Value: "25", Required: true},
			{Name: "mx_priority", Label: "Backup-mode MX priority", Type: "number", Value: "20", Required: true},
			{Name: "relay_mode", Label: "Forwarding authentication", Type: "select", Options: []formOption{{Value: "trusted_ip", Label: "Verified trusted IP (default)", Selected: true}, {Value: "smtp_auth", Label: "Per-agent SMTP credentials"}}},
			{Name: "smtp_username", Label: "SMTP username"},
			{Name: "smtp_password", Label: "SMTP password", Type: "password"},
			{Name: "tags", Label: "Tags (comma-separated)"},
		}}
	}
	if token, ok := s.consumeDeliveryView(w, r, principal.Kind, principal.ID, r.URL.Path); ok {
		data.Title = "Mail node Agent created"
		data.Lead = "Copy this one-time Agent token to the mail node."
		data.SectionTitle = "Agent token"
		data.OneTimeToken = token
		w.Header().Set("Cache-Control", "no-store")
	}
	if r.URL.Query().Get("removed") == "1" {
		data.Message = "The mail node Agent was removed."
	}
	if len(items) == 1 {
		item := items[0]
		data.Fields = []pageField{{Label: "Name", Value: item.Name}, {Label: "Status", Value: item.Status}, {Label: "Health", Value: item.Health}, {Label: "Host", Value: item.Hostname}, {Label: "Operating system", Value: item.OS}, {Label: "Architecture", Value: item.Arch}, {Label: "Version", Value: item.Version}, {Label: "Tags", Value: strings.Join(item.Tags, ", ")}, {Label: "Policy state", Value: item.PolicyState}}
		type mailSettings struct {
			Mode           string   `json:"mode"`
			TrustedSources []string `json:"trusted_sources"`
		}
		var configuration struct {
			Mail mailSettings `json:"mail"`
		}
		_ = json.Unmarshal(item.Configuration, &configuration)
		var latestReport struct {
			CustomMetrics map[string]json.RawMessage `json:"custom_metrics"`
		}
		_ = json.Unmarshal(item.LatestReport, &latestReport)
		var appliedMode string
		_ = json.Unmarshal(latestReport.CustomMetrics["applied_mail_mode"], &appliedMode)
		if appliedMode == "" {
			appliedMode = "Unknown"
		}
		if configuration.Mail.Mode == "" {
			configuration.Mail.Mode = "satellite"
		}
		data.Fields = append(data.Fields, pageField{Label: "Desired mail mode", Value: configuration.Mail.Mode}, pageField{Label: "Applied mail mode", Value: appliedMode}, pageField{Label: "Trusted sources", Value: strings.Join(configuration.Mail.TrustedSources, ", ")})
		data.Form = &adminForm{Action: r.URL.Path, Submit: "Save mail settings", Fields: []adminFormField{
			{Name: "mail_mode", Label: "Mail mode", Type: "select", Required: true, Options: []formOption{{Value: "satellite", Label: "Satellite (default)", Selected: configuration.Mail.Mode == "satellite"}, {Value: "backup", Label: "Backup", Selected: configuration.Mail.Mode == "backup"}}},
			{Name: "trusted_sources", Label: "Trusted source IP addresses or CIDRs", Type: "textarea", Value: strings.Join(configuration.Mail.TrustedSources, "\n"), Help: "Satellite mode also accepts RFC1918 IPv4 and IPv6 ULA sources. Server changes are signed and override local settings."},
		}}
		data.SecondaryForm = &adminForm{Action: root + "/remove", Submit: "Remove agent", Fields: []adminFormField{{Name: "name", Type: "hidden", Value: item.Name}, {Name: "confirm", Label: "Type yes to remove this agent", Required: true}}}
	}
	if r.URL.Query().Get("updated") == "1" {
		data.Message = "The signed mail settings were saved for the Agent."
	}
	if scope == "admin" {
		s.renderAdminPage(w, r, data)
		return
	}
	s.renderPage(w, r, "about", pageData{Title: data.Title, Description: data.Lead, Lead: data.Lead, SectionTitle: data.SectionTitle, Headers: data.Headers, Rows: data.Rows, Fields: data.Fields, Form: data.Form})
}

func buildAgentInstruction(privateKey ed25519.PrivateKey, keyID, agentID string, seq int64, kind string, body any, now time.Time) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize || instructionKeyID(privateKey.Public().(ed25519.PublicKey)) != keyID || agentID == "" || seq < 1 {
		return nil, errors.New("agent instruction signer or identity is invalid")
	}
	if err := validateAgentInstructionBody(kind, body, keyID); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(map[string]any{"agent_id": agentID, "seq": seq, "issued_at": now.UTC().Format(time.RFC3339), "expires_at": now.UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339), "type": kind, "body": body})
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(privateKey, payload)
	envelope, err := json.Marshal(map[string]string{"kid": keyID, "alg": "ed25519", "payload": base64.RawURLEncoding.EncodeToString(payload), "sig": base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, err
	}
	return envelope, nil
}

type keyRolloverInstruction struct {
	KeyID     string `json:"kid"`
	PublicKey string `json:"public_key"`
}

type keyRevokeInstruction struct {
	KeyID string `json:"kid"`
}

type backupMXInstruction struct {
	Domains []string `json:"domains"`
	Mail    struct {
		Mode           string   `json:"mode"`
		TrustedSources []string `json:"trusted_sources"`
	} `json:"mail"`
	PrimaryHost  string `json:"primary_host"`
	PrimaryPort  int    `json:"primary_port"`
	MXPriority   int    `json:"mx_priority"`
	RelayMode    string `json:"relay_mode"`
	SMTPUsername string `json:"smtp_username"`
	SMTPPassword string `json:"smtp_password"`
}

func validateAgentInstructionBody(kind string, body any, signerKeyID string) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return errors.New("agent instruction body cannot be encoded")
	}
	decodeClosed := func(target any) error {
		decoder := json.NewDecoder(strings.NewReader(string(encoded)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(target); err != nil {
			return errors.New("agent instruction body does not match its closed schema")
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return errors.New("agent instruction body has trailing data")
		}
		return nil
	}
	switch kind {
	case "backup_mx_config":
		var input backupMXInstruction
		if err := decodeClosed(&input); err != nil {
			return err
		}
		if len(input.Domains) == 0 || len(input.Domains) > 500 || !validAgentHost(input.PrimaryHost) || input.PrimaryPort < 1 || input.PrimaryPort > 65535 || input.MXPriority < 1 || input.MXPriority > 65535 {
			return errors.New("backup MX instruction values are invalid")
		}
		if err := validateAgentMailSettings(scopedAgentCreateRequest{MailMode: input.Mail.Mode, TrustedSources: input.Mail.TrustedSources}); err != nil {
			return err
		}
		seen := make(map[string]struct{}, len(input.Domains))
		for _, domain := range input.Domains {
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
			if !validAgentDomain(domain) {
				return errors.New("backup MX instruction contains an invalid domain")
			}
			if _, exists := seen[domain]; exists {
				return errors.New("backup MX instruction domains contain duplicates")
			}
			seen[domain] = struct{}{}
		}
		switch input.RelayMode {
		case "trusted_ip":
			if input.SMTPUsername != "" || input.SMTPPassword != "" {
				return errors.New("trusted-IP instructions cannot contain SMTP credentials")
			}
		case "smtp_auth":
			if input.SMTPUsername == "" || input.SMTPPassword == "" || len(input.SMTPUsername) > 255 || len(input.SMTPPassword) > 4096 || strings.ContainsAny(input.SMTPUsername+input.SMTPPassword, "\r\n\x00") {
				return errors.New("SMTP-auth instructions require bounded credentials")
			}
		default:
			return errors.New("backup MX instruction relay mode is invalid")
		}
	case "key_rollover":
		var input keyRolloverInstruction
		if err := decodeClosed(&input); err != nil {
			return err
		}
		publicKey, err := base64.RawURLEncoding.DecodeString(input.PublicKey)
		if err != nil || len(publicKey) != ed25519.PublicKeySize || !validAgentKeyID(input.KeyID) || instructionKeyID(ed25519.PublicKey(publicKey)) != input.KeyID || input.KeyID == signerKeyID {
			return errors.New("agent key rollover body is invalid")
		}
	case "key_revoke":
		var input keyRevokeInstruction
		if err := decodeClosed(&input); err != nil {
			return err
		}
		if !validAgentKeyID(input.KeyID) || input.KeyID == signerKeyID {
			return errors.New("agent key revocation must name a different trusted key")
		}
	default:
		return errors.New("agent instruction type is not enabled")
	}
	return nil
}

func instructionKeyID(publicKey ed25519.PublicKey) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:])[:16]
}

func validAgentKeyID(keyID string) bool {
	if len(keyID) != 16 {
		return false
	}
	_, err := hex.DecodeString(keyID)
	return err == nil
}

func newScopedAgentID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}

func createAgentBearerToken(kind string) (string, error) {
	base, err := newAdminToken()
	if err != nil {
		return "", err
	}
	prefix := map[string]string{"admin": "adm_", "user": "usr_", "org": "org_"}[kind]
	if prefix == "" {
		return "", errors.New("invalid agent token owner")
	}
	return prefix + strings.TrimPrefix(base, "adm_"), nil
}

func hashAgentBearerToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func (s *Server) ensureAgentSigningKey() (ed25519.PrivateKey, string, string, error) {
	privateKey, err := config.EnsureAgentSigningKey(config.GetConfigPath(), s.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return nil, "", "", err
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	digest := sha256.Sum256(publicKey)
	return privateKey, hex.EncodeToString(digest[:])[:16], base64.RawURLEncoding.EncodeToString(publicKey), nil
}

func decodeAgentJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The agent request is invalid.", "")
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The agent request is invalid.", "")
		return false
	}
	return true
}

type agentReleaseAsset struct {
	Path    string
	Version string
	SHA256  string
}

func (s *Server) agentAssetDirectory() string {
	dataDir := paths.GetDefaultPaths().Data
	if s.applicationPaths != nil && s.applicationPaths.Data != "" {
		dataDir = s.applicationPaths.Data
	}
	return filepath.Join(dataDir, "agent")
}

func (s *Server) verifiedAgentVersions() map[string]map[string]string {
	versions := make(map[string]map[string]string)
	assets := verifiedAgentAssets(s.agentAssetDirectory())
	for platform, asset := range assets {
		versions[platform] = map[string]string{"version": asset.Version, "sha256": asset.SHA256}
	}
	return versions
}

func verifiedAgentAssets(directory string) map[string]agentReleaseAsset {
	assets := make(map[string]agentReleaseAsset)
	versionBytes, err := readAgentMetadata(directory, "version.txt", 4096)
	if err != nil {
		return assets
	}
	version := strings.TrimSpace(string(versionBytes))
	if version == "" || strings.ContainsAny(version, "\r\n\x00") {
		return assets
	}
	manifestBytes, err := readAgentMetadata(directory, "sha256.txt", 1<<20)
	if err != nil {
		return assets
	}
	checksums := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(string(manifestBytes)))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		filename := strings.TrimLeft(fields[1], "*")
		if filepath.Base(filename) == filename {
			checksums[filename] = strings.ToLower(fields[0])
		}
	}
	if scanner.Err() != nil {
		return assets
	}
	for _, platform := range []string{"linux-amd64", "linux-arm64", "freebsd-amd64", "freebsd-arm64"} {
		filename := "postelyra-agent-" + platform
		expected, ok := checksums[filename]
		if !ok || !validAgentChecksum(expected) {
			continue
		}
		path := filepath.Join(directory, filename)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		openedInfo, statErr := file.Stat()
		hash := sha256.New()
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if statErr != nil || !os.SameFile(info, openedInfo) || copyErr != nil || closeErr != nil {
			continue
		}
		actual := hex.EncodeToString(hash.Sum(nil))
		if actual != expected {
			continue
		}
		assets[platform] = agentReleaseAsset{Path: path, Version: version, SHA256: actual}
	}
	return assets
}

func readAgentMetadata(directory, name string, maxBytes int64) (data []byte, resultErr error) {
	path := filepath.Join(directory, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxBytes {
		return nil, errors.New("agent release metadata is unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		return nil, errors.New("agent release metadata changed while opening")
	}
	data, err = io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errors.New("agent release metadata exceeds its size limit")
	}
	return data, nil
}

func validAgentChecksum(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (s *Server) serveScopedAgentBinary(w http.ResponseWriter, r *http.Request) {
	filename := filepath.Base(r.URL.Path)
	platform := strings.TrimPrefix(filename, "postelyra-agent-")
	assets := verifiedAgentAssets(s.agentAssetDirectory())
	asset, ok := assets[platform]
	if !ok || filename != "postelyra-agent-"+platform {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested agent binary is unavailable.", "")
		return
	}
	info, err := os.Lstat(asset.Path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested agent binary is unavailable.", "")
		return
	}
	file, err := os.Open(asset.Path)
	if err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested agent binary is unavailable.", "")
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			logger.Warn("agent release binary close failed")
		}
	}()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested agent binary is unavailable.", "")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+"\"")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, filename, openedInfo.ModTime(), file)
}
