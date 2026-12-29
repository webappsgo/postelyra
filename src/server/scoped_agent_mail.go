package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/mailrelay"
)

type agentMailConfiguration struct {
	Domains []string `json:"domains"`
}

type agentMailHandoffAcknowledgement struct {
	AgentID     string `json:"agent_id"`
	QueueID     string `json:"queue_id"`
	Disposition string `json:"disposition"`
}

func (s *Server) handleAgentMailHandoff(ctx context.Context, w http.ResponseWriter, r *http.Request, scope, ownerID string, tokenID int64, agentID string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	primaryFence, durable := s.agentMailHandoffPrimary(ctx)
	if !durable {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The active mail processing node cannot confirm durable handoff right now.", "")
		return
	}
	headerAgentID := r.Header.Get("X-Postelyra-Agent-ID")
	queueID := r.Header.Get("X-Postelyra-Queue-ID")
	contentType, _, contentTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	recipients := r.Header.Values("X-Postelyra-Envelope-To")
	if headerAgentID != agentID || !validAgentMailQueueID(queueID) || contentTypeErr != nil || contentType != "message/rfc822" ||
		len(recipients) == 0 || len(recipients) > 100 || !validAgentEnvelopeSender(r.Header.Get("X-Postelyra-Envelope-From")) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_HANDOFF", "The mail handoff envelope is invalid.", "")
		return
	}
	envelopeFrom := r.Header.Get("X-Postelyra-Envelope-From")
	for _, recipient := range recipients {
		if !validAgentEnvelopeRecipient(recipient) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_HANDOFF", "The mail handoff envelope is invalid.", "")
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, mailrelay.MaxMessageBytes)
	message, err := io.ReadAll(io.LimitReader(r.Body, mailrelay.MaxMessageBytes+1))
	if err != nil || len(message) == 0 || len(message) > mailrelay.MaxMessageBytes {
		writeBearerError(w, http.StatusBadRequest, "INVALID_MESSAGE", "The mail handoff message is invalid or too large.", "")
		return
	}
	if _, err := mail.ReadMessage(bytes.NewReader(message)); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_MESSAGE", "The mail handoff message is invalid or too large.", "")
		return
	}
	requestHash := agentMailHandoffHash(agentID, queueID, envelopeFrom, recipients, message)
	disposition, err := s.db.CheckAgentMailHandoff(ctx, agentID, queueID, requestHash)
	if errors.Is(err, database.ErrAgentMailHandoffConflict) {
		writeBearerError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "The Agent queue ID was already used for different mail.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The mail handoff could not be checked durably.", "")
		return
	}
	if disposition == "" {
		groups, policyErr := s.agentMailRecipientGroups(ctx, scope, ownerID, agentID, recipients)
		if policyErr != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "RECIPIENT_POLICY_UNAVAILABLE", "Recipient authorization could not be confirmed; the Agent should retry.", "")
			return
		}
		if s.cfg == nil || s.cfg.Server.Security.EncryptionKeyVersion < 1 {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The mail handoff encryption state is unavailable.", "")
			return
		}
		_, err = s.db.AcceptAgentMailHandoff(ctx, database.AgentMailHandoffInput{
			AgentID: agentID, QueueID: queueID, RequestHash: requestHash, EnvelopeFrom: envelopeFrom,
			ExpectedPrimary: primaryFence,
			Message:         message, EncryptionKey: s.cfg.Server.Security.EncryptionKey,
			EncryptionKeyVersion: s.cfg.Server.Security.EncryptionKeyVersion, Groups: groups, Now: time.Now().UTC(),
		})
		if errors.Is(err, database.ErrAgentMailHandoffConflict) {
			writeBearerError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "The Agent queue ID was already used for different mail.", "")
			return
		}
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "MAIL_QUEUE_UNAVAILABLE", "The mail handoff could not be committed to the durable queue.", "")
			return
		}
	}
	disposition, err = s.db.ConfirmAgentMailHandoff(ctx, primaryFence, agentID, queueID, requestHash)
	if errors.Is(err, database.ErrAgentMailHandoffConflict) {
		writeBearerError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "The Agent queue ID was already used for different mail.", "")
		return
	}
	if err != nil || disposition == "" {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The durable handoff acknowledgement could not be confirmed.", "")
		return
	}
	if _, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE tokens SET last_used_at=? WHERE id=?`), time.Now().UTC().Unix(), tokenID); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The durable handoff acknowledgement could not be completed.", "")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": agentMailHandoffAcknowledgement{AgentID: agentID, QueueID: queueID, Disposition: disposition}})
}

func (s *Server) agentMailHandoffDurable(ctx context.Context) bool {
	_, durable := s.agentMailHandoffPrimary(ctx)
	return durable
}

func (s *Server) agentMailHandoffPrimary(ctx context.Context) (*database.ClusterPrimary, bool) {
	if s.db == nil || !s.db.HasUsersStore() || s.db.HealthCheck(ctx) != nil {
		return nil, false
	}
	if degraded, _, _, _ := s.db.MirrorStatus(); degraded {
		return nil, false
	}
	if s.cfg == nil || strings.TrimSpace(s.cfg.Server.Cluster.ClusterID) == "" {
		return nil, true
	}
	primary, err := s.db.ReadClusterPrimary(ctx)
	if err != nil || primary.NodeID != s.cfg.Server.Cluster.ID {
		return nil, false
	}
	var degradedNode string
	err = s.db.ReadServerRow(ctx, s.profileQuery(`SELECT id FROM nodes WHERE status=? ORDER BY id LIMIT 1`), []any{"degraded"}, &degradedNode)
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false
	}
	return &primary, true
}

func (s *Server) agentMailRecipientGroups(ctx context.Context, scope, ownerID, agentID string, recipients []string) ([]database.AgentMailRecipientGroup, error) {
	var rawConfiguration string
	var registeredAt sql.NullInt64
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT config_json,registered_at FROM agents WHERE id=? AND scope=? AND COALESCE(owner_id,'')=?`), agentID, scope, ownerID).Scan(&rawConfiguration, &registeredAt); err != nil || !registeredAt.Valid {
		return nil, errors.New("agent is not registered")
	}
	var configuration agentMailConfiguration
	if err := json.Unmarshal([]byte(rawConfiguration), &configuration); err != nil || len(configuration.Domains) == 0 {
		return nil, errors.New("agent has no assigned mail domains")
	}
	assigned := make(map[string]struct{}, len(configuration.Domains))
	for _, domain := range configuration.Domains {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if validAgentDomain(domain) {
			assigned[domain] = struct{}{}
		}
	}
	if len(assigned) == 0 {
		return nil, errors.New("agent mail domain configuration is invalid")
	}
	domains := make([]string, 0, len(assigned))
	for domain := range assigned {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	groupRecipients := make(map[int64][]string)
	for _, recipient := range recipients {
		domain, ok := agentRecipientDomain(recipient, domains)
		if !ok {
			return nil, errors.New("recipient is not assigned to this Agent")
		}
		query := `SELECT org_id FROM mail_domains WHERE lower(domain)=lower(?) AND enabled=1 AND verification_status='verified'`
		args := []any{domain}
		switch scope {
		case "org":
			query += ` AND org_id=?`
			args = append(args, ownerID)
		case "user":
			query += ` AND EXISTS (SELECT 1 FROM org_members m WHERE m.org_id=mail_domains.org_id AND m.user_id=?)`
			args = append(args, ownerID)
		case "admin":
		default:
			return nil, errors.New("agent scope is invalid")
		}
		var organizationID int64
		if err := usersRow(ctx, s.db, s.sqlPanelQuery(query), args...).Scan(&organizationID); err != nil {
			return nil, errors.New("recipient mail domain is not currently verified and assigned")
		}
		groupRecipients[organizationID] = append(groupRecipients[organizationID], recipient)
	}
	organizationIDs := make([]int64, 0, len(groupRecipients))
	for organizationID := range groupRecipients {
		organizationIDs = append(organizationIDs, organizationID)
	}
	sort.Slice(organizationIDs, func(i, j int) bool { return organizationIDs[i] < organizationIDs[j] })
	groups := make([]database.AgentMailRecipientGroup, 0, len(organizationIDs))
	for _, organizationID := range organizationIDs {
		groups = append(groups, database.AgentMailRecipientGroup{OrganizationID: organizationID, Recipients: groupRecipients[organizationID]})
	}
	return groups, nil
}

func agentRecipientDomain(address string, assigned []string) (string, bool) {
	if strings.EqualFold(strings.TrimSpace(address), "postmaster") {
		if len(assigned) == 0 {
			return "", false
		}
		return assigned[0], true
	}
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address {
		return "", false
	}
	separator := strings.LastIndexByte(parsed.Address, '@')
	if separator < 1 || separator == len(parsed.Address)-1 {
		return "", false
	}
	domain := strings.ToLower(strings.TrimSuffix(parsed.Address[separator+1:], "."))
	for _, candidate := range assigned {
		if candidate == domain {
			return domain, true
		}
	}
	return "", false
}

func validAgentEnvelopeSender(sender string) bool {
	if sender == "" {
		return true
	}
	parsed, err := mail.ParseAddress(sender)
	return err == nil && parsed.Address == sender && len(sender) <= 254 && !strings.ContainsAny(sender, "\r\n\x00")
}

func validAgentEnvelopeRecipient(recipient string) bool {
	if strings.EqualFold(recipient, "postmaster") {
		return true
	}
	parsed, err := mail.ParseAddress(recipient)
	return err == nil && parsed.Address == recipient && len(recipient) <= 254 && !strings.ContainsAny(recipient, "\r\n\x00")
}

func validAgentMailQueueID(queueID string) bool {
	if !strings.HasPrefix(queueID, "queue_") {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(queueID, "queue_"))
	return err == nil && len(decoded) == 24
}

func agentMailHandoffHash(agentID, queueID, envelopeFrom string, recipients []string, message []byte) string {
	hasher := sha256.New()
	writeAgentMailHashField(hasher, []byte(agentID))
	writeAgentMailHashField(hasher, []byte(queueID))
	writeAgentMailHashField(hasher, []byte(envelopeFrom))
	for _, recipient := range recipients {
		writeAgentMailHashField(hasher, []byte(recipient))
	}
	writeAgentMailHashField(hasher, message)
	return hex.EncodeToString(hasher.Sum(nil))
}

func writeAgentMailHashField(hasher hash.Hash, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = hasher.Write(length[:])
	_, _ = hasher.Write(value)
}
