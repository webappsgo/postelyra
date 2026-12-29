package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
	"golang.org/x/net/idna"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/customdomain"
	"github.com/webappsgo/postelyra/src/database"
)

type nativeSMTPListener struct {
	profile  string
	server   *smtp.Server
	listener net.Listener
}

type nativeSMTPBackend struct {
	server  *Server
	profile string
}

type nativeSMTPSession struct {
	backend        *nativeSMTPBackend
	conn           *smtp.Conn
	from           string
	recipients     []string
	smtpUTF8       bool
	authenticated  bool
	authAddress    string
	agentID        string
	agentDomains   map[string]struct{}
	trustedAgentID string
	relayOrgID     int64
}

type nativeSMTPAgentConfig struct {
	Domains               []string `json:"domains"`
	RelayMode             string   `json:"relay_mode"`
	SMTPUsername          string   `json:"smtp_username"`
	SMTPPasswordEncrypted string   `json:"smtp_password_encrypted"`
}

var errNativeSMTPRecipientNotFound = errors.New("native SMTP recipient not found")

func (b *nativeSMTPBackend) NewSession(conn *smtp.Conn) (smtp.Session, error) {
	return &nativeSMTPSession{backend: b, conn: conn}, nil
}

func (s *nativeSMTPSession) AuthMechanisms() []string {
	if s.backend.profile == "mx" {
		return nil
	}
	return []string{"PLAIN"}
}

func (s *nativeSMTPSession) Auth(mechanism string) (sasl.Server, error) {
	if s.backend.profile == "mx" {
		return nil, smtp.ErrAuthUnsupported
	}
	if !strings.EqualFold(mechanism, "PLAIN") {
		return nil, smtp.ErrAuthUnknownMechanism
	}
	return sasl.NewPlainServer(func(identity, username, password string) error {
		if identity != "" && identity != username {
			return smtp.ErrAuthFailed
		}
		if !s.backend.server.authenticateSMTP(username, password) {
			agentID, domains, ok := s.backend.server.authenticateAgentSMTP(username, password)
			if !ok {
				return smtp.ErrAuthFailed
			}
			s.authenticated = true
			s.agentID = agentID
			s.agentDomains = domains
			return nil
		}
		canonical, valid := canonicalNativeSMTPPath(username)
		if !valid {
			return smtp.ErrAuthFailed
		}
		s.authenticated = true
		s.authAddress = canonical
		return nil
	}), nil
}

func (s *nativeSMTPSession) Mail(from string, options *smtp.MailOptions) error {
	s.relayOrgID = 0
	if s.agentID == "" {
		s.trustedAgentID, s.agentDomains = "", nil
	}
	if s.backend.profile != "mx" && !s.authenticated {
		return errors.New("SMTP authentication is required")
	}
	if from != "" {
		if nativeSMTPPathHasUTF8(from) && (options == nil || !options.UTF8) {
			return errors.New("SMTPUTF8 is required for internationalized mailbox paths")
		}
		canonical, valid := canonicalNativeSMTPPath(from)
		if !valid || !strings.Contains(canonical, "@") {
			return errors.New("invalid envelope sender")
		}
		from = canonical
		if s.backend.profile != "mx" && s.agentID == "" && !strings.EqualFold(from, s.authAddress) {
			return errors.New("envelope sender must match the authenticated mailbox")
		}
		if s.backend.profile == "mx" {
			peerIP := nativeSMTPPeerIP(s.conn)
			orgID, authorized := s.backend.server.authorizedRelayOrganization(peerIP, from)
			if authorized {
				s.relayOrgID = orgID
			}
		} else if s.agentID == "" {
			if orgID, found := s.backend.server.nativeSMTPMailboxOrganization(s.authAddress); found {
				s.relayOrgID = orgID
			}
		}
	}
	s.from = from
	s.recipients = nil
	s.smtpUTF8 = options != nil && options.UTF8
	return nil
}

func (s *nativeSMTPSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if len(s.recipients) >= 100 {
		return errors.New("too many recipients")
	}
	if nativeSMTPPathHasUTF8(to) && !s.smtpUTF8 {
		return errors.New("SMTPUTF8 is required for internationalized mailbox paths")
	}
	canonical, valid := canonicalNativeSMTPPath(to)
	if !valid {
		return errors.New("invalid envelope recipient")
	}
	if s.backend.profile == "mx" && s.agentID == "" {
		domain, _ := nativeSMTPRecipientDomain(canonical)
		if agentID, domains, ok := s.backend.server.authenticatedTrustedIPAgent(nativeSMTPPeerIP(s.conn), domain); ok {
			if s.trustedAgentID != "" && s.trustedAgentID != agentID {
				return errors.New("recipient unavailable")
			}
			s.trustedAgentID, s.agentDomains = agentID, domains
		}
	}
	if s.agentID != "" || s.trustedAgentID != "" {
		if strings.EqualFold(canonical, "postmaster") {
			if _, err := s.resolveRecipient(canonical); err != nil {
				return errors.New("recipient unavailable")
			}
		} else if _, valid := s.agentRecipientOrganization(canonical); !valid {
			return errors.New("recipient unavailable")
		}
	} else if _, err := s.resolveRecipient(canonical); err != nil {
		return errors.New("recipient unavailable")
	}
	s.recipients = append(s.recipients, canonical)
	return nil
}

func validNativeSMTPPath(address string) bool {
	if len(address) > 254 || strings.ContainsAny(address, "\r\n\x00") {
		return false
	}
	parsed, err := mail.ParseAddress(address)
	return err == nil && parsed.Address == address
}

func canonicalNativeSMTPPath(address string) (string, bool) {
	if strings.EqualFold(address, "postmaster") {
		return "postmaster", true
	}
	if !validNativeSMTPPath(address) {
		return "", false
	}
	local, domain, ok := strings.Cut(address, "@")
	if !ok {
		return "", false
	}
	asciiDomain, err := idna.Lookup.ToASCII(domain)
	if err != nil || asciiDomain == "" || len(local)+1+len(asciiDomain) > 254 {
		return "", false
	}
	return local + "@" + strings.ToLower(asciiDomain), true
}

func nativeSMTPPathHasUTF8(address string) bool {
	for _, value := range address {
		if value > 0x7f {
			return true
		}
	}
	return false
}

func validNativeSMTPDataLines(message []byte) bool {
	lineLength := 0
	for index, value := range message {
		lineLength++
		if lineLength > 1000 {
			return false
		}
		if value == '\n' {
			if index == 0 || message[index-1] != '\r' {
				return false
			}
			lineLength = 0
		}
	}
	return lineLength == 0
}

func (s *nativeSMTPSession) Data(reader io.Reader) error {
	if len(s.recipients) == 0 {
		return errors.New("message has no recipients")
	}
	message, err := io.ReadAll(io.LimitReader(reader, 10*1024*1024+1))
	if err != nil || len(message) == 0 || len(message) > 10*1024*1024 || !validNativeSMTPDataLines(message) {
		return errors.New("message is invalid or too large")
	}
	agentID := s.agentID
	if agentID == "" {
		agentID = s.trustedAgentID
	}
	agentQueueID, agentRequestHash := "", ""
	if agentID != "" {
		if s.backend.server.db == nil || s.backend.server.cfg == nil {
			return errors.New("durable Agent handoff unavailable")
		}
		agentQueueID, err = nativeSMTPAgentQueueID(message, agentID)
		if err != nil {
			return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 5, 0}, Message: "Agent queue identity is invalid"}
		}
		agentRequestHash = agentMailHandoffHash(agentID, agentQueueID, s.from, s.recipients, message)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		disposition, checkErr := s.backend.server.db.CheckAgentMailHandoff(ctx, agentID, agentQueueID, agentRequestHash)
		cancel()
		if errors.Is(checkErr, database.ErrAgentMailHandoffConflict) {
			return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 5, 0}, Message: "Agent queue identity was reused for different mail"}
		}
		if checkErr != nil {
			return errors.New("durable Agent handoff state unavailable")
		}
		if disposition != "" {
			s.from, s.recipients = "", nil
			return nativeSMTPAgentAck(agentID, agentQueueID, disposition)
		}
	}
	groups := make([]database.AgentMailRecipientGroup, 0, len(s.recipients))
	permanentFailures := make([]string, 0)
	for _, recipient := range s.recipients {
		group, err := s.resolveRecipient(recipient)
		if err != nil {
			if agentID != "" && errors.Is(err, errNativeSMTPRecipientNotFound) {
				permanentFailures = append(permanentFailures, recipient)
				continue
			}
			return err
		}
		destinations := group.Recipients
		if len(destinations) == 0 {
			destinations = []string{recipient}
		}
		found := false
		for i := range groups {
			if groups[i].OrganizationID == group.OrganizationID {
				groups[i].Recipients = append(groups[i].Recipients, destinations...)
				found = true
				break
			}
		}
		if !found {
			groups = append(groups, database.AgentMailRecipientGroup{OrganizationID: group.OrganizationID, Recipients: append([]string(nil), destinations...)})
		}
	}
	if s.backend.server.db == nil || s.backend.server.cfg == nil {
		return errors.New("durable mail queue unavailable")
	}
	queueID := newNativeSMTPQueueID()
	if queueID == "" {
		return errors.New("durable mail queue unavailable")
	}
	by := strings.TrimSpace(s.backend.server.cfg.Server.FQDN)
	if by == "" || strings.ContainsAny(by, " \t\r\n\x00[]") {
		by = "localhost"
	}
	peer := "unknown"
	if s.conn != nil && s.conn.Conn() != nil {
		peer = nativeSMTPReceivedPeer(s.conn.Conn().RemoteAddr())
	}
	message = append([]byte(fmt.Sprintf("Received: from %s by %s with ESMTP id %s; %s\r\n", peer, by, queueID, time.Now().UTC().Format(time.RFC1123Z))), message...)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if agentID != "" {
		primaryFence, durable := s.backend.server.agentMailHandoffPrimary(ctx)
		if !durable {
			return errors.New("durable Agent handoff storage unavailable")
		}
		disposition := "accepted"
		var dsnMessage []byte
		if len(permanentFailures) > 0 {
			disposition = "dsn_queued"
			if s.from == "" || nativeSMTPIsDSNOrAutoSubmitted(message) {
				disposition = "dsn_suppressed"
			} else {
				dsnMessage, err = nativeSMTPBuildAgentDSN(s.from, permanentFailures, message, s.backend.server.cfg.Server.FQDN, time.Now().UTC())
				if err != nil {
					return errors.New("durable Agent DSN could not be prepared")
				}
			}
		}
		_, err := s.backend.server.db.AcceptAgentMailHandoff(ctx, database.AgentMailHandoffInput{
			AgentID: agentID, QueueID: agentQueueID, RequestHash: agentRequestHash,
			ExpectedPrimary: primaryFence,
			EnvelopeFrom:    s.from, Message: message,
			EncryptionKey:        s.backend.server.cfg.Server.Security.EncryptionKey,
			EncryptionKeyVersion: s.backend.server.cfg.Server.Security.EncryptionKeyVersion,
			Groups:               groups, Disposition: disposition, DSNMessage: dsnMessage, DSNFailures: permanentFailures,
			DSNRecipient: s.from, Now: time.Now().UTC(),
		})
		if errors.Is(err, database.ErrAgentMailHandoffConflict) {
			return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 5, 0}, Message: "Agent queue identity was reused for different mail"}
		}
		if err != nil {
			return errors.New("durable Agent handoff unavailable")
		}
		disposition, err = s.backend.server.db.CheckAgentMailHandoff(ctx, agentID, agentQueueID, agentRequestHash)
		if err != nil || disposition == "" {
			return errors.New("durable Agent handoff acknowledgement unavailable")
		}
		s.from, s.recipients = "", nil
		return nativeSMTPAgentAck(agentID, agentQueueID, disposition)
	}
	if err := s.backend.server.db.AcceptNativeSMTPMessage(ctx, database.NativeSMTPHandoffInput{
		QueueID: queueID, EnvelopeFrom: s.from, Message: message,
		EncryptionKey:        s.backend.server.cfg.Server.Security.EncryptionKey,
		EncryptionKeyVersion: s.backend.server.cfg.Server.Security.EncryptionKeyVersion,
		Groups:               groups, Now: time.Now().UTC(),
	}); err != nil {
		return errors.New("durable mail queue unavailable")
	}
	s.from, s.recipients = "", nil
	return nil
}

func nativeSMTPAgentAck(agentID, queueID, disposition string) error {
	return &smtp.SMTPError{Code: 250, EnhancedCode: smtp.EnhancedCode{2, 0, 0}, Message: fmt.Sprintf("postelyra-agent-ack %s %s %s", agentID, queueID, disposition)}
}

func nativeSMTPAgentQueueID(message []byte, agentID string) (string, error) {
	if !validNativeSMTPAgentID(agentID) {
		return "", errors.New("agent identity is invalid")
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		return "", errors.New("agent message headers are invalid")
	}
	received := parsed.Header["Received"]
	if len(received) == 0 {
		return "", errors.New("agent trace field is missing")
	}
	fields := strings.Fields(received[0])
	identity := ""
	identities := 0
	for index, field := range fields {
		if !strings.EqualFold(field, "id") {
			continue
		}
		identities++
		if index+1 < len(fields) {
			identity = strings.TrimSuffix(fields[index+1], ";")
		}
	}
	if identities != 1 {
		return "", errors.New("agent trace identity is missing or ambiguous")
	}
	prefix := "postelyra_" + agentID + "_"
	if !strings.HasPrefix(strings.ToLower(identity), strings.ToLower(prefix)) {
		return "", errors.New("agent trace identity does not match the authenticated agent")
	}
	queueID := identity[len(prefix):]
	if !validAgentMailQueueID(queueID) {
		return "", errors.New("agent queue identity is invalid")
	}
	return queueID, nil
}

func validNativeSMTPAgentID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if character != '-' {
				return false
			}
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", character) {
			return false
		}
	}
	return true
}

func (s *nativeSMTPSession) resolveRecipient(address string) (database.AgentMailRecipientGroup, error) {
	if strings.EqualFold(address, "postmaster") {
		domain := s.backend.server.nativeSMTPPostmasterDomain(nil)
		if s.agentID != "" || s.trustedAgentID != "" {
			domain = s.backend.server.nativeSMTPPostmasterDomain(s.agentDomains)
		}
		if domain == "" {
			return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.backend.server.resolveNativeSMTPPostmaster(ctx, domain)
	}
	group, err := s.backend.server.resolveNativeSMTPRecipient(address)
	agentID := s.agentID
	if agentID == "" {
		agentID = s.trustedAgentID
	}
	if err == nil && agentID == "" {
		return group, nil
	}
	if agentID == "" && s.relayOrgID > 0 && errors.Is(err, errNativeSMTPRecipientNotFound) {
		hosted, checkErr := s.backend.server.nativeSMTPHostedDomain(address)
		if checkErr != nil || hosted {
			return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
		}
		return database.AgentMailRecipientGroup{OrganizationID: s.relayOrgID}, nil
	}
	if err != nil {
		return database.AgentMailRecipientGroup{}, err
	}
	domain, valid := nativeSMTPRecipientDomain(address)
	if !valid {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	if _, assigned := s.agentDomains[domain]; !assigned {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	return group, nil
}

func nativeSMTPReceivedPeer(address net.Addr) string {
	if address == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return "unknown"
	}
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "unknown"
	}
	if ip.To4() != nil {
		return "[" + ip.String() + "]"
	}
	return "[IPv6:" + ip.String() + "]"
}

func (s *nativeSMTPSession) Reset() {
	s.from, s.recipients, s.smtpUTF8, s.relayOrgID = "", nil, false, 0
	s.trustedAgentID = ""
	if s.agentID == "" {
		s.agentDomains = nil
	}
}
func (s *nativeSMTPSession) Logout() error { return nil }

func (s *Server) resolveNativeSMTPRecipient(address string) (database.AgentMailRecipientGroup, error) {
	if strings.EqualFold(address, "postmaster") {
		domain := s.nativeSMTPPostmasterDomain(nil)
		if domain == "" {
			return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.resolveNativeSMTPPostmaster(ctx, domain)
	}
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address || s.db == nil {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.expandNativeSMTPRecipient(ctx, parsed.Address, 0, make(map[string]struct{}), false)
}

func (s *Server) expandNativeSMTPRecipient(ctx context.Context, address string, inheritedOrgID int64, visited map[string]struct{}, allowRemote bool) (database.AgentMailRecipientGroup, error) {
	canonical, valid := canonicalNativeSMTPPath(address)
	if !valid || !strings.Contains(canonical, "@") || len(visited) >= 100 {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	key := strings.ToLower(canonical)
	if _, exists := visited[key]; exists {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	visited[key] = struct{}{}
	defer delete(visited, key)
	parts := strings.SplitN(canonical, "@", 2)
	if strings.EqualFold(parts[0], "postmaster") {
		return s.resolveNativeSMTPPostmaster(ctx, parts[1])
	}
	if s.db == nil {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	var orgID, mailboxID int64
	var enabled int
	err := s.db.ReadUsersRow(ctx, `SELECT d.org_id,m.id,m.enabled FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE lower(d.domain)=lower(?) AND lower(m.local_part)=lower(?) AND d.enabled=1 AND d.verification_status='verified'`, []any{parts[1], parts[0]}, &orgID, &mailboxID, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		if systemGroup, systemErr := s.resolveNativeSMTPSystemAlias(ctx, parts[0], parts[1]); systemErr == nil {
			return systemGroup, nil
		} else if !errors.Is(systemErr, errNativeSMTPRecipientNotFound) {
			return database.AgentMailRecipientGroup{}, systemErr
		}
		var aliasOrgID int64
		var destination string
		aliasErr := s.db.ReadUsersRow(ctx, `SELECT a.org_id,a.destination FROM mail_aliases a JOIN mail_domains d ON d.id=a.domain_id WHERE lower(d.domain)=lower(?) AND lower(a.source)=lower(?) AND a.enabled=1 AND d.enabled=1 AND d.verification_status='verified'`, []any{parts[1], canonical}, &aliasOrgID, &destination)
		if aliasErr == nil && aliasOrgID > 0 {
			return s.expandNativeSMTPRecipient(ctx, destination, aliasOrgID, visited, true)
		}
		if aliasErr != nil && !errors.Is(aliasErr, sql.ErrNoRows) {
			return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
		}
		if allowRemote && inheritedOrgID > 0 {
			return database.AgentMailRecipientGroup{OrganizationID: inheritedOrgID, Recipients: []string{canonical}}, nil
		}
		return database.AgentMailRecipientGroup{}, errNativeSMTPRecipientNotFound
	}
	if err != nil || enabled != 1 || orgID < 1 {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	var forwardTo string
	var keepLocal, forwardEnabled int
	forwardErr := s.db.ReadUsersRow(ctx, `SELECT forward_to,keep_local,enabled FROM mail_forwards WHERE mailbox_id=? AND org_id=?`, []any{mailboxID, orgID}, &forwardTo, &keepLocal, &forwardEnabled)
	if errors.Is(forwardErr, sql.ErrNoRows) || (forwardErr == nil && forwardEnabled != 1) {
		return database.AgentMailRecipientGroup{OrganizationID: orgID, Recipients: []string{canonical}}, nil
	}
	if forwardErr != nil {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	group := database.AgentMailRecipientGroup{OrganizationID: orgID}
	if keepLocal == 1 {
		group.Recipients = append(group.Recipients, canonical)
	}
	for _, destination := range strings.Split(forwardTo, ",") {
		destination = strings.TrimSpace(destination)
		child, childErr := s.expandNativeSMTPRecipient(ctx, destination, orgID, visited, true)
		if childErr != nil {
			return database.AgentMailRecipientGroup{}, childErr
		}
		group.Recipients = append(group.Recipients, child.Recipients...)
	}
	if len(group.Recipients) == 0 {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	group.Recipients = uniqueNativeSMTPRecipients(group.Recipients)
	return group, nil
}

func uniqueNativeSMTPRecipients(recipients []string) []string {
	seen := make(map[string]struct{}, len(recipients))
	result := make([]string, 0, len(recipients))
	for _, recipient := range recipients {
		key := strings.ToLower(recipient)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, recipient)
	}
	return result
}

func (s *nativeSMTPSession) Verify(address string, expand bool) ([]string, bool, error) {
	if s == nil || s.backend == nil || s.backend.profile == "mx" || !s.authenticated || s.agentID != "" || s.backend.server == nil {
		return nil, false, nil
	}
	canonical, valid := canonicalNativeSMTPPath(address)
	if !valid || !strings.Contains(canonical, "@") || s.backend.server.db == nil {
		return nil, false, nil
	}
	orgID, authenticated := s.backend.server.nativeSMTPMailboxOrganization(s.authAddress)
	if !authenticated {
		return nil, false, nil
	}
	parts := strings.SplitN(canonical, "@", 2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var exists int
	err := s.backend.server.db.ReadUsersRow(ctx, `SELECT 1 FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE m.org_id=? AND lower(d.domain)=lower(?) AND lower(m.local_part)=lower(?) AND m.enabled=1 AND d.enabled=1 AND d.verification_status='verified'`, []any{orgID, parts[1], parts[0]}, &exists)
	if err == nil {
		return []string{canonical}, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	var listID int64
	err = s.backend.server.db.ReadUsersRow(ctx, `SELECT id FROM list_lists WHERE lower(email)=lower(?) AND enabled=1 AND ((owner_type='org' AND owner_id=?) OR (owner_type='user' AND owner_id IN (SELECT id FROM users WHERE enabled=1 AND account_status='active' AND verified=1 AND lower(email)=lower(?))))`, []any{canonical, orgID, s.authAddress}, &listID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !expand {
		return []string{canonical}, true, nil
	}
	addresses := make([]string, 0)
	err = s.backend.server.db.ReadUsersRows(ctx, `SELECT email FROM list_members WHERE list_id=? AND lower(COALESCE(delivery_mode,'enabled'))='enabled' ORDER BY lower(email),email`, []any{listID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var member string
			if err := rows.Scan(&member); err != nil {
				return err
			}
			canonicalMember, ok := canonicalNativeSMTPPath(strings.TrimSpace(member))
			if !ok || !strings.Contains(canonicalMember, "@") {
				return errors.New("mailing list contains an invalid address")
			}
			addresses = append(addresses, canonicalMember)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, false, err
	}
	return uniqueNativeSMTPRecipients(addresses), true, nil
}

func (s *Server) nativeSMTPPostmasterDomain(assigned map[string]struct{}) string {
	if s == nil || s.cfg == nil {
		return ""
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.cfg.Server.FQDN), "."))
	if !validNativeSMTPDomain(domain) {
		domain = ""
	}
	if len(assigned) == 0 {
		return domain
	}
	domains := make([]string, 0, len(assigned))
	for candidate := range assigned {
		if validNativeSMTPDomain(candidate) {
			domains = append(domains, candidate)
		}
	}
	sort.Strings(domains)
	if len(domains) == 0 {
		return ""
	}
	return domains[0]
}

func (s *Server) resolveNativeSMTPPostmaster(ctx context.Context, domain string) (database.AgentMailRecipientGroup, error) {
	return s.resolveNativeSMTPSystemAlias(ctx, "postmaster", domain)
}

func (s *Server) resolveNativeSMTPSystemAlias(ctx context.Context, name, domain string) (database.AgentMailRecipientGroup, error) {
	if s == nil || s.db == nil {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	var orgID int64
	err := s.db.ReadUsersRow(ctx, `SELECT org_id FROM mail_domains WHERE lower(domain)=lower(?) AND enabled=1 AND verification_status='verified'`, []any{domain}, &orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return database.AgentMailRecipientGroup{}, errNativeSMTPRecipientNotFound
	}
	if err != nil || orgID < 1 {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	aliases, err := s.loadSystemMailAliases(ctx)
	if err != nil {
		return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
	}
	for _, alias := range aliases {
		if !alias.Enabled || !strings.EqualFold(alias.Name, name) || len(alias.Destinations) == 0 {
			continue
		}
		destinations := make([]string, 0, len(alias.Destinations))
		for _, destination := range alias.Destinations {
			canonical, valid := canonicalNativeSMTPPath(strings.TrimSpace(destination))
			if !valid {
				return database.AgentMailRecipientGroup{}, errors.New("recipient unavailable")
			}
			destinations = append(destinations, canonical)
		}
		return database.AgentMailRecipientGroup{OrganizationID: orgID, Recipients: destinations}, nil
	}
	return database.AgentMailRecipientGroup{}, errNativeSMTPRecipientNotFound
}

func (s *Server) nativeSMTPHostedDomain(address string) (bool, error) {
	domain, valid := nativeSMTPRecipientDomain(address)
	if !valid || s.db == nil {
		return false, errors.New("hosted mail domain unavailable")
	}
	var exists int
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.db.ReadUsersRow(ctx, `SELECT 1 FROM mail_domains WHERE lower(domain)=lower(?)`, []any{domain}, &exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return exists == 1, err
}

func nativeSMTPPeerIP(conn *smtp.Conn) net.IP {
	if conn == nil || conn.Conn() == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(conn.Conn().RemoteAddr().String())
	if err != nil {
		return nil
	}
	return net.ParseIP(strings.SplitN(host, "%", 2)[0])
}

func (s *Server) nativeSMTPMailboxOrganization(address string) (int64, bool) {
	parts := strings.SplitN(address, "@", 2)
	if len(parts) != 2 || s.db == nil {
		return 0, false
	}
	var orgID int64
	var enabled int
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.db.ReadUsersRow(ctx, `SELECT d.org_id,m.enabled FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE lower(d.domain)=lower(?) AND lower(m.local_part)=lower(?) AND d.enabled=1 AND d.verification_status='verified'`, []any{parts[1], parts[0]}, &orgID, &enabled)
	return orgID, err == nil && orgID > 0 && enabled == 1
}

func (s *Server) authorizedRelayOrganization(peerIP net.IP, sender string) (int64, bool) {
	if peerIP == nil || s.db == nil {
		return 0, false
	}
	parts := strings.SplitN(sender, "@", 2)
	if len(parts) != 2 {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var orgID int64
	var domain string
	err := s.db.ReadUsersRow(ctx, `SELECT r.org_id,d.domain FROM org_trusted_relay_ips r JOIN mail_domains d ON d.id=r.domain_id WHERE r.ip_address=? AND r.org_id=d.org_id AND d.enabled=1 AND d.verification_status='verified' AND lower(d.domain)=lower(?)`, []any{peerIP.String(), parts[1]}, &orgID, &domain)
	if err != nil || orgID < 1 {
		return 0, false
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil || !resolvedIPMatches(addresses, peerIP) {
		return 0, false
	}
	return orgID, true
}

func (s *Server) authenticateSMTP(username, password string) bool {
	username, valid := canonicalNativeSMTPPath(username)
	if !valid || s.db == nil {
		return false
	}
	parts := strings.SplitN(username, "@", 2)
	var encoded string
	var enabled int
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.db.ReadUsersRow(ctx, `SELECT m.password,m.enabled FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE lower(d.domain)=lower(?) AND lower(m.local_part)=lower(?) AND d.enabled=1 AND d.verification_status='verified'`, []any{parts[1], parts[0]}, &encoded, &enabled)
	if err != nil || enabled != 1 {
		return false
	}
	valid, err = auth.VerifyPassword(encoded, password)
	return err == nil && valid
}

func (s *Server) authenticateAgentSMTP(username, password string) (string, map[string]struct{}, bool) {
	if s.db == nil || s.cfg == nil || username == "" || password == "" {
		return "", nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var agentID string
	var assignedDomains map[string]struct{}
	err := s.db.ReadUsersRows(ctx, `SELECT id,config_json FROM agents WHERE registered_at IS NOT NULL`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var candidateID, raw string
			if err := rows.Scan(&candidateID, &raw); err != nil {
				return err
			}
			var settings nativeSMTPAgentConfig
			if json.Unmarshal([]byte(raw), &settings) != nil || settings.RelayMode != "smtp_auth" || settings.SMTPUsername != username || settings.SMTPPasswordEncrypted == "" {
				continue
			}
			storedPassword, err := config.DecryptSecret(s.cfg.Server.Security.EncryptionKey, settings.SMTPPasswordEncrypted)
			if err != nil || subtle.ConstantTimeCompare([]byte(storedPassword), []byte(password)) != 1 {
				continue
			}
			domains := make(map[string]struct{}, len(settings.Domains))
			for _, domain := range settings.Domains {
				domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
				if domain != "" {
					domains[domain] = struct{}{}
				}
			}
			if len(domains) == 0 {
				continue
			}
			agentID, assignedDomains = candidateID, domains
			return nil
		}
		return rows.Err()
	})
	return agentID, assignedDomains, err == nil && agentID != ""
}

func (s *Server) authenticatedTrustedIPAgent(peerIP net.IP, domain string) (string, map[string]struct{}, bool) {
	if peerIP == nil || s.db == nil {
		return "", nil, false
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain != "" && !validNativeSMTPDomain(domain) {
		return "", nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type candidate struct {
		id      string
		domains map[string]struct{}
		domain  string
	}
	candidates := make([]candidate, 0, 2)
	peerMatches := 0
	err := s.db.ReadUsersRows(ctx, `SELECT id,config_json,ip_address FROM agents WHERE registered_at IS NOT NULL`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id, raw string
			var address sql.NullString
			if err := rows.Scan(&id, &raw, &address); err != nil {
				return err
			}
			if !address.Valid || net.ParseIP(strings.Trim(address.String, "[]")) == nil || !net.ParseIP(strings.Trim(address.String, "[]")).Equal(peerIP) {
				continue
			}
			peerMatches++
			var settings nativeSMTPAgentConfig
			if json.Unmarshal([]byte(raw), &settings) != nil || settings.RelayMode != "trusted_ip" {
				continue
			}
			domains := make(map[string]struct{}, len(settings.Domains))
			for _, assigned := range settings.Domains {
				assigned = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(assigned), "."))
				if assigned != "" {
					domains[assigned] = struct{}{}
				}
			}
			candidateDomain := domain
			if candidateDomain == "" {
				assigned := make([]string, 0, len(domains))
				for configured := range domains {
					assigned = append(assigned, configured)
				}
				sort.Strings(assigned)
				if len(assigned) > 0 {
					candidateDomain = assigned[0]
				}
			}
			if _, assigned := domains[candidateDomain]; assigned {
				candidates = append(candidates, candidate{id: id, domains: domains, domain: candidateDomain})
			}
		}
		return rows.Err()
	})
	if err != nil || peerMatches != 1 || len(candidates) != 1 {
		return "", nil, false
	}
	if _, authorized := s.authorizedRelayOrganization(peerIP, "agent@"+candidates[0].domain); !authorized {
		return "", nil, false
	}
	return candidates[0].id, candidates[0].domains, true
}

func validNativeSMTPDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 || strings.ContainsAny(domain, " \t\r\n\x00/@[]") {
		return false
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	return err == nil && strings.EqualFold(ascii, domain)
}

func nativeSMTPRecipientDomain(address string) (string, bool) {
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address {
		return "", false
	}
	parts := strings.SplitN(parsed.Address, "@", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return strings.ToLower(strings.TrimSuffix(parts[1], ".")), true
}

func (s *Server) startNativeSMTPListeners() error {
	if s.cfg == nil {
		return nil
	}
	profiles := []struct {
		name   string
		config config.SMTPListenerProfileConfig
	}{{"mx", s.cfg.Server.SMTP.MX}, {"submission", s.cfg.Server.SMTP.Submission}, {"smtps", s.cfg.Server.SMTP.SMTPS}}
	var tlsConfig *tls.Config
	for _, profile := range profiles {
		if profile.config.Enabled == nil || !bool(*profile.config.Enabled) {
			continue
		}
		if tlsConfig == nil {
			var err error
			tlsConfig, err = s.smtpTLSConfig()
			if err != nil {
				return fmt.Errorf("configure SMTP TLS for profile %s: %w", profile.name, err)
			}
			if tlsConfig == nil {
				return fmt.Errorf("SMTP listener profile %s requires a configured TLS certificate", profile.name)
			}
		}
		listener, err := nativeSMTPListen(profile.config.Address, profile.config.Port)
		if err != nil {
			return fmt.Errorf("listen on SMTP %s profile %s:%d: %w", profile.name, profile.config.Address, profile.config.Port, err)
		}
		active := newNativeSMTPServer(s, profile.name, "localhost", tlsConfig)
		s.nativeSMTPListeners = append(s.nativeSMTPListeners, nativeSMTPListener{profile: profile.name, server: active, listener: listener})
	}
	return nil
}

func (s *Server) serveNativeSMTP(active nativeSMTPListener) {
	log.Printf("[INFO] Listening on SMTP %s profile at %s", active.profile, active.listener.Addr())
	listener := active.listener
	if active.profile == "smtps" {
		listener = tls.NewListener(listener, active.server.TLSConfig)
	}
	err := active.server.Serve(listener)
	if err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("[ERROR] SMTP %s listener stopped: %v", active.profile, err)
	}
}

func (s *Server) smtpTLSConfig() (*tls.Config, error) {
	certificate := s.globalTLSCertificateSnapshot()
	if certificate == nil {
		var err error
		certificate, _, err = loadGlobalTLSCertificate(s.cfg)
		if err != nil {
			return nil, err
		}
	}
	manager := s.globalACMESnapshot()
	if certificate == nil && manager == nil && s.domains == nil {
		return nil, nil
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if certificate != nil {
		tlsConfig.Certificates = []tls.Certificate{*certificate}
	}
	tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if s.isGlobalACMEDomain(hello.ServerName) {
			if current := s.globalTLSCertificateSnapshot(); current != nil && current.Leaf != nil && current.Leaf.VerifyHostname(hello.ServerName) == nil {
				return current, nil
			}
			if s.cfg.Server.SSL.ACMEChallenge() == "dns-01" {
				issued, err := s.globalDNSCertificate(hello.Context())
				if err == nil && !certificateCoversDomains(issued, s.globalACMEDomainSnapshot()) {
					return nil, errors.New("global DNS-01 certificate does not cover the configured domains")
				}
				return issued, err
			}
			if active := s.globalACMESnapshot(); active != nil {
				issued, err := active.GetCertificate(hello)
				if err == nil {
					if publishErr := s.publishGlobalTLSCertificate(issued); publishErr != nil {
						return nil, publishErr
					}
					return issued, nil
				}
				if certificate != nil && certificate.Leaf != nil && certificate.Leaf.VerifyHostname(hello.ServerName) == nil {
					return certificate, nil
				}
				return nil, err
			}
		}
		if s.domains != nil {
			custom, err := s.domains.CertificateForClientHello(hello.Context(), hello)
			if err == nil {
				return custom, nil
			}
			if !errors.Is(err, customdomain.ErrNotFound) && !errors.Is(err, customdomain.ErrSSLUnavailable) {
				return nil, err
			}
		}
		if certificate != nil {
			return certificate, nil
		}
		return nil, errors.New("SMTP TLS certificate is unavailable for the requested host")
	}
	return tlsConfig, nil
}

func newNativeSMTPQueueID() string {
	var value [24]byte
	if _, err := rand.Read(value[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(value[:])
}

func newNativeSMTPServer(server *Server, profile, domain string, tlsConfig *tls.Config) *smtp.Server {
	backend := &nativeSMTPBackend{server: server, profile: profile}
	active := smtp.NewServer(backend)
	active.Domain = domain
	active.MaxMessageBytes = 10 * 1024 * 1024
	active.MaxRecipients = 100
	active.MaxLineLength = 512
	active.EnableSMTPUTF8 = true
	active.ReadTimeout = 5 * time.Minute
	active.WriteTimeout = 5 * time.Minute
	active.AllowInsecureAuth = false
	active.TLSConfig = tlsConfig
	return active
}

func nativeSMTPListen(address string, port int) (net.Listener, error) {
	listener, err := net.Listen("tcp", nativeSMTPListenAddress(address, port))
	if err != nil {
		return nil, err
	}
	return listener, nil
}

func nativeSMTPListenAddress(address string, port int) string {
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	}
	return net.JoinHostPort(address, fmt.Sprint(port))
}
