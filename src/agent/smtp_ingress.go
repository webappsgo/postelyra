package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/webappsgo/postelyra/src/mailrelay"
)

const agentSMTPMaxRecipients = 100

const maxAgentReceivedHeaderBytes = len("Received: from  (  ) by  with ESMTP id ; \r\n") + 3*253 + len("[IPv6:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]") + 38 + len("postelyra_") + 36 + len("_") + len("Mon, 02 Jan 2006 15:04:05 -0700")

type agentSMTPBackend struct {
	config   Config
	state    *State
	agentID  string
	logger   *AgentLogger
	mailWake chan<- struct{}
}

type agentSMTPSession struct {
	backend    *agentSMTPBackend
	connection *smtp.Conn
	sender     string
	recipients []string
}

type agentSMTPProtocolLogger struct {
	logger *AgentLogger
}

func newAgentSMTPServer(cfg Config, state *State, logger *AgentLogger, wake ...chan<- struct{}) (*smtp.Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.SMTP.Enabled {
		return nil, errors.New("agent SMTP listener is disabled")
	}
	if state == nil {
		return nil, errors.New("agent SMTP listener requires durable state")
	}
	agentID, err := state.Get("agent_id")
	if err != nil || !validAgentID(agentID) {
		return nil, errors.New("agent SMTP listener requires an enrolled identity")
	}
	domain := strings.TrimSpace(cfg.Identity.Hostname)
	if domain == "" {
		domain, err = hostName()
		if err != nil {
			return nil, errors.New("agent SMTP listener hostname is unavailable")
		}
	}
	if !validAgentSMTPHostname(domain) {
		return nil, errors.New("agent SMTP listener hostname is invalid")
	}
	cfg.Identity.Hostname = strings.ToLower(strings.TrimSuffix(domain, "."))
	backend := &agentSMTPBackend{config: cfg, state: state, agentID: agentID, logger: logger}
	if len(wake) != 0 {
		backend.mailWake = wake[0]
	}
	server := smtp.NewServer(backend)
	server.Domain = strings.ToLower(domain)
	server.MaxRecipients = agentSMTPMaxRecipients
	server.MaxMessageBytes = int64(mailrelay.MaxMessageBytes - maxAgentReceivedHeaderBytes)
	server.MaxLineLength = 512
	server.ReadTimeout = 5 * time.Minute
	server.WriteTimeout = 5 * time.Minute
	server.ErrorLog = agentSMTPProtocolLogger{logger: logger}
	if cfg.SMTP.TLS.CertFile != "" {
		certificate, err := tls.LoadX509KeyPair(cfg.SMTP.TLS.CertFile, cfg.SMTP.TLS.KeyFile)
		if err != nil {
			return nil, errors.New("agent SMTP STARTTLS certificate could not be loaded")
		}
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	}
	return server, nil
}

func (l agentSMTPProtocolLogger) Printf(_ string, _ ...interface{}) {
	if l.logger != nil {
		l.logger.Warn("SMTP connection ended with a protocol error")
	}
}

func (l agentSMTPProtocolLogger) Println(_ ...interface{}) {
	if l.logger != nil {
		l.logger.Warn("SMTP connection ended with a protocol error")
	}
}

func (b *agentSMTPBackend) NewSession(connection *smtp.Conn) (smtp.Session, error) {
	policy, err := b.state.BackupConfig()
	if err != nil {
		return nil, smtpPolicyUnavailableError()
	}
	if !agentSMTPSourceAllowed(policy, connection.Conn().RemoteAddr()) {
		return nil, smtpPolicyRejectedError()
	}
	return &agentSMTPSession{backend: b, connection: connection}, nil
}

func (s *agentSMTPSession) Reset() {
	s.sender = ""
	for i := range s.recipients {
		s.recipients[i] = ""
	}
	s.recipients = nil
}

func (s *agentSMTPSession) Logout() error {
	s.Reset()
	return nil
}

func (s *agentSMTPSession) Mail(from string, _ *smtp.MailOptions) error {
	if len(from) > 254 || strings.ContainsAny(from, "\r\n\x00") {
		return smtpInvalidSenderError()
	}
	s.sender = from
	s.recipients = nil
	return nil
}

func (s *agentSMTPSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if len(s.recipients) >= agentSMTPMaxRecipients {
		return smtpTooManyRecipientsError()
	}
	policy, err := s.backend.state.BackupConfig()
	if err != nil {
		return smtpPolicyUnavailableError()
	}
	if !agentSMTPSourceAllowed(policy, s.connection.Conn().RemoteAddr()) {
		return smtpPolicyRejectedError()
	}
	if !agentSMTPRecipientAssigned(policy.Domains, to) {
		return smtpRecipientRejectedError()
	}
	s.recipients = append(s.recipients, to)
	return nil
}

func (s *agentSMTPSession) Data(reader io.Reader) error {
	if len(s.recipients) == 0 {
		return smtpRecipientRejectedError()
	}
	policy, err := s.backend.state.BackupConfig()
	if err != nil {
		return smtpPolicyUnavailableError()
	}
	if !agentSMTPSourceAllowed(policy, s.connection.Conn().RemoteAddr()) {
		return smtpPolicyRejectedError()
	}
	for _, recipient := range s.recipients {
		if !agentSMTPRecipientAssigned(policy.Domains, recipient) {
			return smtpRecipientRejectedError()
		}
	}
	message, err := io.ReadAll(io.LimitReader(reader, mailrelay.MaxMessageBytes+1))
	if err != nil {
		return smtpTemporaryFailureError()
	}
	if len(message) == 0 || len(message) > mailrelay.MaxMessageBytes {
		return smtpMessageSizeError()
	}
	if _, err := mail.ReadMessage(bytes.NewReader(message)); err != nil {
		return smtpInvalidMessageError()
	}
	queueID, err := newAgentMailQueueID()
	if err != nil {
		return smtpTemporaryFailureError()
	}
	received, err := agentReceivedField(s.connection, s.backend.config.Identity.Hostname, s.backend.agentID, queueID, time.Now().UTC())
	if err != nil || len(received)+len(message) > mailrelay.MaxMessageBytes {
		return smtpMessageSizeError()
	}
	message = append(received, message...)
	if err := s.backend.state.EnqueueMail(queueID, s.sender, s.recipients, message, s.backend.config.Mail.SpoolMaxBytes, time.Now().UTC()); err != nil {
		if errors.Is(err, ErrMailSpoolFull) {
			return smtpSpoolFullError()
		}
		return smtpTemporaryFailureError()
	}
	if s.backend.mailWake != nil {
		select {
		case s.backend.mailWake <- struct{}{}:
		default:
		}
	}
	return nil
}

func agentSMTPSourceAllowed(policy BackupMXConfig, remote net.Addr) bool {
	if policy.Mail.Mode == "backup" {
		return true
	}
	address, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(address, "[]"))
	if ip == nil {
		return false
	}
	if ip.To4() != nil {
		ip = ip.To4()
	}
	if ip.IsPrivate() {
		return true
	}
	for _, source := range policy.Mail.TrustedSources {
		if trusted := net.ParseIP(source); trusted != nil && trusted.Equal(ip) {
			return true
		}
		_, network, err := net.ParseCIDR(source)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func agentSMTPRecipientAssigned(domains []string, address string) bool {
	if strings.EqualFold(strings.TrimSpace(address), "postmaster") {
		return len(domains) != 0
	}
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address {
		return false
	}
	separator := strings.LastIndexByte(parsed.Address, '@')
	if separator < 1 || separator == len(parsed.Address)-1 {
		return false
	}
	domain := strings.ToLower(strings.TrimSuffix(parsed.Address[separator+1:], "."))
	for _, assigned := range domains {
		if strings.EqualFold(domain, strings.TrimSuffix(assigned, ".")) {
			return true
		}
	}
	return false
}

func agentReceivedField(connection *smtp.Conn, receivingHost, agentID, queueID string, receivedAt time.Time) ([]byte, error) {
	remoteHost, _, err := net.SplitHostPort(connection.Conn().RemoteAddr().String())
	if err != nil {
		return nil, errors.New("SMTP peer address is invalid")
	}
	ip := net.ParseIP(strings.Trim(remoteHost, "[]"))
	if ip == nil {
		return nil, errors.New("SMTP peer address is not an IP address")
	}
	addressLiteral := "[" + ip.String() + "]"
	if ip.To4() == nil {
		addressLiteral = "[IPv6:" + ip.String() + "]"
	}
	helo := strings.TrimSpace(connection.Hostname())
	if !validAgentSMTPHostname(helo) {
		helo = "unknown"
	}
	if !validAgentSMTPHostname(receivingHost) {
		return nil, errors.New("SMTP receiving hostname is invalid")
	}
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	line := fmt.Sprintf("Received: from %s (%s %s) by %s with ESMTP id postelyra_%s_%s; %s\r\n", helo, helo, addressLiteral, strings.ToLower(receivingHost), agentID, queueID, receivedAt.UTC().Format(time.RFC1123Z))
	return []byte(line), nil
}

func validAgentSMTPHostname(hostname string) bool {
	if len(hostname) == 0 || len(hostname) > 253 || strings.ContainsAny(hostname, "\r\n\x00 []") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(hostname), "."), ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validAgentID(value string) bool {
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

func newAgentMailQueueID() (string, error) {
	value := make([]byte, 24)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return "queue_" + base64.RawURLEncoding.EncodeToString(value), nil
}

func smtpPolicyUnavailableError() error {
	return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Mail policy is temporarily unavailable"}
}

func smtpPolicyRejectedError() error {
	return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Source is not permitted for this Agent mode"}
}

func smtpInvalidSenderError() error {
	return &smtp.SMTPError{Code: 553, EnhancedCode: smtp.EnhancedCode{5, 1, 7}, Message: "Sender address is invalid"}
}

func smtpTooManyRecipientsError() error {
	return &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 5, 3}, Message: "Too many recipients"}
}

func smtpRecipientRejectedError() error {
	return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "Recipient is not assigned to this Agent"}
}

func smtpTemporaryFailureError() error {
	return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Message could not be durably queued"}
}

func smtpMessageSizeError() error {
	return &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Message size exceeds the permitted limit"}
}

func smtpInvalidMessageError() error {
	return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 6, 0}, Message: "Message format is invalid"}
}

func smtpSpoolFullError() error {
	return &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 3, 1}, Message: "Agent mail spool is full"}
}
