package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	smtp "github.com/emersion/go-smtp"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

func TestNativeSMTPRejectsUnauthenticatedRelay(t *testing.T) {
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: &Server{}, profile: "mx"}}
	if err := session.Rcpt("outside@example.net", nil); err == nil {
		t.Fatal("MX listener accepted an unverified external recipient")
	}
	if mechanisms := session.AuthMechanisms(); len(mechanisms) != 0 {
		t.Fatalf("MX listener advertised AUTH mechanisms: %#v", mechanisms)
	}
	if _, err := session.Auth("PLAIN"); err == nil {
		t.Fatal("MX listener enabled SMTP AUTH")
	}
}

func TestNativeSMTPSubmissionRequiresAuthenticationBeforeMail(t *testing.T) {
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: &Server{}, profile: "submission"}}
	if err := session.Mail("sender@example.net", nil); err == nil {
		t.Fatal("submission listener accepted MAIL before SMTP AUTH")
	}
}

func TestNativeSMTPSubmissionRejectsSenderSpoofing(t *testing.T) {
	session := &nativeSMTPSession{
		backend:       &nativeSMTPBackend{server: &Server{}, profile: "submission"},
		authenticated: true,
		authAddress:   "mailbox@example.org",
	}
	if err := session.Mail("other@example.org", nil); err == nil {
		t.Fatal("submission listener accepted an envelope sender outside the authenticated mailbox")
	}
	if err := session.Mail("mailbox@example.org", nil); err != nil {
		t.Fatalf("submission listener rejected the authenticated mailbox sender: %v", err)
	}
}

func TestNativeSMTPAuthenticatedSubmissionCanRelayExternalRecipients(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','org',3,1,'verified')`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,1,'sender','hash',1)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	session := &nativeSMTPSession{
		backend:       &nativeSMTPBackend{server: s, profile: "submission"},
		authenticated: true,
		authAddress:   "sender@example.test",
	}
	if err := session.Mail("sender@example.test", nil); err != nil {
		t.Fatalf("authenticated mailbox could not begin submission: %v", err)
	}
	if err := session.Rcpt("recipient@example.net", nil); err != nil {
		t.Fatalf("authenticated mailbox could not submit to an external recipient: %v", err)
	}
	if len(session.recipients) != 1 || session.relayOrgID != 3 {
		t.Fatalf("external submission state = recipients %#v, org %d", session.recipients, session.relayOrgID)
	}
}

func TestNativeSMTPUnauthenticatedMXCannotRelayExternalRecipients(t *testing.T) {
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: &Server{}, profile: "mx"}}
	if err := session.Mail("sender@example.net", nil); err != nil {
		t.Fatalf("MAIL command failed before recipient authorization: %v", err)
	}
	if err := session.Rcpt("recipient@example.org", nil); err == nil {
		t.Fatal("unauthenticated MX session accepted an external recipient")
	}
}

func TestNativeSMTPTrustedRelayRequiresVerifiedDomainAndCurrentAddress(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'localhost','org',3,1,'verified')`,
		`INSERT INTO org_trusted_relay_ips (org_id,domain_id,ip_address,created_by) VALUES (3,1,'127.0.0.1',7)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if orgID, authorized := s.authorizedRelayOrganization(net.ParseIP("127.0.0.1"), "sender@localhost"); !authorized || orgID != 3 {
		t.Fatalf("currently verified trusted relay = org %d, authorized %v", orgID, authorized)
	}
	if orgID, authorized := s.authorizedRelayOrganization(net.ParseIP("127.0.0.2"), "sender@localhost"); authorized || orgID != 0 {
		t.Fatalf("untrusted peer relay = org %d, authorized %v", orgID, authorized)
	}
	if _, err := testUsersStore(t, s.db).Exec(`UPDATE mail_domains SET verification_status='pending' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if orgID, authorized := s.authorizedRelayOrganization(net.ParseIP("127.0.0.1"), "sender@localhost"); authorized || orgID != 0 {
		t.Fatalf("unverified domain relay = org %d, authorized %v", orgID, authorized)
	}
}

func TestNativeSMTPTrustedIPAgentRequiresUniqueEnrolledAuthorizedPeer(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'localhost','org',3,1,'verified')`,
		`INSERT INTO org_trusted_relay_ips (org_id,domain_id,ip_address,created_by) VALUES (3,1,'127.0.0.1',7)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	addAgent := func(id, name string) {
		t.Helper()
		token, err := testUsersStore(t, s.db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix) VALUES('agent',3,?,?,?)`, name, name+"-hash", name)
		if err != nil {
			t.Fatal(err)
		}
		tokenID, err := token.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		configuration, err := json.Marshal(nativeSMTPAgentConfig{Domains: []string{"localhost"}, RelayMode: "trusted_ip"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO agents(id,name,scope,owner_id,token_id,status,ip_address,registered_at,config_json) VALUES(?,?, 'org','3',?,'online','127.0.0.1',1,?)`, id, name, tokenID, string(configuration)); err != nil {
			t.Fatal(err)
		}
	}
	firstID := "01234567-89ab-cdef-0123-456789abcdef"
	addAgent(firstID, "relay-one")
	if got, domains, ok := s.authenticatedTrustedIPAgent(net.ParseIP("127.0.0.1"), "localhost"); !ok || got != firstID || len(domains) != 1 {
		t.Fatalf("unique authorized Agent = %q, %#v, %v", got, domains, ok)
	}
	if got, _, ok := s.authenticatedTrustedIPAgent(net.ParseIP("127.0.0.1"), ""); !ok || got != firstID {
		t.Fatalf("unique authorized Agent for unqualified Postmaster = %q, %v", got, ok)
	}
	addAgent("11234567-89ab-cdef-0123-456789abcdef", "relay-two")
	if got, _, ok := s.authenticatedTrustedIPAgent(net.ParseIP("127.0.0.1"), "localhost"); ok || got != "" {
		t.Fatalf("ambiguous trusted peer asserted Agent identity %q, %v", got, ok)
	}
}

func TestNativeSMTPAgentPostmasterUsesCanonicalAssignedDomain(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	s.cfg.Server.FQDN = "z.example.test"
	domain := s.nativeSMTPPostmasterDomain(map[string]struct{}{"a.example.test": {}, "z.example.test": {}})
	if domain != "a.example.test" {
		t.Fatalf("Agent unqualified Postmaster domain = %q, want lexically first assigned domain", domain)
	}
}

func TestNativeSMTPPostmasterRoutesThroughSystemAliasForVerifiedDomains(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	s.cfg.Server.FQDN = "example.test"
	s.cfg.Server.Contact.Admin.Email = "operator@example.net"
	s.cfg.Server.Security.EncryptionKeyVersion = 1
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','org',3,1,'verified')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (2,3,'pending.test','org',3,1,'pending')`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,1,'postmaster','hash',1)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	group, err := s.resolveNativeSMTPRecipient("postmaster@example.test")
	if err != nil {
		t.Fatalf("verified-domain Postmaster was rejected: %v", err)
	}
	if group.OrganizationID != 3 || len(group.Recipients) != 1 || group.Recipients[0] != "operator@example.net" {
		t.Fatalf("Postmaster route = %#v, want Organization 3 and operator destination", group)
	}
	unqualified, err := s.resolveNativeSMTPRecipient("Postmaster")
	if err != nil || unqualified.OrganizationID != 3 || len(unqualified.Recipients) != 1 || unqualified.Recipients[0] != "operator@example.net" {
		t.Fatalf("unqualified Postmaster route = %#v, err %v", unqualified, err)
	}
	for _, address := range []string{"root@example.test", "administrator@example.test"} {
		group, err := s.resolveNativeSMTPRecipient(address)
		if err != nil || group.OrganizationID != 3 || len(group.Recipients) != 1 || group.Recipients[0] != "operator@example.net" {
			t.Fatalf("system alias route for %s = %#v, err %v", address, group, err)
		}
	}
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: s, profile: "mx"}}
	if err := session.Mail("sender@outside.test", nil); err != nil {
		t.Fatalf("inbound sender was rejected: %v", err)
	}
	if err := session.Rcpt("postmaster@example.test", nil); err != nil {
		t.Fatalf("verified-domain Postmaster recipient was rejected: %v", err)
	}
	if err := session.Data(strings.NewReader("From: sender@outside.test\r\n\r\nmessage\r\n")); err != nil {
		t.Fatalf("Postmaster message could not enter durable delivery: %v", err)
	}
	unqualifiedSession := &nativeSMTPSession{backend: &nativeSMTPBackend{server: s, profile: "mx"}}
	if err := unqualifiedSession.Mail("sender@outside.test", nil); err != nil {
		t.Fatalf("unqualified Postmaster sender was rejected: %v", err)
	}
	if err := unqualifiedSession.Rcpt("Postmaster", nil); err != nil {
		t.Fatalf("unqualified Postmaster recipient was rejected: %v", err)
	}
	if err := unqualifiedSession.Data(strings.NewReader("From: sender@outside.test\r\n\r\nmessage\r\n")); err != nil {
		t.Fatalf("unqualified Postmaster message could not enter durable delivery: %v", err)
	}
	var envelopeTo string
	if err := s.db.ReadUsersRow(context.Background(), `SELECT envelope_to FROM mail_native_queue LIMIT 1`, nil, &envelopeTo); err != nil {
		t.Fatalf("queued Postmaster recipients could not be loaded: %v", err)
	}
	if envelopeTo != `["operator@example.net"]` {
		t.Fatalf("queued Postmaster envelope recipients = %s, want operator destination", envelopeTo)
	}
	if _, err := s.resolveNativeSMTPRecipient("postmaster@pending.test"); err == nil {
		t.Fatal("Postmaster was accepted for an unverified mail domain")
	}
}

func TestNativeSMTPExpandsOrganizationAliasesAndMailboxForwards(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','org',3,1,'verified')`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,1,'inbox','hash',1)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (2,3,1,'archive','hash',1)`,
		`INSERT INTO mail_aliases (org_id,domain_id,source,destination,enabled) VALUES (3,1,'team@example.test','inbox@example.test',1)`,
		`INSERT INTO mail_forwards (org_id,mailbox_id,forward_to,keep_local,enabled) VALUES (3,1,'archive@example.test,external@example.net',1,1)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	group, err := s.resolveNativeSMTPRecipient("team@example.test")
	if err != nil {
		t.Fatalf("alias and forward expansion failed: %v", err)
	}
	want := []string{"inbox@example.test", "archive@example.test", "external@example.net"}
	if group.OrganizationID != 3 || strings.Join(group.Recipients, ",") != strings.Join(want, ",") {
		t.Fatalf("expanded delivery group = %#v, want org 3 and %v", group, want)
	}
	if _, err := testUsersStore(t, s.db).Exec(`UPDATE mail_forwards SET keep_local=0 WHERE mailbox_id=1`); err != nil {
		t.Fatal(err)
	}
	group, err = s.resolveNativeSMTPRecipient("inbox@example.test")
	if err != nil {
		t.Fatalf("forward-only delivery failed: %v", err)
	}
	want = []string{"archive@example.test", "external@example.net"}
	if strings.Join(group.Recipients, ",") != strings.Join(want, ",") {
		t.Fatalf("forward-only delivery group = %#v, want %v", group, want)
	}
}

func TestNativeSMTPAuthenticatedVerificationIsAccountAndOrganizationScoped(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (4,'other','Other','private',8)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','org',3,1,'verified')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (2,4,'other.test','org',4,1,'verified')`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,1,'sender','hash',1)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (2,3,1,'coworker','hash',1)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (3,4,2,'private','hash',1)`,
		`INSERT INTO users (id,username,email,account_status,enabled,verified) VALUES (8,'list-owner','sender@example.test','active',1,1)`,
		`INSERT INTO list_lists (id,owner_type,owner_id,name,email,enabled) VALUES (1,'org',3,'Team','team@example.test',1)`,
		`INSERT INTO list_lists (id,owner_type,owner_id,name,email,enabled) VALUES (2,'user',8,'Private','private-list@example.test',1)`,
		`INSERT INTO list_members (list_id,email,delivery_mode) VALUES (1,'member@example.net','enabled')`,
		`INSERT INTO list_members (list_id,email,delivery_mode) VALUES (1,'disabled@example.net','disabled')`,
		`INSERT INTO list_members (list_id,email,delivery_mode) VALUES (2,'personal@example.net','enabled')`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: s, profile: "submission"}, authenticated: true, authAddress: "sender@example.test"}
	for _, address := range []string{"sender@example.test", "coworker@example.test", "team@example.test", "private-list@example.test"} {
		got, verified, err := session.Verify(address, false)
		if err != nil || !verified || len(got) != 1 || !strings.EqualFold(got[0], address) {
			t.Fatalf("VRFY %s = (%v, %v, %v), want a scoped result", address, got, verified, err)
		}
	}
	if got, verified, err := session.Verify("private@other.test", false); err != nil || verified || len(got) != 0 {
		t.Fatalf("out-of-Organization VRFY = (%v, %v, %v), want no result", got, verified, err)
	}
	got, verified, err := session.Verify("team@example.test", true)
	if err != nil || !verified || strings.Join(got, ",") != "member@example.net" {
		t.Fatalf("Organization EXPN = (%v, %v, %v), want only enabled members", got, verified, err)
	}
	got, verified, err = session.Verify("private-list@example.test", true)
	if err != nil || !verified || strings.Join(got, ",") != "personal@example.net" {
		t.Fatalf("account EXPN = (%v, %v, %v), want its account-owned list members", got, verified, err)
	}
	session.authenticated = false
	if got, verified, err := session.Verify("coworker@example.test", false); err != nil || verified || len(got) != 0 {
		t.Fatalf("unauthenticated VRFY = (%v, %v, %v), want no result", got, verified, err)
	}
	session.authenticated, session.agentID = true, "01234567-89ab-cdef-0123-456789abcdef"
	if got, verified, err := session.Verify("sender@example.test", false); err != nil || verified || len(got) != 0 {
		t.Fatalf("Agent VRFY = (%v, %v, %v), want no mailbox result", got, verified, err)
	}
}

func TestNativeSMTPAuthenticatedVerificationWireRequiresSTARTTLS(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	passwordHash, err := auth.HashPassword("wire-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','org',3,1,'verified')`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,1,'sender',?,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (2,3,1,'coworker',?,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO list_lists (id,owner_type,owner_id,name,email,enabled) VALUES (1,'org',3,'Team','team@example.test',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO list_members (list_id,email,delivery_mode) VALUES (1,'member@example.net','enabled')`); err != nil {
		t.Fatal(err)
	}

	certificateSource := httptest.NewTLSServer(nil)
	certificate := certificateSource.TLS.Certificates[0]
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(leaf)
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}}
	certificateSource.Close()
	active := newNativeSMTPServer(s, "submission", "mail.example.test", tlsConfig)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = active.Serve(listener) }()
	t.Cleanup(func() { _ = active.Close() })

	connection, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	reader := bufio.NewReader(connection)
	readReply := func() (string, error) {
		var response strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return response.String(), readErr
			}
			response.WriteString(line)
			if len(line) < 4 || line[3] != '-' {
				return response.String(), nil
			}
		}
	}
	command := func(value string) string {
		t.Helper()
		if _, writeErr := connection.Write([]byte(value + "\r\n")); writeErr != nil {
			t.Fatal(writeErr)
		}
		response, readErr := readReply()
		if readErr != nil {
			t.Fatalf("read response to %q: %v", value, readErr)
		}
		return response
	}
	if reply, err := readReply(); err != nil || !strings.HasPrefix(reply, "220 ") {
		t.Fatalf("SMTP greeting = %q, err=%v", reply, err)
	}
	if reply := command("EHLO client.example.test"); !strings.Contains(reply, "STARTTLS") {
		t.Fatalf("submission EHLO did not advertise STARTTLS: %q", reply)
	}
	if reply := command("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00sender@example.test\x00wire-password"))); !strings.HasPrefix(reply, "523 ") {
		t.Fatalf("cleartext AUTH reply = %q, want 523", reply)
	}
	if reply := command("STARTTLS"); !strings.HasPrefix(reply, "220 ") {
		t.Fatalf("STARTTLS reply = %q", reply)
	}
	secureConnection := tls.Client(connection, &tls.Config{RootCAs: rootCAs, ServerName: "example.com"})
	if err := secureConnection.Handshake(); err != nil {
		t.Fatalf("STARTTLS handshake: %v", err)
	}
	connection = secureConnection
	reader = bufio.NewReader(connection)
	if reply := command("EHLO client.example.test"); !strings.HasPrefix(reply, "250-") {
		t.Fatalf("TLS EHLO reply = %q", reply)
	}
	if reply := command("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00sender@example.test\x00wire-password"))); !strings.HasPrefix(reply, "235 ") {
		t.Fatalf("TLS AUTH reply = %q", reply)
	}
	if reply := command("VRFY coworker@example.test"); !strings.HasPrefix(reply, "250 ") || !strings.Contains(reply, "coworker@example.test") {
		t.Fatalf("scoped VRFY reply = %q", reply)
	}
	if reply := command("VRFY missing@other.test"); !strings.HasPrefix(reply, "252 ") {
		t.Fatalf("out-of-scope VRFY reply = %q, want privacy-preserving 252", reply)
	}
	if reply := command("EXPN team@example.test"); !strings.Contains(reply, "member@example.net") {
		t.Fatalf("scoped EXPN reply = %q", reply)
	}
}

func TestNativeSMTPWireEnforcesTrustedRelayAndLocalDelivery(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'localhost','org',3,1,'verified')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (2,3,'example.test','org',3,1,'verified')`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,2,'user','hash',1)`,
		`INSERT INTO org_trusted_relay_ips (org_id,domain_id,ip_address,created_by) VALUES (3,1,'127.0.0.1',7)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	active := newNativeSMTPServer(s, "mx", "mail.example.test", nil)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = active.Serve(listener) }()
	t.Cleanup(func() { _ = active.Close() })
	transact := func(sender, recipient string, wantAccepted bool) {
		t.Helper()
		connection, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		readReply := func() string {
			t.Helper()
			var reply string
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				reply += line
				if len(line) < 4 || line[3] != '-' {
					return reply
				}
			}
		}
		if reply := readReply(); !strings.HasPrefix(reply, "220 ") {
			t.Fatalf("SMTP greeting = %q, want 220", reply)
		}
		for _, command := range []string{"EHLO client.example.test", "MAIL FROM:<" + sender + ">"} {
			if _, err := connection.Write([]byte(command + "\r\n")); err != nil {
				t.Fatal(err)
			}
			if reply := readReply(); !strings.HasPrefix(reply, "250") {
				t.Fatalf("%s returned %q, want 250", command, reply)
			}
		}
		if _, err := connection.Write([]byte("RCPT TO:<" + recipient + ">\r\n")); err != nil {
			t.Fatal(err)
		}
		reply := readReply()
		accepted := strings.HasPrefix(reply, "250")
		if accepted != wantAccepted {
			t.Fatalf("RCPT TO:<%s> returned %q, accepted=%v, want %v", recipient, reply, accepted, wantAccepted)
		}
	}
	transact("sender@localhost", "recipient@example.net", true)
	transact("sender@outside.test", "user@example.test", true)
	transact("sender@outside.test", "recipient@example.net", false)
}

func TestNativeSMTPPathLimitMatchesRFC5321MailboxPath(t *testing.T) {
	valid := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if len(valid) != 254 {
		t.Fatalf("test mailbox path length = %d, want 254", len(valid))
	}
	if !validNativeSMTPPath(valid) {
		t.Fatal("server rejected the maximum-length RFC 5321 mailbox path")
	}
	if validNativeSMTPPath(valid + "a") {
		t.Fatal("server accepted a mailbox path longer than the RFC 5321 maximum")
	}
	if validNativeSMTPPath("recipient@example.test\r\nRCPT TO:<attacker@example.test>") {
		t.Fatal("server accepted a mailbox path containing a command line break")
	}
}

func TestNativeSMTPCanonicalizesInternationalizedMailboxDomains(t *testing.T) {
	got, valid := canonicalNativeSMTPPath("usér@bücher.example")
	if !valid {
		t.Fatal("server rejected a valid SMTPUTF8 mailbox path")
	}
	if got != "usér@xn--bcher-kva.example" {
		t.Fatalf("canonical mailbox path = %q, want %q", got, "usér@xn--bcher-kva.example")
	}
	active := newNativeSMTPServer(&Server{}, "mx", "mail.example.test", nil)
	if !active.EnableSMTPUTF8 {
		t.Fatal("SMTPUTF8 was not enabled on the native SMTP server")
	}
}

func TestNativeSMTPRequiresSMTPUTF8ForInternationalizedPaths(t *testing.T) {
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: &Server{}, profile: "mx"}}
	if err := session.Mail("usér@bücher.example", nil); err == nil {
		t.Fatal("server accepted an internationalized sender without the SMTPUTF8 parameter")
	}
	if err := session.Mail("sender@example.test", nil); err != nil {
		t.Fatalf("server rejected an ASCII sender: %v", err)
	}
	if err := session.Rcpt("usér@bücher.example", nil); err == nil || !strings.Contains(err.Error(), "SMTPUTF8") {
		t.Fatalf("recipient without SMTPUTF8 returned %v, want an SMTPUTF8 error", err)
	}
	if err := session.Mail("sender@example.test", &smtp.MailOptions{UTF8: true}); err != nil {
		t.Fatalf("server rejected SMTPUTF8 on MAIL: %v", err)
	}
	if !session.smtpUTF8 {
		t.Fatal("server did not retain the SMTPUTF8 MAIL parameter for RCPT")
	}
	if err := session.Rcpt("usér@bücher.example", nil); err == nil {
		t.Fatal("server accepted an unhosted SMTPUTF8 recipient")
	}
}

func TestNativeSMTPEnforcesRFCMessageLineLength(t *testing.T) {
	if !validNativeSMTPDataLines([]byte("Subject: ok\r\n\r\nbody\r\n")) {
		t.Fatal("server rejected valid CRLF-terminated message lines")
	}
	if !validNativeSMTPDataLines([]byte(strings.Repeat("x", 998) + "\r\n")) {
		t.Fatal("server rejected a message line at the 1000-octet limit")
	}
	if validNativeSMTPDataLines([]byte(strings.Repeat("x", 999) + "\r\n")) {
		t.Fatal("server accepted a message line longer than 1000 octets including CRLF")
	}
	if validNativeSMTPDataLines([]byte("Subject: bad\n\nbody\n")) {
		t.Fatal("server accepted message lines without CRLF framing")
	}
}

func TestNativeSMTPAgentCredentialsPreserveSenderAndRestrictRecipients(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','org',3,1,'verified')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (2,3,'other.test','org',3,1,'verified')`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,1,'user','hash',1)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (2,3,2,'user','hash',1)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	secret, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, "agent-password")
	if err != nil {
		t.Fatal(err)
	}
	token, err := testUsersStore(t, s.db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix) VALUES('agent',3,'agent','smtp-test-token','smtp')`)
	if err != nil {
		t.Fatal(err)
	}
	tokenID, err := token.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := json.Marshal(nativeSMTPAgentConfig{Domains: []string{"example.test"}, RelayMode: "smtp_auth", SMTPUsername: "agent-relay", SMTPPasswordEncrypted: secret})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO agents(id,name,scope,owner_id,token_id,status,registered_at,config_json) VALUES('agent-1','agent','org','3',?,'online',1,?)`, tokenID, string(configuration)); err != nil {
		t.Fatal(err)
	}
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: s, profile: "submission"}}
	authenticator, err := session.Auth("PLAIN")
	if err != nil {
		t.Fatal(err)
	}
	_, done, err := authenticator.Next([]byte("\x00agent-relay\x00agent-password"))
	if err != nil || !done {
		t.Fatalf("Agent SMTP authentication: done=%v err=%v", done, err)
	}
	if err := session.Mail("sender@outside.test", nil); err != nil {
		t.Fatalf("Agent SMTP authentication rejected the preserved original sender: %v", err)
	}
	if err := session.Rcpt("user@example.test", nil); err != nil {
		t.Fatalf("Agent SMTP authentication rejected an assigned verified recipient: %v", err)
	}
	if err := session.Rcpt("user@other.test", nil); err == nil {
		t.Fatal("Agent SMTP authentication accepted an unassigned domain recipient")
	}
	session.agentDomains = map[string]struct{}{}
	if err := session.Data(strings.NewReader("From: sender@outside.test\r\n\r\nmessage\r\n")); err == nil {
		t.Fatal("Agent SMTP transaction bypassed the assigned-domain check at DATA")
	}
}

func TestNativeSMTPAgentHandoffDeduplicatesAuthenticatedQueueIdentity(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	s.cfg.Server.Security.EncryptionKeyVersion = 1
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','org',3,1,'verified')`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,enabled) VALUES (1,3,1,'user','hash',1)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	agentID := "01234567-89ab-cdef-0123-456789abcdef"
	queueID := "queue_" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("q", 24)))
	message := []byte("Received: from client.example.test (client.example.test [203.0.113.7]) by agent.example.test with ESMTP id postelyra_" + agentID + "_" + queueID + "; Tue, 23 Dec 2026 12:00:00 +0000\r\nFrom: sender@outside.test\r\n\r\nmessage\r\n")
	session := &nativeSMTPSession{
		backend:       &nativeSMTPBackend{server: s, profile: "submission"},
		authenticated: true,
		agentID:       agentID,
		agentDomains:  map[string]struct{}{"example.test": {}},
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := session.Mail("sender@outside.test", nil); err != nil {
			t.Fatalf("Agent MAIL attempt %d: %v", attempt+1, err)
		}
		if err := session.Rcpt("user@example.test", nil); err != nil {
			t.Fatalf("Agent RCPT attempt %d: %v", attempt+1, err)
		}
		if err := session.Data(strings.NewReader(string(message))); !nativeSMTPTestDurableAgentAck(err) {
			t.Fatalf("Agent DATA attempt %d did not return a durable acknowledgement: %v", attempt+1, err)
		}
		session.Reset()
	}
	var handoffs, queued int
	if err := s.db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_agent_handoffs WHERE agent_id=? AND queue_id=?`, []any{agentID, queueID}, &handoffs); err != nil {
		t.Fatal(err)
	}
	if err := s.db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_native_queue WHERE org_id=?`, []any{3}, &queued); err != nil {
		t.Fatal(err)
	}
	if handoffs != 1 || queued != 1 {
		t.Fatalf("Agent handoff records = %d, queued messages = %d, want one of each", handoffs, queued)
	}
	failureQueueID := "queue_" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("f", 24)))
	failureMessage := []byte("Received: from client.example.test by agent.example.test with ESMTP id postelyra_" + agentID + "_" + failureQueueID + "; Tue, 23 Dec 2026 12:00:00 +0000\r\nFrom: sender@outside.test\r\n\r\nmessage\r\n")
	for attempt := 0; attempt < 2; attempt++ {
		failureSession := &nativeSMTPSession{backend: &nativeSMTPBackend{server: s, profile: "submission"}, authenticated: true, agentID: agentID, agentDomains: map[string]struct{}{"example.test": {}}}
		if err := failureSession.Mail("sender@outside.test", nil); err != nil {
			t.Fatal(err)
		}
		if err := failureSession.Rcpt("user@example.test", nil); err != nil {
			t.Fatal(err)
		}
		if err := failureSession.Rcpt("missing@example.test", nil); err != nil {
			t.Fatalf("Agent RCPT did not defer assigned mailbox failure until DATA: %v", err)
		}
		ack := failureSession.Data(strings.NewReader(string(failureMessage)))
		if !nativeSMTPTestAckDisposition(ack, "dsn_queued") {
			t.Fatalf("Agent permanent-failure acknowledgement = %v", ack)
		}
	}
	var dsnJobs, originalQueues int
	if err := s.db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_agent_dsn_jobs WHERE agent_id=? AND queue_id=? AND status='queued'`, []any{agentID, failureQueueID}, &dsnJobs); err != nil {
		t.Fatal(err)
	}
	if err := s.db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_native_queue WHERE org_id=?`, []any{3}, &originalQueues); err != nil {
		t.Fatal(err)
	}
	if dsnJobs != 1 || originalQueues != 2 {
		t.Fatalf("mixed Agent handoff created %d DSN jobs and %d original queues, want one and two", dsnJobs, originalQueues)
	}
}

func nativeSMTPTestDurableAgentAck(err error) bool {
	var response *smtp.SMTPError
	return errors.As(err, &response) && response.Code == 250 && strings.Contains(response.Message, "postelyra-agent-ack")
}

func nativeSMTPTestAckDisposition(err error, disposition string) bool {
	var response *smtp.SMTPError
	return errors.As(err, &response) && response.Code == 250 && strings.HasSuffix(response.Message, " "+disposition)
}

func TestNativeSMTPSubmissionAdvertisesPlainAuth(t *testing.T) {
	session := &nativeSMTPSession{backend: &nativeSMTPBackend{server: &Server{}, profile: "submission"}}
	mechanisms := session.AuthMechanisms()
	if len(mechanisms) != 1 || mechanisms[0] != "PLAIN" {
		t.Fatalf("submission AUTH mechanisms = %#v, want [PLAIN]", mechanisms)
	}
}

func TestNativeSMTPVRFYAndEXPNReturnPrivacyPreserving252(t *testing.T) {
	active := newNativeSMTPServer(&Server{}, "mx", strings.Repeat("m", 600), nil)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = active.Serve(listener) }()
	t.Cleanup(func() { _ = active.Close() })
	connection, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	reader := bufio.NewReader(connection)
	readReply := func() string {
		t.Helper()
		var lines []string
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if len(line) > 512 {
				t.Fatalf("SMTP reply line has %d octets, exceeds 512", len(line))
			}
			if len(line) < 4 {
				t.Fatalf("malformed SMTP reply line %q", line)
			}
			lines = append(lines, line)
			if line[3] != '-' {
				return strings.Join(lines, "")
			}
		}
	}
	if reply := readReply(); !strings.HasPrefix(reply, "220 ") {
		t.Fatalf("SMTP greeting = %q, want 220", reply)
	}
	if _, err := connection.Write([]byte("EHLO client.example.test\r\n")); err != nil {
		t.Fatal(err)
	}
	capabilities := readReply()
	if !strings.HasPrefix(capabilities, "250-") || !strings.Contains(capabilities, "8BITMIME") || !strings.Contains(capabilities, "SIZE 10485760") {
		t.Fatalf("EHLO capabilities = %q, want 8BITMIME and SIZE 10485760", capabilities)
	}
	for _, unsupported := range []string{"BINARYMIME", "DSN", "REQUIRETLS", "RRVS", "DELIVERBY", "MT-PRIORITY"} {
		if strings.Contains(capabilities, unsupported) {
			t.Errorf("EHLO advertised disabled extension %q: %q", unsupported, capabilities)
		}
	}
	for _, command := range []string{"EXPN private-list", "VRFY user@example.test"} {
		if _, err := connection.Write([]byte(command + "\r\n")); err != nil {
			t.Fatal(err)
		}
		if reply := readReply(); !strings.HasPrefix(reply, "252 ") {
			t.Errorf("%s reply = %q, want privacy-preserving 252", command, reply)
		}
	}
	if _, err := connection.Write([]byte("QUIT\r\n")); err != nil {
		t.Fatal(err)
	}
	if reply := readReply(); !strings.HasPrefix(reply, "221 ") {
		t.Fatalf("QUIT reply = %q, want 221", reply)
	}
}

func TestNativeSMTPUsesRFCLineAndRecipientLimits(t *testing.T) {
	active := newNativeSMTPServer(&Server{}, "mx", "mail.example.test", nil)
	if active.MaxLineLength != 512 {
		t.Fatalf("SMTP command line limit = %d, want 512 octets including CRLF", active.MaxLineLength)
	}
	if active.MaxRecipients < 100 {
		t.Fatalf("SMTP recipient limit = %d, want at least 100", active.MaxRecipients)
	}
	if active.MaxMessageBytes < 64*1024 {
		t.Fatalf("SMTP message limit = %d, want at least 65536 octets", active.MaxMessageBytes)
	}
}

func TestNativeSMTPListenAddressFormatsIPv6Once(t *testing.T) {
	tests := []struct {
		address string
		want    string
	}{
		{address: "::", want: "[::]:25"},
		{address: "[::]", want: "[::]:25"},
		{address: "127.0.0.1", want: "127.0.0.1:25"},
	}
	for _, test := range tests {
		if got := nativeSMTPListenAddress(test.address, 25); got != test.want {
			t.Errorf("nativeSMTPListenAddress(%q, 25) = %q, want %q", test.address, got, test.want)
		}
	}
}

func TestNativeSMTPReceivedPeerUsesRFCAddressLiteral(t *testing.T) {
	tests := []struct {
		name string
		addr net.Addr
		want string
	}{
		{name: "IPv4", addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.4"), Port: 25}, want: "[192.0.2.4]"},
		{name: "IPv6", addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::4"), Port: 25}, want: "[IPv6:2001:db8::4]"},
		{name: "missing", want: "unknown"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeSMTPReceivedPeer(test.addr); got != test.want {
				t.Fatalf("nativeSMTPReceivedPeer() = %q, want %q", got, test.want)
			}
		})
	}
}
