package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSQLDKIMStorePersistsEncryptedPrivateKeysAndReturnsPublicRecord(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "dkim.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,owner_id) VALUES (3,'acme','Acme',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'mail.example.test','org',3)`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	key := "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	privatePEM := "private key material"
	encrypted, err := config.EncryptSecret(key, privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	store := NewSQLPanelStore(db)
	ctx := context.Background()
	if err := store.CreateDKIMKey(ctx, 1, "mail-2026", encrypted, "public-key"); err != nil {
		t.Fatalf("CreateDKIMKey: %v", err)
	}
	var persisted string
	if err := testUsersStore(t, db).QueryRow(`SELECT private_key FROM mail_dkim_keys WHERE domain_id=1`).Scan(&persisted); err != nil || persisted != encrypted {
		t.Fatalf("persisted DKIM private key = %q, %v", persisted, err)
	}
	decrypted, err := config.DecryptSecret(key, persisted)
	if err != nil || decrypted != privatePEM {
		t.Fatalf("decrypt persisted DKIM key = %q, %v", decrypted, err)
	}
	record, err := store.GetDKIMRecord(ctx, 1)
	if err != nil || record.Selector != "mail-2026" || record.PublicKey != "public-key" {
		t.Fatalf("GetDKIMRecord = %#v, %v", record, err)
	}
	dnsRecords, err := store.ListMailDNSRecords(ctx, 1, "mx.example.test")
	if err != nil || len(dnsRecords) != 4 || dnsRecords[0].Type != "MX" || dnsRecords[0].Priority != 10 || dnsRecords[1].Value != "v=spf1 mx -all" || dnsRecords[2].Value != "v=DMARC1; p=none" || !strings.Contains(dnsRecords[3].Value, "p=public-key") {
		t.Fatalf("ListMailDNSRecords = %#v, %v", dnsRecords, err)
	}
	policy, err := store.GetMailDNSPolicy(ctx, 1)
	if err != nil || policy.SPF != "v=spf1 mx -all" || policy.DMARCPolicy != "none" || policy.Percentage != 100 {
		t.Fatalf("default mail DNS policy = %#v, %v", policy, err)
	}
	if err := store.SaveMailDNSPolicy(ctx, 1, "v=spf1 ip4:192.0.2.0/24 -all", "quarantine", "reject", 75, "reports@example.test"); err != nil {
		t.Fatalf("SaveMailDNSPolicy: %v", err)
	}
	policy, err = store.GetMailDNSPolicy(ctx, 1)
	if err != nil || policy.SPF != "v=spf1 ip4:192.0.2.0/24 -all" || policy.DMARCPolicy != "quarantine" || policy.SubdomainPolicy != "reject" || policy.Percentage != 75 || policy.AggregateAddress != "reports@example.test" {
		t.Fatalf("saved mail DNS policy = %#v, %v", policy, err)
	}
	if err := store.SaveMailDNSPolicy(ctx, 1, "v=spf1 -all", "unsafe; p=none", "", 100, ""); err != ErrInvalidRequest {
		t.Fatalf("invalid DMARC policy error = %v", err)
	}
	if err := store.CreateDKIMKey(ctx, 1, "mail-2026", encrypted, "another-public-key"); err != ErrResourceConflict {
		t.Fatalf("duplicate selector error = %v", err)
	}
	if err := store.CreateDKIMKey(ctx, 1, "bad selector", encrypted, "public-key"); err != ErrInvalidRequest {
		t.Fatalf("invalid selector error = %v", err)
	}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = key
	cfg.Server.FQDN = "mx.example.test"
	s := NewWithDependencies(cfg, db, panelTestAuth{}, store)
	request := httptest.NewRequest(http.MethodPost, "http://mx.example.test/api/v1/mail/domains/1/dkim/keys?org_id=3", strings.NewReader(`{"selector":"api"}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || strings.Contains(compactJSONBody(response.Body.Bytes()), "PRIVATE KEY") {
		t.Fatalf("create DKIM API response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT private_key FROM mail_dkim_keys WHERE selector='api'`).Scan(&persisted); err != nil || !strings.HasPrefix(persisted, "enc:v1:") {
		t.Fatalf("API persisted DKIM key = %q, %v", persisted, err)
	}
	policyRequest := httptest.NewRequest(http.MethodPatch, "http://mx.example.test/api/v1/mail/domains/1/dns?org_id=3", strings.NewReader(`{"spf":"v=spf1 mx -all","dmarc_policy":"reject","subdomain_policy":"quarantine","percentage":80,"aggregate_address":"reports@example.test"}`))
	policyRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	policyRequest.Header.Set("Accept", "application/json")
	policyRequest.Header.Set("Content-Type", "application/json")
	policyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(policyResponse, policyRequest)
	if policyResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(policyResponse.Body.Bytes()), `"type":"MX"`) || !strings.Contains(compactJSONBody(policyResponse.Body.Bytes()), `"type":"TXT"`) {
		t.Fatalf("update DNS policy API response = %d %s", policyResponse.Code, compactJSONBody(policyResponse.Body.Bytes()))
	}
	invalidPolicyRequest := httptest.NewRequest(http.MethodPatch, "http://mx.example.test/api/v1/mail/domains/1/dns?org_id=3", strings.NewReader(`{"spf":"v=spf1 -all","dmarc_policy":"reject; p=none","subdomain_policy":"","percentage":100,"aggregate_address":""}`))
	invalidPolicyRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	invalidPolicyRequest.Header.Set("Accept", "application/json")
	invalidPolicyRequest.Header.Set("Content-Type", "application/json")
	invalidPolicyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(invalidPolicyResponse, invalidPolicyRequest)
	if invalidPolicyResponse.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(invalidPolicyResponse.Body.Bytes()), "INVALID_DNS_POLICY") {
		t.Fatalf("invalid DNS policy API response = %d %s", invalidPolicyResponse.Code, compactJSONBody(invalidPolicyResponse.Body.Bytes()))
	}
}
