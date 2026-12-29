package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOrgMailVerificationTXTMatchesHashedToken(t *testing.T) {
	token := "verify_test-challenge"
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	if !orgMailVerificationTXTMatches([]string{" unrelated ", "  " + token + "  "}, hash) {
		t.Fatal("matching TXT value was not accepted")
	}
	if orgMailVerificationTXTMatches([]string{"verify_other-challenge"}, hash) {
		t.Fatal("nonmatching TXT value was accepted")
	}
	if orgMailVerificationTXTMatches(nil, hash) {
		t.Fatal("empty TXT response was accepted")
	}
	if orgMailVerificationTXTMatches([]string{token}, "invalid-hash") {
		t.Fatal("malformed stored hash was accepted")
	}
}

func TestOrgMailDomainVerificationDoesNotReturnChallengeForDisabledDomain(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,enabled) VALUES (1,3,'example.test','org',3,0)`); err != nil {
		t.Fatal(err)
	}
	instructions, err := s.issueOrgMailDomainVerification(t.Context(), 1, 3, "example.test")
	if !errors.Is(err, ErrResourceNotFound) {
		t.Fatalf("issue for disabled domain error = %v", err)
	}
	if instructions.DNSInstructions.Value != "" {
		t.Fatal("challenge value was returned for a domain that could not be updated")
	}
}

func TestOrgMailDomainVerificationIssuesHashedScopedChallenge(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password) VALUES (7,'owner','owner@example.test','hash')`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'example.test','org',3)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/acme/mail/domains/1/verification", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer usr_rw-token")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, req)
	if response.Code != http.StatusCreated {
		t.Fatalf("issue verification = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var body struct {
		Data struct {
			DNS struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"dns_instructions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.DNS.Name != "_verify.example.test" || !strings.HasPrefix(body.Data.DNS.Value, "verify_") {
		t.Fatalf("unexpected TXT instructions: %#v", body.Data.DNS)
	}
	var hash string
	var expires sql.NullInt64
	if err := testUsersStore(t, s.db).QueryRow(`SELECT verification_token_hash,verification_expires_at FROM mail_domains WHERE id=1`).Scan(&hash, &expires); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(body.Data.DNS.Value))
	if hash != hex.EncodeToString(digest[:]) || !expires.Valid || strings.Contains(hash, body.Data.DNS.Value) {
		t.Fatal("challenge was not stored as an expiring SHA-256 hash")
	}
}

func TestOrgMailDomainVerificationAcceptsCurrentTXTOnce(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password) VALUES (7,'owner','owner@example.test','hash')`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'example.test','org',3)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	instructions, err := s.issueOrgMailDomainVerification(t.Context(), 1, 3, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(_ context.Context, name string) ([]string, error) {
		if name != "_verify.example.test" {
			t.Fatalf("TXT lookup name = %q", name)
		}
		return []string{" unrelated ", instructions.DNSInstructions.Value}, nil
	}
	verified, err := s.verifyOrgMailDomainTXTWithLookup(t.Context(), 1, 3, "example.test", lookup)
	if err != nil {
		t.Fatalf("verify TXT challenge: %v", err)
	}
	if verified.VerificationStatus != "verified" || verified.VerifiedAt.IsZero() {
		t.Fatalf("verification result = %#v", verified)
	}
	var tokenHash string
	var expires sql.NullInt64
	if err := testUsersStore(t, s.db).QueryRow(`SELECT verification_token_hash,verification_expires_at FROM mail_domains WHERE id=1`).Scan(&tokenHash, &expires); err != nil {
		t.Fatal(err)
	}
	if tokenHash != "" || expires.Valid {
		t.Fatalf("verified challenge remains stored: hash=%q expires=%v", tokenHash, expires)
	}
	if _, err := s.verifyOrgMailDomainTXTWithLookup(t.Context(), 1, 3, "example.test", func(context.Context, string) ([]string, error) {
		t.Fatal("TXT lookup ran after the challenge was consumed")
		return nil, nil
	}); !errors.Is(err, errOrgMailDomainTXTNotFound) {
		t.Fatalf("replay verification error = %v", err)
	}
}

func TestOrgMailDomainVerificationRejectsExpiredTXTWithoutLookup(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password) VALUES (7,'owner','owner@example.test','hash')`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	token := "verify_expired-challenge"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,verification_status,verification_token_hash,verification_expires_at) VALUES (1,3,'example.test','org',3,'pending',?,?)`, hex.EncodeToString(digest[:]), time.Now().UTC().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	_, err := s.verifyOrgMailDomainTXTWithLookup(t.Context(), 1, 3, "example.test", func(context.Context, string) ([]string, error) {
		lookups++
		return []string{token}, nil
	})
	if !errors.Is(err, errOrgMailDomainTXTNotFound) {
		t.Fatalf("expired challenge verification error = %v", err)
	}
	if lookups != 0 {
		t.Fatalf("DNS lookup count = %d, want 0 for expired challenge", lookups)
	}
}
