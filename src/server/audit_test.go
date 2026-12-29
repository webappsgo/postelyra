package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestRequestAuditMetadataUsesAccountIDAndTrustedRequestSource(t *testing.T) {
	request := httptest.NewRequest("POST", "/api/v1/server/settings", nil)
	request.RemoteAddr = "192.0.2.14:2345"
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("User-Agent", "audit-regression-agent")
	actorID, fields := requestAuditMetadata(panelTestAuth{}, request, map[string]interface{}{"changed": true})
	if actorID != "7" || fields["actor_id"] != "7" || fields["actor_type"] != "admin" {
		t.Fatalf("request actor metadata = id %q, fields %#v", actorID, fields)
	}
	if fields["ip"] != "192.0.2.14" || fields["user_agent"] != "audit-regression-agent" || fields["source"] != "api" {
		t.Fatalf("request network metadata = %#v", fields)
	}
	if fields["changed"] != true {
		t.Fatalf("event details lost original types: %#v", fields["changed"])
	}
}

func TestRequestAuditMetadataPrefersInjectedValidatedAPIPrincipal(t *testing.T) {
	request := httptest.NewRequest("POST", "/api/v1/server/settings", nil)
	request.RemoteAddr = "192.0.2.22:2345"
	request = request.WithContext(context.WithValue(request.Context(), apiPrincipalContextKey{}, Principal{ID: 19, Username: "validated", Kind: "admin"}))
	request = WithAuditRequestMetadata(request, "mcp", "192.0.2.21", "original-mcp-agent")
	actorID, fields := requestAuditMetadata(panelTestAuth{}, request, nil)
	if actorID != "19" || fields["actor_id"] != "19" || fields["actor_type"] != "admin" {
		t.Fatalf("injected validated principal was not used: id %q fields %#v", actorID, fields)
	}
	if fields["source"] != "mcp" || fields["ip"] != "192.0.2.21" || fields["user_agent"] != "original-mcp-agent" {
		t.Fatalf("original MCP transport metadata was not preserved: %#v", fields)
	}
}

func TestRequestAuditMetadataDoesNotFabricateAnonymousIdentity(t *testing.T) {
	request := httptest.NewRequest("POST", "/server/auth/login", nil)
	request.RemoteAddr = "198.51.100.8:443"
	actorID, fields := requestAuditMetadata(nil, request, nil)
	if actorID != "" || fields["actor_id"] != "" || fields["actor_type"] != "anonymous" {
		t.Fatalf("anonymous identity metadata = id %q, fields %#v", actorID, fields)
	}
	if fields["source"] != "web" || fields["ip"] != "198.51.100.8" {
		t.Fatalf("anonymous network metadata = %#v", fields)
	}
}

func TestAuditRequestStoresOpaqueUserReferenceAndRemovesAccountPII(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "audit-privacy.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure test database schema: %v", err)
	}
	inserted, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,password) VALUES(?,?)`, "audit-private-user", "test-hash")
	if err != nil {
		t.Fatalf("insert test account: %v", err)
	}
	userID, err := inserted.LastInsertId()
	if err != nil {
		t.Fatalf("read test account ID: %v", err)
	}
	configureServerAuditMirrorForTest(t, db)
	server := New(cfg, db)
	request := httptest.NewRequest("POST", "/users/settings", nil)
	request = request.WithContext(context.WithValue(request.Context(), apiPrincipalContextKey{}, Principal{ID: userID, Username: "audit-private-user", Kind: "user"}))
	server.auditRequest(request, "user.profile_updated", "", map[string]interface{}{"user_id": userID, "username": "audit-private-user", "changed": true})

	var actorID, detailJSON string
	var actorType sql.NullString
	if err := db.ReadServerRow(context.Background(), `SELECT actor_id,actor_type,details FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1`, []any{"user.profile_updated"}, &actorID, &actorType, &detailJSON); err != nil {
		t.Fatalf("read mirrored audit event: %v", err)
	}
	var details map[string]interface{}
	if err := json.Unmarshal([]byte(detailJSON), &details); err != nil {
		t.Fatalf("decode audit details: %v", err)
	}
	if actorID == "" || actorID == "7" || actorType.String != "user" || len(actorID) != 64 {
		t.Fatalf("audit actor = %q type %q, want opaque subject reference", actorID, actorType.String)
	}
	if _, exists := details["user_id"]; exists {
		t.Fatalf("audit details retained numeric user_id: %#v", details)
	}
	if _, exists := details["username"]; exists {
		t.Fatalf("audit details retained username: %#v", details)
	}
	if details["subject_ref"] != actorID || details["changed"] != true {
		t.Fatalf("sanitized audit details = %#v", details)
	}
	server.auditRequestAsAccount(request, "saml.login", "admin", userID, map[string]interface{}{"user_id": userID, "provider": "test-idp"})
	var adminActorID sql.NullString
	var adminDetailsJSON string
	if err := db.ReadServerRow(context.Background(), `SELECT actor_id,details FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1`, []any{"saml.login"}, &adminActorID, &adminDetailsJSON); err != nil {
		t.Fatalf("read mirrored admin audit event: %v", err)
	}
	if adminActorID.Valid && adminActorID.String != "" {
		t.Fatalf("admin audit retained an account ID: %q", adminActorID.String)
	}
	var adminDetails map[string]interface{}
	if err := json.Unmarshal([]byte(adminDetailsJSON), &adminDetails); err != nil {
		t.Fatalf("decode admin audit details: %v", err)
	}
	if _, exists := adminDetails["user_id"]; exists {
		t.Fatalf("admin audit retained account ID details: %#v", adminDetails)
	}
	if _, exists := adminDetails["admin_id"]; exists {
		t.Fatalf("admin audit retained admin ID details: %#v", adminDetails)
	}
}

func TestSanitizeAuditMetadataRemovesAdminAccountIdentifiers(t *testing.T) {
	fields := sanitizeAuditMetadata(context.Background(), nil, map[string]interface{}{
		"actor_type":  "admin",
		"actor_id":    "17",
		"target_type": "admin",
		"target_id":   "23",
		"admin_id":    int64(23),
		"username":    "private-admin",
		"email":       "private-admin@example.test",
	})
	if fields["actor_id"] != "" {
		t.Fatalf("admin actor ID was retained: %#v", fields)
	}
	for _, key := range []string{"target_id", "admin_id", "username", "email"} {
		if _, exists := fields[key]; exists {
			t.Errorf("admin account field %q was retained: %#v", key, fields)
		}
	}
}

func TestSecretRotationAuditActorDiscardsAccountNames(t *testing.T) {
	for input, expected := range map[string]string{
		"panel-user": "anonymous",
		"cli:root":   "cli",
		"system":     "system",
		"Admin Name": "anonymous",
		"":           "anonymous",
	} {
		if actual := secretRotationAuditActor(input); actual != expected {
			t.Errorf("secretRotationAuditActor(%q) = %q, want %q", input, actual, expected)
		}
	}
}
