package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestOrganizationOwnershipTransferAndDeletion(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "organization-lifecycle.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test',?,1,1)`,
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(8,'member','member@example.test',?,1,1)`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement, hash); err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range []string{
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'example-org','Example Org',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner'),(3,8,'member')`,
		`INSERT INTO mail_domains(id,org_id,domain,owner_type,owner_id) VALUES(11,3,'mail.example.test','org',3)`,
		`INSERT INTO mail_mailboxes(id,org_id,domain_id,local_part,password) VALUES(21,3,11,'alice','hash')`,
		`INSERT INTO mail_forwards(org_id,mailbox_id,forward_to) VALUES(3,21,'outside@example.test')`,
		`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix) VALUES('org',3,'api','digest','prefix')`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store := NewSQLPanelStore(db)
	ctx := context.Background()
	owner := Principal{ID: 7, Username: "owner", Kind: "user"}
	server := NewWithDependencies(cfg, db, panelTestAuth{}, store)
	pageRequest := httptest.NewRequest(http.MethodGet, "/orgs/example-org/settings", nil)
	pageRequest.Header.Set("X-Test-Identity", "user")
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK {
		t.Fatalf("organization settings page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	for _, required := range []string{"id=\"danger\"", "name=\"csrf_token\"", "name=\"operation\" value=\"transfer-ownership\"", "name=\"operation\" value=\"delete-organization\"", "name=\"member_id\"", "name=\"confirm_name\"", "name=\"allow_invites\"", "name=\"show_members\"", "name=\"show_activity\""} {
		if !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), required) {
			t.Errorf("organization Danger Zone page lacks %q: %s", required, compactJSONBody(pageResponse.Body.Bytes()))
		}
	}
	if err := store.transferOrganizationOwnership(ctx, owner, "example-org", 8, "wrong password"); err != ErrAccessDenied {
		t.Fatalf("transfer with wrong password = %v", err)
	}
	transferForm := url.Values{"csrf_token": {"csrf"}, "operation": {"transfer-ownership"}, "member_id": {"8"}, "password": {"correct horse battery staple"}, "confirm_transfer": {"yes"}}
	transferRequest := httptest.NewRequest(http.MethodPost, "/orgs/example-org/settings", strings.NewReader(transferForm.Encode()))
	transferRequest.Header.Set("X-Test-Identity", "user")
	transferRequest.Header.Set("Accept", "text/html")
	transferRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	transferResponse := httptest.NewRecorder()
	server.router.ServeHTTP(transferResponse, transferRequest)
	if transferResponse.Code != http.StatusSeeOther {
		t.Fatalf("server-rendered ownership transfer = %d %s", transferResponse.Code, compactJSONBody(transferResponse.Body.Bytes()))
	}
	var ownerID int64
	var oldRole, newRole string
	if err := testUsersStore(t, db).QueryRow(`SELECT owner_id FROM orgs WHERE id=3`).Scan(&ownerID); err != nil || ownerID != 8 {
		t.Fatalf("organization owner_id = %d, %v", ownerID, err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT role FROM org_members WHERE org_id=3 AND user_id=7`).Scan(&oldRole); err != nil || oldRole != "admin" {
		t.Fatalf("former owner role = %q, %v", oldRole, err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT role FROM org_members WHERE org_id=3 AND user_id=8`).Scan(&newRole); err != nil || newRole != "owner" {
		t.Fatalf("new owner role = %q, %v", newRole, err)
	}
	newOwner := Principal{ID: 8, Username: "member", Kind: "user"}
	if err := store.deleteOrganization(ctx, newOwner, "example-org", "wrong name", "correct horse battery staple"); err != ErrInvalidRequest {
		t.Fatalf("delete with wrong name = %v", err)
	}
	if err := store.deleteOrganization(ctx, newOwner, "example-org", "Example Org", "wrong password"); err != errOrganizationPasswordInvalid {
		t.Fatalf("delete with wrong password = %v", err)
	}
	if err := store.deleteOrganization(ctx, newOwner, "example-org", "Example Org", "correct horse battery staple"); err != nil {
		t.Fatalf("delete organization: %v", err)
	}
	for _, check := range []struct {
		table string
		id    any
	}{
		{table: "orgs", id: 3},
		{table: "mail_domains", id: 11},
		{table: "mail_mailboxes", id: 21},
		{table: "mail_forwards", id: 1},
	} {
		var count int
		query := `SELECT COUNT(*) FROM ` + check.table + ` WHERE id=?`
		if check.table == "mail_forwards" {
			query = `SELECT COUNT(*) FROM mail_forwards WHERE org_id=?`
			check.id = 3
		}
		if err := testUsersStore(t, db).QueryRow(query, check.id).Scan(&count); err != nil || count != 0 {
			t.Errorf("remaining %s rows = %d, %v", check.table, count, err)
		}
	}
}
