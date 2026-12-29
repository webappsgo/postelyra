package customdomain

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestAdminStatusChangesRequireVerificationAndRequiredTLS(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "admin-domain.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	_, err = execUsersForTest(db, `INSERT INTO custom_domains (owner_type,owner_id,domain,verification_status,verification_token,status) VALUES ('org',5,'panel.example.net','pending','secret','pending')`)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	manager.Configure(config.CustomDomainsConfig{RequireSSL: func() *config.Boolean { value := config.Boolean(true); return &value }()})
	ctx := context.Background()
	if err := manager.SetAdminStatus(ctx, "panel.example.net", "active", "", 9); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("activate unverified domain = %v, want ErrNotVerified", err)
	}
	if _, err := execUsersForTest(db, `UPDATE custom_domains SET verification_status='verified' WHERE domain='panel.example.net'`); err != nil {
		t.Fatal(err)
	}
	if err := manager.SetAdminStatus(ctx, "panel.example.net", "active", "", 9); !errors.Is(err, ErrSSLRequired) {
		t.Fatalf("activate domain without required TLS = %v, want ErrSSLRequired", err)
	}
	if err := manager.SetAdminStatus(ctx, "panel.example.net", "suspended", "security", 9); err != nil {
		t.Fatalf("suspend domain: %v", err)
	}
	item, err := manager.GetAny(ctx, "panel.example.net")
	if err != nil || item.Status != "suspended" {
		t.Fatalf("suspended domain = %#v, %v", item, err)
	}
	var action, actor string
	if err := queryUsersForTest(db, `SELECT action,actor_type FROM custom_domain_audit WHERE domain_id=? ORDER BY id DESC LIMIT 1`, item.ID).Scan(&action, &actor); err != nil || action != "suspended" || actor != "admin" {
		t.Fatalf("suspension audit = (%q, %q), %v", action, actor, err)
	}
	if err := manager.DeleteAny(ctx, item.Name, 9); err != nil {
		t.Fatalf("admin delete: %v", err)
	}
	if _, err := manager.GetAny(ctx, item.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAny after delete = %v", err)
	}
	entries, err := manager.AuditAll(ctx, 100)
	if err != nil || len(entries) < 2 {
		t.Fatalf("global audit history after deletion = %d entries, %v", len(entries), err)
	}
	foundDelete := false
	for _, entry := range entries {
		if entry.Action == "deleted" && entry.Domain == item.Name {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("deleted event missing from retained domain audit: %#v", entries)
	}
	var retainedName string
	var retainedDomainID sql.NullInt64
	if err := queryUsersForTest(db, `SELECT domain_name,domain_id FROM custom_domain_audit WHERE action='deleted' ORDER BY id DESC LIMIT 1`).Scan(&retainedName, &retainedDomainID); err != nil || retainedName != item.Name || retainedDomainID.Valid {
		t.Fatalf("deleted audit snapshot = (%q, %v), %v", retainedName, retainedDomainID, err)
	}
}

func TestEnsureSchemaMigratesLegacyCustomDomainAuditRows(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "legacy-domain-audit.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO custom_domains (id,owner_type,owner_id,domain,verification_status,verification_token,status) VALUES (91,'user',12,'legacy.example.net','verified','secret','active')`); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `DROP TABLE custom_domain_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `CREATE TABLE custom_domain_audit (id INTEGER PRIMARY KEY AUTOINCREMENT,domain_id INTEGER NOT NULL REFERENCES custom_domains(id) ON DELETE CASCADE,action TEXT NOT NULL,actor_type TEXT NOT NULL,actor_id INTEGER,details TEXT,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')))`); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO custom_domain_audit (domain_id,action,actor_type) VALUES (91,'created','user')`); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `DROP TABLE custom_domain_audit_archive`); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `CREATE TABLE custom_domain_audit_archive (id INTEGER PRIMARY KEY AUTOINCREMENT,domain_id INTEGER NOT NULL,domain_name TEXT NOT NULL,action TEXT NOT NULL,actor_type TEXT NOT NULL,actor_id INTEGER,details TEXT,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')))`); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO custom_domain_audit_archive(domain_id,domain_name,action,actor_type,actor_id) VALUES(91,'legacy.example.net','legacy','user',12)`); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema migration: %v", err)
	}
	var name string
	if err := queryUsersForTest(db, `SELECT domain_name FROM custom_domain_audit WHERE domain_id=91`).Scan(&name); err != nil || name != "legacy.example.net" {
		t.Fatalf("migrated domain name = %q, %v", name, err)
	}
	var archiveSubject sql.NullString
	if err := queryUsersForTest(db, `SELECT subject_ref FROM custom_domain_audit_archive WHERE action='legacy'`).Scan(&archiveSubject); err != nil || archiveSubject.Valid {
		t.Fatalf("legacy archive subject reference = %v, %v", archiveSubject, err)
	}
	if _, err := execUsersForTest(db, `DELETE FROM custom_domains WHERE id=91`); err == nil {
		t.Fatal("custom-domain delete bypassed the retained audit foreign key")
	}
	if _, err := execUsersForTest(db, `UPDATE custom_domain_audit SET domain_id=NULL WHERE domain_id=91`); err != nil {
		t.Fatalf("detach migrated audit row: %v", err)
	}
	if _, err := execUsersForTest(db, `DELETE FROM custom_domains WHERE id=91`); err != nil {
		t.Fatalf("delete migrated domain: %v", err)
	}
	var retainedName string
	var detached sql.NullInt64
	if err := queryUsersForTest(db, `SELECT domain_name,domain_id FROM custom_domain_audit WHERE action='created'`).Scan(&retainedName, &detached); err != nil || retainedName != "legacy.example.net" || detached.Valid {
		t.Fatalf("retained migrated audit row = (%q, %v), %v", retainedName, detached, err)
	}
}
