package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestRevokeExternalProviderSessionsKeepsOtherSources(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour).Unix()
	for _, row := range []struct {
		table, idColumn, id, source string
	}{{"admin_sessions", "admin_id", "admin-external", "oidc:corp"}, {"admin_sessions", "admin_id", "admin-local", "local"}} {
		if _, err := testServerStore(t, db).Exec("INSERT INTO "+row.table+" (id,"+row.idColumn+",ip_address,expires_at,source) VALUES(?,?,?,?,?)", row.id, 1, "192.0.2.5", expires, row.source); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct {
		id, source string
	}{{"user-external", "oidc:corp"}, {"user-local", "local"}, {"user-other", "oidc:other"}} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id,user_id,ip_address,expires_at,source) VALUES(?,?,?,?,?)`, row.id, 1, "192.0.2.5", expires, row.source); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,source) VALUES('admin',1,'login','hash-external','adm_test','global','oidc:corp')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,source) VALUES('admin',1,'manual','hash-local','adm_loca','global','local')`); err != nil {
		t.Fatal(err)
	}
	server := &Server{db: db}
	removed, err := server.revokeExternalProviderSessions("oidc:corp")
	if err != nil || removed.Sessions != 2 || removed.Tokens != 1 {
		t.Fatalf("revoked external credentials = %#v, %v; want two sessions and one token", removed, err)
	}
	for _, check := range []struct {
		db       testDatabaseStore
		table    string
		wantLeft int
	}{{testServerStore(t, db), "admin_sessions", 1}, {testUsersStore(t, db), "user_sessions", 2}} {
		var remaining int
		if err := check.db.QueryRow("SELECT COUNT(*) FROM " + check.table).Scan(&remaining); err != nil || remaining != check.wantLeft {
			t.Errorf("%s rows remaining = %d, %v; want %d", check.table, remaining, err, check.wantLeft)
		}
	}
	var tokens int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens`).Scan(&tokens); err != nil || tokens != 1 {
		t.Errorf("API tokens remaining = %d, %v; want the local token to remain", tokens, err)
	}
}

func TestOIDCProviderSessionRevocationSettingDefaultsSecurely(t *testing.T) {
	enabled := config.Boolean(true)
	disabled := config.Boolean(false)
	providers := config.AuthConfig{OIDC: config.AuthProviderFamily[config.OIDCProviderConfig]{Providers: []config.OIDCProviderConfig{
		{Name: "default", Enabled: &enabled},
		{Name: "preserve", Enabled: &enabled, RevokeSessionsOnDelete: &disabled},
	}}}
	if !providerRevokesSessionsOnDelete(providers, "oidc", "default") || providerRevokesSessionsOnDelete(providers, "oidc", "preserve") {
		t.Fatal("OIDC session deletion policy did not honor the secure default and explicit override")
	}
	if !providerRevokesSessionsOnDelete(config.AuthConfig{}, "saml", "workforce") || !providerRevokesSessionsOnDelete(config.AuthConfig{}, "ldap", "directory") {
		t.Fatal("LDAP and SAML providers should revoke their sessions when removed")
	}
}
