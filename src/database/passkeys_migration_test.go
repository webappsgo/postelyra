package database

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/postelyra/src/config"
)

func TestStartupRPIDFromConfiguredOrigin(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "origin host", value: "https://Mail.Example.Test:8443/admin", want: "mail.example.test"},
		{name: "unresolved", value: "", want: ""},
		{name: "relative path", value: "/admin", want: ""},
		{name: "IP literal", value: "https://192.0.2.10", want: ""},
		{name: "localhost", value: "http://localhost:8080", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := startupRPIDFromConfiguredOrigin(test.value); got != test.want {
				t.Fatalf("startupRPIDFromConfiguredOrigin(%q) = %q, want %q", test.value, got, test.want)
			}
		})
	}
}

func TestMigrateOlderCanonicalPasskeysPreservesCredentialAndUnreadableRows(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "passkeys.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `DROP TABLE passkeys`); err != nil {
		t.Fatalf("drop current passkeys table: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `CREATE TABLE passkeys (
		id TEXT PRIMARY KEY,user_type TEXT NOT NULL,user_id INTEGER NOT NULL,name TEXT NOT NULL,
		public_key TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'active',pending_expires_at INTEGER,sign_count INTEGER NOT NULL DEFAULT 0,transports TEXT,aaguid TEXT,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),last_used INTEGER
	)`); err != nil {
		t.Fatalf("create predecessor passkeys table: %v", err)
	}
	credential, err := json.Marshal(webauthn.Credential{ID: []byte("credential-id"), PublicKey: []byte("public-key")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO passkeys(id,user_type,user_id,name,public_key) VALUES('readable','admin',7,'Security key',?),('bad','user',8,'Old key','not a credential')`, string(credential)); err != nil {
		t.Fatalf("insert predecessor passkeys: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `ALTER TABLE passkeys ADD COLUMN credential_id TEXT`); err != nil {
		t.Fatalf("add credential ID: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `ALTER TABLE passkeys ADD COLUMN rp_id TEXT`); err != nil {
		t.Fatalf("add RP ID: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `ALTER TABLE passkeys ADD COLUMN credential_json TEXT`); err != nil {
		t.Fatalf("add serialized credential: %v", err)
	}
	if err := db.MigrateCanonicalPasskeysAtStartupURL("https://Mail.Example.Test:8443/"); err != nil {
		t.Fatalf("migrate predecessor passkeys: %v", err)
	}
	var credentialID, rpID, serialized, state string
	if err := testStoreQueryRow(db.usersStore, `SELECT credential_id,rp_id,credential_json,state FROM passkeys WHERE id='readable'`).Scan(&credentialID, &rpID, &serialized, &state); err != nil {
		t.Fatalf("read migrated credential: %v", err)
	}
	if credentialID != "Y3JlZGVudGlhbC1pZA" || rpID != "mail.example.test" || serialized != string(credential) || state != "active" {
		t.Fatalf("migrated credential = (%q,%q,%q,%q)", credentialID, rpID, serialized, state)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT credential_id,rp_id,credential_json,state FROM passkeys WHERE id='bad'`).Scan(&credentialID, &rpID, &serialized, &state); err != nil {
		t.Fatalf("read preserved unreadable credential: %v", err)
	}
	if credentialID != "bad" || rpID != "mail.example.test" || serialized != "not a credential" || state != "unreadable" {
		t.Fatalf("unreadable credential = (%q,%q,%q,%q)", credentialID, rpID, serialized, state)
	}
	var handleCount int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM webauthn_users WHERE user_type='admin' AND user_id=7 AND rp_id='mail.example.test'`).Scan(&handleCount); err != nil || handleCount != 1 {
		t.Fatalf("created WebAuthn handles = %d, err=%v", handleCount, err)
	}
	if err := db.MigrateCanonicalPasskeysAtStartupURL("https://mail.example.test/"); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	var preserved int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM passkeys`).Scan(&preserved); err != nil || preserved != 2 {
		t.Fatalf("passkey rows after repeat = %d, err=%v", preserved, err)
	}
}

func TestParseSerializedLegacyCredential(t *testing.T) {
	encoded, err := json.Marshal(webauthn.Credential{ID: []byte("credential-id"), PublicKey: []byte("public-key")})
	if err != nil {
		t.Fatal(err)
	}
	want := "Y3JlZGVudGlhbC1pZA"
	if got, ok := parseSerializedLegacyCredential(string(encoded)); !ok || got != want {
		t.Fatalf("parseSerializedLegacyCredential() = %q, %v; want %q, true", got, ok, want)
	}
	for _, value := range []string{"not-json", `{"id":"bare-key"}`, `{"publicKey":"bare-key"}`} {
		if got, ok := parseSerializedLegacyCredential(value); ok {
			t.Errorf("parseSerializedLegacyCredential(%q) = %q, true; want unreadable", value, got)
		}
	}
}
