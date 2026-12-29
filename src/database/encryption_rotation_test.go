package database

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestReencryptEncryptionKeyDataMigratesPrivacyCleanupReferences(t *testing.T) {
	oldKey := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	newKey := base64.StdEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyzABCDEF"))
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if err := db.SetEncryptionKey(oldKey); err != nil {
		t.Fatal(err)
	}
	reference, err := config.EncryptSecret(oldKey, "/private/user-asset")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,target_kind,target,action,reference_enc,next_attempt_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, "outbox-1", "request-1", "subject-1", "file", "users.avatar_url", "remove_file", reference, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.ReencryptEncryptionKeyData(context.Background(), newKey, oldKey, 2); err != nil {
		t.Fatalf("ReencryptEncryptionKeyData() error = %v", err)
	}
	var migrated string
	if err := db.ReadUsersRow(context.Background(), `SELECT reference_enc FROM privacy_cleanup_outbox WHERE id=?`, []any{"outbox-1"}, &migrated); err != nil {
		t.Fatal(err)
	}
	plaintext, err := config.DecryptSecret(newKey, migrated)
	if err != nil || plaintext != "/private/user-asset" {
		t.Fatalf("migrated cleanup reference = %q, decrypt error = %v", plaintext, err)
	}
}

func TestSetEncryptionKeyUpdatesDatabaseAndMirror(t *testing.T) {
	oldKey := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	newKey := base64.StdEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyzABCDEF"))
	mirror := &mirrorState{encryptionKey: oldKey}
	db := &DB{encryptionKey: oldKey, mirror: mirror}
	if err := db.SetEncryptionKey(newKey); err != nil {
		t.Fatalf("SetEncryptionKey() error = %v", err)
	}
	if got := db.encryptionKeySnapshot(); got != newKey {
		t.Fatalf("database key = %q, want updated key", got)
	}
	if got := mirror.encryptionKeySnapshot(); got != newKey {
		t.Fatalf("mirror key = %q, want updated key", got)
	}
	if err := db.SetEncryptionKey("invalid"); err == nil {
		t.Fatal("SetEncryptionKey() accepted invalid key material")
	}
	if got := db.encryptionKeySnapshot(); got != newKey {
		t.Fatal("invalid key changed the database key")
	}
	if _, err := config.EncryptSecret(mirror.encryptionKeySnapshot(), "validation"); err != nil {
		t.Fatalf("mirror key is unusable after update: %v", err)
	}
}
