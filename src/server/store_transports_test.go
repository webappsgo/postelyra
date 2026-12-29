package server

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSQLTransportStoreMasksPasswordAndSupportsReplacementAndRemoval(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "transports.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	store := NewSQLPanelStore(db)
	ctx := context.Background()
	if err := store.CreateTransport(ctx, "relay.example.test", "smtp", "[relay.example.test]:587", "relay-user", "ciphertext-one", true); err != nil {
		t.Fatalf("CreateTransport: %v", err)
	}
	items, err := store.ListTransports(ctx)
	if err != nil || len(items) != 1 || !items[0].PasswordConfigured || items[0].Domain != "relay.example.test" {
		t.Fatalf("ListTransports = %#v, %v", items, err)
	}
	id := items[0].ID
	var password string
	if err := testUsersStore(t, db).QueryRow(`SELECT password FROM mail_transports WHERE id=?`, id).Scan(&password); err != nil || password != "ciphertext-one" {
		t.Fatalf("stored encrypted password = %q, %v", password, err)
	}
	if err := store.UpdateTransport(ctx, id, "relay.example.test", "smtp", "[relay.example.test]:587", "relay-user", "", false, true); err != nil {
		t.Fatalf("UpdateTransport preserving password: %v", err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT password FROM mail_transports WHERE id=?`, id).Scan(&password); err != nil || password != "ciphertext-one" {
		t.Fatalf("preserved password = %q, %v", password, err)
	}
	if err := store.UpdateTransport(ctx, id, "relay.example.test", "smtp", "[relay.example.test]:587", "relay-user", "", true, true); err != nil {
		t.Fatalf("UpdateTransport clearing password: %v", err)
	}
	items, err = store.ListTransports(ctx)
	if err != nil || len(items) != 1 || items[0].PasswordConfigured {
		t.Fatalf("ListTransports after clear = %#v, %v", items, err)
	}
	if err := store.DeleteTransport(ctx, id); err != nil {
		t.Fatalf("DeleteTransport: %v", err)
	}
	if err := store.DeleteTransport(ctx, id); err != ErrResourceNotFound {
		t.Fatalf("DeleteTransport missing row = %v", err)
	}
}
