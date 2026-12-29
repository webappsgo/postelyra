package server

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSQLForwardStoreEnforcesTenantOwnershipAndCleansMailboxDeletes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "forwards.db")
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
		`INSERT INTO orgs (id,slug,name,owner_id) VALUES (4,'other','Other',8)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'mail.example.test','org',3)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password) VALUES (10,3,1,'alice','hash')`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store := NewSQLPanelStore(db)
	ctx := context.Background()
	owner := Principal{ID: 7, Kind: "user"}
	if err := store.CreateForward(ctx, owner, 3, 10, []string{"one@example.net", "two@example.net"}, true, true); err != nil {
		t.Fatalf("CreateForward: %v", err)
	}
	items, err := store.ListForwards(ctx, owner, 3)
	if err != nil || len(items) != 1 || items[0].Source != "alice@mail.example.test" || len(items[0].Destinations) != 2 {
		t.Fatalf("ListForwards = %#v, %v", items, err)
	}
	if err := store.CreateForward(ctx, owner, 4, 10, []string{"outside@example.net"}, true, true); err != ErrAccessDenied {
		t.Fatalf("cross-organization CreateForward = %v", err)
	}
	if err := store.CreateForward(ctx, owner, 3, 10, []string{"invalid destination"}, true, true); err != ErrInvalidRequest {
		t.Fatalf("invalid destination CreateForward = %v", err)
	}
	if err := store.DeleteManagedMailbox(ctx, owner, 3, 10); err != nil {
		t.Fatalf("DeleteManagedMailbox with forwarding rule: %v", err)
	}
	items, err = store.ListForwards(ctx, owner, 3)
	if err != nil || len(items) != 0 {
		t.Fatalf("forwards after mailbox deletion = %#v, %v", items, err)
	}
}
