package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestBackfillOrganizationTokenExpiryLeavesOtherTokensAlone(t *testing.T) {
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
	now := time.Now().UTC().Unix()
	for _, statement := range []string{
		`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,created_at) VALUES('org',1,'legacy org','legacy-org-hash','org_legacy','hash','read',` + "?" + `)`,
		`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,created_at) VALUES('admin',1,'admin','admin-hash','adm_admin','hash','global',` + "?" + `)`,
	} {
		if _, err := testStoreExec(db.usersStore, statement, now); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.BackfillOrganizationTokenExpiry(ctx, 90); err != nil {
		t.Fatal(err)
	}
	var orgExpiry int64
	var adminExpiry sql.NullInt64
	if err := testStoreQueryRow(db.usersStore, `SELECT expires_at FROM tokens WHERE name='legacy org'`).Scan(&orgExpiry); err != nil {
		t.Fatal(err)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT expires_at FROM tokens WHERE name='admin'`).Scan(&adminExpiry); err != nil {
		t.Fatal(err)
	}
	if orgExpiry != now+90*int64((24*time.Hour)/time.Second) || adminExpiry.Valid {
		t.Fatalf("organization/admin expirations = %d/%+v", orgExpiry, adminExpiry)
	}
}
