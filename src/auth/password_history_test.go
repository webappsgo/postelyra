package auth

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestPasswordHistoryChecksReuseAndPrunesOldHashes(t *testing.T) {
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
	ctx := context.Background()
	first, err := HashPassword("First secure password 123!")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		return RecordPasswordHistory(ctx, tx, db, "admin", 17, first, 1, time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	used, err := PasswordWasUsed(ctx, db, "admin", 17, "First secure password 123!", 1)
	if err != nil || !used {
		t.Fatalf("history reuse check = (%t, %v), want true", used, err)
	}
	second, err := HashPassword("Second secure password 123!")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		return RecordPasswordHistory(ctx, tx, db, "admin", 17, second, 1, time.Now().UTC().Add(time.Second))
	}); err != nil {
		t.Fatal(err)
	}
	used, err = PasswordWasUsed(ctx, db, "admin", 17, "First secure password 123!", 1)
	if err != nil || used {
		t.Fatalf("pruned password reuse check = (%t, %v), want false", used, err)
	}
	used, err = PasswordWasUsed(ctx, db, "admin", 17, "Second secure password 123!", 1)
	if err != nil || !used {
		t.Fatalf("latest password reuse check = (%t, %v), want true", used, err)
	}
	var retained int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM password_history WHERE account_kind='admin' AND account_id=17`).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("retained password history rows = %d, err=%v", retained, err)
	}
}
