package auth

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestDisableUserMFAByAdminPreservesPasskeysAndRevokesSessions(t *testing.T) {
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
	service, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := execUsersForTest(db, `INSERT INTO users (username,email,password,enabled) VALUES ('mfa-target','mfa-target@example.test','hash',1)`)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO totp_secrets (user_type,user_id,secret,state) VALUES ('user',?,'encrypted:v1','active')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO recovery_keys (user_type,user_id,set_id,key_hash,state) VALUES ('user',?,'set-1','hash-1','active')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES ('key-1','credential-key-1','user',?,'security key','cHVibGlj','mail.example.test','{}','active')`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO user_sessions (id,user_id,ip_address,expires_at) VALUES ('session-1',?,'192.0.2.1',9999999999)`, userID); err != nil {
		t.Fatal(err)
	}
	passkeys, err := service.DisableUserMFAByAdmin(context.Background(), userID)
	if err != nil || passkeys != 1 {
		t.Fatalf("DisableUserMFAByAdmin = (%d, %v), want (1, nil)", passkeys, err)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=?`,
		`SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=?`,
		`SELECT COUNT(*) FROM user_sessions WHERE user_id=?`,
	} {
		var count int
		if err := queryUsersForTest(db, query, userID).Scan(&count); err != nil || count != 0 {
			t.Errorf("rows for %q = %d, err=%v", query, count, err)
		}
	}
	var remainingPasskeys int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM passkeys WHERE user_type='user' AND user_id=? AND state='active'`, userID).Scan(&remainingPasskeys); err != nil || remainingPasskeys != 1 {
		t.Fatalf("active passkeys after MFA removal = %d, err=%v", remainingPasskeys, err)
	}
	if _, err := service.DisableUserMFAByAdmin(context.Background(), userID); err != ErrUserMFANotEnabled {
		t.Fatalf("disabling absent TOTP/recovery MFA error = %v, want ErrUserMFANotEnabled", err)
	}
}
