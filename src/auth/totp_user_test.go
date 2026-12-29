package auth

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

func TestUserTOTPEnrollmentRecoveryAndDisableLifecycle(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if err := logger.Init(logger.Config{LogDir: t.TempDir()}); err != nil {
		t.Fatalf("initialize test logger: %v", err)
	}
	logger.ConfigureAuditMirror(func(record logger.AuditRecord) error {
		return db.MirrorAuditRecord(context.Background(), record)
	})
	t.Cleanup(func() {
		logger.ConfigureAuditMirror(func(logger.AuditRecord) error { return nil })
	})
	service, err := New(db, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hash, err := HashPassword("regular user password with enough length")
	if err != nil {
		t.Fatal(err)
	}
	result, err := execUsersForTest(db, `INSERT INTO users (username,email,password,enabled) VALUES ('mail-user','mail-user@example.test',?,1)`, hash)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := service.VerifyUserPassword(ctx, userID, "regular user password with enough length"); err != nil {
		t.Fatalf("VerifyUserPassword accepted the current password: %v", err)
	}
	if err := service.VerifyUserPassword(ctx, userID, "incorrect password"); err == nil {
		t.Fatal("VerifyUserPassword accepted an incorrect password")
	}
	if enabled, count, err := service.UserTOTPStatus(ctx, userID); err != nil || enabled || count != 0 {
		t.Fatalf("initial user TOTP status = (%v, %d, %v)", enabled, count, err)
	}
	if _, _, err := service.BeginUserTOTPSetup(ctx, userID, "wrong password"); err == nil {
		t.Fatal("BeginUserTOTPSetup accepted an incorrect password")
	}
	secret, otpURL, err := service.BeginUserTOTPSetup(ctx, userID, "regular user password with enough length")
	if err != nil || secret == "" || otpURL == "" {
		t.Fatalf("BeginUserTOTPSetup = (%q, %q, %v)", secret, otpURL, err)
	}
	var storedSecret string
	if err := queryUsersForTest(db, `SELECT secret FROM totp_secrets WHERE user_type='user' AND user_id=?`, userID).Scan(&storedSecret); err != nil {
		t.Fatal(err)
	}
	if storedSecret == secret {
		t.Fatal("user TOTP secret is stored in plaintext")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	counter := time.Now().Unix() / int64(totpPeriod.Seconds())
	code := totpAt(key, counter)
	if _, err := service.EnableUserTOTPWithAcknowledgment(ctx, userID, "not-a-code"); err == nil {
		t.Fatal("EnableUserTOTP accepted an invalid code")
	}
	issuance, err := service.EnableUserTOTPWithAcknowledgment(ctx, userID, code)
	recoveryCodes := issuance.Codes
	if err != nil || len(recoveryCodes) != 10 {
		t.Fatalf("EnableUserTOTP recovery codes = %d, err=%v", len(recoveryCodes), err)
	}
	if enabled, count, err := service.UserTOTPStatus(ctx, userID); err != nil || enabled || count != 10 {
		t.Fatalf("pending user TOTP status = (%v, %d, %v)", enabled, count, err)
	}
	if err := service.VerifyTOTP("user", userID, code); err == nil {
		t.Fatal("pending user TOTP was usable before recovery key acknowledgment")
	}
	if err := service.UseRecoveryCode("user", userID, recoveryCodes[0]); err == nil {
		t.Fatal("pending user recovery key was usable before acknowledgment")
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "user", userID, issuance.AcknowledgmentID, true); err != nil {
		t.Fatalf("AcknowledgeRecoveryKeys: %v", err)
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "user", userID, issuance.AcknowledgmentID, true); err == nil {
		t.Fatal("AcknowledgeRecoveryKeys accepted a repeated acknowledgment")
	}
	if enabled, count, err := service.UserTOTPStatus(ctx, userID); err != nil || !enabled || count != 10 {
		t.Fatalf("acknowledged user TOTP status = (%v, %d, %v)", enabled, count, err)
	}
	var storedCodes int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=? AND state='active' AND used_at IS NULL AND key_hash=?`, userID, service.hashRecoveryCode(recoveryCodes[0])).Scan(&storedCodes); err != nil {
		t.Fatal(err)
	}
	if storedCodes != 1 {
		t.Fatal("recovery key hash was not stored separately")
	}
	if _, err := execUsersForTest(db, `UPDATE totp_secrets SET last_used=? WHERE user_type='user' AND user_id=?`, counter-1, userID); err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyTOTP("user", userID, code); err != nil {
		t.Fatalf("VerifyTOTP user code: %v", err)
	}
	if err := service.VerifyTOTP("user", userID, code); err == nil {
		t.Fatal("VerifyTOTP accepted a replayed user code")
	}
	if err := service.UseRecoveryCode("user", userID, "bad-code"); err == nil {
		t.Fatal("UseRecoveryCode accepted an invalid user code")
	}
	if err := service.UseRecoveryCode("user", userID, recoveryCodes[0]); err != nil {
		t.Fatalf("UseRecoveryCode for user: %v", err)
	}
	if err := service.UseRecoveryCode("user", userID, recoveryCodes[0]); err == nil {
		t.Fatal("UseRecoveryCode accepted a replayed user code")
	}
	if _, err := execUsersForTest(db, `UPDATE totp_secrets SET last_used=? WHERE user_type='user' AND user_id=?`, counter-1, userID); err != nil {
		t.Fatal(err)
	}
	regenerated, err := service.RegenerateUserRecoveryCodes(ctx, userID, code)
	if err != nil || len(regenerated) != 10 {
		t.Fatalf("RegenerateUserRecoveryCodes = %d codes, err=%v", len(regenerated), err)
	}
	if err := service.UseRecoveryCode("user", userID, recoveryCodes[1]); err == nil {
		t.Fatal("recovery code remained valid after regeneration")
	}
	if err := service.DisableUserTOTP(ctx, userID, "", regenerated[0]); err != nil {
		t.Fatalf("DisableUserTOTP with recovery code: %v", err)
	}
	if enabled, count, err := service.UserTOTPStatus(ctx, userID); err != nil || enabled || count != 0 {
		t.Fatalf("disabled user TOTP status = (%v, %d, %v)", enabled, count, err)
	}
	var userAuditCount int
	var subjectRef string
	if err := queryUsersForTest(db, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, userID).Scan(&subjectRef); err != nil {
		t.Fatalf("read user privacy subject reference: %v", err)
	}
	if err := queryServerForTest(db, `SELECT COUNT(*) FROM audit_log WHERE actor_type='user' AND actor_id=? AND category='security'`, subjectRef).Scan(&userAuditCount); err != nil || userAuditCount == 0 {
		t.Fatalf("user MFA audit count = %d, error %v", userAuditCount, err)
	}
	secret, _, err = service.BeginUserTOTPSetup(ctx, userID, "regular user password with enough length")
	if err != nil {
		t.Fatalf("restart user TOTP setup: %v", err)
	}
	key, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	counter = time.Now().Unix() / int64(totpPeriod.Seconds())
	issuance, err = service.EnableUserTOTPWithAcknowledgment(ctx, userID, totpAt(key, counter))
	if err != nil {
		t.Fatalf("enable second user TOTP setup: %v", err)
	}
	if _, err := execUsersForTest(db, `UPDATE totp_secrets SET pending_expires_at=? WHERE user_type='user' AND user_id=?`, time.Now().Add(-time.Second).Unix(), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `UPDATE recovery_acknowledgements SET expires_at=? WHERE user_type='user' AND user_id=?`, time.Now().Add(-time.Second).Unix(), userID); err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "user", userID, issuance.AcknowledgmentID, true); err == nil {
		t.Fatal("expired user recovery key acknowledgment was accepted")
	}
	var pendingCount int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=? AND state='active'`, userID).Scan(&pendingCount); err != nil || pendingCount != 0 {
		t.Fatalf("expired pending user TOTP active records = %d, error %v", pendingCount, err)
	}
}
