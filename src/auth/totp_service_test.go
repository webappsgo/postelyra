package auth

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestTOTPEnrollmentRecoveryAndDisableLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(dir, "server.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	service, err := New(db, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hash, err := HashPassword("admin password with enough length")
	if err != nil {
		t.Fatal(err)
	}
	result, err := execUsersForTest(db, `INSERT INTO admins (username,email,password,enabled) VALUES ('owner','owner@example.test',?,1)`, hash)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if enabled, count, err := service.TOTPStatus(ctx, adminID); err != nil || enabled || count != 0 {
		t.Fatalf("initial TOTPStatus = (%v, %d, %v)", enabled, count, err)
	}
	if err := service.VerifyTOTP("admin", adminID, "123456"); !errors.Is(err, ErrTOTPNotEnabled) {
		t.Fatalf("VerifyTOTP without an enabled factor = %v, want ErrTOTPNotEnabled", err)
	}
	if _, _, err := service.BeginTOTPSetup(ctx, adminID, "wrong password"); err == nil {
		t.Fatal("BeginTOTPSetup accepted an incorrect password")
	}
	secret, otpURL, err := service.BeginTOTPSetup(ctx, adminID, "admin password with enough length")
	if err != nil || secret == "" || otpURL == "" {
		t.Fatalf("BeginTOTPSetup = (%q, %q, %v)", secret, otpURL, err)
	}
	replacementSecret, replacementURL, err := service.BeginTOTPSetup(ctx, adminID, "admin password with enough length")
	if err != nil || replacementSecret == secret || replacementURL == "" {
		t.Fatalf("BeginTOTPSetup did not replace the pending enrollment: (%q, %q, %v)", replacementSecret, replacementURL, err)
	}
	secret = replacementSecret
	var storedSecret string
	if err := queryUsersForTest(db, `SELECT secret FROM totp_secrets WHERE user_type='admin' AND user_id=?`, adminID).Scan(&storedSecret); err != nil {
		t.Fatal(err)
	}
	if storedSecret == secret {
		t.Fatal("TOTP secret is stored in plaintext")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	code := func(counter int64) string { return totpAt(key, counter) }
	counter := time.Now().Unix() / int64(totpPeriod.Seconds())
	if _, err := service.EnableTOTPWithAcknowledgment(ctx, adminID, "not-a-code"); err == nil {
		t.Fatal("EnableTOTP accepted an invalid code")
	}
	issuance, err := service.EnableTOTPWithAcknowledgment(ctx, adminID, code(counter))
	recoveryCodes := issuance.Codes
	if err != nil || len(recoveryCodes) != 10 {
		t.Fatalf("EnableTOTP recovery codes = %d, err=%v", len(recoveryCodes), err)
	}
	if enabled, count, err := service.TOTPStatus(ctx, adminID); err != nil || enabled || count != 10 {
		t.Fatalf("pending TOTPStatus = (%v, %d, %v)", enabled, count, err)
	}
	if err := service.VerifyTOTP("admin", adminID, code(counter)); err == nil {
		t.Fatal("pending admin TOTP was usable before recovery key acknowledgment")
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "admin", adminID, issuance.AcknowledgmentID, false); err == nil {
		t.Fatal("false recovery-key acknowledgment was accepted")
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "admin", adminID, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", true); err == nil {
		t.Fatal("mismatched recovery-key acknowledgment was accepted")
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "admin", adminID, issuance.AcknowledgmentID, true); err != nil {
		t.Fatalf("AcknowledgeRecoveryKeys: %v", err)
	}
	if enabled, count, err := service.TOTPStatus(ctx, adminID); err != nil || !enabled || count != 10 {
		t.Fatalf("acknowledged TOTPStatus = (%v, %d, %v)", enabled, count, err)
	}
	if err := service.VerifyTOTP("user", adminID, code(counter)); err == nil {
		t.Fatal("VerifyTOTP accepted a non-admin identity")
	}
	if _, err := execUsersForTest(db, `UPDATE totp_secrets SET last_used=? WHERE user_type='admin' AND user_id=?`, counter-1, adminID); err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyTOTP("admin", adminID, code(counter)); err != nil {
		t.Fatalf("VerifyTOTP current code: %v", err)
	}
	if err := service.VerifyTOTP("admin", adminID, code(counter)); err == nil {
		t.Fatal("VerifyTOTP accepted a replayed code")
	}
	if err := service.UseRecoveryCode("admin", adminID, "bad-code"); err == nil {
		t.Fatal("UseRecoveryCode accepted an invalid code")
	}
	if err := service.UseRecoveryCode("admin", adminID, recoveryCodes[0]); err != nil {
		t.Fatalf("UseRecoveryCode: %v", err)
	}
	if err := service.UseRecoveryCode("admin", adminID, recoveryCodes[0]); err == nil {
		t.Fatal("UseRecoveryCode accepted a replayed code")
	}
	if _, err := execUsersForTest(db, `UPDATE totp_secrets SET last_used=? WHERE user_type='admin' AND user_id=?`, counter-1, adminID); err != nil {
		t.Fatal(err)
	}
	regenerated, err := service.RegenerateRecoveryCodes(ctx, adminID, code(counter))
	if err != nil || len(regenerated) != 10 {
		t.Fatalf("RegenerateRecoveryCodes = %d codes, err=%v", len(regenerated), err)
	}
	if _, err := execUsersForTest(db, `UPDATE totp_secrets SET last_used=? WHERE user_type='admin' AND user_id=?`, counter-1, adminID); err != nil {
		t.Fatal(err)
	}
	if err := service.DisableTOTP(ctx, adminID, code(counter), ""); err != nil {
		t.Fatalf("DisableTOTP with TOTP: %v", err)
	}
	if enabled, count, err := service.TOTPStatus(ctx, adminID); err != nil || enabled || count != 0 {
		t.Fatalf("disabled TOTPStatus = (%v, %d, %v)", enabled, count, err)
	}
	regeneratedWithoutTOTP, err := service.RegenerateAdminRecoveryCodes(ctx, adminID)
	if err != nil || len(regeneratedWithoutTOTP) != 10 {
		t.Fatalf("RegenerateAdminRecoveryCodes without TOTP = %d codes, err=%v", len(regeneratedWithoutTOTP), err)
	}
	if enabled, count, err := service.TOTPStatus(ctx, adminID); err != nil || enabled || count != 10 {
		t.Fatalf("recovery-key-only TOTPStatus = (%v, %d, %v)", enabled, count, err)
	}
	if _, _, err := service.PendingTOTPSetup(ctx, "admin", adminID); !errors.Is(err, ErrTOTPSetupNotPending) {
		t.Fatalf("PendingTOTPSetup without pending setup error = %v", err)
	}
	if _, err := execUsersForTest(db, `DROP TABLE recovery_keys`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.TOTPStatus(ctx, adminID); err == nil {
		t.Fatal("TOTPStatus ignored a recovery-key count failure")
	}
	if _, err := execUsersForTest(db, `DROP TABLE totp_secrets`); err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyTOTP("admin", adminID, "123456"); err == nil || errors.Is(err, ErrTOTPNotEnabled) {
		t.Fatalf("VerifyTOTP masked a storage failure: %v", err)
	}
	if _, _, err := service.PendingTOTPSetup(ctx, "admin", adminID); err == nil || errors.Is(err, ErrTOTPSetupNotPending) {
		t.Fatalf("PendingTOTPSetup masked a storage failure: %v", err)
	}
}
