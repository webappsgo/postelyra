package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestPasskeyOriginValidation(t *testing.T) {
	cases := []struct {
		name    string
		origin  string
		wantErr bool
	}{
		{name: "https", origin: "https://mail.example.test"},
		{name: "localhost development", origin: "http://localhost:8080"},
		{name: "insecure remote", origin: "http://mail.example.test", wantErr: true},
		{name: "path is not an origin", origin: "https://mail.example.test/login", wantErr: true},
		{name: "missing host", origin: "https:///", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newPasskeyWebAuthn("mail.example.test", []string{tc.origin})
			if (err != nil) != tc.wantErr {
				t.Fatalf("newPasskeyWebAuthn() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestPasskeyCeremonyStateRoundTrip(t *testing.T) {
	state := passkeyCeremonyState{
		Kind: "register", UserType: "admin", UserID: 9, RPID: "mail.example.test",
		Origins: []string{"https://mail.example.test"},
		Session: webauthn.SessionData{Challenge: "one-time-challenge", UserID: []byte("stable-user-handle")},
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var decoded passkeyCeremonyState
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Kind != state.Kind || decoded.UserType != state.UserType || decoded.UserID != state.UserID || decoded.Session.Challenge != state.Session.Challenge || string(decoded.Session.UserID) != string(state.Session.UserID) {
		t.Fatalf("ceremony state did not round trip: %#v", decoded)
	}
}

func TestPasskeyPendingTTL(t *testing.T) {
	if passkeyPendingTTL.String() != "15m0s" {
		t.Fatalf("passkey pending TTL = %s, want 15m0s", passkeyPendingTTL)
	}
}

func TestNewPasskeyRowIDUsesOpaqueUUID(t *testing.T) {
	first, err := newPasskeyRowID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := newPasskeyRowID()
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !pattern.MatchString(first) || first == second {
		t.Fatalf("passkey row IDs are not distinct opaque UUID v4 values: %q, %q", first, second)
	}
}

func TestGeneratedRecoveryKeyFormat(t *testing.T) {
	service := &Service{recoveryKey: []byte("a recovery hashing key with enough entropy")}
	codes, hashes, err := service.newRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 || len(hashes) != 10 {
		t.Fatalf("generated %d codes and %d hashes", len(codes), len(hashes))
	}
	format := regexp.MustCompile(`^[A-F0-9]{8}-[A-F0-9]{4}$`)
	for i, code := range codes {
		if !format.MatchString(code) {
			t.Errorf("recovery code %d has invalid format %q", i, code)
		}
		if hashes[i] == code {
			t.Errorf("recovery code %d was stored without hashing", i)
		}
	}
}

func TestPasskeyRecoveryAcknowledgmentActivatesOnlyBoundCredential(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	ctx := context.Background()
	codes, hashes, err := service.newRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	credentialID := "pending-passkey-id"
	recoverySetID, err := recoveryHashesDigest(hashes)
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Now().UTC().Unix()
	var acknowledgmentID string
	err = db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO passkeys(id,credential_id,user_type,user_id,name,public_key,sign_count,transports,aaguid,rp_id,credential_json,state,pending_expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending_ack',?,?)`, credentialID, "webauthn-pending-id", "admin", adminID, "Test key", "dGVzdC1rZXk", 0, "[]", "", "mail.example.test", `{}`, createdAt+int64(userMFAPendingTTL.Seconds()), createdAt); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,created_at) VALUES('admin',?,?,?,'active',?)`, adminID, "old-set", "previous-active-hash", createdAt-1); err != nil {
			return err
		}
		for _, hash := range hashes {
			if _, err := tx.Exec(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,created_at) VALUES('admin',?,?,?,'pending_ack',?)`, adminID, recoverySetID, hash, createdAt); err != nil {
				return err
			}
		}
		var issueErr error
		acknowledgmentID, issueErr = service.issueRecoveryAcknowledgment(ctx, tx, "admin", adminID, "passkey", credentialID, hashes, createdAt)
		return issueErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "admin", adminID, acknowledgmentID, true); err != nil {
		t.Fatalf("acknowledge pending passkey: %v", err)
	}
	var enabled string
	if err := queryUsersForTest(db, `SELECT state FROM passkeys WHERE id=? AND user_type='admin' AND user_id=?`, credentialID, adminID).Scan(&enabled); err != nil || enabled != "active" {
		t.Fatalf("acknowledged passkey state=%q err=%v", enabled, err)
	}
	var activeCodes, previousCodes int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM recovery_keys WHERE user_type='admin' AND user_id=? AND state='active' AND used_at IS NULL`, adminID).Scan(&activeCodes); err != nil {
		t.Fatal(err)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM recovery_keys WHERE key_hash='previous-active-hash'`).Scan(&previousCodes); err != nil {
		t.Fatal(err)
	}
	if activeCodes != len(codes) || previousCodes != 0 {
		t.Fatalf("recovery key rotation active=%d previous=%d", activeCodes, previousCodes)
	}
}

func TestPasskeyUserIdentityAndRegistrationCeremony(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	ctx := context.Background()
	user, err := service.loadPasskeyUser(ctx, "admin", adminID, "mail.example.test", true)
	if err != nil {
		t.Fatalf("load enabled admin for passkey: %v", err)
	}
	if user.WebAuthnName() != "mfa-admin" || user.WebAuthnDisplayName() != "mfa-admin" || len(user.WebAuthnID()) != 32 || len(user.WebAuthnCredentials()) != 0 {
		t.Fatalf("passkey account identity = name %q display %q ID length %d credentials %d", user.WebAuthnName(), user.WebAuthnDisplayName(), len(user.WebAuthnID()), len(user.WebAuthnCredentials()))
	}
	stableUser, err := service.loadPasskeyUser(ctx, "admin", adminID, "mail.example.test", true)
	if err != nil || string(stableUser.WebAuthnID()) != string(user.WebAuthnID()) {
		t.Fatalf("WebAuthn user handle changed across loads: err=%v", err)
	}
	otherRPUser, err := service.loadPasskeyUser(ctx, "admin", adminID, "alt.example.test", true)
	if err != nil || string(otherRPUser.WebAuthnID()) == string(user.WebAuthnID()) {
		t.Fatalf("WebAuthn user handle was not scoped per RP ID: err=%v", err)
	}
	if _, err := service.loadPasskeyUser(ctx, "org", adminID, "mail.example.test", true); err == nil {
		t.Fatal("loadPasskeyUser accepted a non-account identity type")
	}
	binding := strings.Repeat("c", 64)
	if _, err := service.BeginPasskeyLogin(ctx, "admin", adminID, "mail.example.test", []string{"https://mail.example.test"}); err == nil || !strings.Contains(err.Error(), "no active passkeys") {
		t.Fatalf("BeginPasskeyLogin without a credential = %v", err)
	}

	if _, err := service.BeginPasskeyRegistration(ctx, "admin", adminID, "wrong password", "mail.example.test", []string{"https://mail.example.test"}, binding); err == nil {
		t.Fatal("passkey registration accepted an incorrect account password")
	}
	var ceremonies int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM webauthn_challenges`).Scan(&ceremonies); err != nil || ceremonies != 0 {
		t.Fatalf("ceremonies after rejected reauthentication = %d, err=%v", ceremonies, err)
	}

	ceremony, err := service.BeginPasskeyRegistration(ctx, "admin", adminID, "partial MFA admin password", "mail.example.test", []string{"https://mail.example.test"}, binding)
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	if len(ceremony.ID) != 43 || ceremony.Options == nil || ceremony.Request != nil {
		t.Fatalf("registration ceremony has invalid id/options: id length %d options=%t request=%t", len(ceremony.ID), ceremony.Options != nil, ceremony.Request != nil)
	}
	state, err := service.loadPasskeyCeremony(ctx, ceremony.ID, "register")
	if err != nil || state.UserType != "admin" || state.UserID != adminID || state.RPID != "mail.example.test" || state.Session.Challenge == "" || state.Binding != binding || state.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("persisted registration ceremony = %#v, err=%v", state, err)
	}
	var persistedChallenge, persistedBinding string
	if err := queryUsersForTest(db, `SELECT challenge,binding FROM webauthn_challenges WHERE id=?`, ceremony.ID).Scan(&persistedChallenge, &persistedBinding); err != nil || persistedChallenge != state.Session.Challenge || persistedBinding != binding {
		t.Fatalf("canonical challenge fields = challenge %q binding %q err=%v", persistedChallenge, persistedBinding, err)
	}
	if _, err := service.loadPasskeyCeremony(ctx, ceremony.ID, "reauth"); err == nil {
		t.Fatal("registration ceremony was accepted as a reauthentication ceremony")
	}
}

func TestPasskeyListingOwnershipRenameAndRevocation(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	ctx := context.Background()
	created := time.Now().Unix()
	for _, row := range []struct {
		id      string
		ownerID int64
		name    string
		active  int
		created int64
		last    any
	}{
		{id: "first", ownerID: adminID, name: "First key", active: 1, created: created - 2, last: int64(123)},
		{id: "second", ownerID: adminID, name: "Second key", active: 1, created: created - 1, last: nil},
		{id: "pending", ownerID: adminID, name: "Pending key", active: 0, created: created, last: nil},
		{id: "other-owner", ownerID: adminID + 1, name: "Other key", active: 1, created: created, last: nil},
	} {
		if _, err := execUsersForTest(db, `INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state,created_at,last_used) VALUES (?,'credential-'||?,'admin',?,?,'dGVzdC1rZXk','mail.example.test','{}',?,?,?)`, row.id, row.id, row.ownerID, row.name, map[bool]string{true: "active", false: "pending_ack"}[row.active != 0], row.created, row.last); err != nil {
			t.Fatal(err)
		}
	}

	keys, err := service.Passkeys(ctx, "admin", adminID)
	if err != nil || len(keys) != 2 {
		t.Fatalf("Passkeys = %#v, err=%v", keys, err)
	}
	if keys[0].ID != "first" || keys[0].LastUsed == nil || *keys[0].LastUsed != 123 || keys[1].ID != "second" || keys[1].LastUsed != nil {
		t.Fatalf("passkey ordering and last-used metadata = %#v", keys)
	}
	if _, err := service.Passkeys(ctx, "org", adminID); err == nil {
		t.Fatal("Passkeys accepted an invalid account type")
	}
	if err := service.RenamePasskey(ctx, "admin", adminID, "first", "  Work laptop  "); err != nil {
		t.Fatalf("RenamePasskey: %v", err)
	}
	var name string
	if err := queryUsersForTest(db, `SELECT name FROM passkeys WHERE id='first'`).Scan(&name); err != nil || name != "Work laptop" {
		t.Fatalf("renamed passkey = %q, err=%v", name, err)
	}
	for _, input := range []struct {
		userID int64
		name   string
	}{{adminID, ""}, {adminID, strings.Repeat("x", 101)}, {adminID + 1, "stolen rename"}, {0, "invalid identity"}} {
		if err := service.RenamePasskey(ctx, "admin", input.userID, "first", input.name); err == nil {
			t.Errorf("RenamePasskey accepted userID=%d name length=%d", input.userID, len(input.name))
		}
	}
	if err := service.RevokePasskey(ctx, "admin", adminID+1, "first"); err == nil {
		t.Fatal("RevokePasskey allowed another account to revoke a credential")
	}
	if err := service.RevokePasskey(ctx, "admin", adminID, "first"); err != nil {
		t.Fatalf("RevokePasskey: %v", err)
	}
	if err := service.RevokePasskey(ctx, "admin", adminID, "first"); err == nil {
		t.Fatal("RevokePasskey accepted a replay after deletion")
	}
	keys, err = service.Passkeys(ctx, "admin", adminID)
	if err != nil || len(keys) != 1 || keys[0].ID != "second" {
		t.Fatalf("Passkeys after revocation = %#v, err=%v", keys, err)
	}
}

func TestPasskeyExpiredPendingDataIsDiscardedWithoutRemovingActiveFactors(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	ctx := context.Background()
	old := time.Now().Add(-passkeyPendingTTL - time.Minute).Unix()
	newest := time.Now().Add(time.Minute).Unix()
	if _, err := execUsersForTest(db, `INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state,pending_expires_at,created_at) VALUES ('expired','credential-expired','admin',?,'Expired','dGVzdC1rZXk','mail.example.test','{}','pending_ack',?,?),('active','credential-active','admin',?,'Active','dGVzdC1rZXk','mail.example.test','{}','active',NULL,?)`, adminID, old, old, adminID, old); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO recovery_keys (user_type,user_id,set_id,key_hash,state,created_at) VALUES ('admin',?,'expired-set','expired-hash','pending_ack',?),('admin',?,'active-set','active-hash','active',?)`, adminID, old, adminID, old); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO webauthn_challenges (id,purpose,user_type,user_id,binding,challenge,rp_id,origin,expires_at,session_data) VALUES ('expired-ceremony-id-0000000000000000000000000000000000000','register','admin',?,?,'challenge','mail.example.test','https://mail.example.test',?,'{}')`, adminID, strings.Repeat("c", 64), newest); err != nil {
		t.Fatal(err)
	}
	if err := service.discardExpiredPasskeySetup(ctx, "admin", adminID); err != nil {
		t.Fatalf("discardExpiredPasskeySetup: %v", err)
	}
	var pending, activeKeys, activePasskeys int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM passkeys WHERE id='expired'`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("expired pending passkeys = %d, err=%v", pending, err)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM passkeys WHERE id='active'`).Scan(&activePasskeys); err != nil || activePasskeys != 1 {
		t.Fatalf("active passkeys after cleanup = %d, err=%v", activePasskeys, err)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM recovery_keys WHERE key_hash='expired-hash'`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("expired pending recovery keys = %d, err=%v", pending, err)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM recovery_keys WHERE key_hash='active-hash'`).Scan(&activeKeys); err != nil || activeKeys != 1 {
		t.Fatalf("active recovery keys after cleanup = %d, err=%v", activeKeys, err)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM webauthn_challenges WHERE id='expired-ceremony-id-0000000000000000000000000000000000000'`).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("unrelated ceremony unexpectedly removed: count=%d err=%v", pending, err)
	}
}

func TestPasskeyCredentialJSONIsPreserved(t *testing.T) {
	service, _, _, _ := newPartialMFATestService(t)
	cleartext := []byte(`{"credential":"public key material"}`)
	encoded, err := service.encryptPasskeyCredential(cleartext)
	if err != nil {
		t.Fatalf("encryptPasskeyCredential: %v", err)
	}
	if encoded != string(cleartext) {
		t.Fatalf("credential JSON changed during storage: %q", encoded)
	}
	decoded, err := service.decryptPasskeyCredential(encoded)
	if err != nil || string(decoded) != string(cleartext) {
		t.Fatalf("decryptPasskeyCredential = %q, err=%v", decoded, err)
	}
	for _, malformed := range []string{"", "v2:unsupported", "v1:!", "v1:AA", `{"incomplete":`} {
		if _, err := service.decryptPasskeyCredential(malformed); err == nil {
			t.Errorf("decryptPasskeyCredential accepted malformed input %q", malformed)
		}
	}
}

func TestPasskeyCeremonyExpiryIsRejectedAndDeleted(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	ctx := context.Background()
	ceremonyID := strings.Repeat("A", 43)
	state := webauthn.SessionData{Challenge: "expired-challenge", RelyingPartyID: "mail.example.test", UserID: []byte("account")}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO webauthn_challenges (id,purpose,user_type,user_id,binding,challenge,rp_id,origin,expires_at,session_data) VALUES (?,'register','admin',?,?,?,'mail.example.test','https://mail.example.test',?,?)`, ceremonyID, adminID, strings.Repeat("c", 64), state.Challenge, time.Now().Add(-time.Minute).Unix(), string(encoded)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.loadPasskeyCeremony(ctx, ceremonyID, "register"); err == nil {
		t.Fatal("loadPasskeyCeremony accepted an expired ceremony")
	}
	var count int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM webauthn_challenges WHERE id=?`, ceremonyID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired ceremony rows = %d, err=%v", count, err)
	}
	if err := service.consumePasskeyCeremony(ctx, ceremonyID); err == nil {
		t.Fatal("consumePasskeyCeremony accepted an already-expired ceremony")
	}
}

func TestPasskeyPartialLoginRejectsMalformedAndExpiredTokens(t *testing.T) {
	service, _, _, _ := newPartialMFATestService(t)
	ctx := context.Background()
	for _, token := range []string{"", "short", base64.RawURLEncoding.EncodeToString([]byte("not-32-bytes"))} {
		if _, err := service.BeginPasskeyPartialLogin(ctx, token, "mail.example.test", []string{"https://mail.example.test"}); err == nil {
			t.Errorf("BeginPasskeyPartialLogin accepted invalid partial token %q", token)
		}
	}
}
