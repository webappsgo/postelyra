package database

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func newPrivacyTestDB(t *testing.T) *DB {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "privacy.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	return db
}

func addPrivacyTestUser(t *testing.T, db *DB, username string) int64 {
	t.Helper()
	result, err := testStoreExec(db.usersStore, `INSERT INTO users (username,password) VALUES (?,?)`, username, "test-hash")
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read user ID: %v", err)
	}
	return id
}

func TestGetOrCreatePrivacySubjectReturnsStableOpaqueReference(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-subject-lookup")
	ctx := context.Background()
	first, err := db.GetOrCreatePrivacySubject(ctx, userID)
	if err != nil {
		t.Fatalf("GetOrCreatePrivacySubject first call: %v", err)
	}
	second, err := db.GetOrCreatePrivacySubject(ctx, userID)
	if err != nil {
		t.Fatalf("GetOrCreatePrivacySubject second call: %v", err)
	}
	if first != second || len(first) != 64 || first == "privacy-subject-lookup" {
		t.Fatalf("privacy subject references = %q and %q, want the same opaque 256-bit reference", first, second)
	}
	var count int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM privacy_subjects WHERE user_id=? AND subject_ref=?`, []any{userID, first}, &count); err != nil || count != 1 {
		t.Fatalf("privacy subject mapping count = %d, err=%v", count, err)
	}
}

func TestPrivacyConsentHistoryAppendImportAndOwnerScope(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-consent-one")
	otherID := addPrivacyTestUser(t, db, "privacy-consent-two")
	ctx := context.Background()
	if err := db.AppendUserConsents(ctx, userID, "v1", map[string]bool{"preferences": true, "analytics": false}); err != nil {
		t.Fatalf("AppendUserConsents: %v", err)
	}
	importedAt := time.Now().UTC().Unix() + 100
	if err := db.AppendImportedUserConsents(ctx, userID, "v1", map[string]bool{"essential": true, "preferences": false, "analytics": true}, importedAt); err != nil {
		t.Fatalf("AppendImportedUserConsents: %v", err)
	}
	if err := db.AppendUserConsents(ctx, userID, "v1", map[string]bool{"essential": true}); err == nil {
		t.Fatal("account update accepted essential consent, want rejection")
	}
	consents, err := db.ListUserConsents(ctx, userID)
	if err != nil {
		t.Fatalf("ListUserConsents: %v", err)
	}
	if len(consents) != 5 {
		t.Fatalf("consent history has %d rows, want 5", len(consents))
	}
	foundEssentialImport := false
	for _, consent := range consents {
		if consent.Source == "user_import" && consent.Category == "essential" && consent.Consented && consent.CreatedAt == importedAt {
			foundEssentialImport = true
		}
	}
	if !foundEssentialImport {
		t.Fatalf("imported essential consent missing from history: %+v", consents)
	}
	other, err := db.ListUserConsents(ctx, otherID)
	if err != nil || len(other) != 0 {
		t.Fatalf("other account consent history = %+v, %v", other, err)
	}
}

func TestPrivacyRequestDedupClaimAndSingleUseCapability(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-request-one")
	ctx := context.Background()
	capabilityHash := strings.Repeat("a", 64)
	input := PrivacyRequestInput{ID: "delete-one", UserID: userID, SubjectID: "subject-one", Kind: "delete", CreatedAt: 100, AvailableAt: 200, StatusCapabilityHash: capabilityHash}
	first, existing, err := db.CreatePrivacyRequest(ctx, input)
	if err != nil || existing || first.State != "queued" {
		t.Fatalf("CreatePrivacyRequest first = %+v, existing=%v, err=%v", first, existing, err)
	}
	input.ID = "delete-two"
	second, existing, err := db.CreatePrivacyRequest(ctx, input)
	if err != nil || !existing || second.ID != "delete-one" {
		t.Fatalf("CreatePrivacyRequest duplicate = %+v, existing=%v, err=%v", second, existing, err)
	}
	claimed, err := db.ClaimPrivacyRequests(ctx, "worker-a", 200, 1)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 || claimed[0].State != "processing" {
		t.Fatalf("ClaimPrivacyRequests = %+v, %v", claimed, err)
	}
	if err := db.MarkPrivacyRequestFailed(ctx, input.ID, "worker-a", "export_failed", 201); !errors.Is(err, ErrPrivacyRequestConflict) {
		t.Fatalf("failure for non-claimed duplicate error = %v", err)
	}
	if err := db.MarkPrivacyRequestFailed(ctx, "delete-one", "worker-a", "worker_error", 201); err != nil {
		t.Fatalf("MarkPrivacyRequestFailed: %v", err)
	}
	if _, err := db.ConsumeDeletionStatusCapability(ctx, "delete-one", capabilityHash, 202); err != nil {
		t.Fatalf("ConsumeDeletionStatusCapability: %v", err)
	}
	if _, err := db.ConsumeDeletionStatusCapability(ctx, "delete-one", capabilityHash, 203); !errors.Is(err, ErrPrivacyCapabilityInvalid) {
		t.Fatalf("replayed capability error = %v", err)
	}
	var rawCapability string
	if err := testStoreQueryRow(db.usersStore, `SELECT status_capability_hash FROM privacy_requests WHERE id=?`, "delete-one").Scan(&rawCapability); err != nil || rawCapability != capabilityHash {
		t.Fatalf("stored capability hash = %q, err=%v", rawCapability, err)
	}
}

func TestPrivacyDeletionExplicitConsentDeleteIsAtomic(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-delete-one")
	ctx := context.Background()
	if err := db.AppendUserConsents(ctx, userID, "v1", map[string]bool{"preferences": true}); err != nil {
		t.Fatal(err)
	}
	request, _, err := db.CreatePrivacyRequest(ctx, PrivacyRequestInput{ID: "delete-atomic", UserID: userID, SubjectID: "subject-atomic", Kind: "delete", CreatedAt: 10, AvailableAt: 10, StatusCapabilityHash: strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimPrivacyRequests(ctx, "worker-delete", 10, 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim request %+v, err=%v", claimed, err)
	}
	callbackFailure := errors.New("deliberate rollback")
	err = db.CompletePrivacyDeletion(ctx, request.ID, "worker-delete", 20, func(tx *sql.Tx, userID int64) error {
		return callbackFailure
	})
	if !errors.Is(err, callbackFailure) {
		t.Fatalf("completion callback error = %v", err)
	}
	var consentCount int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM user_consents WHERE user_id=?`, userID).Scan(&consentCount); err != nil || consentCount != 1 {
		t.Fatalf("consent history after rollback = %d, err=%v", consentCount, err)
	}
	err = db.CompletePrivacyDeletion(ctx, request.ID, "worker-delete", 21, func(tx *sql.Tx, ownerID int64) error {
		_, err := tx.Exec(`DELETE FROM users WHERE id=?`, ownerID)
		return err
	})
	if err != nil {
		t.Fatalf("CompletePrivacyDeletion: %v", err)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM user_consents WHERE user_id=?`, userID).Scan(&consentCount); err != nil || consentCount != 0 {
		t.Fatalf("consent history after deletion = %d, err=%v", consentCount, err)
	}
	completed, err := db.GetPrivacyRequestByID(ctx, request.ID)
	if err != nil || completed.State != "completed" || completed.UserID != nil {
		t.Fatalf("completed request = %+v, err=%v", completed, err)
	}
}

func TestPrivacyExportReadyExpiryAndMetadataPruning(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-export-one")
	ctx := context.Background()
	request, existing, err := db.CreatePrivacyRequest(ctx, PrivacyRequestInput{ID: "export-one", UserID: userID, SubjectID: "subject-export", Kind: "export", CreatedAt: 10, AvailableAt: 10})
	if err != nil || existing {
		t.Fatalf("CreatePrivacyRequest = %+v, existing=%v, err=%v", request, existing, err)
	}
	claimed, err := db.ClaimPrivacyRequests(ctx, "worker-export", 10, 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimPrivacyRequests = %+v, err=%v", claimed, err)
	}
	if err := db.MarkPrivacyRequestReady(ctx, request.ID, "worker-export", "/private/export.json", 42, 20); err != nil {
		t.Fatalf("MarkPrivacyRequestReady: %v", err)
	}
	duplicate, existing, err := db.CreatePrivacyRequest(ctx, PrivacyRequestInput{ID: "export-two", UserID: userID, SubjectID: "subject-export", Kind: "export", CreatedAt: 21, AvailableAt: 21})
	if err != nil || !existing || duplicate.ID != request.ID {
		t.Fatalf("ready export was not deduplicated: %+v, existing=%v, err=%v", duplicate, existing, err)
	}
	exports, err := db.ListExpiredPrivacyExports(ctx, 20, 10)
	if err != nil || len(exports) != 1 || exports[0].ExportPath != "/private/export.json" {
		t.Fatalf("ListExpiredPrivacyExports = %+v, err=%v", exports, err)
	}
	if err := db.MarkPrivacyExportExpired(ctx, request.ID, 30); err != nil {
		t.Fatalf("MarkPrivacyExportExpired: %v", err)
	}
	if count, err := db.PruneTerminalPrivacyRequests(ctx, 30, 10); err != nil || count != 1 {
		t.Fatalf("PruneTerminalPrivacyRequests = %d, err=%v", count, err)
	}
	if _, err := db.GetPrivacyRequestByID(ctx, request.ID); !errors.Is(err, ErrPrivacyRequestNotFound) {
		t.Fatalf("pruned request lookup error = %v", err)
	}
}

func TestPrivacyRequestRecoveryRequeuesThenFailsAtAttemptLimit(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-recovery-one")
	ctx := context.Background()
	if _, _, err := db.CreatePrivacyRequest(ctx, PrivacyRequestInput{ID: "recover-one", UserID: userID, SubjectID: "subject-recover", Kind: "export", CreatedAt: 10, AvailableAt: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimPrivacyRequests(ctx, "worker-a", 10, 1); err != nil {
		t.Fatal(err)
	}
	if count, err := db.RecoverStalePrivacyRequests(ctx, 20, 15, 3); err != nil || count != 1 {
		t.Fatalf("first RecoverStalePrivacyRequests = %d, err=%v", count, err)
	}
	claimed, err := db.ClaimPrivacyRequests(ctx, "worker-b", 20, 1)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 2 {
		t.Fatalf("second claim = %+v, err=%v", claimed, err)
	}
	if count, err := db.RecoverStalePrivacyRequests(ctx, 30, 25, 2); err != nil || count != 1 {
		t.Fatalf("final RecoverStalePrivacyRequests = %d, err=%v", count, err)
	}
	failed, err := db.GetPrivacyRequestByID(ctx, "recover-one")
	if err != nil || failed.State != "failed" || failed.ErrorCode != "worker_lost" {
		t.Fatalf("recovered request = %+v, err=%v", failed, err)
	}
}

func TestReauthenticationProofIsBoundAndSingleUse(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-reauth-one")
	ctx := context.Background()
	fingerprint := strings.Repeat("c", 64)
	now := time.Now().UTC().Unix()
	if err := db.IssueReauthProof(ctx, userID, fingerprint, now+900); err != nil {
		t.Fatalf("IssueReauthProof: %v", err)
	}
	var id, binding string
	var expires int64
	var used sql.NullInt64
	if err := testStoreQueryRow(db.usersStore, `SELECT id,binding,expires_at,used_at FROM reauth_proofs WHERE user_id=?`, userID).Scan(&id, &binding, &expires, &used); err != nil {
		t.Fatalf("read issued proof row: %v", err)
	}
	if id == "" || binding != fingerprint || expires != now+900 || used.Valid {
		t.Fatalf("issued proof row = id %q binding %q expiry %d used %v", id, binding, expires, used.Valid)
	}
	if err := db.ConsumeReauthProof(ctx, userID, strings.Repeat("d", 64), now+1); !errors.Is(err, ErrPrivacyReauthInvalid) {
		t.Fatalf("wrong binding proof = %v", err)
	}
	if err := db.ConsumeReauthProof(ctx, userID, fingerprint, now+1); err != nil {
		t.Fatalf("ConsumeReauthProof: %v", err)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT used_at FROM reauth_proofs WHERE id=?`, id).Scan(&used); err != nil || !used.Valid || used.Int64 != now+1 {
		t.Fatalf("proof use marker = %v, err=%v", used, err)
	}
	if err := db.ConsumeReauthProof(ctx, userID, fingerprint, now+2); !errors.Is(err, ErrPrivacyReauthInvalid) {
		t.Fatalf("replayed proof = %v", err)
	}
}

func TestPrivacyDeletionWaitsForOutboxAndRetriesFailedCleanup(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-outbox-user")
	ctx := context.Background()
	request, _, err := db.CreatePrivacyRequest(ctx, PrivacyRequestInput{ID: "delete-outbox", UserID: userID, SubjectID: "subject-outbox", Kind: "delete", CreatedAt: 10, AvailableAt: 10, StatusCapabilityHash: strings.Repeat("c", 64)})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimPrivacyRequests(ctx, "worker-outbox", 10, 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim deletion request: %d, %v", len(claimed), err)
	}
	err = db.CompletePrivacyDeletion(ctx, request.ID, "worker-outbox", 20, func(tx *sql.Tx, ownerID int64) error {
		_, err := tx.Exec(`INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,target_kind,target,action,reference_enc,next_attempt_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, "cleanup-row", request.ID, request.SubjectID, "file", "users.test.reference", "remove_file", "enc:v1:opaque", 20, 20, 20)
		return err
	})
	if err != nil {
		t.Fatalf("complete deletion with pending cleanup: %v", err)
	}
	pending, err := db.GetPrivacyRequestByID(ctx, request.ID)
	if err != nil || pending.State != "processing" || pending.ErrorCode != "" || pending.UserID != nil {
		t.Fatalf("deletion request with pending cleanup = %+v, %v", pending, err)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		attempts, err := db.RetryPrivacyCleanup(ctx, "cleanup-row", "cleanup_failed", int64(20+attempt), int64(21+attempt))
		if err != nil || attempts != attempt {
			t.Fatalf("cleanup retry %d = %d, %v", attempt, attempts, err)
		}
	}
	failed, err := db.GetPrivacyRequestByID(ctx, request.ID)
	if err != nil || failed.State != "processing" || failed.ErrorCode != "cleanup_failed" {
		t.Fatalf("deletion request after exhausted cleanup = %+v, %v", failed, err)
	}
	var nextAttempt int64
	if err := db.ReadUsersRow(ctx, `SELECT next_attempt_at FROM privacy_cleanup_outbox WHERE id=?`, []any{"cleanup-row"}, &nextAttempt); err != nil || nextAttempt != 86423 {
		t.Fatalf("third cleanup retry next attempt = %d, %v", nextAttempt, err)
	}
	if err := db.CompletePrivacyCleanup(ctx, "cleanup-row", 86423); err != nil {
		t.Fatalf("complete successful cleanup: %v", err)
	}
	completed, err := db.GetPrivacyRequestByID(ctx, request.ID)
	if err != nil || completed.State != "completed" || completed.ErrorCode != "" {
		t.Fatalf("deletion request after cleanup success = %+v, %v", completed, err)
	}
	var mappings int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM privacy_subjects WHERE user_id=?`, []any{userID}, &mappings); err != nil || mappings != 0 {
		t.Fatalf("privacy subject mapping after deletion = %d, %v", mappings, err)
	}
}

func TestPrivacyRequestsShareStableOpaqueSubjectReference(t *testing.T) {
	db := newPrivacyTestDB(t)
	userID := addPrivacyTestUser(t, db, "privacy-subject-user")
	ctx := context.Background()
	first, _, err := db.CreatePrivacyRequest(ctx, PrivacyRequestInput{ID: "export-subject", UserID: userID, SubjectID: "opaque-subject-first", Kind: "export", CreatedAt: 10, AvailableAt: 10})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := db.CreatePrivacyRequest(ctx, PrivacyRequestInput{ID: "delete-subject", UserID: userID, SubjectID: "opaque-subject-second", Kind: "delete", CreatedAt: 11, AvailableAt: 11, StatusCapabilityHash: strings.Repeat("d", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if first.SubjectID != "opaque-subject-first" || second.SubjectID != first.SubjectID {
		t.Fatalf("requests did not share the stable opaque subject reference: first=%q second=%q", first.SubjectID, second.SubjectID)
	}
	var mappings int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM privacy_subjects WHERE user_id=? AND subject_ref=?`, []any{userID, first.SubjectID}, &mappings); err != nil || mappings != 1 {
		t.Fatalf("stable privacy subject mapping count = %d, %v", mappings, err)
	}
	listed, err := db.ListPrivacyRequests(ctx, 10)
	if err != nil || len(listed) != 2 || listed[0].SubjectID != first.SubjectID || listed[1].SubjectID != first.SubjectID {
		t.Fatalf("admin privacy request list = %+v, %v", listed, err)
	}
}
