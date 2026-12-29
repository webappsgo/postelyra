package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrPrivacyRequestNotFound   = errors.New("privacy request not found")
	ErrPrivacyRequestConflict   = errors.New("privacy request state conflict")
	ErrPrivacyCapabilityInvalid = errors.New("privacy status capability is invalid or expired")
	ErrPrivacyReauthInvalid     = errors.New("privacy reauthentication proof is invalid or expired")
)

const privacyRequestColumns = `id,user_id,subject_id,kind,state,created_at,updated_at,available_at,claimed_at,claimed_by,attempts,error_code,export_path,file_size,ready_at,terminal_at,capability_expires_at`

type UserConsent struct {
	ID            string `json:"id"`
	UserID        int64  `json:"user_id"`
	Category      string `json:"category"`
	Consented     bool   `json:"consented"`
	PolicyVersion string `json:"policy_version"`
	Source        string `json:"source"`
	CreatedAt     int64  `json:"created_at"`
}

type PrivacyRequest struct {
	ID                  string `json:"id"`
	UserID              *int64 `json:"user_id,omitempty"`
	SubjectID           string `json:"subject_id"`
	Kind                string `json:"kind"`
	State               string `json:"state"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
	AvailableAt         int64  `json:"available_at"`
	ClaimedAt           int64  `json:"claimed_at,omitempty"`
	ClaimedBy           string `json:"claimed_by,omitempty"`
	Attempts            int    `json:"attempts"`
	ErrorCode           string `json:"error_code,omitempty"`
	ExportPath          string `json:"-"`
	FileSize            int64  `json:"file_size,omitempty"`
	ReadyAt             int64  `json:"ready_at,omitempty"`
	TerminalAt          int64  `json:"terminal_at,omitempty"`
	CapabilityExpiresAt int64  `json:"capability_expires_at,omitempty"`
}

type PrivacyRequestInput struct {
	ID                   string
	UserID               int64
	SubjectID            string
	Kind                 string
	CreatedAt            int64
	AvailableAt          int64
	StatusCapabilityHash string
}

type PrivacyCleanup struct {
	ID           string
	RequestID    string
	SubjectRef   string
	TargetKind   string
	Target       string
	Action       string
	ReferenceEnc string
	Attempts     int
}

// GetOrCreatePrivacySubject returns the stable opaque reference used by
// append-only records and creates its account mapping on first use.
func (db *DB) GetOrCreatePrivacySubject(ctx context.Context, userID int64) (string, error) {
	if db == nil || db.usersStore == nil || userID <= 0 {
		return "", errors.New("privacy subject lookup is invalid")
	}
	var subjectRef string
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, db.bind(`SELECT subject_ref FROM privacy_subjects WHERE user_id=?`), userID).Scan(&subjectRef)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var value [32]byte
		if _, err := rand.Read(value[:]); err != nil {
			return fmt.Errorf("generate privacy subject reference: %w", err)
		}
		subjectRef = hex.EncodeToString(value[:])
		if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(?,?,?)`), subjectRef, userID, time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("create privacy subject mapping: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return subjectRef, nil
}

func (db *DB) AppendUserConsents(ctx context.Context, userID int64, policyVersion string, values map[string]bool) error {
	return db.appendUserConsents(ctx, userID, policyVersion, "account_update", values, time.Now().UTC().Unix())
}

func (db *DB) AppendImportedUserConsents(ctx context.Context, userID int64, policyVersion string, values map[string]bool, occurredAt int64) error {
	return db.appendUserConsents(ctx, userID, policyVersion, "user_import", values, occurredAt)
}

func (db *DB) appendUserConsents(ctx context.Context, userID int64, policyVersion, source string, values map[string]bool, createdAt int64) error {
	if db == nil || userID <= 0 || strings.TrimSpace(policyVersion) == "" || len(values) == 0 || createdAt <= 0 {
		return errors.New("user consent update is invalid")
	}
	for category := range values {
		switch category {
		case "preferences", "analytics":
		case "essential":
			if source != "user_import" {
				return fmt.Errorf("unsupported user consent category %q", category)
			}
		default:
			return fmt.Errorf("unsupported user consent category %q", category)
		}
		if category == "essential" && !values[category] {
			return errors.New("essential consent must be granted")
		}
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		for category, consented := range values {
			id, err := newUserConsentID()
			if err != nil {
				return fmt.Errorf("generate user consent ID: %w", err)
			}
			value := 0
			if consented {
				value = 1
			}
			if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO user_consents (id,user_id,category,granted,policy_version,source,occurred_at) VALUES (?,?,?,?,?,?,?)`), id, userID, category, value, strings.TrimSpace(policyVersion), source, strconv.FormatInt(createdAt, 10)); err != nil {
				return fmt.Errorf("append user consent history: %w", err)
			}
		}
		return nil
	})
}

func (db *DB) ListUserConsents(ctx context.Context, userID int64) ([]UserConsent, error) {
	if db == nil || userID <= 0 {
		return nil, errors.New("user consent owner is invalid")
	}
	result := make([]UserConsent, 0)
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, db.bind(`SELECT id,user_id,category,granted,policy_version,source,occurred_at FROM user_consents WHERE user_id=? ORDER BY occurred_at,id`), userID)
		if err != nil {
			return fmt.Errorf("read user consent history: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var consent UserConsent
			var occurredAt string
			if err := rows.Scan(&consent.ID, &consent.UserID, &consent.Category, &consent.Consented, &consent.PolicyVersion, &consent.Source, &occurredAt); err != nil {
				return fmt.Errorf("scan user consent history: %w", err)
			}
			consent.CreatedAt, err = strconv.ParseInt(occurredAt, 10, 64)
			if err != nil {
				return fmt.Errorf("parse user consent timestamp: %w", err)
			}
			result = append(result, consent)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		sort.Slice(result, func(i, j int) bool {
			if result[i].CreatedAt == result[j].CreatedAt {
				return result[i].ID < result[j].ID
			}
			return result[i].CreatedAt < result[j].CreatedAt
		})
		return nil
	})
	return result, err
}

func newUserConsentID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func (db *DB) CreatePrivacyRequest(ctx context.Context, input PrivacyRequestInput) (PrivacyRequest, bool, error) {
	if db == nil || strings.TrimSpace(input.ID) == "" || input.UserID <= 0 || strings.TrimSpace(input.SubjectID) == "" || input.CreatedAt <= 0 || input.AvailableAt <= 0 {
		return PrivacyRequest{}, false, errors.New("privacy request fields are invalid")
	}
	if input.Kind != "export" && input.Kind != "delete" {
		return PrivacyRequest{}, false, errors.New("privacy request kind is invalid")
	}
	if input.Kind == "delete" {
		if err := validateSHA256(input.StatusCapabilityHash); err != nil {
			return PrivacyRequest{}, false, errors.New("deletion status capability hash must be SHA-256 hex")
		}
	} else if input.StatusCapabilityHash != "" {
		return PrivacyRequest{}, false, errors.New("export requests cannot have a deletion status capability")
	}
	activeKey := fmt.Sprintf("%d:%s", input.UserID, input.Kind)
	var result PrivacyRequest
	existing := false
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		request, err := scanPrivacyRequest(tx.QueryRowContext(ctx, db.bind(`SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE active_key=?`), activeKey))
		if err == nil {
			result, existing = request, true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		subjectRef := ""
		err = tx.QueryRowContext(ctx, db.bind(`SELECT subject_ref FROM privacy_subjects WHERE user_id=?`), input.UserID).Scan(&subjectRef)
		if errors.Is(err, sql.ErrNoRows) {
			subjectRef = input.SubjectID
			if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(?,?,?)`), subjectRef, input.UserID, input.CreatedAt); err != nil {
				return fmt.Errorf("create privacy subject reference: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("load privacy subject reference: %w", err)
		}
		if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO privacy_requests (id,user_id,subject_id,kind,state,active_key,created_at,updated_at,available_at,status_capability_hash) VALUES (?,?,?,?,?,?,?,?,?,?)`), input.ID, input.UserID, subjectRef, input.Kind, "queued", activeKey, input.CreatedAt, input.CreatedAt, input.AvailableAt, input.StatusCapabilityHash); err != nil {
			return fmt.Errorf("create privacy request: %w", err)
		}
		result = PrivacyRequest{
			ID: input.ID, UserID: int64Pointer(input.UserID), SubjectID: subjectRef, Kind: input.Kind,
			State: "queued", CreatedAt: input.CreatedAt, UpdatedAt: input.CreatedAt, AvailableAt: input.AvailableAt,
		}
		return nil
	})
	if err == nil {
		return result, existing, nil
	}
	request, readErr := db.GetActivePrivacyRequest(ctx, input.UserID, input.Kind)
	if readErr == nil {
		return request, true, nil
	}
	return PrivacyRequest{}, false, err
}

func (db *DB) GetActivePrivacyRequest(ctx context.Context, userID int64, kind string) (PrivacyRequest, error) {
	if db == nil || userID <= 0 || (kind != "export" && kind != "delete") {
		return PrivacyRequest{}, errors.New("privacy request lookup is invalid")
	}
	var request PrivacyRequest
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		var err error
		request, err = scanPrivacyRequest(query.QueryRowContext(ctx, db.bind(`SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE active_key=?`), fmt.Sprintf("%d:%s", userID, kind)))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPrivacyRequestNotFound
		}
		return err
	})
	return request, err
}

func (db *DB) GetPrivacyRequestForUser(ctx context.Context, id string, userID int64) (PrivacyRequest, error) {
	if db == nil || strings.TrimSpace(id) == "" || userID <= 0 {
		return PrivacyRequest{}, errors.New("privacy request lookup is invalid")
	}
	return db.getPrivacyRequest(ctx, `id=? AND user_id=?`, id, userID)
}

func (db *DB) GetPrivacyRequestByID(ctx context.Context, id string) (PrivacyRequest, error) {
	if db == nil || strings.TrimSpace(id) == "" {
		return PrivacyRequest{}, errors.New("privacy request ID is invalid")
	}
	return db.getPrivacyRequest(ctx, `id=?`, id)
}

func (db *DB) ListPrivacyRequests(ctx context.Context, limit int) ([]PrivacyRequest, error) {
	if db == nil || limit < 1 || limit > 500 {
		return nil, errors.New("privacy request list limit is invalid")
	}
	requests := make([]PrivacyRequest, 0, limit)
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		statement := `SELECT ` + privacyRequestColumns + ` FROM privacy_requests ORDER BY created_at DESC,id DESC LIMIT ?`
		args := []any{limit}
		if db.driver == "sqlserver" {
			statement = `SELECT TOP (?) ` + privacyRequestColumns + ` FROM privacy_requests ORDER BY created_at DESC,id DESC`
		}
		rows, err := query.QueryContext(ctx, db.bind(statement), args...)
		if err != nil {
			return fmt.Errorf("list privacy requests: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			request, err := scanPrivacyRequest(rows)
			if err != nil {
				return err
			}
			requests = append(requests, request)
		}
		return rows.Err()
	})
	return requests, err
}

func (db *DB) getPrivacyRequest(ctx context.Context, condition string, args ...any) (PrivacyRequest, error) {
	var request PrivacyRequest
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		var err error
		request, err = scanPrivacyRequest(query.QueryRowContext(ctx, db.bind(`SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE `+condition), args...))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPrivacyRequestNotFound
		}
		return err
	})
	return request, err
}

func (db *DB) RecoverStalePrivacyRequests(ctx context.Context, now, staleBefore int64, maxAttempts int) (int64, error) {
	if db == nil || now <= 0 || staleBefore <= 0 || maxAttempts < 1 {
		return 0, errors.New("privacy request recovery parameters are invalid")
	}
	var recovered int64
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		failed, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET state='failed',updated_at=?,terminal_at=?,error_code='worker_lost',claimed_at=NULL,claimed_by=NULL,active_key=NULL,capability_expires_at=CASE WHEN kind='delete' AND status_capability_hash<>'' THEN ? ELSE capability_expires_at END WHERE state='processing' AND claimed_at<=? AND attempts>=?`), now, now, now+privacyCapabilityLifetime, staleBefore, maxAttempts)
		if err != nil {
			return fmt.Errorf("fail abandoned privacy requests: %w", err)
		}
		failedCount, err := failed.RowsAffected()
		if err != nil {
			return err
		}
		requeued, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET state='queued',updated_at=?,available_at=?,claimed_at=NULL,claimed_by=NULL WHERE state='processing' AND claimed_at<=? AND attempts<?`), now, now, staleBefore, maxAttempts)
		if err != nil {
			return fmt.Errorf("requeue abandoned privacy requests: %w", err)
		}
		requeuedCount, err := requeued.RowsAffected()
		if err != nil {
			return err
		}
		recovered = failedCount + requeuedCount
		return nil
	})
	return recovered, err
}

func (db *DB) ClaimPrivacyRequests(ctx context.Context, workerID string, now int64, limit int) ([]PrivacyRequest, error) {
	workerID = strings.TrimSpace(workerID)
	if db == nil || workerID == "" || len(workerID) > 128 || now <= 0 || limit < 1 || limit > 500 {
		return nil, errors.New("privacy request claim parameters are invalid")
	}
	claimed := make([]PrivacyRequest, 0, limit)
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := `SELECT id FROM privacy_requests WHERE state='queued' AND available_at<=? ORDER BY available_at,created_at,id`
		if db.driver == "sqlserver" {
			query = `SELECT TOP (?) id FROM privacy_requests WHERE state='queued' AND available_at<=? ORDER BY available_at,created_at,id`
		}
		args := []any{now}
		if db.driver == "sqlserver" {
			args = []any{limit, now}
		} else {
			query += ` LIMIT ?`
			args = append(args, limit)
		}
		rows, err := tx.QueryContext(ctx, db.bind(query), args...)
		if err != nil {
			return fmt.Errorf("select queued privacy requests: %w", err)
		}
		ids := make([]string, 0, limit)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			result, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET state='processing',claimed_at=?,claimed_by=?,attempts=attempts+1,updated_at=? WHERE id=? AND state='queued' AND available_at<=?`), now, workerID, now, id, now)
			if err != nil {
				return fmt.Errorf("claim privacy request: %w", err)
			}
			updated, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if updated != 1 {
				continue
			}
			request, err := scanPrivacyRequest(tx.QueryRowContext(ctx, db.bind(`SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE id=?`), id))
			if err != nil {
				return err
			}
			claimed = append(claimed, request)
		}
		return nil
	})
	return claimed, err
}

func (db *DB) MarkPrivacyRequestReady(ctx context.Context, id, workerID, exportPath string, fileSize, now int64) error {
	if db == nil || id == "" || workerID == "" || strings.TrimSpace(exportPath) == "" || fileSize < 0 || now <= 0 {
		return errors.New("privacy export completion fields are invalid")
	}
	return db.updateClaimedPrivacyRequest(ctx, `UPDATE privacy_requests SET state='ready',updated_at=?,ready_at=?,export_path=?,file_size=?,claimed_at=NULL,claimed_by=NULL,error_code='' WHERE id=? AND kind='export' AND state='processing' AND claimed_by=?`, now, now, exportPath, fileSize, id, workerID)
}

func (db *DB) MarkPrivacyRequestFailed(ctx context.Context, id, workerID, errorCode string, now int64) error {
	if db == nil || id == "" || workerID == "" || !validPrivacyErrorCode(errorCode) || now <= 0 {
		return errors.New("privacy request failure fields are invalid")
	}
	return db.updateClaimedPrivacyRequest(ctx, `UPDATE privacy_requests SET state='failed',updated_at=?,terminal_at=?,error_code=?,claimed_at=NULL,claimed_by=NULL,active_key=NULL,capability_expires_at=CASE WHEN kind='delete' AND status_capability_hash<>'' THEN ? ELSE capability_expires_at END WHERE id=? AND state='processing' AND claimed_by=?`, now, now, errorCode, now+privacyCapabilityLifetime, id, workerID)
}

func (db *DB) CompletePrivacyDeletion(ctx context.Context, id, workerID string, now int64, deleteOwned func(*sql.Tx, int64) error) error {
	if db == nil || id == "" || workerID == "" || now <= 0 || deleteOwned == nil {
		return errors.New("privacy deletion completion fields are invalid")
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		request, err := scanPrivacyRequest(tx.QueryRowContext(ctx, db.bind(`SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE id=? AND kind='delete' AND state='processing' AND claimed_by=?`), id, workerID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPrivacyRequestConflict
		}
		if err != nil {
			return err
		}
		if request.UserID == nil {
			return ErrPrivacyRequestConflict
		}
		if err := db.deleteRegisteredUserRows(ctx, tx, *request.UserID); err != nil {
			return fmt.Errorf("delete registered user-owned rows: %w", err)
		}
		if err := deleteOwned(tx, *request.UserID); err != nil {
			return fmt.Errorf("delete privacy request subject data: %w", err)
		}
		if _, err := tx.ExecContext(ctx, db.bind(`DELETE FROM privacy_subjects WHERE user_id=?`), *request.UserID); err != nil {
			return fmt.Errorf("remove privacy subject mapping: %w", err)
		}
		if _, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET user_id=NULL WHERE user_id=?`), *request.UserID); err != nil {
			return fmt.Errorf("anonymize privacy request metadata: %w", err)
		}
		result, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET user_id=NULL,state=CASE WHEN EXISTS (SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?) THEN 'processing' ELSE 'completed' END,updated_at=?,terminal_at=CASE WHEN EXISTS (SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?) THEN NULL ELSE ? END,capability_expires_at=CASE WHEN status_capability_hash<>'' THEN ? ELSE NULL END,claimed_at=NULL,claimed_by=NULL,active_key=NULL,error_code='' WHERE id=? AND state='processing' AND claimed_by=?`), id, now, id, now, now+privacyCapabilityLifetime, id, workerID)
		if err != nil {
			return fmt.Errorf("complete privacy deletion request: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrPrivacyRequestConflict
		}
		return nil
	})
}

func (db *DB) deleteRegisteredUserRows(ctx context.Context, tx *sql.Tx, userID int64) error {
	for _, entry := range UserPrivacyOwnership {
		if !entry.Delete {
			continue
		}
		statement := `DELETE FROM ` + entry.Table + ` WHERE ` + entry.OwnerPredicate
		if _, err := tx.ExecContext(ctx, db.bind(statement), userID); err != nil {
			return fmt.Errorf("delete %s: %w", entry.Table, err)
		}
	}
	return nil
}

func (db *DB) ListDuePrivacyCleanup(ctx context.Context, now int64, limit int) ([]PrivacyCleanup, error) {
	if db == nil || now <= 0 || limit < 1 || limit > 100 {
		return nil, errors.New("privacy cleanup query is invalid")
	}
	items := make([]PrivacyCleanup, 0)
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		statement := `SELECT id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts FROM privacy_cleanup_outbox WHERE next_attempt_at<=? ORDER BY next_attempt_at,id LIMIT ?`
		args := []any{now, limit}
		if db.driver == "sqlserver" {
			statement = `SELECT TOP (?) id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts FROM privacy_cleanup_outbox WHERE next_attempt_at<=? ORDER BY next_attempt_at,id`
			args = []any{limit, now}
		}
		rows, err := query.QueryContext(ctx, db.bind(statement), args...)
		if err != nil {
			return fmt.Errorf("list due privacy cleanup: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item PrivacyCleanup
			if err := rows.Scan(&item.ID, &item.RequestID, &item.SubjectRef, &item.TargetKind, &item.Target, &item.Action, &item.ReferenceEnc, &item.Attempts); err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (db *DB) CompletePrivacyCleanup(ctx context.Context, id string, now int64) error {
	if db == nil || strings.TrimSpace(id) == "" || now <= 0 {
		return errors.New("privacy cleanup completion fields are invalid")
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var requestID string
		if err := tx.QueryRowContext(ctx, db.bind(`SELECT request_id FROM privacy_cleanup_outbox WHERE id=?`), id).Scan(&requestID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, db.bind(`DELETE FROM privacy_cleanup_outbox WHERE id=?`), id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET state='completed',updated_at=?,terminal_at=?,error_code='',capability_expires_at=CASE WHEN status_capability_hash<>'' THEN ? ELSE capability_expires_at END WHERE id=? AND kind='delete' AND state='processing' AND NOT EXISTS (SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?)`), now, now, now+privacyCapabilityLifetime, requestID, requestID)
		return err
	})
}

func (db *DB) RetryPrivacyCleanup(ctx context.Context, id, errorCode string, now, nextAttempt int64) (int, error) {
	if db == nil || strings.TrimSpace(id) == "" || errorCode == "" || now <= 0 || nextAttempt <= now {
		return 0, errors.New("privacy cleanup retry fields are invalid")
	}
	attempts := 0
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_cleanup_outbox SET attempts=attempts+1,last_error_code=?,next_attempt_at=?,updated_at=? WHERE id=?`), errorCode, nextAttempt, now, id)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil || updated == 0 {
			return err
		}
		if err := tx.QueryRowContext(ctx, db.bind(`SELECT attempts FROM privacy_cleanup_outbox WHERE id=?`), id).Scan(&attempts); err != nil {
			return err
		}
		if attempts >= 3 {
			if _, err = tx.ExecContext(ctx, db.bind(`UPDATE privacy_cleanup_outbox SET next_attempt_at=? WHERE id=?`), now+86400, id); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET error_code='cleanup_failed',updated_at=? WHERE id=(SELECT request_id FROM privacy_cleanup_outbox WHERE id=?) AND state='processing'`), now, id)
		}
		return err
	})
	return attempts, err
}

func (db *DB) CancelPrivacyRequest(ctx context.Context, id string, userID int64, now int64) error {
	if db == nil || id == "" || userID <= 0 || now <= 0 {
		return errors.New("privacy request cancellation fields are invalid")
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET state='cancelled',updated_at=?,terminal_at=?,active_key=NULL,error_code='',capability_expires_at=CASE WHEN status_capability_hash<>'' THEN ? ELSE capability_expires_at END WHERE id=? AND user_id=? AND kind='delete' AND state='queued'`), now, now, now+privacyCapabilityLifetime, id, userID)
		if err != nil {
			return fmt.Errorf("cancel privacy request: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrPrivacyRequestConflict
		}
		return nil
	})
}

func (db *DB) ListExpiredPrivacyExports(ctx context.Context, readyBefore int64, limit int) ([]PrivacyRequest, error) {
	if db == nil || readyBefore <= 0 || limit < 1 || limit > 500 {
		return nil, errors.New("expired privacy export query is invalid")
	}
	requests := make([]PrivacyRequest, 0)
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		statement := `SELECT ` + privacyRequestColumns + ` FROM privacy_requests WHERE kind='export' AND state='ready' AND ready_at<=? ORDER BY ready_at,id`
		args := []any{readyBefore}
		if db.driver == "sqlserver" {
			statement = `SELECT TOP (?) ` + privacyRequestColumns + ` FROM privacy_requests WHERE kind='export' AND state='ready' AND ready_at<=? ORDER BY ready_at,id`
			args = []any{limit, readyBefore}
		} else {
			statement += ` LIMIT ?`
			args = append(args, limit)
		}
		rows, err := query.QueryContext(ctx, db.bind(statement), args...)
		if err != nil {
			return fmt.Errorf("list expired privacy exports: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			request, err := scanPrivacyRequest(rows)
			if err != nil {
				return err
			}
			requests = append(requests, request)
		}
		return rows.Err()
	})
	return requests, err
}

func (db *DB) MarkPrivacyExportExpired(ctx context.Context, id string, now int64) error {
	if db == nil || id == "" || now <= 0 {
		return errors.New("privacy export expiration fields are invalid")
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET state='expired',updated_at=?,terminal_at=?,export_path='',file_size=0,active_key=NULL WHERE id=? AND kind='export' AND state='ready'`), now, now, id)
		if err != nil {
			return fmt.Errorf("expire privacy export metadata: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrPrivacyRequestConflict
		}
		return nil
	})
}

func (db *DB) PruneTerminalPrivacyRequests(ctx context.Context, terminalBefore int64, limit int) (int64, error) {
	if db == nil || terminalBefore <= 0 || limit < 1 || limit > 500 {
		return 0, errors.New("privacy request cleanup parameters are invalid")
	}
	var deleted int64
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		statement := `SELECT id FROM privacy_requests WHERE state IN ('failed','completed','cancelled','expired') AND terminal_at<=? ORDER BY terminal_at,id`
		args := []any{terminalBefore}
		if db.driver == "sqlserver" {
			statement = `SELECT TOP (?) id FROM privacy_requests WHERE state IN ('failed','completed','cancelled','expired') AND terminal_at<=? ORDER BY terminal_at,id`
			args = []any{limit, terminalBefore}
		} else {
			statement += ` LIMIT ?`
			args = append(args, limit)
		}
		rows, err := tx.QueryContext(ctx, db.bind(statement), args...)
		if err != nil {
			return fmt.Errorf("select terminal privacy requests: %w", err)
		}
		ids := make([]string, 0, limit)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			result, err := tx.ExecContext(ctx, db.bind(`DELETE FROM privacy_requests WHERE id=? AND state IN ('failed','completed','cancelled','expired') AND terminal_at<=?`), id, terminalBefore)
			if err != nil {
				return fmt.Errorf("prune terminal privacy request: %w", err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			deleted += count
		}
		return nil
	})
	return deleted, err
}

func (db *DB) ConsumeDeletionStatusCapability(ctx context.Context, id, capabilityHash string, now int64) (PrivacyRequest, error) {
	if db == nil || id == "" || validateSHA256(capabilityHash) != nil || now <= 0 {
		return PrivacyRequest{}, ErrPrivacyCapabilityInvalid
	}
	var request PrivacyRequest
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		requestRow, err := scanPrivacyRequest(tx.QueryRowContext(ctx, db.bind(`SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE id=? AND kind='delete' AND status_capability_hash=? AND capability_expires_at>? AND capability_consumed_at IS NULL`), id, strings.ToLower(capabilityHash), now))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPrivacyCapabilityInvalid
		}
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, db.bind(`UPDATE privacy_requests SET capability_consumed_at=? WHERE id=? AND status_capability_hash=? AND capability_expires_at>? AND capability_consumed_at IS NULL`), now, id, strings.ToLower(capabilityHash), now)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrPrivacyCapabilityInvalid
		}
		request = requestRow
		return nil
	})
	return request, err
}

func (db *DB) IssueReauthProof(ctx context.Context, userID int64, binding string, expiresAt int64) error {
	if db == nil || userID <= 0 || validateSHA256(binding) != nil || expiresAt <= time.Now().UTC().Unix() {
		return errors.New("reauthentication proof fields are invalid")
	}
	id, err := newUserConsentID()
	if err != nil {
		return fmt.Errorf("generate reauthentication proof ID: %w", err)
	}
	now := time.Now().UTC().Unix()
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, db.bind(`DELETE FROM reauth_proofs WHERE expires_at<=? OR used_at IS NOT NULL`), now); err != nil {
			return fmt.Errorf("prune expired reauthentication proofs: %w", err)
		}
		if _, err := tx.ExecContext(ctx, db.bind(`DELETE FROM reauth_proofs WHERE user_id=? AND binding=? AND used_at IS NULL`), userID, binding); err != nil {
			return fmt.Errorf("replace session reauthentication proof: %w", err)
		}
		if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO reauth_proofs (id,user_id,binding,expires_at,used_at) VALUES (?,?,?,?,NULL)`), id, userID, binding, expiresAt); err != nil {
			return fmt.Errorf("store reauthentication proof: %w", err)
		}
		return nil
	})
}

func (db *DB) ConsumeReauthProof(ctx context.Context, userID int64, binding string, now int64) error {
	if db == nil || userID <= 0 || validateSHA256(binding) != nil || now <= 0 {
		return ErrPrivacyReauthInvalid
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.bind(`UPDATE reauth_proofs SET used_at=? WHERE user_id=? AND binding=? AND expires_at>? AND used_at IS NULL`), now, userID, binding, now)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrPrivacyReauthInvalid
		}
		return nil
	})
}

func (db *DB) StorePrivacyReauthProof(ctx context.Context, userID int64, principalFingerprint string, expiresAt int64) error {
	return db.IssueReauthProof(ctx, userID, principalFingerprint, expiresAt)
}

func (db *DB) ConsumePrivacyReauthProof(ctx context.Context, userID int64, principalFingerprint string, now int64) (bool, error) {
	if err := db.ConsumeReauthProof(ctx, userID, principalFingerprint, now); err != nil {
		return false, err
	}
	return true, nil
}

func (db *DB) updateClaimedPrivacyRequest(ctx context.Context, statement string, args ...any) error {
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.bind(statement), args...)
		if err != nil {
			return fmt.Errorf("update claimed privacy request: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrPrivacyRequestConflict
		}
		return nil
	})
}

type privacyRequestScanner interface {
	Scan(...any) error
}

func scanPrivacyRequest(scanner privacyRequestScanner) (PrivacyRequest, error) {
	var request PrivacyRequest
	var userID, claimedAt, readyAt, terminalAt, capabilityExpiresAt sql.NullInt64
	var claimedBy, errorCode, exportPath sql.NullString
	if err := scanner.Scan(&request.ID, &userID, &request.SubjectID, &request.Kind, &request.State, &request.CreatedAt, &request.UpdatedAt, &request.AvailableAt, &claimedAt, &claimedBy, &request.Attempts, &errorCode, &exportPath, &request.FileSize, &readyAt, &terminalAt, &capabilityExpiresAt); err != nil {
		return PrivacyRequest{}, err
	}
	if userID.Valid {
		request.UserID = &userID.Int64
	}
	if claimedAt.Valid {
		request.ClaimedAt = claimedAt.Int64
	}
	if claimedBy.Valid {
		request.ClaimedBy = claimedBy.String
	}
	if errorCode.Valid {
		request.ErrorCode = errorCode.String
	}
	if exportPath.Valid {
		request.ExportPath = exportPath.String
	}
	if readyAt.Valid {
		request.ReadyAt = readyAt.Int64
	}
	if terminalAt.Valid {
		request.TerminalAt = terminalAt.Int64
	}
	if capabilityExpiresAt.Valid {
		request.CapabilityExpiresAt = capabilityExpiresAt.Int64
	}
	return request, nil
}

func int64Pointer(value int64) *int64 {
	return &value
}

func validateSHA256(value string) error {
	if len(value) != 64 {
		return errors.New("invalid SHA-256 value length")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return errors.New("invalid SHA-256 value")
	}
	return nil
}

func validPrivacyErrorCode(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if char < 'a' || char > 'z' {
			if char < '0' || char > '9' {
				if char != '_' {
					return false
				}
			}
		}
	}
	return true
}

const privacyCapabilityLifetime int64 = 30 * 24 * 60 * 60
