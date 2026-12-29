package customdomain

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

var (
	ErrNotFound         = errors.New("custom domain not found")
	ErrInvalid          = fmt.Errorf("%w: invalid domain", ErrNotFound)
	ErrReserved         = fmt.Errorf("%w: reserved domain", ErrNotFound)
	ErrConflict         = errors.New("custom domain already exists")
	ErrDenied           = errors.New("custom domain access denied")
	ErrLimit            = errors.New("custom-domain limit reached")
	ErrExpired          = errors.New("custom-domain verification token expired")
	ErrNotVerified      = errors.New("custom domain has not been verified")
	ErrSSLRequired      = errors.New("custom domain requires an active SSL certificate")
	ErrTXTRecordMissing = errors.New("custom-domain verification TXT record is missing or mismatched")
	ErrDNSLookup        = errors.New("custom-domain verification DNS lookup failed")
	labelRE             = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Domain is the safe, non-secret custom-domain state returned to callers.
type Domain struct {
	ID                 int64      `json:"id"`
	OwnerType          string     `json:"owner_type"`
	OwnerID            int64      `json:"owner_id"`
	Name               string     `json:"domain"`
	VerificationStatus string     `json:"verification_status"`
	Status             string     `json:"status"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	LastCheckedAt      *time.Time `json:"last_check_at,omitempty"`
	CheckCount         int        `json:"check_count"`
	SSLEnabled         bool       `json:"ssl_enabled"`
	SSLStatus          string     `json:"ssl_status"`
	SSLChallenge       string     `json:"ssl_challenge,omitempty"`
	SSLExpiresAt       *time.Time `json:"ssl_expires_at,omitempty"`
	SSLError           string     `json:"ssl_last_error,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

// AuditEntry is a domain lifecycle event safe to show to Server Admins.
type AuditEntry struct {
	ID         int64     `json:"id"`
	Domain     string    `json:"domain"`
	Action     string    `json:"action"`
	ActorType  string    `json:"actor_type"`
	ActorID    *int64    `json:"actor_id,omitempty"`
	SubjectRef string    `json:"subject_ref,omitempty"`
	Details    string    `json:"details,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// Manager owns the persistence and DNS proof lifecycle for custom domains.
type Manager struct {
	db             *database.DB
	settings       config.CustomDomainsConfig
	lookupTXT      func(context.Context, string) ([]string, error)
	now            func() time.Time
	invalidate     func(string)
	acme           *autocert.Manager
	encryptionKey  string
	sslRenewalDays int
	acmeChallenge  string
	acmeEmail      string
	acmeStaging    bool
	dnsIssueMu     sync.Mutex
}

func (m *Manager) Configure(settings config.CustomDomainsConfig) { m.settings = settings }

func (m *Manager) SetTXTLookup(lookup func(context.Context, string) ([]string, error)) {
	if lookup != nil {
		m.lookupTXT = lookup
	}
}

// SetInvalidator connects lifecycle writes to a request-host resolver cache.
func (m *Manager) SetInvalidator(invalidate func(string)) { m.invalidate = invalidate }

func (m *Manager) invalidateName(name string) {
	if m.invalidate != nil {
		m.invalidate(name)
	}
}

func NewManager(db *database.DB) (*Manager, error) {
	if db == nil || !db.Ready() {
		return nil, errors.New("custom-domain database is required")
	}
	return &Manager{db: db, lookupTXT: net.DefaultResolver.LookupTXT, now: time.Now}, nil
}

func (m *Manager) readRow(ctx context.Context, statement string, args []any, dest ...any) error {
	return m.db.ReadUsersRow(ctx, statement, args, dest...)
}

func (m *Manager) readScan(ctx context.Context, statement string, args []any, scan func(scanner) error) error {
	return m.db.ReadUsers(ctx, func(queryer database.ReadQuerier) error {
		return scan(queryer.QueryRowContext(ctx, m.db.Bind(statement), args...))
	})
}

func (m *Manager) readRows(ctx context.Context, statement string, args []any, consume func(*sql.Rows) error) error {
	return m.db.ReadUsersRows(ctx, statement, args, consume)
}

func (m *Manager) write(ctx context.Context, fn func(*sql.Tx) error) error {
	return m.db.WriteUsers(ctx, fn)
}

// Create registers a domain and returns the one-time DNS verification token.
func (m *Manager) Create(ctx context.Context, ownerType string, ownerID int64, name string) (Domain, string, error) {
	wildcard := strings.HasPrefix(strings.TrimSpace(name), "*.")
	if wildcard {
		if m.settings.AllowWildcard == nil || !bool(*m.settings.AllowWildcard) {
			return Domain{}, "", ErrReserved
		}
		name = strings.TrimSpace(name)[2:]
	}
	name, err := normalizeDomain(name)
	if err != nil || ownerID < 1 || (ownerType != "user" && ownerType != "org") {
		return Domain{}, "", ErrInvalid
	}
	if wildcard {
		name = "*." + name
	}
	if isApex(name) && (m.settings.AllowApex == nil || !bool(*m.settings.AllowApex)) || !isApex(name) && !wildcard && (m.settings.AllowSubdomain == nil || !bool(*m.settings.AllowSubdomain)) {
		return Domain{}, "", ErrReserved
	}
	if reservedDomain(name, m.settings.Reserved, m.settings.BlockedPatterns) {
		return Domain{}, "", ErrReserved
	}
	if err := m.ownerExists(ctx, ownerType, ownerID); err != nil {
		return Domain{}, "", err
	}
	maximum := m.settings.MaxDomainsPerOrg
	if ownerType == "user" {
		maximum = m.settings.MaxDomainsPerUser
	}
	if maximum != nil && *maximum > 0 {
		var count int
		if err := m.readRow(ctx, `SELECT COUNT(*) FROM custom_domains WHERE owner_type=? AND owner_id=?`, []any{ownerType, ownerID}, &count); err != nil {
			return Domain{}, "", err
		}
		if count >= *maximum {
			return Domain{}, "", ErrLimit
		}
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return Domain{}, "", fmt.Errorf("generate custom-domain verification token: %w", err)
	}
	token := "verify_" + base64.RawURLEncoding.EncodeToString(tokenBytes)
	var id int64
	err = m.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, m.bind(`INSERT INTO custom_domains (owner_type,owner_id,domain,is_apex,is_wildcard,verification_status,verification_token,status) VALUES (?,?,?,?,?, 'pending', ?, 'pending')`), ownerType, ownerID, name, boolInt(isApex(name)), boolInt(wildcard), token)
		if err != nil {
			if isConflict(err) {
				return ErrConflict
			}
			return err
		}
		if err := tx.QueryRowContext(ctx, m.bind(`SELECT id FROM custom_domains WHERE owner_type=? AND owner_id=? AND domain=?`), ownerType, ownerID, name).Scan(&id); err != nil {
			return err
		}
		return m.audit(ctx, tx, id, "created", ownerType, ownerID, "")
	})
	if err != nil {
		if isConflict(err) {
			return Domain{}, "", ErrConflict
		}
		return Domain{}, "", err
	}
	m.invalidateName(name)
	item, err := m.Get(ctx, ownerType, ownerID, name)
	return item, token, err
}

func (m *Manager) List(ctx context.Context, ownerType string, ownerID int64) ([]Domain, error) {
	if ownerID < 1 || (ownerType != "user" && ownerType != "org") {
		return nil, ErrDenied
	}
	items := make([]Domain, 0)
	err := m.readRows(ctx, `SELECT id,owner_type,owner_id,domain,verification_status,status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_challenge,ssl_expires_at,ssl_last_error,created_at FROM custom_domains WHERE owner_type=? AND owner_id=? ORDER BY domain`, []any{ownerType, ownerID}, func(rows *sql.Rows) error {
		for rows.Next() {
			item, err := scanDomain(rows)
			if err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (m *Manager) ListAll(ctx context.Context) ([]Domain, error) {
	items := make([]Domain, 0)
	err := m.readRows(ctx, `SELECT id,owner_type,owner_id,domain,verification_status,status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_challenge,ssl_expires_at,ssl_last_error,created_at FROM custom_domains ORDER BY domain`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			item, err := scanDomain(rows)
			if err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (m *Manager) Get(ctx context.Context, ownerType string, ownerID int64, name string) (Domain, error) {
	if ownerID < 1 || (ownerType != "user" && ownerType != "org") {
		return Domain{}, ErrDenied
	}
	var item Domain
	err := m.readScan(ctx, `SELECT id,owner_type,owner_id,domain,verification_status,status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_challenge,ssl_expires_at,ssl_last_error,created_at FROM custom_domains WHERE owner_type=? AND owner_id=? AND domain=?`, []any{ownerType, ownerID, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))}, func(row scanner) error {
		var err error
		item, err = scanDomain(row)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return item, err
}

// VerificationToken returns the pending TXT value only to its owner.
func (m *Manager) VerificationToken(ctx context.Context, ownerType string, ownerID int64, name string) (string, error) {
	item, err := m.Get(ctx, ownerType, ownerID, name)
	if err != nil {
		return "", err
	}
	if item.VerificationStatus == "verified" {
		return "", ErrConflict
	}
	if m.verificationExpired(item) {
		return "", ErrExpired
	}
	var token string
	err = m.readRow(ctx, `SELECT verification_token FROM custom_domains WHERE id=?`, []any{item.ID}, &token)
	return token, err
}

// Verify checks the required _verify TXT record and activates verified domains.
func (m *Manager) Verify(ctx context.Context, ownerType string, ownerID int64, name string) (Domain, error) {
	item, err := m.Get(ctx, ownerType, ownerID, name)
	if err != nil {
		return Domain{}, err
	}
	if m.verificationExpired(item) {
		now := m.now().UTC().Unix()
		if err := m.write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, m.bind(`UPDATE custom_domains SET verification_status='failed',last_check_at=?,updated_at=? WHERE id=?`), now, now, item.ID); err != nil {
				return err
			}
			return m.audit(ctx, tx, item.ID, "verification_expired", ownerType, ownerID, "")
		}); err != nil {
			return Domain{}, err
		}
		return Domain{ID: item.ID, OwnerType: item.OwnerType, OwnerID: item.OwnerID, Name: item.Name, VerificationStatus: "failed", Status: item.Status}, ErrExpired
	}
	var expected string
	if err := m.readRow(ctx, `SELECT verification_token FROM custom_domains WHERE id=?`, []any{item.ID}, &expected); err != nil {
		return Domain{}, err
	}
	verifyDomain := strings.TrimPrefix(item.Name, "*.")
	records, lookupErr := m.lookupTXT(ctx, "_verify."+verifyDomain)
	now := m.now().UTC()
	verified := lookupErr == nil && contains(records, expected)
	status := "pending"
	resourceStatus := item.Status
	action := "verification_failed"
	if verified {
		status = "verified"
		action = "verified"
		if m.settings.RequireSSL == nil || !bool(*m.settings.RequireSSL) {
			resourceStatus = "active"
		}
	}
	err = m.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, m.bind(`UPDATE custom_domains SET verification_status=?,status=?,verified_at=CASE WHEN ?='verified' THEN ? ELSE verified_at END,last_check_at=?,check_count=check_count+1,updated_at=? WHERE id=?`), status, resourceStatus, status, now.Unix(), now.Unix(), now.Unix(), item.ID); err != nil {
			return err
		}
		return m.audit(ctx, tx, item.ID, action, ownerType, ownerID, "")
	})
	if err != nil {
		return Domain{}, err
	}
	m.invalidateName(item.Name)
	updated, err := m.Get(ctx, ownerType, ownerID, item.Name)
	if err != nil {
		return Domain{}, err
	}
	if lookupErr != nil {
		return updated, fmt.Errorf("%w: %v", ErrDNSLookup, lookupErr)
	}
	if !verified {
		return updated, ErrTXTRecordMissing
	}
	return updated, nil
}

func (m *Manager) Delete(ctx context.Context, ownerType string, ownerID int64, name string) error {
	item, err := m.Get(ctx, ownerType, ownerID, name)
	if err != nil {
		return err
	}
	return m.deleteDomain(ctx, item, ownerType, ownerID)
}

func (m *Manager) deleteDomain(ctx context.Context, item Domain, actorType string, actorID int64) error {
	err := m.write(ctx, func(tx *sql.Tx) error {
		if err := m.audit(ctx, tx, item.ID, "deleted", actorType, nullableActor(actorID), ""); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.bind(`UPDATE custom_domain_audit SET domain_id=NULL WHERE domain_id=?`), item.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, m.bind(`DELETE FROM custom_domains WHERE id=?`), item.ID)
		return err
	})
	if err != nil {
		return err
	}
	m.invalidateName(item.Name)
	return nil
}

// SetAdminStatus suspends or restores a domain and records the operator action.
func (m *Manager) SetAdminStatus(ctx context.Context, name, status, reason string, actorID int64) error {
	if status != "active" && status != "suspended" {
		return errors.New("invalid custom-domain status")
	}
	item, err := m.getAny(ctx, name)
	if err != nil {
		return err
	}
	if status == "active" {
		if item.VerificationStatus != "verified" {
			return ErrNotVerified
		}
		if m.settings.RequireSSL != nil && bool(*m.settings.RequireSSL) && (!item.SSLEnabled || item.SSLStatus != "active") {
			return ErrSSLRequired
		}
	}
	action := "unsuspended"
	if status == "suspended" {
		action = "suspended"
	}
	err = m.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, m.bind(`UPDATE custom_domains SET status=?,suspended_reason=?,updated_at=? WHERE id=?`), status, nullString(reason), m.now().UTC().Unix(), item.ID); err != nil {
			return err
		}
		return m.audit(ctx, tx, item.ID, action, "admin", nullableActor(actorID), reason)
	})
	if err != nil {
		return err
	}
	m.invalidateName(item.Name)
	return nil
}

// DeleteAny removes a domain under administrator authority and records the action.
func (m *Manager) DeleteAny(ctx context.Context, name string, actorID int64) error {
	item, err := m.getAny(ctx, name)
	if err != nil {
		return err
	}
	return m.deleteDomain(ctx, item, "admin", actorID)
}

// RetryPending rechecks ownership TXT records while treating an absent record as a normal retry state.
func (m *Manager) RetryPending(ctx context.Context) error {
	items, err := m.ListAll(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, item := range items {
		if item.VerificationStatus != "pending" || item.Status != "pending" {
			continue
		}
		if _, err := m.Verify(ctx, item.OwnerType, item.OwnerID, item.Name); err != nil && !errors.Is(err, ErrTXTRecordMissing) && !errors.Is(err, ErrDNSLookup) && !errors.Is(err, ErrExpired) {
			failures = append(failures, fmt.Errorf("verify %s: %w", item.Name, err))
		}
	}
	return errors.Join(failures...)
}

// CleanupExpired removes a bounded batch of domains that never completed ownership verification.
func (m *Manager) CleanupExpired(ctx context.Context) (int, error) {
	ttl, err := time.ParseDuration(m.settings.VerificationTTL)
	if err != nil || ttl <= 0 {
		ttl = 24 * time.Hour
	}
	cutoff := m.now().UTC().Add(-ttl)
	items := make([]Domain, 0)
	err = m.readRows(ctx, `SELECT id,owner_type,owner_id,domain,verification_status,status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_challenge,ssl_expires_at,ssl_last_error,created_at FROM custom_domains WHERE verification_status!='verified' AND created_at<=? ORDER BY id LIMIT 500`, []any{cutoff.Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			item, scanErr := scanDomain(rows)
			if scanErr != nil {
				return scanErr
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		if err := m.deleteDomain(ctx, item, "system", 0); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

func (m *Manager) getAny(ctx context.Context, name string) (Domain, error) {
	var item Domain
	err := m.readScan(ctx, `SELECT id,owner_type,owner_id,domain,verification_status,status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_challenge,ssl_expires_at,ssl_last_error,created_at FROM custom_domains WHERE domain=?`, []any{strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))}, func(row scanner) error {
		var err error
		item, err = scanDomain(row)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return item, err
}

// GetAny returns a domain by hostname for administrator views.
func (m *Manager) GetAny(ctx context.Context, name string) (Domain, error) {
	return m.getAny(ctx, name)
}

// AuditEntries returns recent lifecycle events for an existing domain.
func (m *Manager) AuditEntries(ctx context.Context, domainID int64, limit int) ([]AuditEntry, error) {
	if domainID < 1 {
		return nil, ErrNotFound
	}
	if limit < 1 || limit > 500 {
		limit = 100
	}
	var domainName string
	if err := m.readRow(ctx, `SELECT domain FROM custom_domains WHERE id=?`, []any{domainID}, &domainName); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	entries := make([]AuditEntry, 0)
	if err := m.readRows(ctx, `SELECT id,domain_name,action,actor_type,actor_id,subject_ref,details,created_at FROM custom_domain_audit WHERE domain_id=? ORDER BY id DESC LIMIT ?`, []any{domainID, limit}, func(rows *sql.Rows) error {
		for rows.Next() {
			var entry AuditEntry
			var actorID sql.NullInt64
			var subjectRef sql.NullString
			var details sql.NullString
			var createdAt int64
			if err := rows.Scan(&entry.ID, &entry.Domain, &entry.Action, &entry.ActorType, &actorID, &subjectRef, &details, &createdAt); err != nil {
				return err
			}
			if actorID.Valid {
				entry.ActorID = &actorID.Int64
			}
			if entry.Domain == "" {
				entry.Domain = domainName
			}
			entry.SubjectRef = subjectRef.String
			entry.Details = details.String
			entry.CreatedAt = time.Unix(createdAt, 0).UTC()
			entries = append(entries, entry)
		}
		return rows.Err()
	}); err != nil {
		return nil, err
	}
	if err := m.readRows(ctx, `SELECT id,domain_name,action,actor_type,actor_id,subject_ref,details,created_at FROM custom_domain_audit_archive WHERE domain_id=? ORDER BY id DESC LIMIT ?`, []any{domainID, limit}, func(archived *sql.Rows) error {
		for archived.Next() {
			var entry AuditEntry
			var actorID sql.NullInt64
			var subjectRef sql.NullString
			var details sql.NullString
			var createdAt int64
			if err := archived.Scan(&entry.ID, &entry.Domain, &entry.Action, &entry.ActorType, &actorID, &subjectRef, &details, &createdAt); err != nil {
				return err
			}
			entry.ID = -entry.ID
			if actorID.Valid {
				entry.ActorID = &actorID.Int64
			}
			entry.SubjectRef = subjectRef.String
			entry.Details = details.String
			entry.CreatedAt = time.Unix(createdAt, 0).UTC()
			entries = append(entries, entry)
		}
		return archived.Err()
	}); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CreatedAt.After(entries[j].CreatedAt) })
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, nil
}

// AuditAll returns recent lifecycle events across active and deleted domains.
func (m *Manager) AuditAll(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	entries := make([]AuditEntry, 0, limit)
	if err := m.readRows(ctx, `SELECT a.id,a.domain_name,a.action,a.actor_type,a.actor_id,a.subject_ref,a.details,a.created_at FROM custom_domain_audit a ORDER BY a.id DESC LIMIT ?`, []any{limit}, func(rows *sql.Rows) error {
		for rows.Next() {
			entry, scanErr := scanAuditEntry(rows)
			if scanErr != nil {
				return scanErr
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	}); err != nil {
		return nil, err
	}
	if err := m.readRows(ctx, `SELECT id,domain_name,action,actor_type,actor_id,subject_ref,details,created_at FROM custom_domain_audit_archive ORDER BY id DESC LIMIT ?`, []any{limit}, func(archived *sql.Rows) error {
		for archived.Next() {
			var entry AuditEntry
			var actorID sql.NullInt64
			var subjectRef sql.NullString
			var details sql.NullString
			var createdAt int64
			if err := archived.Scan(&entry.ID, &entry.Domain, &entry.Action, &entry.ActorType, &actorID, &subjectRef, &details, &createdAt); err != nil {
				return err
			}
			entry.ID = -entry.ID
			if actorID.Valid {
				entry.ActorID = &actorID.Int64
			}
			entry.SubjectRef = subjectRef.String
			entry.Details = details.String
			entry.CreatedAt = time.Unix(createdAt, 0).UTC()
			entries = append(entries, entry)
		}
		return archived.Err()
	}); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CreatedAt.After(entries[j].CreatedAt) })
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, nil
}

func scanAuditEntry(row scanner) (AuditEntry, error) {
	var entry AuditEntry
	var actorID sql.NullInt64
	var subjectRef sql.NullString
	var details sql.NullString
	var createdAt int64
	if err := row.Scan(&entry.ID, &entry.Domain, &entry.Action, &entry.ActorType, &actorID, &subjectRef, &details, &createdAt); err != nil {
		return AuditEntry{}, err
	}
	if actorID.Valid {
		entry.ActorID = &actorID.Int64
	}
	entry.SubjectRef = subjectRef.String
	entry.Details = details.String
	entry.CreatedAt = time.Unix(createdAt, 0).UTC()
	return entry, nil
}

func nullableActor(actorID int64) any {
	if actorID < 1 {
		return nil
	}
	return actorID
}

func nullString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func (m *Manager) ownerExists(ctx context.Context, ownerType string, ownerID int64) error {
	table := "users"
	if ownerType == "org" {
		table = "orgs"
	}
	var exists int
	err := m.readRow(ctx, `SELECT 1 FROM `+table+` WHERE id=?`, []any{ownerID}, &exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (m *Manager) audit(ctx context.Context, exec executor, id int64, action, actorType string, actorID any, details string) error {
	var domainName string
	if err := exec.QueryRowContext(ctx, m.bind(`SELECT domain FROM custom_domains WHERE id=?`), id).Scan(&domainName); err != nil {
		return err
	}
	_, err := exec.ExecContext(ctx, m.bind(`INSERT INTO custom_domain_audit (domain_id,domain_name,action,actor_type,actor_id,details) VALUES (?,?,?,?,?,?)`), id, domainName, action, actorType, actorID, details)
	return err
}

func (m *Manager) bind(statement string) string {
	return m.db.Bind(statement)
}

func (m *Manager) verificationExpired(item Domain) bool {
	ttl, err := time.ParseDuration(m.settings.VerificationTTL)
	if err != nil || ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return m.now().UTC().Sub(item.CreatedAt) >= ttl
}

type scanner interface{ Scan(...any) error }

func scanDomain(row scanner) (Domain, error) {
	var item Domain
	var verifiedAt, checkedAt, expiresAt sql.NullInt64
	var challenge, sslError sql.NullString
	var enabled int64
	var createdAt int64
	err := row.Scan(&item.ID, &item.OwnerType, &item.OwnerID, &item.Name, &item.VerificationStatus, &item.Status, &verifiedAt, &checkedAt, &item.CheckCount, &enabled, &item.SSLStatus, &challenge, &expiresAt, &sslError, &createdAt)
	if err != nil {
		return Domain{}, err
	}
	item.SSLEnabled = enabled != 0
	item.SSLChallenge = challenge.String
	item.SSLError = sslError.String
	item.CreatedAt = time.Unix(createdAt, 0).UTC()
	item.VerifiedAt = unixTime(verifiedAt)
	item.LastCheckedAt = unixTime(checkedAt)
	item.SSLExpiresAt = unixTime(expiresAt)
	return item, nil
}

func unixTime(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	parsed := time.Unix(value.Int64, 0).UTC()
	return &parsed
}

func normalizeDomain(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if value == "" || len(value) > 253 || strings.Contains(value, "*") || net.ParseIP(value) != nil || !strings.Contains(value, ".") {
		return "", ErrInvalid
	}
	for _, label := range strings.Split(value, ".") {
		if !labelRE.MatchString(label) {
			return "", ErrInvalid
		}
	}
	for _, reserved := range []string{"localhost", ".local", ".test", ".example", ".invalid"} {
		if value == reserved || strings.HasSuffix(value, reserved) {
			return "", ErrReserved
		}
	}
	return value, nil
}

func reservedDomain(name string, reserved, blocked []string) bool {
	name = strings.TrimPrefix(strings.ToLower(name), "*.")
	for _, pattern := range reserved {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*")
			if name == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(name, suffix) {
				return true
			}
		} else if name == pattern {
			return true
		}
	}
	for _, pattern := range blocked {
		compiled, err := regexp.Compile(pattern)
		if err == nil && compiled.MatchString(name) {
			return true
		}
	}
	return false
}

func isApex(name string) bool { return len(strings.Split(name, ".")) == 2 }

func contains(values []string, expected string) bool {
	for _, value := range values {
		candidate := strings.TrimSpace(value)
		if len(candidate) == len(expected) && subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func isConflict(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key") || strings.Contains(message, "duplicate entry")
}
