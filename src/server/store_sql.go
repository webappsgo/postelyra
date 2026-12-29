package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"golang.org/x/crypto/argon2"
)

type SQLPanelStore struct {
	db *database.DB
}

func NewSQLPanelStore(db *database.DB) *SQLPanelStore {
	return &SQLPanelStore{db: db}
}

func (s *SQLPanelStore) query(statement string) string {
	return s.db.Bind(statement)
}

func (s *SQLPanelStore) userRow(ctx context.Context, statement string, args []any, dest ...any) error {
	return s.db.ReadUsersRow(ctx, statement, args, dest...)
}

func (s *SQLPanelStore) userRows(ctx context.Context, statement string, args []any, consume func(*sql.Rows) error) error {
	return s.db.ReadUsersRows(ctx, statement, args, consume)
}

func (s *SQLPanelStore) userExec(ctx context.Context, statement string, args ...any) (sql.Result, error) {
	return s.db.WriteUsersExec(ctx, statement, args...)
}

func reserveUserOrgName(ctx context.Context, tx *sql.Tx, bind func(string) string, name, kind string) error {
	if kind != "user" && kind != "org" {
		return ErrAccessDenied
	}
	_, err := tx.ExecContext(ctx, bind(`INSERT INTO user_org_names (name,identity_type) VALUES (?,?)`), strings.ToLower(strings.TrimSpace(name)), kind)
	return err
}

func (s *SQLPanelStore) ListOrganizations(ctx context.Context, principal Principal) ([]OrganizationView, error) {
	query := `SELECT o.id, o.name, o.slug, COALESCE(o.description,''), 'admin', COUNT(m.user_id)
		FROM orgs o LEFT JOIN org_members m ON m.org_id=o.id GROUP BY o.id,o.name,o.slug,o.description ORDER BY o.name`
	args := []any{}
	switch principal.Kind {
	case "admin":
	case "user":
		query = `SELECT o.id,o.name,o.slug,COALESCE(o.description,''),m.role,
			(SELECT COUNT(*) FROM org_members all_members WHERE all_members.org_id=o.id)
			FROM orgs o JOIN org_members m ON m.org_id=o.id WHERE m.user_id=? ORDER BY o.name`
		args = append(args, principal.ID)
	default:
		return nil, ErrAccessDenied
	}
	result := make([]OrganizationView, 0)
	err := s.userRows(ctx, query, args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item OrganizationView
			if err := rows.Scan(&item.ID, &item.Name, &item.Slug, &item.Description, &item.Role, &item.MemberCount); err != nil {
				return err
			}
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

func (s *SQLPanelStore) CreateOrganization(ctx context.Context, principal Principal, name, slug string) error {
	if principal.Kind != "user" || principal.ID < 1 || len(name) < 2 || len(name) > 100 || !validSlug(slug) {
		return ErrAccessDenied
	}
	return s.createOrganizationForOwner(ctx, name, slug, principal.ID, principal)
}

func (s *SQLPanelStore) CreateOrganizationForOwner(ctx context.Context, principal Principal, name, slug string, ownerID int64) error {
	if principal.Kind != "admin" || principal.ID < 1 || ownerID < 1 || len(name) < 2 || len(name) > 100 || !validSlug(slug) {
		return ErrAccessDenied
	}
	var active int
	err := s.userRow(ctx, `SELECT 1 FROM users WHERE id=? AND enabled=1 AND verified=1 AND moderation_disabled=0`, []any{ownerID}, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrResourceNotFound
	}
	if err != nil {
		return err
	}
	return s.createOrganizationForOwner(ctx, name, slug, ownerID, principal)
}

func (s *SQLPanelStore) CreateOrganizationWithInvite(ctx context.Context, principal Principal, name, slug, code string) error {
	if principal.Kind != "user" || principal.ID < 1 || len(name) < 2 || len(name) > 100 || !validSlug(slug) || strings.TrimSpace(code) == "" {
		return ErrInvalidRequest
	}
	if config.IsReservedIdentityName(slug) {
		return ErrResourceConflict
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var inviteID int64
		if err := tx.QueryRowContext(ctx, s.query(`SELECT id FROM org_creation_invites WHERE token_hash=? AND consumed_at IS NULL AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`), hashOrgCreationInviteCode(code), time.Now().UTC().Unix()).Scan(&inviteID); errors.Is(err, sql.ErrNoRows) {
			return ErrAccessDenied
		} else if err != nil {
			return err
		}
		if err := reserveUserOrgName(ctx, tx, s.query, slug, "org"); err != nil {
			if isConflict(err) {
				return ErrResourceConflict
			}
			return err
		}
		var orgID int64
		insert := s.query(`INSERT INTO orgs (slug,name,owner_id) VALUES (?,?,?)`)
		var err error
		if s.db.Driver() == "pgx" {
			insert += ` RETURNING id`
			err = tx.QueryRowContext(ctx, insert, slug, name, principal.ID).Scan(&orgID)
		} else {
			var result sql.Result
			result, err = tx.ExecContext(ctx, insert, slug, name, principal.ID)
			if err == nil {
				orgID, err = result.LastInsertId()
			}
		}
		if err != nil {
			if isConflict(err) {
				return ErrResourceConflict
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO org_members (org_id,user_id,role) VALUES (?,?,?)`), orgID, principal.ID, "owner"); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.query(`UPDATE org_creation_invites SET consumed_at=?,consumed_by=? WHERE id=? AND consumed_at IS NULL AND revoked_at IS NULL`), time.Now().UTC().Unix(), principal.ID, inviteID)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return ErrAccessDenied
		}
		return insertOrganizationAuditTx(ctx, tx, s.query, orgID, slug, "org.created", principal, map[string]any{"target_type": "organization", "target_id": orgID})
	})
}

func hashOrgCreationInviteCode(code string) string {
	digest := sha256.Sum256([]byte(code))
	return hex.EncodeToString(digest[:])
}

func (s *SQLPanelStore) createOrganizationForOwner(ctx context.Context, name, slug string, ownerID int64, actor Principal) error {
	if len(name) < 2 || len(name) > 100 || !validSlug(slug) {
		return ErrInvalidRequest
	}
	if config.IsReservedIdentityName(slug) {
		return ErrResourceConflict
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := reserveUserOrgName(ctx, tx, s.query, slug, "org"); err != nil {
			if isConflict(err) {
				return ErrResourceConflict
			}
			return err
		}
		var orgID int64
		insert := s.query(`INSERT INTO orgs (slug,name,owner_id) VALUES (?,?,?)`)
		var err error
		if s.db.Driver() == "pgx" {
			insert += ` RETURNING id`
			err = tx.QueryRowContext(ctx, insert, slug, name, ownerID).Scan(&orgID)
		} else {
			var result sql.Result
			result, err = tx.ExecContext(ctx, insert, slug, name, ownerID)
			if err == nil {
				orgID, err = result.LastInsertId()
			}
		}
		if err != nil {
			if isConflict(err) {
				return ErrResourceConflict
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO org_members (org_id,user_id,role) VALUES (?,?,?)`), orgID, ownerID, "owner"); err != nil {
			return err
		}
		return insertOrganizationAuditTx(ctx, tx, s.query, orgID, slug, "org.created", actor, map[string]any{"target_type": "organization", "target_id": orgID, "owner_id": ownerID})
	})
}

func (s *SQLPanelStore) GetOrganization(ctx context.Context, principal Principal, slug string) (OrganizationView, error) {
	query := `SELECT o.id,o.name,o.slug,COALESCE(o.description,''),COUNT(m.user_id),COALESCE(own.role,'')
		FROM orgs o LEFT JOIN org_members m ON m.org_id=o.id LEFT JOIN org_members own ON own.org_id=o.id AND own.user_id=?
		WHERE o.slug=? GROUP BY o.id,o.name,o.slug,o.description,own.role`
	var item OrganizationView
	var role string
	err := s.userRow(ctx, query, []any{principal.ID, slug}, &item.ID, &item.Name, &item.Slug, &item.Description, &item.MemberCount, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return OrganizationView{}, ErrResourceNotFound
	}
	if err != nil {
		return OrganizationView{}, err
	}
	switch principal.Kind {
	case "admin":
		role = "admin"
	case "user":
		if role == "" {
			return OrganizationView{}, ErrResourceNotFound
		}
	case "org":
		if principal.OrgID != item.ID {
			return OrganizationView{}, ErrResourceNotFound
		}
		role = "org"
	default:
		return OrganizationView{}, ErrAccessDenied
	}
	item.Role = role
	return item, nil
}

func (s *SQLPanelStore) ListDomains(ctx context.Context, principal Principal, orgID int64) ([]DomainView, error) {
	query := `SELECT d.id,d.domain,COALESCE(d.description,''),d.enabled,d.org_id FROM mail_domains d`
	args := []any{}
	switch principal.Kind {
	case "user":
		query += ` JOIN org_members m ON m.org_id=d.org_id WHERE m.user_id=?`
		args = append(args, principal.ID)
		if orgID > 0 {
			query += ` AND d.org_id=?`
			args = append(args, orgID)
		}
	case "admin":
		if orgID > 0 {
			query += ` WHERE d.org_id=?`
			args = append(args, orgID)
		}
	case "org":
		if principal.OrgID < 1 || (orgID > 0 && orgID != principal.OrgID) {
			return nil, ErrAccessDenied
		}
		query += ` WHERE d.org_id=?`
		args = append(args, principal.OrgID)
	default:
		return nil, ErrAccessDenied
	}
	query += ` ORDER BY d.domain`
	result := make([]DomainView, 0)
	err := s.userRows(ctx, query, args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item DomainView
			var enabled int64
			if err := rows.Scan(&item.ID, &item.Domain, &item.Description, &enabled, &item.OrgID); err != nil {
				return err
			}
			item.Active = enabled != 0
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

func (s *SQLPanelStore) CreateDomain(ctx context.Context, principal Principal, orgID int64, domain, description string) error {
	if orgID < 1 || !validDomain(domain) || len(description) > 500 {
		return ErrResourceNotFound
	}
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	query := s.query(`INSERT INTO mail_domains (org_id,domain,description,owner_type,owner_id,enabled) VALUES (?,?,?,'org',?,1)`)
	_, err := s.userExec(ctx, query, orgID, strings.ToLower(domain), description, orgID)
	if isConflict(err) {
		return ErrResourceConflict
	}
	return err
}

func (s *SQLPanelStore) GetDomain(ctx context.Context, principal Principal, orgID, domainID int64) (DomainView, error) {
	if domainID < 1 || orgID < 1 {
		return DomainView{}, ErrResourceNotFound
	}
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return DomainView{}, err
	}
	var item DomainView
	var enabled int64
	err := s.userRow(ctx, `SELECT id,domain,COALESCE(description,''),enabled,org_id FROM mail_domains WHERE id=? AND org_id=?`, []any{domainID, orgID}, &item.ID, &item.Domain, &item.Description, &enabled, &item.OrgID)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainView{}, ErrResourceNotFound
	}
	if err != nil {
		return DomainView{}, err
	}
	item.Active = enabled != 0
	return item, nil
}

func (s *SQLPanelStore) UpdateDomain(ctx context.Context, principal Principal, orgID, domainID int64, domain, description string) error {
	if domainID < 1 || orgID < 1 || !validDomain(domain) || len(description) > 500 {
		return ErrResourceNotFound
	}
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	normalizedDomain := strings.ToLower(domain)
	result, err := s.userExec(ctx, `UPDATE mail_domains SET domain=?,description=?,updated_at=?,
		verification_status=CASE WHEN lower(domain)<>? THEN 'pending' ELSE verification_status END,
		verification_token_hash=CASE WHEN lower(domain)<>? THEN '' ELSE verification_token_hash END,
		verification_expires_at=CASE WHEN lower(domain)<>? THEN NULL ELSE verification_expires_at END,
		verified_at=CASE WHEN lower(domain)<>? THEN NULL ELSE verified_at END
		WHERE id=? AND org_id=?`, normalizedDomain, description, time.Now().UTC().Unix(), normalizedDomain, normalizedDomain, normalizedDomain, normalizedDomain, domainID, orgID)
	if isConflict(err) {
		return ErrResourceConflict
	}
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrResourceNotFound
	}
	return nil
}

func (s *SQLPanelStore) DeleteDomain(ctx context.Context, principal Principal, orgID, domainID int64) error {
	if domainID < 1 || orgID < 1 {
		return ErrResourceNotFound
	}
	domain, err := s.GetDomain(ctx, principal, orgID, domainID)
	if err != nil {
		return err
	}
	var dependents int64
	err = s.userRow(ctx, `SELECT
		(SELECT COUNT(*) FROM mail_mailboxes WHERE domain_id=?) +
		(SELECT COUNT(*) FROM mail_aliases WHERE domain_id=?) +
		(SELECT COUNT(*) FROM mail_dkim_keys WHERE domain_id=?) +
		(SELECT COUNT(*) FROM mail_spf_records WHERE domain_id=?) +
		(SELECT COUNT(*) FROM mail_dmarc_policies WHERE domain_id=?) +
		(SELECT COUNT(*) FROM mail_transports WHERE lower(domain)=lower(?))`, []any{domainID, domainID, domainID, domainID, domainID, domain.Domain}, &dependents)
	if err != nil {
		return err
	}
	if dependents > 0 {
		return ErrResourceConflict
	}
	result, err := s.userExec(ctx, `DELETE FROM mail_domains WHERE id=? AND org_id=?`, domainID, orgID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrResourceNotFound
	}
	return nil
}

func (s *SQLPanelStore) ListAliases(ctx context.Context, principal Principal, orgID, domainID int64) ([]AliasView, error) {
	query := `SELECT a.id,a.org_id,a.domain_id,d.domain,a.source,a.destination,a.enabled
		FROM mail_aliases a JOIN mail_domains d ON d.id=a.domain_id`
	args := []any{}
	switch principal.Kind {
	case "user":
		if orgID < 1 {
			return nil, ErrResourceNotFound
		}
		if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
			return nil, err
		}
		query += ` WHERE a.org_id=?`
		args = append(args, orgID)
	case "org":
		if orgID == 0 {
			orgID = principal.OrgID
		}
		if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
			return nil, err
		}
		query += ` WHERE a.org_id=?`
		args = append(args, orgID)
	case "admin":
		if orgID > 0 {
			query += ` WHERE a.org_id=?`
			args = append(args, orgID)
		}
	default:
		return nil, ErrAccessDenied
	}
	if domainID > 0 {
		if strings.Contains(query, " WHERE ") {
			query += ` AND a.domain_id=?`
		} else {
			query += ` WHERE a.domain_id=?`
		}
		args = append(args, domainID)
	}
	query += ` ORDER BY d.domain,a.source`
	result := make([]AliasView, 0)
	err := s.userRows(ctx, query, args, func(rows *sql.Rows) error {
		for rows.Next() {
			var alias AliasView
			var enabled int64
			if err := rows.Scan(&alias.ID, &alias.OrgID, &alias.DomainID, &alias.Domain, &alias.Source, &alias.Destination, &enabled); err != nil {
				return err
			}
			alias.Enabled = enabled != 0
			result = append(result, alias)
		}
		return rows.Err()
	})
	return result, err
}

func (s *SQLPanelStore) CreateAlias(ctx context.Context, principal Principal, orgID, domainID int64, source, destination string) error {
	if err := s.authorizeAliasDomain(ctx, principal, orgID, domainID, source, destination); err != nil {
		return err
	}
	_, err := s.userExec(ctx, `INSERT INTO mail_aliases (org_id,domain_id,source,destination,enabled) VALUES (?,?,?,?,1)`, orgID, domainID, source, destination)
	if isConflict(err) {
		return ErrResourceConflict
	}
	return err
}

func (s *SQLPanelStore) UpdateAlias(ctx context.Context, principal Principal, orgID, domainID, aliasID int64, source, destination string) error {
	if err := s.authorizeAliasDomain(ctx, principal, orgID, domainID, source, destination); err != nil {
		return err
	}
	result, err := s.userExec(ctx, `UPDATE mail_aliases SET source=?,destination=? WHERE id=? AND org_id=? AND domain_id=?`, source, destination, aliasID, orgID, domainID)
	if err != nil {
		if isConflict(err) {
			return ErrResourceConflict
		}
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrResourceNotFound
	}
	return nil
}

func (s *SQLPanelStore) DeleteAlias(ctx context.Context, principal Principal, orgID, aliasID int64) error {
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	result, err := s.userExec(ctx, `DELETE FROM mail_aliases WHERE id=? AND org_id=?`, aliasID, orgID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrResourceNotFound
	}
	return nil
}

func (s *SQLPanelStore) authorizeAliasDomain(ctx context.Context, principal Principal, orgID, domainID int64, source, destination string) error {
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	var domain string
	if err := s.userRow(ctx, `SELECT domain FROM mail_domains WHERE id=? AND org_id=?`, []any{domainID, orgID}, &domain); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrResourceNotFound
		}
		return err
	}
	parsedSource, sourceErr := mail.ParseAddress(source)
	parsedDestination, destinationErr := mail.ParseAddress(destination)
	if sourceErr != nil || destinationErr != nil || parsedSource.Address != source || parsedDestination.Address != destination ||
		len(source) > 254 || len(destination) > 254 || strings.ContainsAny(source+destination, "\r\n\x00") {
		return ErrResourceNotFound
	}
	_, sourceDomain, ok := strings.Cut(source, "@")
	if !ok || !strings.EqualFold(sourceDomain, domain) {
		return ErrResourceNotFound
	}
	return nil
}

func (s *SQLPanelStore) ListMailboxes(ctx context.Context, principal Principal, orgID int64) ([]MailboxView, error) {
	query := `SELECT m.id,` + s.mailboxAddressExpression("m", "d") + `,0,m.quota_mb,m.enabled FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id`
	args := []any{}
	switch principal.Kind {
	case "user":
		query += ` JOIN org_members om ON om.org_id=m.org_id WHERE om.user_id=?`
		args = append(args, principal.ID)
		if orgID > 0 {
			query += ` AND m.org_id=?`
			args = append(args, orgID)
		}
	case "admin":
		if orgID > 0 {
			query += ` WHERE m.org_id=?`
			args = append(args, orgID)
		}
	case "org":
		if orgID == 0 {
			orgID = principal.OrgID
		}
		if orgID < 1 || orgID != principal.OrgID {
			return nil, ErrAccessDenied
		}
		query += ` WHERE m.org_id=?`
		args = append(args, orgID)
	default:
		return nil, ErrAccessDenied
	}
	query += ` ORDER BY d.domain,m.local_part`
	result := make([]MailboxView, 0)
	err := s.userRows(ctx, query, args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item MailboxView
			var used, quota int64
			var enabled int64
			if err := rows.Scan(&item.ID, &item.Email, &used, &quota, &enabled); err != nil {
				return err
			}
			item.QuotaUsed = used
			item.Quota = quota * 1024 * 1024
			item.Enabled = enabled != 0
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

func (s *SQLPanelStore) ListManagedMailboxes(ctx context.Context, principal Principal, orgID int64) ([]ManagedMailboxView, error) {
	if principal.Kind != "admin" {
		if principal.Kind == "org" && orgID == 0 {
			orgID = principal.OrgID
		}
		if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
			return nil, err
		}
	}
	query := `SELECT m.id,m.org_id,m.domain_id,` + s.mailboxAddressExpression("m", "d") + `,COALESCE(m.name,''),m.quota_mb,m.enabled
		FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id`
	args := []any{}
	if orgID > 0 {
		query += ` WHERE m.org_id=?`
		args = append(args, orgID)
	}
	query += ` ORDER BY d.domain,m.local_part`
	result := make([]ManagedMailboxView, 0)
	err := s.userRows(ctx, query, args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item ManagedMailboxView
			var enabled int64
			if err := rows.Scan(&item.ID, &item.OrgID, &item.DomainID, &item.Email, &item.Name, &item.QuotaMB, &enabled); err != nil {
				return err
			}
			item.Enabled = enabled != 0
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

func (s *SQLPanelStore) GetManagedMailbox(ctx context.Context, principal Principal, orgID, mailboxID int64) (ManagedMailboxView, error) {
	if principal.Kind != "admin" {
		if principal.Kind == "org" && orgID == 0 {
			orgID = principal.OrgID
		}
		if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
			return ManagedMailboxView{}, err
		}
	}
	query := `SELECT m.id,m.org_id,m.domain_id,` + s.mailboxAddressExpression("m", "d") + `,COALESCE(m.name,''),m.quota_mb,m.enabled
		FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE m.id=?`
	args := []any{mailboxID}
	if orgID > 0 {
		query += ` AND m.org_id=?`
		args = append(args, orgID)
	}
	var item ManagedMailboxView
	var enabled int64
	err := s.userRow(ctx, query, args, &item.ID, &item.OrgID, &item.DomainID, &item.Email, &item.Name, &item.QuotaMB, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedMailboxView{}, ErrResourceNotFound
	}
	if err != nil {
		return ManagedMailboxView{}, err
	}
	item.Enabled = enabled != 0
	return item, nil
}

func (s *SQLPanelStore) CreateManagedMailbox(ctx context.Context, principal Principal, orgID, domainID int64, email, password, name string, quotaMB int64, enabled bool) error {
	if orgID < 1 || domainID < 1 || quotaMB < 0 || quotaMB > 1_000_000 || len(name) > 100 || !validMailAddress(email) {
		return ErrResourceNotFound
	}
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	domain, err := s.managedMailboxDomain(ctx, orgID, domainID)
	if err != nil {
		return err
	}
	localPart, err := mailboxLocalPart(email, domain)
	if err != nil {
		return ErrResourceNotFound
	}
	hash, err := hashMailboxPassword(password)
	if err != nil {
		return err
	}
	_, err = s.userExec(ctx, `INSERT INTO mail_mailboxes (org_id,domain_id,local_part,password,name,quota_mb,enabled) VALUES (?,?,?,?,?,?,?)`, orgID, domainID, localPart, hash, name, quotaMB, boolInt(enabled))
	if isConflict(err) {
		return ErrResourceConflict
	}
	return err
}

func (s *SQLPanelStore) UpdateManagedMailbox(ctx context.Context, principal Principal, orgID, domainID, mailboxID int64, email, password, name string, quotaMB int64, enabled bool) error {
	if orgID < 1 || domainID < 1 || mailboxID < 1 || quotaMB < 0 || quotaMB > 1_000_000 || len(name) > 100 {
		return ErrResourceNotFound
	}
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	domain, err := s.managedMailboxDomain(ctx, orgID, domainID)
	if err != nil {
		return err
	}
	localPart, err := mailboxLocalPart(email, domain)
	if err != nil {
		return ErrResourceNotFound
	}
	var result sql.Result
	if password == "" {
		result, err = s.userExec(ctx, `UPDATE mail_mailboxes SET domain_id=?,local_part=?,name=?,quota_mb=?,enabled=?,updated_at=? WHERE id=? AND org_id=?`, domainID, localPart, name, quotaMB, boolInt(enabled), time.Now().UTC().Unix(), mailboxID, orgID)
	} else {
		hash, hashErr := hashMailboxPassword(password)
		if hashErr != nil {
			return hashErr
		}
		result, err = s.userExec(ctx, `UPDATE mail_mailboxes SET domain_id=?,local_part=?,password=?,name=?,quota_mb=?,enabled=?,updated_at=? WHERE id=? AND org_id=?`, domainID, localPart, hash, name, quotaMB, boolInt(enabled), time.Now().UTC().Unix(), mailboxID, orgID)
	}
	if err != nil {
		if isConflict(err) {
			return ErrResourceConflict
		}
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrResourceNotFound
	}
	return nil
}

func (s *SQLPanelStore) DeleteManagedMailbox(ctx context.Context, principal Principal, orgID, mailboxID int64) error {
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM mail_forwards WHERE mailbox_id=? AND org_id=?`), mailboxID, orgID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.query(`DELETE FROM mail_mailboxes WHERE id=? AND org_id=?`), mailboxID, orgID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrResourceNotFound
		}
		return nil
	})
}

func (s *SQLPanelStore) managedMailboxDomain(ctx context.Context, orgID, domainID int64) (string, error) {
	var domain string
	err := s.userRow(ctx, `SELECT domain FROM mail_domains WHERE id=? AND org_id=?`, []any{domainID, orgID}, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrResourceNotFound
	}
	return domain, err
}

func mailboxLocalPart(email, domain string) (string, error) {
	if !validMailAddress(email) {
		return "", ErrResourceNotFound
	}
	localPart, emailDomain, ok := strings.Cut(email, "@")
	if !ok || len(localPart) > 64 || !strings.EqualFold(emailDomain, domain) {
		return "", ErrResourceNotFound
	}
	return localPart, nil
}

func (s *SQLPanelStore) ListOrganizationMembers(ctx context.Context, principal Principal, orgID int64) ([]OrganizationMemberView, error) {
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return nil, err
	}
	result := make([]OrganizationMemberView, 0)
	err := s.userRows(ctx, `SELECT u.username,m.role,m.created_at FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY u.username`, []any{orgID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item OrganizationMemberView
			var created int64
			if err := rows.Scan(&item.Username, &item.Role, &created); err != nil {
				return err
			}
			item.JoinedAt = time.Unix(created, 0).UTC().Format("2006-01-02")
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

func (s *SQLPanelStore) GetOwnMailUser(ctx context.Context, principal Principal) (MailUserView, error) {
	if principal.Kind != "user" || principal.ID < 1 {
		return MailUserView{}, ErrResourceNotFound
	}
	address := s.mailboxAddressExpression("m", "d")
	query := `SELECT ` + address + `,0,m.quota_mb,m.vacation_message
		FROM users u JOIN org_members om ON om.user_id=u.id JOIN mail_mailboxes m ON m.org_id=om.org_id
		JOIN mail_domains d ON d.id=m.domain_id
		WHERE u.id=? AND (lower(u.email)=lower(` + address + `) OR lower(u.username)=lower(` + address + `))
		ORDER BY m.id LIMIT 2`
	var user MailUserView
	count := 0
	err := s.userRows(ctx, query, []any{principal.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var used, quota int64
			if err := rows.Scan(&user.Email, &used, &quota, &user.Vacation); err != nil {
				return err
			}
			user.QuotaUsed = used
			user.Quota = quota * 1024 * 1024
			count++
		}
		return rows.Err()
	})
	if err != nil {
		return MailUserView{}, err
	}
	if count != 1 {
		return MailUserView{}, ErrResourceNotFound
	}
	return user, nil
}

func (s *SQLPanelStore) UpdateOwnMailPassword(ctx context.Context, principal Principal, current, next string) error {
	user, err := s.GetOwnMailUser(ctx, principal)
	if err != nil {
		return err
	}
	var hash string
	address := s.mailboxAddressExpression("m", "d")
	if err := s.userRow(ctx, `SELECT m.password FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE lower(`+address+`)=lower(?)`, []any{user.Email}, &hash); err != nil {
		return ErrResourceNotFound
	}
	valid, err := verifyMailboxPassword(hash, current)
	if err != nil || !valid {
		return ErrAccessDenied
	}
	newHash, err := hashMailboxPassword(next)
	if err != nil {
		return err
	}
	_, err = s.userExec(ctx, `UPDATE mail_mailboxes SET password=?,updated_at=? WHERE id=(SELECT m.id FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE lower(`+address+`)=lower(?) AND m.org_id IN (SELECT org_id FROM org_members WHERE user_id=?))`, newHash, time.Now().UTC().Unix(), user.Email, principal.ID)
	return err
}

func (s *SQLPanelStore) UpdateOwnVacation(ctx context.Context, principal Principal, message string) error {
	user, err := s.GetOwnMailUser(ctx, principal)
	if err != nil {
		return err
	}
	address := s.mailboxAddressExpression("m", "d")
	result, err := s.userExec(ctx, `UPDATE mail_mailboxes SET vacation_message=?,updated_at=? WHERE id=(SELECT m.id FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE lower(`+address+`)=lower(?) AND m.org_id IN (SELECT org_id FROM org_members WHERE user_id=?))`, message, time.Now().UTC().Unix(), user.Email, principal.ID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrResourceNotFound
	}
	return nil
}

func (s *SQLPanelStore) mailboxAddressExpression(mailboxAlias, domainAlias string) string {
	if s.db.Driver() == "mysql" {
		return "CONCAT(" + mailboxAlias + ".local_part, '@', " + domainAlias + ".domain)"
	}
	return mailboxAlias + ".local_part || '@' || " + domainAlias + ".domain"
}

func (s *SQLPanelStore) requireOrganization(ctx context.Context, principal Principal, orgID int64, ownerOnly bool) error {
	if orgID < 1 {
		return ErrResourceNotFound
	}
	if principal.Kind == "admin" {
		return nil
	}
	if principal.Kind == "org" {
		if ownerOnly {
			return ErrAccessDenied
		}
		if principal.OrgID != orgID {
			return ErrAccessDenied
		}
		var exists int
		if err := s.userRow(ctx, `SELECT 1 FROM orgs WHERE id=?`, []any{orgID}, &exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrResourceNotFound
			}
			return err
		}
		return nil
	}
	if principal.Kind != "user" {
		return ErrAccessDenied
	}
	var role string
	err := s.userRow(ctx, `SELECT role FROM org_members WHERE org_id=? AND user_id=?`, []any{orgID, principal.ID}, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAccessDenied
	}
	if err != nil {
		return err
	}
	if ownerOnly && role != "owner" {
		return ErrAccessDenied
	}
	return nil
}

func isConflict(err error) bool {
	if err == nil {
		return false
	}
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && pgError.Code == "23505" {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key")
}

func hashMailboxPassword(value string) (string, error) {
	if len(value) < 8 || strings.TrimSpace(value) != value {
		return "", errors.New("password must contain at least eight characters and have no leading or trailing whitespace")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(value), salt, 3, 64*1024, 4, 32)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=4$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash)), nil
}

func verifyMailboxPassword(encoded, value string) (bool, error) {
	encoded = strings.TrimPrefix(encoded, "{ARGON2}")
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, nil
	}
	params := map[string]uint32{}
	for _, part := range strings.Split(parts[3], ",") {
		key, number, ok := strings.Cut(part, "=")
		if !ok {
			return false, nil
		}
		var parsed uint32
		if _, err := fmt.Sscanf(number, "%d", &parsed); err != nil {
			return false, nil
		}
		params[key] = parsed
	}
	if params["m"] < 8*1024 || params["m"] > 64*1024 || params["t"] == 0 || params["t"] > 10 || params["p"] == 0 || params["p"] > 4 {
		return false, nil
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false, nil
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) < 16 || len(expected) > 64 {
		return false, nil
	}
	actual := argon2.IDKey([]byte(value), salt, params["t"], params["m"], uint8(params["p"]), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}
