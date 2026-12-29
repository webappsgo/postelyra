package server

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
)

var errOrganizationPasswordInvalid = errors.New("organization owner password is invalid")

func (s *SQLPanelStore) listOrganizationTransferMembers(ctx context.Context, orgID, ownerID int64) ([]organizationTransferMember, error) {
	members := make([]organizationTransferMember, 0)
	err := usersRows(ctx, s.db, s.query(`SELECT u.id,u.username FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND u.id<>? AND u.enabled=1 AND u.verified=1 AND u.moderation_disabled=0 ORDER BY u.username`), []any{orgID, ownerID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var member organizationTransferMember
			if err := rows.Scan(&member.ID, &member.Username); err != nil {
				return err
			}
			members = append(members, member)
		}
		return rows.Err()
	})
	return members, err
}

func (s *Server) deleteOrganization(ctx context.Context, store *SQLPanelStore, principal Principal, slug, confirmName, password string) error {
	var domains []string
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT d.domain FROM custom_domains d JOIN orgs o ON o.id=d.owner_id WHERE d.owner_type='org' AND o.slug=?`), []any{slug}, func(rows *sql.Rows) error {
		for rows.Next() {
			var domain string
			if err := rows.Scan(&domain); err != nil {
				return err
			}
			domains = append(domains, domain)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if err := store.deleteOrganization(ctx, principal, slug, confirmName, password); err != nil {
		return err
	}
	if s.domainResolver != nil {
		for _, domain := range domains {
			s.domainResolver.Invalidate(domain)
		}
	}
	return nil
}

func (s *SQLPanelStore) transferOrganizationOwnership(ctx context.Context, principal Principal, slug string, memberID int64, password string) error {
	var orgID int64
	var storedHash string
	err := usersRow(ctx, s.db, s.query(`SELECT o.id,u.password FROM orgs o JOIN org_members m ON m.org_id=o.id AND m.user_id=o.owner_id JOIN users u ON u.id=m.user_id WHERE o.slug=? AND u.id=?`), slug, principal.ID).Scan(&orgID, &storedHash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrResourceNotFound
	}
	if err != nil {
		return err
	}
	valid, err := auth.VerifyPassword(storedHash, password)
	if err != nil || !valid {
		return ErrAccessDenied
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var active int
		err := tx.QueryRowContext(ctx, s.query(`SELECT 1 FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.user_id=? AND m.role IN ('member','admin') AND u.enabled=1 AND u.verified=1 AND u.moderation_disabled=0`), orgID, memberID).Scan(&active)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrResourceNotFound
		}
		if err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE org_members SET role='admin' WHERE org_id=? AND user_id=? AND role='owner'`), orgID, principal.ID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE org_members SET role='owner' WHERE org_id=? AND user_id=?`), orgID, memberID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.query(`UPDATE orgs SET owner_id=?,updated_at=? WHERE id=? AND owner_id=?`), memberID, now, orgID, principal.ID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrResourceConflict
		}
		if err := insertOrganizationAuditTx(ctx, tx, s.query, orgID, slug, "org.ownership_transferred", principal, map[string]any{"target_type": "member", "target_id": memberID, "old_owner_id": principal.ID, "new_owner_id": memberID}); err != nil {
			return err
		}
		return nil
	})
}

func (s *SQLPanelStore) deleteOrganization(ctx context.Context, principal Principal, slug, confirmName, password string) error {
	var orgID int64
	var orgName, storedHash string
	err := usersRow(ctx, s.db, s.query(`SELECT o.id,o.name,u.password FROM orgs o JOIN org_members m ON m.org_id=o.id AND m.user_id=o.owner_id AND m.role='owner' JOIN users u ON u.id=m.user_id WHERE o.slug=? AND u.id=?`), slug, principal.ID).Scan(&orgID, &orgName, &storedHash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrResourceNotFound
	}
	if err != nil {
		return err
	}
	if confirmName != orgName {
		return ErrInvalidRequest
	}
	if strings.TrimSpace(password) == "" {
		return errOrganizationPasswordInvalid
	}
	valid, err := auth.VerifyPassword(storedHash, password)
	if err != nil || !valid {
		return errOrganizationPasswordInvalid
	}
	if !s.db.HasUsersStore() {
		return ErrResourceNotFound
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, query := range []string{
			`DELETE FROM mail_forwards WHERE org_id=?`,
			`DELETE FROM mail_pgp_keys WHERE mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
			`DELETE FROM mail_sieve_scripts WHERE mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
			`DELETE FROM mail_archive_policies WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?) OR mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
			`DELETE FROM mail_archived_messages WHERE mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
			`DELETE FROM mail_dkim_keys WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?)`,
			`DELETE FROM mail_spf_records WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?)`,
			`DELETE FROM mail_dmarc_policies WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?)`,
			`DELETE FROM mail_aliases WHERE org_id=?`,
			`DELETE FROM mail_mailboxes WHERE org_id=?`,
			`DELETE FROM mail_domains WHERE org_id=?`,
			`DELETE FROM mail_transports WHERE org_id=?`,
			`DELETE FROM tokens WHERE owner_type='org' AND owner_id=?`,
			`DELETE FROM org_email_verifications WHERE org_id=?`,
			`DELETE FROM org_email_settings WHERE org_id=?`,
			`DELETE FROM org_notification_digests WHERE org_id=?`,
			`DELETE FROM org_invites WHERE org_id=?`,
			`DELETE FROM org_preferences WHERE org_id=?`,
			`DELETE FROM org_members WHERE org_id=?`,
			`DELETE FROM user_org_names WHERE name=? AND identity_type='org'`,
		} {
			var execErr error
			if strings.Contains(query, "archive_policies") {
				_, execErr = tx.ExecContext(ctx, s.query(query), orgID, orgID)
			} else if strings.Contains(query, "orgs WHERE") {
				_, execErr = tx.ExecContext(ctx, s.query(query), orgID, principal.ID)
			} else if strings.Contains(query, "user_org_names") {
				_, execErr = tx.ExecContext(ctx, s.query(query), slug)
			} else {
				_, execErr = tx.ExecContext(ctx, s.query(query), orgID)
			}
			if execErr != nil {
				return execErr
			}
		}
		now := time.Now().UTC().Unix()
		if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO custom_domain_audit(domain_id,domain_name,action,actor_type,actor_id,details,created_at) SELECT id,domain,'deleted','user',?,'organization deleted',? FROM custom_domains WHERE owner_type='org' AND owner_id=?`), principal.ID, now, orgID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.query(`UPDATE custom_domain_audit SET domain_id=NULL WHERE domain_id IN (SELECT id FROM custom_domains WHERE owner_type='org' AND owner_id=?)`), orgID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM custom_domains WHERE owner_type='org' AND owner_id=?`), orgID); err != nil {
			return err
		}
		if err := insertOrganizationAuditTx(ctx, tx, s.query, orgID, slug, "org.deleted", principal, map[string]any{"target_type": "organization", "target_id": orgID}); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.query(`DELETE FROM orgs WHERE id=? AND owner_id=? AND name=?`), orgID, principal.ID, confirmName)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted != 1 {
			return ErrResourceConflict
		}
		return nil
	})
}
