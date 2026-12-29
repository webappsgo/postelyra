package server

import (
	"context"
	"database/sql"
	"errors"
	"net/mail"
	"strings"
)

func (s *SQLPanelStore) ListForwards(ctx context.Context, principal Principal, orgID int64) ([]ForwardView, error) {
	query := `SELECT f.id,f.org_id,f.mailbox_id,` + s.mailboxAddressExpression("m", "d") + `,f.forward_to,f.keep_local,f.enabled FROM mail_forwards f JOIN mail_mailboxes m ON m.id=f.mailbox_id JOIN mail_domains d ON d.id=m.domain_id`
	args := []any{}
	switch principal.Kind {
	case "user":
		if orgID < 1 {
			return nil, ErrAccessDenied
		}
		if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
			return nil, err
		}
		query += ` WHERE f.org_id=?`
		args = append(args, orgID)
	case "org":
		if orgID != 0 && orgID != principal.OrgID {
			return nil, ErrAccessDenied
		}
		orgID = principal.OrgID
		if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
			return nil, err
		}
		query += ` WHERE f.org_id=?`
		args = append(args, orgID)
	case "admin":
		if orgID > 0 {
			query += ` WHERE f.org_id=?`
			args = append(args, orgID)
		}
	default:
		return nil, ErrAccessDenied
	}
	query += ` ORDER BY f.id`
	items := make([]ForwardView, 0)
	err := usersRows(ctx, s.db, s.query(query), args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item ForwardView
			var destinations string
			var keepLocal, enabled int64
			if err := rows.Scan(&item.ID, &item.OrgID, &item.MailboxID, &item.Source, &destinations, &keepLocal, &enabled); err != nil {
				return err
			}
			item.Destinations = strings.Split(destinations, ",")
			item.KeepLocal = keepLocal != 0
			item.Enabled = enabled != 0
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *SQLPanelStore) CreateForward(ctx context.Context, principal Principal, orgID, mailboxID int64, destinations []string, keepLocal, enabled bool) error {
	if err := s.authorizeForwardMailbox(ctx, principal, orgID, mailboxID, destinations); err != nil {
		return err
	}
	_, err := usersExec(ctx, s.db, s.query(`INSERT INTO mail_forwards (org_id,mailbox_id,forward_to,keep_local,enabled) VALUES (?,?,?,?,?)`), orgID, mailboxID, strings.Join(destinations, ","), keepLocal, enabled)
	if isConflict(err) {
		return ErrResourceConflict
	}
	return err
}

func (s *SQLPanelStore) UpdateForward(ctx context.Context, principal Principal, orgID, mailboxID, forwardID int64, destinations []string, keepLocal, enabled bool) error {
	if err := s.authorizeForwardMailbox(ctx, principal, orgID, mailboxID, destinations); err != nil {
		return err
	}
	result, err := usersExec(ctx, s.db, s.query(`UPDATE mail_forwards SET mailbox_id=?,forward_to=?,keep_local=?,enabled=? WHERE id=? AND org_id=?`), mailboxID, strings.Join(destinations, ","), keepLocal, enabled, forwardID, orgID)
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

func (s *SQLPanelStore) DeleteForward(ctx context.Context, principal Principal, orgID, forwardID int64) error {
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	result, err := usersExec(ctx, s.db, s.query(`DELETE FROM mail_forwards WHERE id=? AND org_id=?`), forwardID, orgID)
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

func (s *SQLPanelStore) authorizeForwardMailbox(ctx context.Context, principal Principal, orgID, mailboxID int64, destinations []string) error {
	if orgID < 1 || mailboxID < 1 || len(destinations) == 0 || len(destinations) > 20 {
		return ErrInvalidRequest
	}
	if err := s.requireOrganization(ctx, principal, orgID, false); err != nil {
		return err
	}
	var exists int
	err := usersRow(ctx, s.db, s.query(`SELECT 1 FROM mail_mailboxes WHERE id=? AND org_id=?`), mailboxID, orgID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrResourceNotFound
	}
	if err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(destinations))
	for _, destination := range destinations {
		parsed, err := mail.ParseAddress(destination)
		if err != nil || parsed.Address != destination || len(destination) > 254 || strings.ContainsAny(destination, ",\r\n\x00") {
			return ErrInvalidRequest
		}
		key := strings.ToLower(destination)
		if _, exists := seen[key]; exists {
			return ErrInvalidRequest
		}
		seen[key] = struct{}{}
	}
	return nil
}
