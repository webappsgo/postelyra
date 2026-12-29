package server

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

func (s *SQLPanelStore) ListTransports(ctx context.Context) ([]TransportView, error) {
	items := make([]TransportView, 0)
	err := usersRows(ctx, s.db, s.query(`SELECT id,domain,transport,next_hop,username,(password<>''),active FROM mail_transports WHERE org_id=0 ORDER BY domain,id`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item TransportView
			var passwordConfigured, active int64
			if err := rows.Scan(&item.ID, &item.Domain, &item.Transport, &item.NextHop, &item.Username, &passwordConfigured, &active); err != nil {
				return err
			}
			item.PasswordConfigured = passwordConfigured != 0
			item.Active = active != 0
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *SQLPanelStore) CreateTransport(ctx context.Context, domain, transport, nextHop, username, encryptedPassword string, active bool) error {
	if !validTransportFields(domain, transport, nextHop, username) {
		return ErrInvalidRequest
	}
	_, err := usersExec(ctx, s.db, s.query(`INSERT INTO mail_transports (org_id,domain,transport,next_hop,username,password,active,updated_at) VALUES (0,?,?,?,?,?,?,?)`), domain, transport, nextHop, username, encryptedPassword, boolInt(active), time.Now().UTC().Unix())
	if isConflict(err) {
		return ErrResourceConflict
	}
	return err
}

func (s *SQLPanelStore) UpdateTransport(ctx context.Context, id int64, domain, transport, nextHop, username, encryptedPassword string, clearPassword, active bool) error {
	if id < 1 || !validTransportFields(domain, transport, nextHop, username) {
		return ErrInvalidRequest
	}
	query := `UPDATE mail_transports SET domain=?,transport=?,next_hop=?,username=?,active=?,updated_at=? WHERE id=? AND org_id=0`
	args := []any{domain, transport, nextHop, username, boolInt(active), time.Now().UTC().Unix(), id}
	if clearPassword {
		query = `UPDATE mail_transports SET domain=?,transport=?,next_hop=?,username=?,password='',active=?,updated_at=? WHERE id=? AND org_id=0`
	} else if encryptedPassword != "" {
		query = `UPDATE mail_transports SET domain=?,transport=?,next_hop=?,username=?,password=?,active=?,updated_at=? WHERE id=? AND org_id=0`
		args = []any{domain, transport, nextHop, username, encryptedPassword, boolInt(active), time.Now().UTC().Unix(), id}
	}
	result, err := usersExec(ctx, s.db, s.query(query), args...)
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

func (s *SQLPanelStore) DeleteTransport(ctx context.Context, id int64) error {
	if id < 1 {
		return ErrInvalidRequest
	}
	result, err := usersExec(ctx, s.db, s.query(`DELETE FROM mail_transports WHERE id=? AND org_id=0`), id)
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

func validTransportFields(domain, transport, nextHop, username string) bool {
	return validDomain(domain) && validTransportText(transport, 30) && validTransportText(nextHop, 255) && (username == "" || validTransportText(username, 255))
}

func validTransportText(value string, maximum int) bool {
	return strings.TrimSpace(value) == value && len(value) > 0 && len(value) <= maximum && !strings.ContainsAny(value, "\r\n\x00")
}
