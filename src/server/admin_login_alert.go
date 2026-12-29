package server

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

func (s *Server) prepareAdminLoginAlert(ctx context.Context, username, ip, userAgent string) (int64, bool, error) {
	if s.db == nil || !s.db.HasUsersStore() || !s.db.HasServerStore() || strings.TrimSpace(username) == "" {
		return 0, false, nil
	}
	var userCount int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM users WHERE (lower(username)=lower(?) OR lower(email)=lower(?)) AND enabled=1`), username, username).Scan(&userCount); err != nil {
		return 0, false, err
	}
	if userCount > 0 {
		return 0, false, nil
	}
	var adminID int64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT id FROM admins WHERE (lower(username)=lower(?) OR lower(email)=lower(?)) AND enabled=1`), username, username).Scan(&adminID)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, false, nil
		}
		return 0, false, err
	}
	var known int
	err = serverRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM admin_sessions WHERE admin_id=? AND ip_address=? AND user_agent=? AND expires_at>?`), adminID, ip, userAgent, time.Now().UTC().Unix()).Scan(&known)
	return adminID, known == 0, err
}
