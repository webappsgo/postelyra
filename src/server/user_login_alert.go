package server

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

func (s *Server) prepareUserLoginAlert(ctx context.Context, username, ip, userAgent string) (int64, bool, error) {
	if s.db == nil || !s.db.HasUsersStore() || strings.TrimSpace(username) == "" {
		return 0, false, nil
	}
	var adminCount int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM admins WHERE (lower(username)=lower(?) OR lower(email)=lower(?)) AND enabled=1`), username, username).Scan(&adminCount); err != nil {
		return 0, false, err
	}
	if adminCount > 0 {
		return 0, false, nil
	}
	var userID int64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT id FROM users WHERE (lower(username)=lower(?) OR lower(email)=lower(?)) AND enabled=1`), username, username).Scan(&userID)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, false, nil
		}
		return 0, false, err
	}
	var known int
	err = usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM user_sessions WHERE user_id=? AND ip_address=? AND user_agent=? AND expires_at>?`), userID, ip, userAgent, time.Now().UTC().Unix()).Scan(&known)
	return userID, known == 0, err
}
