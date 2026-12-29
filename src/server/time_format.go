package server

import (
	"net/http"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) formatPageTime(r *http.Request, value time.Time, dateOnly bool) string {
	lang := i18n.LangFromRequest(r)
	dateFormat, timeFormat, timezone := "auto", "auto", ""
	if s.auth != nil && s.db != nil {
		if principal, ok := s.auth.Authenticate(r); ok {
			ctx := r.Context()
			switch principal.Kind {
			case "admin":
				_ = usersRow(ctx, s.db, s.profileQuery(`SELECT date_format,time_format FROM admin_preferences WHERE admin_id=?`), principal.ID).Scan(&dateFormat, &timeFormat)
			case "user":
				_ = usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(p.date_format,'auto'),COALESCE(p.time_format,'auto'),COALESCE(u.timezone,'') FROM users u LEFT JOIN user_preferences p ON p.user_id=u.id WHERE u.id=?`), principal.ID).Scan(&dateFormat, &timeFormat, &timezone)
			}
		}
	}
	if dateOnly {
		return i18n.FormatRequestDate(value, lang, dateFormat, timezone, s.cfg.Server.Timezone, s.torRequestHost(r) != "")
	}
	return i18n.FormatRequestTime(value, lang, dateFormat, timeFormat, timezone, s.cfg.Server.Timezone, s.torRequestHost(r) != "")
}
