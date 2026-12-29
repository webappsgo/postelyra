package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const (
	adminNotificationRetention = 30 * 24 * time.Hour
	adminNotificationLimit     = 100
)

type adminNotificationRecord struct {
	ID           string
	Type         string
	Title        string
	Message      string
	Link         string
	Read         bool
	CreatedAt    time.Time
	CreatedAtISO string
	RelativeTime string
}

func (s *Server) createAdminNotification(ctx context.Context, adminID int64, event, kind, title, message, link string) error {
	if s.db == nil || !s.db.HasUsersStore() || adminID < 1 {
		return errors.New("admin notification storage is unavailable")
	}
	if !validAdminNotificationEvent(event) || !validAdminNotificationType(kind) || strings.TrimSpace(title) == "" || len([]rune(title)) > 200 || strings.TrimSpace(message) == "" || len([]rune(message)) > 2000 || !validAdminNotificationLink(link) {
		return errors.New("admin notification fields are invalid")
	}
	if err := s.ensureAdminPreferences(ctx, adminID); err != nil {
		return err
	}
	preferences, err := s.loadNotificationPreferences(ctx, adminID)
	if err != nil {
		return err
	}
	if enabled, exists := preferences.WebUI[event]; exists && !enabled {
		return nil
	}
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return fmt.Errorf("generate notification ID: %w", err)
	}
	id := "notif_" + hex.EncodeToString(randomID[:])
	now := time.Now().UTC()
	if _, err := usersExec(ctx, s.db, s.profileQuery(`INSERT INTO admin_notifications(id,admin_id,type,title,message,link,is_read,created_at) VALUES(?,?,?,?,?,?,?,?)`), id, adminID, kind, strings.TrimSpace(title), strings.TrimSpace(message), link, false, now.Unix()); err != nil {
		return fmt.Errorf("save admin notification: %w", err)
	}
	if s.notificationHub != nil {
		s.notificationHub.publish("admin:" + strconv.FormatInt(adminID, 10))
	}
	if err := s.pruneAdminNotifications(ctx, adminID, now); err != nil {
		return err
	}
	return nil
}

func validAdminNotificationEvent(event string) bool {
	for _, row := range adminNotificationRows {
		if row.Event == event {
			return true
		}
	}
	return false
}

func validAdminNotificationType(kind string) bool {
	switch kind {
	case "success", "info", "warning", "error", "security":
		return true
	default:
		return false
	}
}

func validAdminNotificationLink(link string) bool {
	if link == "" {
		return true
	}
	parsed, err := url.ParseRequestURI(link)
	return err == nil && strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "//") && !parsed.IsAbs() && parsed.Host == "" && !strings.ContainsAny(link, "\r\n")
}

func (s *Server) pruneAdminNotifications(ctx context.Context, adminID int64, now time.Time) error {
	if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM admin_notifications WHERE admin_id=? AND created_at<?`), adminID, now.Add(-s.notificationRetention()).Unix()); err != nil {
		return fmt.Errorf("remove expired admin notifications: %w", err)
	}
	query := `SELECT id FROM admin_notifications WHERE admin_id=? ORDER BY created_at DESC,id DESC LIMIT 100 OFFSET 100`
	if s.db.Driver() == "mysql" {
		query = `SELECT id FROM admin_notifications WHERE admin_id=? ORDER BY created_at DESC,id DESC LIMIT 18446744073709551615 OFFSET 100`
	}
	var expired []string
	err := usersRows(ctx, s.db, s.profileQuery(query), []any{adminID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			expired = append(expired, id)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, id := range expired {
		if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM admin_notifications WHERE admin_id=? AND id=?`), adminID, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) notificationRetention() time.Duration {
	if s != nil && s.cfg != nil {
		days := s.cfg.Server.Notify.RetentionDays
		if days >= 1 && days <= 3650 {
			return time.Duration(days) * 24 * time.Hour
		}
	}
	return adminNotificationRetention
}

func (s *Server) listAdminNotifications(ctx context.Context, adminID int64) ([]adminNotificationRecord, error) {
	if s.db == nil || !s.db.HasUsersStore() || adminID < 1 {
		return nil, errors.New("admin notification storage is unavailable")
	}
	if err := s.pruneAdminNotifications(ctx, adminID, time.Now().UTC()); err != nil {
		return nil, err
	}
	items := make([]adminNotificationRecord, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,type,title,message,link,is_read,created_at FROM admin_notifications WHERE admin_id=? ORDER BY created_at DESC,id DESC LIMIT 100`), []any{adminID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminNotificationRecord
			var read bool
			var created int64
			if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.Link, &read, &created); err != nil {
				return err
			}
			item.Read = read
			item.CreatedAt = time.Unix(created, 0).UTC()
			item.CreatedAtISO = item.CreatedAt.Format(time.RFC3339)
			item.RelativeTime = relativeNotificationTime(time.Now().UTC(), item.CreatedAt)
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func relativeNotificationTime(now, created time.Time) string {
	elapsed := now.Sub(created)
	if elapsed < time.Minute {
		return "just now"
	}
	if elapsed < time.Hour {
		minutes := int(elapsed / time.Minute)
		return fmt.Sprintf("%d minute%s ago", minutes, pluralSuffix(minutes))
	}
	if elapsed < 24*time.Hour {
		hours := int(elapsed / time.Hour)
		return fmt.Sprintf("%d hour%s ago", hours, pluralSuffix(hours))
	}
	days := int(elapsed / (24 * time.Hour))
	if days == 1 {
		return "yesterday"
	}
	return fmt.Sprintf("%d days ago", days)
}

func pluralSuffix(count int) string {
	if count == 1 {
		return ""
	}
	return "s"
}

func (s *Server) handleAdminNotificationRead(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminSelfPrincipal(w, r)
	if !ok {
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	id := chi.URLParam(r, "notification_id")
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Notification storage is unavailable.")
		return
	}
	if !strings.HasPrefix(id, "notif_") || len(id) != len("notif_")+32 {
		s.writeFailure(w, r, http.StatusNotFound, "Notification was not found.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admin_notifications SET is_read=TRUE WHERE id=? AND admin_id=?`), id, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Notification could not be updated.")
		return
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		s.writeFailure(w, r, http.StatusNotFound, "Notification was not found.")
		return
	}
	if s.notificationHub != nil {
		s.notificationHub.publish("admin:" + strconv.FormatInt(principal.ID, 10))
	}
	s.auditRequest(r, "admin.notification_read", principal.Username, map[string]interface{}{"notification_id": id})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/"+url.PathEscape(principal.Username)+"/notifications?center=read", http.StatusSeeOther)
}
