package server

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) dispatchOrganizationEmailNotification(ctx context.Context, orgID int64, event string) {
	if !s.emailTransportAvailable() {
		return
	}
	category, title, enabledByDefault := organizationEmailEvent(event)
	if category == "" {
		return
	}
	var orgName, slug, email, ownerEmail string
	var verified, useOwnerEmail, memberJoined, memberLeft, roleChanged, tokenActivity int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT o.name,o.slug,COALESCE(e.email,''),COALESCE(e.email_verified,0),COALESCE(p.use_owner_email,0),COALESCE(p.notify_new_member,1),COALESCE(p.notify_member_leave,1),COALESCE(p.notify_role_change,1),COALESCE(p.notify_token_activity,1),COALESCE(u.email,'') FROM orgs o JOIN users u ON u.id=o.owner_id LEFT JOIN org_email_settings e ON e.org_id=o.id LEFT JOIN org_preferences p ON p.org_id=o.id WHERE o.id=?`), orgID).Scan(&orgName, &slug, &email, &verified, &useOwnerEmail, &memberJoined, &memberLeft, &roleChanged, &tokenActivity, &ownerEmail)
	if err != nil {
		if err != sql.ErrNoRows {
			logger.Warn("could not load organization notification settings")
		}
		return
	}
	enabled := enabledByDefault
	switch category {
	case "security":
		enabled = true
	case "member_joined":
		enabled = memberJoined != 0
	case "member_left":
		enabled = memberLeft != 0
	case "role_changed":
		enabled = roleChanged != 0
	case "token_activity":
		enabled = tokenActivity != 0
	}
	if !enabled {
		return
	}
	if useOwnerEmail != 0 {
		email = ownerEmail
	} else if verified == 0 || email == "" {
		return
	}
	if email == "" {
		return
	}
	baseURL := s.generatedLinkBaseURL()
	if baseURL == "" {
		return
	}
	mailOrigin, err := url.Parse(baseURL)
	if err != nil || mailOrigin.Hostname() == "" {
		return
	}
	values := map[string]string{
		"organization_name": orgName,
		"event_title":       title,
		"audit_url":         baseURL + "/orgs/" + url.PathEscape(slug) + "/security/audit",
		"event":             event,
		"timestamp":         time.Now().UTC().Format(time.RFC3339),
	}
	mailCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := s.sendTemplatedEmail(mailCtx, s.cfg.Server.Notifications.Email, "org_notification", email, values, mailOrigin.Hostname()); err != nil {
		logger.Warn("organization notification email could not be delivered")
	}
}

func organizationEmailEvent(event string) (category, title string, enabledByDefault bool) {
	switch event {
	case "org.member_added", "org.invite_accepted":
		return "member_joined", "A member joined the organization", true
	case "org.member_removed", "org.invite_revoked":
		return "member_left", "An organization member left or was removed", true
	case "org.member_role_changed", "org.ownership_transferred":
		return "role_changed", "An organization member role changed", true
	case "org.token_created", "org.token_revoked":
		return "token_activity", "An organization API token changed", true
	case "org.security_alert", "org.settings_updated", "org.email_changed", "org.email_removed", "org.email_verification_requested", "org.email_verified", "org.email_preferences_changed", "org.audit_retention_updated", "org.deleted":
		return "security", "An organization security setting changed", true
	default:
		return "", "", false
	}
}

func organizationEventTitle(event string) string {
	_, title, _ := organizationEmailEvent(event)
	if title != "" {
		return title
	}
	return fmt.Sprintf("Organization activity: %s", strings.TrimPrefix(event, "org."))
}

func (s *Server) sendOrganizationActivitySummaries(ctx context.Context) error {
	if !s.emailTransportAvailable() {
		return nil
	}
	baseURL := s.generatedLinkBaseURL()
	mailOrigin, err := url.Parse(baseURL)
	if err != nil || mailOrigin.Hostname() == "" {
		return nil
	}
	now := time.Now().UTC()
	weekStart := now.AddDate(0, 0, -((int(now.Weekday()) + 6) % 7)).Truncate(24 * time.Hour)
	periodStart := weekStart.AddDate(0, 0, -7).Unix()
	periodEnd := weekStart.Unix()
	type target struct {
		id            int64
		name          string
		slug          string
		email         string
		verified      int
		ownerEmail    string
		useOwnerEmail int
	}
	targets := make([]target, 0)
	err = usersRows(ctx, s.db, s.profileQuery(`SELECT o.id,o.name,o.slug,COALESCE(e.email,''),COALESCE(e.email_verified,0),COALESCE(u.email,''),COALESCE(p.use_owner_email,0) FROM orgs o JOIN users u ON u.id=o.owner_id JOIN org_preferences p ON p.org_id=o.id LEFT JOIN org_email_settings e ON e.org_id=o.id WHERE p.notify_activity_summary=1`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item target
			if err := rows.Scan(&item.id, &item.name, &item.slug, &item.email, &item.verified, &item.ownerEmail, &item.useOwnerEmail); err != nil {
				return err
			}
			targets = append(targets, item)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, item := range targets {
		var count int
		if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM org_audit_events WHERE org_id=? AND created_at>=? AND created_at<? AND event_type<>'org.audit_export_created'`), item.id, periodStart, periodEnd).Scan(&count); err != nil {
			return err
		}
		if err := s.prepareOrganizationDigest(ctx, item.id, periodStart); err != nil {
			return err
		}
		var status string
		if err := usersRow(ctx, s.db, s.profileQuery(`SELECT status FROM org_notification_digests WHERE org_id=? AND period_start=?`), item.id, periodStart).Scan(&status); err != nil {
			return err
		}
		if status == "sent" {
			continue
		}
		recipient := item.email
		if item.useOwnerEmail != 0 {
			recipient = item.ownerEmail
		} else if item.verified == 0 || recipient == "" {
			continue
		}
		if recipient == "" {
			continue
		}
		values := map[string]string{
			"organization_name": item.name,
			"event_title":       fmt.Sprintf("Weekly activity summary: %d organization events", count),
			"audit_url":         baseURL + "/orgs/" + url.PathEscape(item.slug) + "/security/audit",
			"event":             "org.activity_summary",
			"timestamp":         now.Format(time.RFC3339),
		}
		if err := s.sendTemplatedEmail(ctx, s.cfg.Server.Notifications.Email, "org_notification", recipient, values, mailOrigin.Hostname()); err != nil {
			_, _ = usersExec(ctx, s.db, s.profileQuery(`UPDATE org_notification_digests SET attempts=attempts+1,updated_at=? WHERE org_id=? AND period_start=?`), now.Unix(), item.id, periodStart)
			logger.Warn("organization activity summary email could not be delivered")
			continue
		}
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE org_notification_digests SET status='sent',updated_at=? WHERE org_id=? AND period_start=?`), now.Unix(), item.id, periodStart); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) prepareOrganizationDigest(ctx context.Context, orgID, periodStart int64) error {
	statement := `INSERT INTO org_notification_digests(org_id,period_start,status,updated_at) VALUES(?,?,'pending',?) ON CONFLICT(org_id,period_start) DO NOTHING`
	if s.db.Driver() == "mysql" {
		statement = `INSERT IGNORE INTO org_notification_digests(org_id,period_start,status,updated_at) VALUES(?,?,'pending',?)`
	}
	_, err := usersExec(ctx, s.db, s.profileQuery(statement), orgID, periodStart, time.Now().UTC().Unix())
	return err
}
