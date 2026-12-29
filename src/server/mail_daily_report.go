package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s *Server) runDailyMailReport(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("mail statistics store is unavailable")
	}
	settings := s.readMailReportSettings(ctx)
	if settings.Enabled {
		location, err := time.LoadLocation(settings.Timezone)
		if err != nil {
			return err
		}
		today := time.Now().In(location)
		day := time.Date(today.Year(), today.Month(), today.Day()-1, 0, 0, 0, 0, location)
		if err := s.storeDailyMailReport(ctx, day, location); err != nil {
			return err
		}
	}
	return s.deliverPendingDailyMailReports(ctx)
}

func (s *Server) updateMailReportSchedule(settings mailReportSettings) error {
	if s.scheduler == nil {
		return nil
	}
	enabled := settings.Enabled
	return s.scheduler.UpdateTask("mail_daily_report", fmt.Sprintf("%d %d * * *", settings.Minute, settings.Hour), &enabled)
}

func (s *Server) storeDailyMailReport(ctx context.Context, day time.Time, location *time.Location) error {
	date := day.Format("2006-01-02")
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, location).UTC()
	end := time.Date(day.Year(), day.Month(), day.Day()+1, 0, 0, 0, 0, location).UTC()
	report := mailDailyReport{Date: date, Timestamp: start.Unix()}
	if err := usersRow(ctx, s.db, `SELECT COALESCE(SUM(received_count),0),COALESCE(SUM(spam_count),0),COALESCE(SUM(virus_count),0) FROM mail_stats_hourly WHERE hour_timestamp>=? AND hour_timestamp<?`, start.Unix(), end.Unix()).Scan(&report.Received, &report.Spam, &report.Virus); err != nil {
		return err
	}
	if err := usersRow(ctx, s.db, `SELECT COALESCE(SUM(CASE WHEN type='accepted' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN type='delivered' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN type='rejected' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN type='bounced' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN type='deferred' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN type='accepted' THEN byte_count ELSE 0 END),0) FROM mail_delivery_events WHERE occurred_at>=? AND occurred_at<?`, start.Unix(), end.Unix()).Scan(&report.Sent, &report.Delivered, &report.Rejected, &report.Bounced, &report.Deferred, &report.Bytes); err != nil {
		return err
	}
	if err := usersRow(ctx, s.db, `SELECT COUNT(*),COALESCE(AVG(queue_depth*1.0),0),COALESCE(MAX(queue_depth),0),COALESCE(AVG(queued_bytes*1.0),0),COALESCE(MAX(queued_bytes),0),COALESCE(MAX(oldest_age_seconds),0) FROM mail_queue_samples WHERE sampled_at>=? AND sampled_at<?`, start.Unix(), end.Unix()).Scan(&report.QueueSamples, &report.QueueDepthAverage, &report.QueueDepthMaximum, &report.QueuedBytesAverage, &report.QueuedBytesMaximum, &report.OldestQueueAgeSecondsMaximum); err != nil {
		return err
	}
	if err := usersRow(ctx, s.db, `SELECT COUNT(*),COALESCE(SUM(CASE WHEN database_status='error' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN cache_status='error' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN disk_status='error' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN scheduler_status='error' THEN 1 ELSE 0 END),0) FROM mail_service_health_samples WHERE sampled_at>=? AND sampled_at<?`, start.Unix(), end.Unix()).Scan(&report.HealthSamples, &report.DatabaseErrorSamples, &report.CacheErrorSamples, &report.DiskErrorSamples, &report.SchedulerErrorSamples); err != nil {
		return err
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return err
	}
	created := time.Now().UTC().Unix()
	query := `INSERT INTO mail_daily_reports(report_date,timezone,day_timestamp,stats_json,created_at) VALUES(?,?,?,?,?)`
	if s.db.Driver() == "mysql" {
		query += ` ON DUPLICATE KEY UPDATE report_date=VALUES(report_date)`
	} else {
		query += ` ON CONFLICT(report_date) DO NOTHING`
	}
	if _, err := usersExec(ctx, s.db, query, date, location.String(), start.Unix(), string(encoded), created); err != nil {
		return err
	}
	settings := s.readMailReportSettings(ctx)
	for _, recipient := range settings.Recipients {
		insert := `INSERT INTO mail_daily_report_deliveries(report_date,recipient,status,updated_at) VALUES(?,?,?,?)`
		if s.db.Driver() == "mysql" {
			insert += ` ON DUPLICATE KEY UPDATE recipient=VALUES(recipient)`
		} else {
			insert += ` ON CONFLICT(report_date,recipient) DO NOTHING`
		}
		if _, err := usersExec(ctx, s.db, insert, date, recipient, "pending", created); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) deliverPendingDailyMailReports(ctx context.Context) error {
	type pendingDelivery struct{ date, recipient, encoded string }
	var pending []pendingDelivery
	err := usersRows(ctx, s.db, `SELECT d.report_date,d.recipient,r.stats_json FROM mail_daily_report_deliveries d JOIN mail_daily_reports r ON r.report_date=d.report_date WHERE d.status<>'sent' ORDER BY r.day_timestamp,d.recipient`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item pendingDelivery
			if err := rows.Scan(&item.date, &item.recipient, &item.encoded); err != nil {
				return err
			}
			pending = append(pending, item)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if len(pending) > 0 && !s.emailTransportAvailable() {
		return errors.New("SMTP transport is unavailable for daily mail reports")
	}
	for _, item := range pending {
		var report mailDailyReport
		if err := json.Unmarshal([]byte(item.encoded), &report); err != nil {
			return fmt.Errorf("decode daily mail report %s: %w", item.date, err)
		}
		recipients, err := s.expandDailyReportRecipient(ctx, item.recipient)
		if err != nil {
			if updateErr := s.updateDailyReportDelivery(ctx, item.date, item.recipient, "failed", nil); updateErr != nil {
				return errors.Join(err, fmt.Errorf("record failed daily mail report delivery: %w", updateErr))
			}
			return err
		}
		values := map[string]string{
			"report_date":                        item.date,
			"mail_sent":                          fmt.Sprint(report.Sent),
			"mail_received":                      fmt.Sprint(report.Received),
			"mail_delivered":                     fmt.Sprint(report.Delivered),
			"mail_rejected":                      fmt.Sprint(report.Rejected),
			"mail_bounced":                       fmt.Sprint(report.Bounced),
			"mail_deferred":                      fmt.Sprint(report.Deferred),
			"mail_spam":                          fmt.Sprint(report.Spam),
			"mail_malware":                       fmt.Sprint(report.Virus),
			"mail_bytes":                         fmt.Sprint(report.Bytes),
			"mail_queue_samples":                 fmt.Sprint(report.QueueSamples),
			"mail_queue_depth_average":           fmt.Sprint(report.QueueDepthAverage),
			"mail_queue_depth_peak":              fmt.Sprint(report.QueueDepthMaximum),
			"mail_queued_bytes_average":          fmt.Sprint(report.QueuedBytesAverage),
			"mail_queued_bytes_peak":             fmt.Sprint(report.QueuedBytesMaximum),
			"mail_oldest_queue_age_peak_seconds": fmt.Sprint(report.OldestQueueAgeSecondsMaximum),
			"mail_health_samples":                fmt.Sprint(report.HealthSamples),
			"mail_database_error_samples":        fmt.Sprint(report.DatabaseErrorSamples),
			"mail_cache_error_samples":           fmt.Sprint(report.CacheErrorSamples),
			"mail_disk_error_samples":            fmt.Sprint(report.DiskErrorSamples),
			"mail_scheduler_error_samples":       fmt.Sprint(report.SchedulerErrorSamples),
		}
		for _, recipient := range recipients {
			if err := s.sendTemplatedEmail(ctx, s.cfg.Server.Notifications.Email, "mail_daily_report", recipient, values, s.cfg.Server.FQDN); err != nil {
				if updateErr := s.updateDailyReportDelivery(ctx, item.date, item.recipient, "failed", nil); updateErr != nil {
					return errors.Join(err, fmt.Errorf("record failed daily mail report delivery: %w", updateErr))
				}
				return err
			}
		}
		sent := time.Now().UTC().Unix()
		if err := s.updateDailyReportDelivery(ctx, item.date, item.recipient, "sent", &sent); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) expandDailyReportRecipient(ctx context.Context, recipient string) ([]string, error) {
	if recipient != "administrator" && recipient != "postmaster" && recipient != "root" {
		return []string{recipient}, nil
	}
	aliases, err := s.loadSystemMailAliases(ctx)
	if err == nil {
		for _, alias := range aliases {
			if alias.Enabled && strings.EqualFold(alias.Name, recipient) {
				var addresses []string
				for _, destination := range alias.Destinations {
					if validMailAddress(destination) {
						addresses = append(addresses, destination)
					}
				}
				if len(addresses) > 0 {
					return addresses, nil
				}
			}
		}
	}
	if s.cfg != nil && validMailAddress(s.cfg.Server.Contact.Admin.Email) {
		return []string{s.cfg.Server.Contact.Admin.Email}, nil
	}
	return nil, fmt.Errorf("mail report alias %q has no valid destination", recipient)
}

func (s *Server) updateDailyReportDelivery(ctx context.Context, date, recipient, status string, sentAt *int64) error {
	_, err := usersExec(ctx, s.db, `UPDATE mail_daily_report_deliveries SET status=?,sent_at=?,updated_at=? WHERE report_date=? AND recipient=?`, status, sentAt, time.Now().UTC().Unix(), date, recipient)
	return err
}
