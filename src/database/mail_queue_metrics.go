package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type NativeMailQueueSample struct {
	SampledAt        time.Time
	QueueDepth       int64
	QueuedBytes      int64
	OldestAgeSeconds int64
}

type NativeMailServiceHealthSample struct {
	NodeID          string
	SampledAt       time.Time
	DatabaseStatus  string
	CacheStatus     string
	DiskStatus      string
	SchedulerStatus string
}

func (db *DB) RecordNativeMailServiceHealthSample(ctx context.Context, sample NativeMailServiceHealthSample) (bool, error) {
	if db == nil || sample.SampledAt.IsZero() || sample.NodeID == "" || sample.NodeID != strings.TrimSpace(sample.NodeID) || len(sample.NodeID) > 128 {
		return false, errors.New("native mail service health sample identity is invalid")
	}
	for _, status := range []string{sample.DatabaseStatus, sample.CacheStatus, sample.DiskStatus, sample.SchedulerStatus} {
		if status != "ok" && status != "error" {
			return false, errors.New("native mail service health status is invalid")
		}
	}
	sample.SampledAt = sample.SampledAt.UTC().Truncate(time.Minute)
	inserted := false
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		selectQuery := `SELECT 1 FROM mail_service_health_samples WHERE node_id=? AND sampled_at=?`
		if db.driver == "sqlserver" {
			selectQuery = `SELECT 1 FROM mail_service_health_samples WITH (UPDLOCK,HOLDLOCK) WHERE node_id=? AND sampled_at=?`
		}
		var existing int
		err := tx.QueryRowContext(ctx, db.Bind(selectQuery), sample.NodeID, sample.SampledAt.Unix()).Scan(&existing)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_service_health_samples(node_id,sampled_at,database_status,cache_status,disk_status,scheduler_status) VALUES(?,?,?,?,?,?)`), sample.NodeID, sample.SampledAt.Unix(), sample.DatabaseStatus, sample.CacheStatus, sample.DiskStatus, sample.SchedulerStatus)
		if err != nil {
			return err
		}
		inserted = true
		return nil
	})
	if err != nil && isUniqueConstraintError(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("record native mail service health sample: %w", err)
	}
	return inserted, nil
}

func (db *DB) RecordNativeMailQueueSample(ctx context.Context, sampledAt time.Time) (NativeMailQueueSample, bool, error) {
	if db == nil {
		return NativeMailQueueSample{}, false, errors.New("native mail queue metrics store is unavailable")
	}
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}
	sampledAt = sampledAt.UTC().Truncate(time.Minute)
	sample := NativeMailQueueSample{SampledAt: sampledAt}
	inserted := false
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		selectQuery := `SELECT queue_depth,queued_bytes,oldest_age_seconds FROM mail_queue_samples WHERE sampled_at=?`
		if db.driver == "sqlserver" {
			selectQuery = `SELECT queue_depth,queued_bytes,oldest_age_seconds FROM mail_queue_samples WITH (UPDLOCK,HOLDLOCK) WHERE sampled_at=?`
		}
		err := tx.QueryRowContext(ctx, db.Bind(selectQuery), sampledAt.Unix()).Scan(&sample.QueueDepth, &sample.QueuedBytes, &sample.OldestAgeSeconds)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var oldestCreatedAt sql.NullInt64
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT COUNT(*),COALESCE(SUM(message_size),0),MIN(created_at)
			FROM mail_native_queue WHERE status NOT IN ('delivered','bounced','rejected','deleted')`)).
			Scan(&sample.QueueDepth, &sample.QueuedBytes, &oldestCreatedAt); err != nil {
			return err
		}
		if oldestCreatedAt.Valid {
			sample.OldestAgeSeconds = sampledAt.Unix() - oldestCreatedAt.Int64
			if sample.OldestAgeSeconds < 0 {
				sample.OldestAgeSeconds = 0
			}
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_queue_samples(sampled_at,queue_depth,queued_bytes,oldest_age_seconds) VALUES(?,?,?,?)`), sampledAt.Unix(), sample.QueueDepth, sample.QueuedBytes, sample.OldestAgeSeconds); err != nil {
			return err
		}
		inserted = true
		return nil
	})
	if err != nil && isUniqueConstraintError(err) {
		err = db.ReadUsersRow(ctx, `SELECT queue_depth,queued_bytes,oldest_age_seconds FROM mail_queue_samples WHERE sampled_at=?`, []any{sampledAt.Unix()}, &sample.QueueDepth, &sample.QueuedBytes, &sample.OldestAgeSeconds)
		if err == nil {
			return sample, false, nil
		}
	}
	if err != nil {
		return NativeMailQueueSample{}, false, fmt.Errorf("record native mail queue sample: %w", err)
	}
	return sample, inserted, nil
}

func (db *DB) PruneNativeMailQueueSamples(ctx context.Context, olderThan time.Time) (int64, error) {
	if db == nil || olderThan.IsZero() {
		return 0, errors.New("native mail queue sample retention cutoff is invalid")
	}
	result, err := db.WriteUsersExec(ctx, `DELETE FROM mail_queue_samples WHERE sampled_at<?`, olderThan.UTC().Unix())
	if err != nil {
		return 0, err
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

func (db *DB) PruneNativeMailMetrics(ctx context.Context, olderThan time.Time) (int64, error) {
	if db == nil || olderThan.IsZero() {
		return 0, errors.New("native mail metrics retention cutoff is invalid")
	}
	var deleted int64
	for _, table := range []string{"mail_queue_samples", "mail_service_health_samples"} {
		result, err := db.WriteUsersExec(ctx, `DELETE FROM `+table+` WHERE sampled_at<?`, olderThan.UTC().Unix())
		if err != nil {
			return deleted, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return deleted, err
		}
		deleted += count
	}
	return deleted, nil
}

func (db *DB) ListNativeMailQueueSamples(ctx context.Context, after, through time.Time) ([]NativeMailQueueSample, error) {
	if db == nil || after.IsZero() || through.IsZero() || !through.After(after) {
		return nil, errors.New("native mail queue sample range is invalid")
	}
	samples := make([]NativeMailQueueSample, 0)
	err := db.ReadUsersRows(ctx, `SELECT sampled_at,queue_depth,queued_bytes,oldest_age_seconds FROM mail_queue_samples WHERE sampled_at>=? AND sampled_at<? ORDER BY sampled_at`, []any{after.UTC().Unix(), through.UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var sample NativeMailQueueSample
			var sampledAt int64
			if err := rows.Scan(&sampledAt, &sample.QueueDepth, &sample.QueuedBytes, &sample.OldestAgeSeconds); err != nil {
				return err
			}
			sample.SampledAt = time.Unix(sampledAt, 0).UTC()
			samples = append(samples, sample)
		}
		return rows.Err()
	})
	return samples, err
}
