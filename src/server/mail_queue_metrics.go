package server

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/scheduler"
)

func (s *Server) sampleNativeMailQueue(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("native mail queue metrics store is unavailable")
	}
	_, _, err := s.db.RecordNativeMailQueueSample(ctx, time.Now().UTC())
	return err
}

func (s *Server) sampleNativeMailServiceHealth(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() || s.scheduler == nil {
		return errors.New("native mail service health source is unavailable")
	}
	health := s.scheduler.CoreHealthSnapshot()
	now := time.Now().UTC()
	nodeID := "local"
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.Cluster.ID) != "" {
		nodeID = strings.TrimSpace(s.cfg.Server.Cluster.ID)
	}
	sample, err := buildNativeMailServiceHealthSample(health, nodeID, now)
	if err != nil {
		return err
	}
	_, err = s.db.RecordNativeMailServiceHealthSample(ctx, sample)
	return err
}

func buildNativeMailServiceHealthSample(health scheduler.CoreHealth, nodeID string, now time.Time) (database.NativeMailServiceHealthSample, error) {
	if health.UpdatedAt.IsZero() || now.Sub(health.UpdatedAt) > 90*time.Second || health.UpdatedAt.After(now.Add(30*time.Second)) {
		return database.NativeMailServiceHealthSample{}, errors.New("native mail service health probe is stale")
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	return database.NativeMailServiceHealthSample{
		NodeID: nodeID, SampledAt: now, DatabaseStatus: health.Database, CacheStatus: health.Cache,
		DiskStatus: health.Disk, SchedulerStatus: health.Scheduler,
	}, nil
}

func (s *Server) pruneNativeMailQueueSamples(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("native mail queue metrics store is unavailable")
	}
	settings := s.readMailReportSettings(ctx)
	if err := validateMailReportSettings(settings); err != nil {
		return err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -settings.MetricsRetentionDays)
	_, err := s.db.PruneNativeMailMetrics(ctx, cutoff)
	return err
}
