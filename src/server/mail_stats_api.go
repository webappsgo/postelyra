package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

var errInvalidMailStatsPeriod = errors.New("mail statistics period must be 24h, 7d, or 30d")

type mailStats struct {
	SentCount      int64 `json:"sent_count"`
	ReceivedCount  int64 `json:"received_count"`
	DeliveredCount int64 `json:"delivered_count"`
	RejectedCount  int64 `json:"rejected_count"`
	BouncedCount   int64 `json:"bounced_count"`
	DeferredCount  int64 `json:"deferred_count"`
	SpamCount      int64 `json:"spam_count"`
	VirusCount     int64 `json:"virus_count"`
	TotalSizeBytes int64 `json:"total_size_bytes"`
}

func (s *Server) handleMailStatsAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail statistics storage is not available.", "")
		return
	}
	period, since, err := requestedMailStatsPeriod(r.URL.Query().Get("period"), time.Now().UTC())
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_PERIOD", "Period must be 24h, 7d, or 30d.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	stats, err := s.readMailStats(ctx, since)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail statistics are not available.", "")
		return
	}
	if s.mailQueue == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail queue statistics are not available.", "")
		return
	}
	queue, err := s.mailQueue.List(ctx)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail queue statistics are not available.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"period": period, "since": since, "queue_size": len(queue), "delivery": stats,
		},
	})
}

func (s *Server) handleMailSpamStatsAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail statistics storage is not available.", "")
		return
	}
	period, since, err := requestedMailStatsPeriod(r.URL.Query().Get("period"), time.Now().UTC())
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_PERIOD", "Period must be 24h, 7d, or 30d.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	stats, err := s.readMailStats(ctx, since)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail statistics are not available.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": map[string]any{"period": period, "since": since, "spam_count": stats.SpamCount, "virus_count": stats.VirusCount},
	})
}

func (s *Server) readMailStats(ctx context.Context, since int64) (mailStats, error) {
	statement := `SELECT COALESCE(SUM(sent_count),0), COALESCE(SUM(received_count),0), COALESCE(SUM(delivered_count),0), COALESCE(SUM(rejected_count),0), COALESCE(SUM(bounced_count),0), COALESCE(SUM(deferred_count),0), COALESCE(SUM(spam_count),0), COALESCE(SUM(virus_count),0), COALESCE(SUM(total_size_bytes),0) FROM mail_stats_hourly`
	args := []any{}
	if since > 0 {
		binder := "?"
		if s.db.Driver() == "pgx" {
			binder = "$1"
		}
		statement += " WHERE hour_timestamp >= " + binder
		args = append(args, since)
	}
	var stats mailStats
	err := usersRow(ctx, s.db, statement, args...).Scan(
		&stats.SentCount, &stats.ReceivedCount, &stats.DeliveredCount, &stats.RejectedCount, &stats.BouncedCount, &stats.DeferredCount,
		&stats.SpamCount, &stats.VirusCount, &stats.TotalSizeBytes,
	)
	return stats, err
}

func requestedMailStatsPeriod(raw string, now time.Time) (string, int64, error) {
	period := strings.TrimSpace(strings.ToLower(raw))
	if period == "" {
		period = "24h"
	}
	durations := map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}
	duration, ok := durations[period]
	if !ok {
		return "", 0, errInvalidMailStatsPeriod
	}
	return period, now.Add(-duration).Unix(), nil
}
