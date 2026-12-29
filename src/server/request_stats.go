package server

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) loadRequestStats() {
	if s.db == nil || !s.db.HasServerStore() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := serverRow(ctx, s.db, "SELECT total_count FROM request_stats WHERE id = 1").Scan(&s.requestTotal); err != nil && !errors.Is(err, sql.ErrNoRows) {
		logger.Warnf("load request statistics total: %v", err)
	}
	cutoff := time.Now().UTC().Truncate(time.Hour).Add(-23 * time.Hour).Unix()
	query := "SELECT hour_timestamp, request_count FROM request_stats_hourly WHERE hour_timestamp >= ?"
	if strings.Contains(strings.ToLower(s.db.Driver()), "postgres") {
		query = "SELECT hour_timestamp, request_count FROM request_stats_hourly WHERE hour_timestamp >= $1"
	}
	err := serverRows(ctx, s.db, query, []any{cutoff}, func(rows *sql.Rows) error {
		for rows.Next() {
			var hour, count int64
			if err := rows.Scan(&hour, &count); err != nil {
				return err
			}
			s.requestBuckets[hour] = count
		}
		return rows.Err()
	})
	if err != nil {
		logger.Warnf("load hourly request statistics: %v", err)
		return
	}
	errorQuery := "SELECT hour_timestamp, error_count FROM request_errors_hourly WHERE hour_timestamp >= ?"
	if strings.Contains(strings.ToLower(s.db.Driver()), "postgres") {
		errorQuery = "SELECT hour_timestamp, error_count FROM request_errors_hourly WHERE hour_timestamp >= $1"
	}
	err = serverRows(ctx, s.db, errorQuery, []any{cutoff}, func(rows *sql.Rows) error {
		for rows.Next() {
			var hour, count int64
			if err := rows.Scan(&hour, &count); err != nil {
				return err
			}
			s.requestErrors[hour] = count
		}
		return rows.Err()
	})
	if err != nil {
		logger.Warnf("load hourly HTTP error statistics: %v", err)
		return
	}
}

func (s *Server) requestStatsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		statusWriter := &requestStatusWriter{ResponseWriter: w}
		count := !isHealthRequest(r.URL.Path) && r.URL.Path != "/server/metrics"
		hour := time.Now().UTC().Truncate(time.Hour).Unix()
		s.requestStatsMu.Lock()
		if s.requestErrors == nil {
			s.requestErrors = make(map[int64]int64)
		}
		s.requestActive++
		if count {
			s.requestTotal++
			s.requestBuckets[hour]++
			s.requestPending[hour]++
		}
		s.requestStatsMu.Unlock()
		defer func() {
			s.requestStatsMu.Lock()
			s.requestActive--
			s.requestStatsMu.Unlock()
		}()
		next.ServeHTTP(statusWriter, r)
		if count && statusWriter.status >= http.StatusBadRequest {
			s.requestStatsMu.Lock()
			if s.requestErrorPending == nil {
				s.requestErrorPending = make(map[int64]int64)
			}
			s.requestErrors[hour]++
			s.requestErrorPending[hour]++
			s.requestStatsMu.Unlock()
		}
	})
}

func (s *Server) startRequestStatsFlusher(ctx context.Context) {
	done := make(chan struct{})
	s.requestStatsDone = done
	go s.requestStatsFlushLoop(ctx, done, 30*time.Second)
}

func (s *Server) requestStatsFlushLoop(ctx context.Context, done chan struct{}, interval time.Duration) {
	defer close(done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			flushContext, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.flushRequestStats(flushContext)
			cancel()
			if err != nil && ctx.Err() == nil {
				logger.Warnf("flush request statistics: %v", err)
			}
		}
	}
}

type requestStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *requestStatusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *requestStatusWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (w *requestStatusWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *requestStatusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hijacker, ok := w.ResponseWriter.(http.Hijacker); ok {
		w.status = http.StatusSwitchingProtocols
		return hijacker.Hijack()
	}
	return nil, nil, errors.New("response does not support connection hijacking")
}

func (w *requestStatusWriter) Push(target string, options *http.PushOptions) error {
	if pusher, ok := w.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, options)
	}
	return http.ErrNotSupported
}

func (w *requestStatusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) errorStats24h() int64 {
	cutoff := time.Now().UTC().Truncate(time.Hour).Add(-23 * time.Hour).Unix()
	s.requestStatsMu.Lock()
	defer s.requestStatsMu.Unlock()
	var total int64
	for hour, count := range s.requestErrors {
		if hour >= cutoff {
			total += count
		} else {
			delete(s.requestErrors, hour)
		}
	}
	return total
}

func (s *Server) requestStatsSnapshot() healthStats {
	now := time.Now().UTC().Truncate(time.Hour).Unix()
	cutoff := now - 23*int64(time.Hour/time.Second)
	s.requestStatsMu.Lock()
	defer s.requestStatsMu.Unlock()
	var lastDay int64
	for hour, count := range s.requestBuckets {
		if hour >= cutoff {
			lastDay += count
		}
	}
	return healthStats{RequestsTotal: s.requestTotal, Requests24h: lastDay, ActiveConns: int(s.requestActive)}
}

func (s *Server) flushRequestStats(ctx context.Context) error {
	if s.db == nil || !s.db.HasServerStore() {
		return nil
	}
	s.requestStatsMu.Lock()
	pending := s.requestPending
	errorPending := s.requestErrorPending
	s.requestPending = make(map[int64]int64)
	s.requestErrorPending = make(map[int64]int64)
	var delta int64
	for _, count := range pending {
		delta += count
	}
	var errorDelta int64
	for _, count := range errorPending {
		errorDelta += count
	}
	if delta == 0 && errorDelta == 0 {
		s.requestStatsMu.Unlock()
		return nil
	}
	s.requestStatsMu.Unlock()
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		driver := strings.ToLower(s.db.Driver())
		query := "INSERT INTO request_stats (id, total_count) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET total_count = request_stats.total_count + excluded.total_count"
		if driver == "mysql" {
			query = "INSERT INTO request_stats (id, total_count) VALUES (1, ?) ON DUPLICATE KEY UPDATE total_count = total_count + VALUES(total_count)"
		}
		if _, err := tx.ExecContext(ctx, query, delta); err != nil {
			return err
		}
		driver = strings.ToLower(s.db.Driver())
		query = "INSERT INTO request_stats_hourly (hour_timestamp, request_count) VALUES (?, ?) ON CONFLICT(hour_timestamp) DO UPDATE SET request_count = request_stats_hourly.request_count + excluded.request_count"
		if driver == "mysql" {
			query = "INSERT INTO request_stats_hourly (hour_timestamp, request_count) VALUES (?, ?) ON DUPLICATE KEY UPDATE request_count = request_count + VALUES(request_count)"
		}
		for hour, count := range pending {
			if _, err := tx.ExecContext(ctx, query, hour, count); err != nil {
				return err
			}
		}
		driver = strings.ToLower(s.db.Driver())
		query = "INSERT INTO request_errors_hourly (hour_timestamp, error_count) VALUES (?, ?) ON CONFLICT(hour_timestamp) DO UPDATE SET error_count = request_errors_hourly.error_count + excluded.error_count"
		if driver == "mysql" {
			query = "INSERT INTO request_errors_hourly (hour_timestamp, error_count) VALUES (?, ?) ON DUPLICATE KEY UPDATE error_count = error_count + VALUES(error_count)"
		}
		for hour, count := range errorPending {
			if _, err := tx.ExecContext(ctx, query, hour, count); err != nil {
				return err
			}
		}
		query = "DELETE FROM request_stats_hourly WHERE hour_timestamp < ?"
		if strings.Contains(strings.ToLower(s.db.Driver()), "postgres") {
			query = "DELETE FROM request_stats_hourly WHERE hour_timestamp < $1"
		}
		if _, err := tx.ExecContext(ctx, query, time.Now().UTC().Truncate(time.Hour).Add(-25*time.Hour).Unix()); err != nil {
			return err
		}
		query = "DELETE FROM request_errors_hourly WHERE hour_timestamp < ?"
		if strings.Contains(strings.ToLower(s.db.Driver()), "postgres") {
			query = "DELETE FROM request_errors_hourly WHERE hour_timestamp < $1"
		}
		_, err := tx.ExecContext(ctx, query, time.Now().UTC().Truncate(time.Hour).Add(-25*time.Hour).Unix())
		return err
	})
	if err != nil {
		s.requestStatsMu.Lock()
		for hour, count := range pending {
			s.requestPending[hour] += count
		}
		for hour, count := range errorPending {
			s.requestErrorPending[hour] += count
		}
		s.requestStatsMu.Unlock()
		return err
	}
	return nil
}
