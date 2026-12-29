package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

const (
	loginRequestsPerWindow = 5
	authFailuresPerWindow  = 5
	authWindow             = 15 * time.Minute
)

var ErrRateLimited = errors.New("too many authentication attempts")

type RateLimitError struct {
	RetryAfter int64
}

func (e RateLimitError) Error() string { return ErrRateLimited.Error() }

func (e RateLimitError) Is(target error) bool { return target == ErrRateLimited }

func RetryAfterSeconds(err error) int64 {
	var limited RateLimitError
	if errors.As(err, &limited) && limited.RetryAfter > 0 {
		return limited.RetryAfter
	}
	return int64(authWindow.Seconds())
}

func (s *Service) allowLoginAttempt(r *http.Request, username string) (bool, error) {
	if s.allowlistedLoginIP(r) {
		return true, nil
	}
	limit, window := s.loginLimit()
	identity := sha256.Sum256([]byte(username))
	key := "auth:login:" + clientIP(r) + ":" + hex.EncodeToString(identity[:])
	count, start, err := s.incrementRateCounter(r, key, window)
	if err != nil {
		return false, err
	}
	if count > float64(limit) {
		return false, rateLimitErrorFor(start, window)
	}
	return true, nil
}

func (s *Service) loginFailuresLocked(r *http.Request) (bool, error) {
	if s.allowlistedLoginIP(r) {
		return false, nil
	}
	limit, window := s.failureLimit()
	key := failedLoginKey(r)
	count, start, err := s.readRateCounter(r, key, int64(limit), window)
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			return true, err
		}
		return false, err
	}
	if count >= float64(limit) && time.Now().UTC().Unix()-start < int64(window.Seconds()) {
		return true, rateLimitErrorFor(start, window)
	}
	return false, nil
}

func (s *Service) recordFailedLogin(r *http.Request) (bool, error) {
	if s.allowlistedLoginIP(r) {
		return false, nil
	}
	limit, window := s.failureLimit()
	count, start, err := s.incrementRateCounter(r, failedLoginKey(r), window)
	if err != nil {
		return false, err
	}
	if count >= float64(limit) {
		if err := s.autoBlockIP(r, "Repeated authentication failures"); err != nil {
			return true, err
		}
		return true, rateLimitErrorFor(start, window)
	}
	return false, nil
}

func rateLimitErrorFor(start int64, window time.Duration) error {
	remaining := int64(window.Seconds()) - (time.Now().UTC().Unix() - start)
	if remaining < 1 {
		remaining = 1
	}
	return RateLimitError{RetryAfter: remaining}
}

func (s *Service) loginLimit() (int, time.Duration) {
	if s.cfg != nil && s.cfg.Server.RateLimit.Auth.Login.Requests > 0 && s.cfg.Server.RateLimit.Auth.Login.Window > 0 {
		return s.cfg.Server.RateLimit.Auth.Login.Requests, time.Duration(s.cfg.Server.RateLimit.Auth.Login.Window) * time.Second
	}
	return loginRequestsPerWindow, authWindow
}

func (s *Service) failureLimit() (int, time.Duration) {
	if s.cfg != nil && s.cfg.Server.RateLimit.AuthFailures.Requests > 0 && s.cfg.Server.RateLimit.AuthFailures.Window > 0 {
		return s.cfg.Server.RateLimit.AuthFailures.Requests, time.Duration(s.cfg.Server.RateLimit.AuthFailures.Window) * time.Second
	}
	return authFailuresPerWindow, authWindow
}

// AuthFailureLocked reports whether the client's IP currently has an
// authentication-failure lockout.
func (s *Service) AuthFailureLocked(r *http.Request) (bool, int64, error) {
	if s.allowlistedLoginIP(r) {
		return false, 0, nil
	}
	limit, window := s.failureLimit()
	count, start, err := s.readRateCounter(r, failedLoginKey(r), int64(limit), window)
	if errors.Is(err, ErrRateLimited) {
		return true, RetryAfterSeconds(err), nil
	}
	if err != nil {
		return false, 0, err
	}
	if count >= float64(limit) {
		return true, rateLimitRetryAfter(start, window), nil
	}
	return false, 0, nil
}

// RecordAPIAuthFailure shares the IP lockout used by password authentication.
func (s *Service) RecordAPIAuthFailure(r *http.Request) (bool, int64, error) {
	locked, err := s.recordFailedLogin(r)
	if err != nil && !errors.Is(err, ErrRateLimited) {
		return false, 0, err
	}
	if !locked {
		return false, 0, nil
	}
	return true, RetryAfterSeconds(err), nil
}

// RecordAPITokenFailure rate-limits failed comparisons by opaque token prefix
// and across all clients without storing the submitted token or prefix.
func (s *Service) RecordAPITokenFailure(r *http.Request) (bool, int64, error) {
	prefix, ok := comparableTokenPrefix(r.Header.Get("Authorization"))
	if !ok {
		return false, 0, nil
	}
	window := authWindow
	prefixLimit, globalLimit := 20, 1000
	if s.cfg != nil {
		limits := s.cfg.Server.RateLimit.AuthFailures
		if limits.Window > 0 {
			window = time.Duration(limits.Window) * time.Second
		}
		if limits.PrefixRequests > 0 {
			prefixLimit = limits.PrefixRequests
		}
		if limits.GlobalRequests > 0 {
			globalLimit = limits.GlobalRequests
		}
	}
	prefixDigest := sha256.Sum256([]byte(prefix))
	prefixKey := "auth:token-prefix:" + hex.EncodeToString(prefixDigest[:])
	prefixAllowed, prefixRetry, err := s.AllowRateRequest(r, prefixKey, prefixLimit, window)
	if err != nil {
		return false, 0, err
	}
	globalAllowed, globalRetry, err := s.AllowRateRequest(r, "auth:token-failures:global", globalLimit, window)
	if err != nil {
		return false, 0, err
	}
	if !prefixAllowed || !globalAllowed {
		if globalRetry > prefixRetry {
			prefixRetry = globalRetry
		}
		return true, prefixRetry, nil
	}
	return false, 0, nil
}

func comparableTokenPrefix(authorization string) (string, bool) {
	parts := strings.Fields(authorization)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := parts[1]
	if len(token) != 36 || token[3] != '_' || (token[:4] != "adm_" && token[:4] != "usr_" && token[:4] != "org_") {
		return "", false
	}
	for _, char := range token[4:] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", char) {
			return "", false
		}
	}
	return token[:8], true
}

func failedLoginKey(r *http.Request) string {
	return "auth:failures:" + clientIP(r)
}

// AllowRateRequest enforces an arbitrary server-wide sliding-window policy.
// If the persistent counter store is unavailable, it uses an in-process
// counter and emits one warning for this service instance.
func (s *Service) AllowRateRequest(r *http.Request, key string, limit int, window time.Duration) (bool, int64, error) {
	if limit < 1 || window <= 0 {
		return false, 0, errors.New("rate limit policy is invalid")
	}
	weighted, start, err := s.incrementRateCounter(r, key, window)
	if err != nil {
		return false, 0, err
	}
	if weighted > float64(limit) {
		return false, rateLimitRetryAfter(start, window), nil
	}
	return true, 0, nil
}

func (s *Service) incrementMemoryRateCounter(key string, window time.Duration) (float64, int64) {
	now := time.Now().UTC().Unix()
	windowSeconds := int64(window.Seconds())
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.rateMemory == nil {
		s.rateMemory = make(map[string][]int64)
	}
	events := pruneRateEvents(s.rateMemory[key], now-windowSeconds)
	events = append(events, now)
	s.rateMemory[key] = events
	if len(s.rateMemory) > 10000 {
		for candidate, values := range s.rateMemory {
			values = pruneRateEvents(values, now-2*windowSeconds)
			if len(values) == 0 {
				delete(s.rateMemory, candidate)
			} else {
				s.rateMemory[candidate] = values
			}
		}
	}
	if !s.rateWarned {
		logger.Warn("persistent rate-limit counters are unavailable; using in-process counters")
		s.rateWarned = true
	}
	return float64(len(events)), events[0]
}

func (s *Service) readMemoryRateCounter(key string, window time.Duration) (float64, int64) {
	now := time.Now().UTC().Unix()
	cutoff := now - int64(window.Seconds())
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	events := pruneRateEvents(s.rateMemory[key], cutoff)
	if s.rateMemory != nil {
		s.rateMemory[key] = events
	}
	if len(events) == 0 {
		return 0, 0
	}
	return float64(len(events)), events[0]
}

func pruneRateEvents(events []int64, cutoff int64) []int64 {
	first := 0
	for first < len(events) && events[first] <= cutoff {
		first++
	}
	return append([]int64(nil), events[first:]...)
}

func rateLimitRetryAfter(start int64, window time.Duration) int64 {
	remaining := start + int64(window.Seconds()) - time.Now().UTC().Unix()
	if remaining < 1 {
		return 1
	}
	return remaining
}

func (s *Service) incrementRateCounter(r *http.Request, key string, window time.Duration) (float64, int64, error) {
	now := time.Now().UTC().Unix()
	windowSeconds := int64(window.Seconds())
	query := `INSERT INTO rate_limits (key,count,prev_count,window_start,updated_at) VALUES (?,1,0,?,?)
		ON CONFLICT(key) DO UPDATE SET
		prev_count=CASE WHEN rate_limits.window_start+?<=? AND rate_limits.window_start+? > ? THEN rate_limits.count WHEN rate_limits.window_start+?<=? THEN 0 ELSE rate_limits.prev_count END,
		count=CASE WHEN rate_limits.window_start+?<=? THEN 1 ELSE rate_limits.count+1 END,
		window_start=CASE WHEN rate_limits.window_start+?<=? THEN excluded.window_start ELSE rate_limits.window_start END,
		updated_at=excluded.updated_at`
	if s.db.Driver() == "pgx" {
		query = `INSERT INTO rate_limits (key,count,prev_count,window_start,updated_at) VALUES ($1,1,0,$2,$3)
			ON CONFLICT(key) DO UPDATE SET
			prev_count=CASE WHEN rate_limits.window_start+$4<=$5 AND rate_limits.window_start+$4+$4>$5 THEN rate_limits.count WHEN rate_limits.window_start+$4+$4<=$5 THEN 0 ELSE rate_limits.prev_count END,
			count=CASE WHEN rate_limits.window_start+$4<=$5 THEN 1 ELSE rate_limits.count+1 END,
			window_start=CASE WHEN rate_limits.window_start+$4<=$5 THEN EXCLUDED.window_start ELSE rate_limits.window_start END,
			updated_at=EXCLUDED.updated_at`
	} else if s.db.Driver() == "mysql" {
		query = `INSERT INTO rate_limits (key,count,prev_count,window_start,updated_at) VALUES (?,1,0,?,?)
			ON DUPLICATE KEY UPDATE
			prev_count=IF(window_start+?<=VALUES(window_start) AND window_start+?+?>VALUES(window_start),count,IF(window_start+?+?<=VALUES(window_start),0,prev_count)),
			count=IF(window_start+?<=VALUES(window_start),1,count+1),
			window_start=IF(window_start+?<=VALUES(window_start),VALUES(window_start),window_start),updated_at=VALUES(updated_at)`
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var err error
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		if s.db.Driver() == "mysql" {
			_, err := tx.ExecContext(ctx, query, key, now, now, windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds)
			return err
		}
		if s.db.Driver() == "pgx" {
			_, err := tx.ExecContext(ctx, query, key, now, now, windowSeconds, now)
			return err
		}
		_, err := tx.ExecContext(ctx, query, key, now, now, windowSeconds, now, windowSeconds, now, windowSeconds, now, windowSeconds, now, windowSeconds, now)
		return err
	})
	if err != nil {
		count, start := s.incrementMemoryRateCounter(key, window)
		return count, start, nil
	}
	count, previous, start, err := s.readRateCounterContext(ctx, key)
	if err != nil {
		count, start := s.incrementMemoryRateCounter(key, window)
		return count, start, nil
	}
	elapsed := now - start
	weighted := weightedRateCount(count, previous, elapsed, windowSeconds)
	return weighted, start, nil
}

func (s *Service) readRateCounter(r *http.Request, key string, limit int64, window time.Duration) (float64, int64, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	count, previous, start, err := s.readRateCounterContext(ctx, key)
	if err != nil {
		count, start := s.readMemoryRateCounter(key, window)
		return count, start, nil
	}
	windowSeconds := int64(window.Seconds())
	elapsed := time.Now().UTC().Unix() - start
	weighted := weightedRateCount(count, previous, elapsed, windowSeconds)
	if weighted >= float64(limit) {
		return weighted, start, rateLimitErrorFor(start, window)
	}
	return weighted, start, nil
}

func weightedRateCount(count, previous, elapsed, window int64) float64 {
	if window <= 0 || elapsed < 0 {
		return float64(count + previous)
	}
	if elapsed < window {
		return float64(previous)*(1-float64(elapsed)/float64(window)) + float64(count)
	}
	if elapsed < 2*window {
		return float64(count) * (2 - float64(elapsed)/float64(window))
	}
	return 0
}

func (s *Service) readRateCounterContext(ctx context.Context, key string) (int64, int64, int64, error) {
	query := "SELECT count,prev_count,window_start FROM rate_limits WHERE key=?"
	if s.db.Driver() == "pgx" {
		query = "SELECT count,prev_count,window_start FROM rate_limits WHERE key=$1"
	}
	var count, previous, start int64
	err := s.db.ReadServer(ctx, func(q database.ReadQuerier) error {
		return q.QueryRowContext(ctx, query, key).Scan(&count, &previous, &start)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, 0, nil
	}
	if err != nil {
		return 0, 0, 0, fmt.Errorf("read authentication rate limit: %w", err)
	}
	return count, previous, start, nil
}
