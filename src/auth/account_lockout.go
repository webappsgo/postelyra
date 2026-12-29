package auth

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

const permanentAccountLock = int64(math.MaxInt64)

// RecordAccountFailure applies the account lockout policy to a failed fresh-authentication check.
func (s *Service) RecordAccountFailure(r *http.Request, accountType string, accountID int64) error {
	if accountType != "admin" && accountType != "user" || accountID < 1 || s.db == nil {
		return fmt.Errorf("invalid account failure identity")
	}
	table := "users"
	if accountType == "admin" {
		table = "admins"
	}
	var username string
	if err := s.readUserRow(r.Context(), s.statement("SELECT username FROM "+table+" WHERE id=?"), []any{accountID}, &username); err != nil {
		return fmt.Errorf("load account for failed verification: %w", err)
	}
	return s.recordAccountFailure(r, account{id: accountID, username: username, typeName: accountType})
}

func (s *Service) allowlistedLoginIP(r *http.Request) bool {
	if r == nil || s.cfg == nil {
		return false
	}
	ip := net.ParseIP(clientIP(r))
	if ip == nil {
		return false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	for _, entry := range s.cfg.Server.Security.Allowlist {
		prefix, err := netip.ParsePrefix(entry.CIDR)
		if err == nil && prefix.Contains(address) {
			return true
		}
	}
	if s.db == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	allowed := false
	err := s.db.ReadServer(ctx, func(q database.ReadQuerier) error {
		rows, err := q.QueryContext(ctx, `SELECT cidr FROM security_allowlist`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cidr string
			if err := rows.Scan(&cidr); err != nil {
				return err
			}
			prefix, err := netip.ParsePrefix(cidr)
			if err == nil && prefix.Contains(address) {
				allowed = true
				break
			}
		}
		return rows.Err()
	})
	if err != nil {
		return false
	}
	return allowed
}

func (s *Service) recordAccountFailure(r *http.Request, account account) error {
	if s.allowlistedLoginIP(r) || account.id < 1 || (account.typeName != "user" && account.typeName != "admin") {
		return nil
	}
	if s.cfg == nil {
		return fmt.Errorf("account lockout configuration is unavailable")
	}
	if s.db == nil {
		return fmt.Errorf("account lockout storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC()
	table := "users"
	if account.typeName == "admin" {
		table = "admins"
	}
	policy := s.cfg.Server.Security.AccountLockout
	if policy.SoftLockAttempts < 1 {
		policy.SoftLockAttempts = 5
	}
	if policy.HardLockAttempts < 1 {
		policy.HardLockAttempts = 10
	}
	if policy.PermanentLockAttempts < 1 {
		policy.PermanentLockAttempts = 15
	}
	softWindow := durationOr(policy.SoftLockWindow, 15*time.Minute)
	hardWindow := durationOr(policy.HardLockWindow, time.Hour)
	permanentWindow := durationOr(policy.PermanentLockWindow, 24*time.Hour)
	var soft, hard, permanent int
	query := s.statement(`SELECT
		SUM(CASE WHEN failed_at >= ? THEN 1 ELSE 0 END),
		SUM(CASE WHEN failed_at >= ? THEN 1 ELSE 0 END),
		SUM(CASE WHEN failed_at >= ? THEN 1 ELSE 0 END)
		FROM account_login_failures WHERE account_kind=? AND account_id=?`)
	lockedUntil := int64(0)
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement(`INSERT INTO account_login_failures(account_kind,account_id,failed_at) VALUES(?,?,?)`), account.typeName, account.id, now.Unix()); err != nil {
			return fmt.Errorf("record account login failure: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement(`UPDATE `+table+` SET failed_attempts=failed_attempts+1 WHERE id=?`), account.id); err != nil {
			return fmt.Errorf("update account failure count: %w", err)
		}
		if err := tx.QueryRowContext(ctx, query, now.Add(-softWindow).Unix(), now.Add(-hardWindow).Unix(), now.Add(-permanentWindow).Unix(), account.typeName, account.id).Scan(&soft, &hard, &permanent); err != nil {
			return fmt.Errorf("count account login failures: %w", err)
		}
		lockedUntil = 0
		switch {
		case permanent >= policy.PermanentLockAttempts:
			lockedUntil = permanentAccountLock
		case hard >= policy.HardLockAttempts:
			lockedUntil = now.Add(durationOr(policy.HardLockDuration, time.Hour)).Unix()
		case soft >= policy.SoftLockAttempts:
			lockedUntil = now.Add(durationOr(policy.SoftLockDuration, 15*time.Minute)).Unix()
		}
		if lockedUntil != 0 {
			if _, err := tx.ExecContext(ctx, s.statement(`UPDATE `+table+` SET locked_until=? WHERE id=?`), lockedUntil, account.id); err != nil {
				return fmt.Errorf("apply account lockout: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if lockedUntil != 0 {
		logger.Security("security.account_locked:"+account.typeName, account.username)
	}
	return nil
}

func (s *Service) clearAccountFailures(r *http.Request, account account) error {
	if account.id < 1 || (account.typeName != "user" && account.typeName != "admin") || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	table := "users"
	if account.typeName == "admin" {
		table = "admins"
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement(`DELETE FROM account_login_failures WHERE account_kind=? AND account_id=?`), account.typeName, account.id); err != nil {
			return fmt.Errorf("clear account login failures: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement(`UPDATE `+table+` SET failed_attempts=0,locked_until=NULL WHERE id=?`), account.id); err != nil {
			return fmt.Errorf("clear account lockout: %w", err)
		}
		return nil
	})
}

func (s *Service) autoBlockIP(r *http.Request, reason string) error {
	if r == nil || s.cfg == nil || s.cfg.Server.Security.IPBlock.Enabled == nil || !bool(*s.cfg.Server.Security.IPBlock.Enabled) || s.allowlistedLoginIP(r) {
		return nil
	}
	if s.db == nil {
		return fmt.Errorf("IP block storage is unavailable")
	}
	ip := net.ParseIP(clientIP(r))
	if ip == nil {
		return fmt.Errorf("client IP is invalid")
	}
	ipString := ip.String()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC()
	var offenses int
	// The offense count and block must commit together so escalation cannot lose an attempt.
	firstDuration := durationOr(s.cfg.Server.Security.IPBlock.FirstDuration, time.Hour)
	maxDuration := durationOr(s.cfg.Server.Security.IPBlock.MaxDuration, 7*24*time.Hour)
	var duration time.Duration
	var blockType string
	var expires int64
	query := `INSERT INTO security_ip_blocks(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(cidr) DO UPDATE SET ip=excluded.ip,block_type=excluded.block_type,reason=excluded.reason,blocked_at=excluded.blocked_at,expires_at=excluded.expires_at,offense_count=excluded.offense_count,auto_blocked=excluded.auto_blocked,blocked_by=excluded.blocked_by WHERE security_ip_blocks.auto_blocked=TRUE`
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement(`DELETE FROM security_ip_offenses WHERE offense_at < ?`), now.Add(-7*24*time.Hour).Unix()); err != nil {
			return fmt.Errorf("prune IP offense history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement(`INSERT INTO security_ip_offenses(ip,offense_at) VALUES(?,?)`), ipString, now.Unix()); err != nil {
			return fmt.Errorf("record IP offense: %w", err)
		}
		if err := tx.QueryRowContext(ctx, s.statement(`SELECT COUNT(*) FROM security_ip_offenses WHERE ip=? AND offense_at>=?`), ipString, now.Add(-7*24*time.Hour).Unix()).Scan(&offenses); err != nil {
			return fmt.Errorf("count IP offenses: %w", err)
		}
		duration = firstDuration
		blockType = "temporary"
		if s.cfg.Server.Security.IPBlock.Escalation != nil && bool(*s.cfg.Server.Security.IPBlock.Escalation) {
			switch {
			case offenses >= 4:
				duration, blockType = 7*24*time.Hour, "extended"
			case offenses == 3:
				duration, blockType = 24*time.Hour, "extended"
			case offenses == 2:
				duration = 4 * time.Hour
			}
		}
		if duration > maxDuration {
			duration = maxDuration
		}
		expires = now.Add(duration).Unix()
		if _, err := tx.ExecContext(ctx, s.statement(query), ipString, ipString, blockType, strings.TrimSpace(reason), now.Unix(), expires, offenses, true, ""); err != nil {
			return fmt.Errorf("apply automatic IP block: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	logger.Security(fmt.Sprintf("security.ip_blocked:%d", offenses), ipString)
	return nil
}
