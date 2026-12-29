package customdomain

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/database"
)

var ErrDomainUnavailable = errors.New("custom domain is not active")

// Resolver looks up active, verified domains and caches the result briefly.
type Resolver struct {
	db    *database.DB
	ttl   time.Duration
	now   func() time.Time
	mu    sync.RWMutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	domain  Domain
	expires time.Time
}

func NewResolver(db *database.DB, ttl time.Duration) (*Resolver, error) {
	if db == nil || !db.Ready() {
		return nil, errors.New("custom-domain database is required")
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	return &Resolver{db: db, ttl: ttl, now: time.Now, cache: make(map[string]cacheEntry)}, nil
}

// Resolve returns only verified domains in active state.
func (r *Resolver) Resolve(ctx context.Context, host string) (Domain, error) {
	host = normalizeHost(host)
	if host == "" {
		return Domain{}, ErrNotFound
	}
	now := r.now()
	r.mu.RLock()
	entry, ok := r.cache[host]
	r.mu.RUnlock()
	if ok && now.Before(entry.expires) {
		return entry.domain, nil
	}
	columns := `id,owner_type,owner_id,domain,verification_status,status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_challenge,ssl_expires_at,ssl_last_error,created_at`
	query := `SELECT ` + columns + ` FROM custom_domains WHERE lower(domain)=? AND verification_status='verified' AND status='active'`
	var item Domain
	err := r.db.ReadUsersScan(ctx, query, []any{host}, func(row database.RowScanner) error {
		var err error
		item, err = scanDomain(row)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		labels := strings.Split(host, ".")
		if len(labels) > 2 {
			wildcard := "*." + strings.Join(labels[1:], ".")
			query = `SELECT ` + columns + ` FROM custom_domains WHERE is_wildcard=1 AND lower(domain)=? AND verification_status='verified' AND status='active'`
			err = r.db.ReadUsersScan(ctx, query, []any{wildcard}, func(row database.RowScanner) error {
				var err error
				item, err = scanDomain(row)
				return err
			})
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	if err != nil {
		return Domain{}, err
	}
	r.mu.Lock()
	if len(r.cache) >= 1024 {
		for key, cached := range r.cache {
			if !now.Before(cached.expires) {
				delete(r.cache, key)
			}
		}
		if len(r.cache) >= 1024 {
			for key := range r.cache {
				delete(r.cache, key)
				break
			}
		}
	}
	r.cache[host] = cacheEntry{domain: item, expires: now.Add(r.ttl)}
	r.mu.Unlock()
	return item, nil
}

// Invalidate removes a cached hostname after a lifecycle change.
func (r *Resolver) Invalidate(host string) {
	host = normalizeHost(host)
	r.mu.Lock()
	for key, entry := range r.cache {
		if key == host || strings.EqualFold(entry.domain.Name, host) {
			delete(r.cache, key)
		}
	}
	r.mu.Unlock()
}

// Prune removes expired entries so cache storage remains bounded over time.
func (r *Resolver) Prune() {
	now := r.now()
	r.mu.Lock()
	for host, entry := range r.cache {
		if !now.Before(entry.expires) {
			delete(r.cache, host)
		}
	}
	r.mu.Unlock()
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.Trim(host, "[]")
	}
	return strings.TrimSuffix(host, ".")
}
