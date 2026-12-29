package database

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ReverseProxyRoute stores one Server Admin-managed private upstream route.
type ReverseProxyRoute struct {
	ID        string    `json:"id"`
	DomainID  int64     `json:"domain_id"`
	Hostname  string    `json:"hostname"`
	Upstream  string    `json:"upstream_url"`
	Enabled   bool      `json:"enabled"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CreateReverseProxyRoute inserts a route after its domain and upstream have
// been validated by the service layer.
func (db *DB) CreateReverseProxyRoute(ctx context.Context, route ReverseProxyRoute) error {
	if db == nil || !db.HasServerStore() || strings.TrimSpace(route.ID) == "" || len(route.ID) > 64 ||
		route.DomainID < 1 || !validStoredProxyHostname(route.Hostname) ||
		strings.TrimSpace(route.Upstream) == "" || len(route.Upstream) > 2048 ||
		strings.TrimSpace(route.CreatedBy) == "" || len(route.CreatedBy) > 255 {
		return errors.New("reverse proxy route is invalid")
	}
	if route.CreatedAt.IsZero() {
		route.CreatedAt = time.Now().UTC()
	}
	route.CreatedAt = route.CreatedAt.UTC()
	if route.UpdatedAt.IsZero() {
		route.UpdatedAt = route.CreatedAt
	}
	route.UpdatedAt = route.UpdatedAt.UTC()
	_, err := db.WriteServerExec(ctx, `INSERT INTO reverse_proxy_routes (id,domain_id,hostname,upstream_url,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)`, route.ID, route.DomainID, route.Hostname, route.Upstream, route.Enabled, route.CreatedBy, route.CreatedAt.Unix(), route.UpdatedAt.Unix())
	return err
}

// GetReverseProxyRoute returns one route by its opaque ID.
func (db *DB) GetReverseProxyRoute(ctx context.Context, id string) (ReverseProxyRoute, error) {
	if db == nil || !db.HasServerStore() || strings.TrimSpace(id) == "" {
		return ReverseProxyRoute{}, sql.ErrNoRows
	}
	var route ReverseProxyRoute
	var createdAt, updatedAt int64
	err := db.ReadServerRow(ctx, `SELECT id,domain_id,hostname,upstream_url,enabled,created_by,created_at,updated_at FROM reverse_proxy_routes WHERE id=?`, []any{id}, &route.ID, &route.DomainID, &route.Hostname, &route.Upstream, &route.Enabled, &route.CreatedBy, &createdAt, &updatedAt)
	if err != nil {
		return ReverseProxyRoute{}, err
	}
	route.CreatedAt = time.Unix(createdAt, 0).UTC()
	route.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return route, nil
}

// GetEnabledReverseProxyRouteByHostname returns the exact enabled route for a
// canonical hostname. Hostname matching is deliberately exact.
func (db *DB) GetEnabledReverseProxyRouteByHostname(ctx context.Context, hostname string) (ReverseProxyRoute, error) {
	if db == nil || !db.HasServerStore() || !validStoredProxyHostname(hostname) {
		return ReverseProxyRoute{}, sql.ErrNoRows
	}
	var route ReverseProxyRoute
	var createdAt, updatedAt int64
	err := db.ReadServerRow(ctx, `SELECT id,domain_id,hostname,upstream_url,enabled,created_by,created_at,updated_at FROM reverse_proxy_routes WHERE hostname=? AND enabled=?`, []any{hostname, true}, &route.ID, &route.DomainID, &route.Hostname, &route.Upstream, &route.Enabled, &route.CreatedBy, &createdAt, &updatedAt)
	if err != nil {
		return ReverseProxyRoute{}, err
	}
	route.CreatedAt = time.Unix(createdAt, 0).UTC()
	route.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return route, nil
}

// ListReverseProxyRoutes returns a stable, bounded page of configured routes.
func (db *DB) ListReverseProxyRoutes(ctx context.Context, limit, offset int) ([]ReverseProxyRoute, error) {
	if db == nil || !db.HasServerStore() {
		return nil, errors.New("server database store is unavailable")
	}
	if limit < 1 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	routes := make([]ReverseProxyRoute, 0)
	err := db.ReadServerRows(ctx, `SELECT id,domain_id,hostname,upstream_url,enabled,created_by,created_at,updated_at FROM reverse_proxy_routes ORDER BY hostname,id LIMIT ? OFFSET ?`, []any{limit, offset}, func(rows *sql.Rows) error {
		for rows.Next() {
			var route ReverseProxyRoute
			var createdAt, updatedAt int64
			if err := rows.Scan(&route.ID, &route.DomainID, &route.Hostname, &route.Upstream, &route.Enabled, &route.CreatedBy, &createdAt, &updatedAt); err != nil {
				return err
			}
			route.CreatedAt = time.Unix(createdAt, 0).UTC()
			route.UpdatedAt = time.Unix(updatedAt, 0).UTC()
			routes = append(routes, route)
		}
		return rows.Err()
	})
	return routes, err
}

// UpdateReverseProxyRoute changes a validated upstream or enabled state.
func (db *DB) UpdateReverseProxyRoute(ctx context.Context, id, upstream string, enabled bool, updatedAt time.Time) error {
	if db == nil || !db.HasServerStore() || strings.TrimSpace(id) == "" || strings.TrimSpace(upstream) == "" || len(upstream) > 2048 {
		return errors.New("reverse proxy route update is invalid")
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	result, err := db.WriteServerExec(ctx, `UPDATE reverse_proxy_routes SET upstream_url=?,enabled=?,updated_at=? WHERE id=?`, upstream, enabled, updatedAt.UTC().Unix(), id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteReverseProxyRoute removes a route; the separate audit log retains its
// lifecycle record.
func (db *DB) DeleteReverseProxyRoute(ctx context.Context, id string) error {
	if db == nil || !db.HasServerStore() || strings.TrimSpace(id) == "" {
		return sql.ErrNoRows
	}
	result, err := db.WriteServerExec(ctx, `DELETE FROM reverse_proxy_routes WHERE id=?`, id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func validStoredProxyHostname(hostname string) bool {
	if hostname == "" || len(hostname) > 253 || hostname != strings.ToLower(hostname) || strings.HasSuffix(hostname, ".") {
		return false
	}
	for _, r := range hostname {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune("/%?#\\@", r) {
			return false
		}
	}
	return true
}
