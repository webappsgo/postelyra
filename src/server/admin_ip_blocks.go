package server

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

type ipBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         string     `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
	ReleasedAt   *time.Time `json:"released_at,omitempty"`
	ReleasedBy   string     `json:"released_by,omitempty"`
}

func registerAdminIPBlockRoutes(registry *api.Registry, s *Server) {
	root := "/server/" + s.cfg.Server.AdminPath + "/security"
	s.router.Handle(root+"/blocked-ips", s.requireAdmin(http.HandlerFunc(s.handleAdminIPBlocksPage)))
	s.router.Method(http.MethodGet, root+"/blocked-ips/export", s.requireAdmin(http.HandlerFunc(s.handleAdminIPBlocksExport)))
	s.router.Method(http.MethodPost, root+"/blocked-ips/bulk", s.requireAdmin(http.HandlerFunc(s.handleAdminIPBlocksPage)))
	s.router.Method(http.MethodPost, root+"/blocked-ips/expired/delete", s.requireAdmin(http.HandlerFunc(s.handleAdminIPBlocksPage)))
	s.router.Method(http.MethodGet, root+"/blocked-ips/{ip}", s.requireAdmin(http.HandlerFunc(s.handleAdminIPBlockDetailPage)))
	for _, action := range []string{"delete", "extend", "permanent"} {
		s.router.Method(http.MethodPost, root+"/blocked-ips/{ip}/"+action, s.requireAdmin(http.HandlerFunc(s.handleAdminIPBlockDetailPage)))
	}
	for _, kind := range []string{"user", "admin"} {
		s.router.Method(http.MethodPost, root+"/locked-accounts/"+kind+"/{id}/unlock", s.requireAdmin(http.HandlerFunc(s.handleAdminLockedAccountsPage)))
	}
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips", OperationID: "listBlockedIPs", Summary: "List blocked IPs and CIDRs", Auth: "operator", Listed: false, Response: map[string]any{"items": "IP block records", "pagination": "page metadata"}, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips", OperationID: "createBlockedIP", Summary: "Manually block an IP address or CIDR", Auth: "operator", Listed: false, Request: map[string]any{"cidr": "IP address or CIDR", "type": "temporary, extended, or permanent", "reason": "reason for the block"}, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips/bulk", OperationID: "bulkUnblockIPs", Summary: "Unblock up to 500 IP addresses or CIDRs", Auth: "operator", Listed: false, Request: map[string]any{"action": "unblock", "ips": []string{}}, Response: map[string]any{"unblocked": 0, "not_found": []string{}}, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips/expired", OperationID: "listExpiredIPBlocks", Summary: "List expired IP blocks", Auth: "operator", Listed: false, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips/expired", OperationID: "purgeExpiredIPBlocks", Summary: "Purge expired IP blocks", Auth: "operator", Listed: false, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}", OperationID: "getBlockedIP", Summary: "Get IP block details", Auth: "operator", Listed: false, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}", OperationID: "unblockIP", Summary: "Remove an IP block", Auth: "operator", Listed: false, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodPatch, Path: "/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}", OperationID: "updateBlockedIP", Summary: "Extend or make an IP block permanent", Auth: "operator", Listed: false, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/security/locked-accounts", OperationID: "listLockedAccounts", Summary: "List locked user and admin accounts", Auth: "operator", Listed: false, Handler: s.handleAdminIPBlocksAPI},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/security/locked-accounts/{kind}/{id}", OperationID: "unlockAccount", Summary: "Unlock a user or admin account", Auth: "operator", Listed: false, Handler: s.handleAdminIPBlocksAPI},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) requireSecurityAdmin(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator authentication is required.", `Bearer error="invalid_token"`)
		return Principal{}, false
	}
	if principal.Kind != "admin" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Server Admin privileges are required.", "")
		return Principal{}, false
	}
	return principal, true
}

func (s *Server) handleAdminIPBlocksAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireSecurityAdmin(w, r)
	if !ok {
		return
	}
	if s.db == nil || !s.db.HasServerStore() || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Security storage is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if chi.URLParam(r, "kind") != "" {
		s.handleUnlockAccountAPI(w, r, ctx, principal)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/security/blocked-ips/bulk") {
		s.handleBulkIPBlocksAPI(w, r, ctx, principal)
		return
	}
	if chi.URLParam(r, "ip") != "" {
		s.handleSingleIPBlockAPI(w, r, ctx, principal)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/security/locked-accounts") {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
			return
		}
		s.listLockedAccountsAPI(w, r, ctx)
		return
	}
	if r.URL.Path == "/api/v1/server/"+s.cfg.Server.AdminPath+"/security/blocked-ips/expired" || strings.HasSuffix(r.URL.Path, "/security/blocked-ips/expired") {
		if r.Method == http.MethodGet {
			s.listIPBlocksAPI(w, r, ctx, true)
			return
		}
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "GET, DELETE")
			writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
			return
		}
		count, err := s.purgeExpiredIPBlocks(ctx)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Expired IP blocks could not be purged.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]int64{"removed": count}})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.listIPBlocksAPI(w, r, ctx, false)
	case http.MethodPost:
		s.createIPBlockAPI(w, r, ctx, principal)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
	}
}

func (s *Server) handleBulkIPBlocksAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	var input struct {
		Action string   `json:"action"`
		IPs    []string `json:"ips"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.Action != "unblock" {
		writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The bulk unblock request is invalid.", "")
		return
	}
	unblocked, notFound, err := s.unblockIPBlocks(ctx, r, principal.Username, input.IPs)
	if err != nil {
		if errors.Is(err, errInvalidIPBlockBatch) {
			writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Provide 1 to 500 valid IP addresses or CIDRs.", "")
			return
		}
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The IP blocks could not be updated.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"unblocked": unblocked, "not_found": notFound}})
}

var errInvalidIPBlockBatch = errors.New("invalid IP block batch")

func (s *Server) unblockIPBlocks(ctx context.Context, r *http.Request, actor string, values []string) (int, []string, error) {
	if len(values) < 1 || len(values) > 500 {
		return 0, nil, errInvalidIPBlockBatch
	}
	cidrs := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		cidr, err := normalizeBlockCIDR(value)
		if err != nil {
			return 0, nil, errInvalidIPBlockBatch
		}
		if _, exists := seen[cidr]; exists {
			continue
		}
		seen[cidr] = struct{}{}
		cidrs = append(cidrs, cidr)
	}
	unblocked := 0
	removed := make([]string, 0, len(cidrs))
	notFound := make([]string, 0)
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		for _, cidr := range cidrs {
			result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE security_ip_blocks SET released_at=?,released_by=? WHERE cidr=? AND released_at IS NULL`), time.Now().UTC().Unix(), actor, cidr)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if count == 0 {
				notFound = append(notFound, cidr)
				continue
			}
			unblocked++
			removed = append(removed, cidr)
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	for _, cidr := range removed {
		s.auditRequest(r, "security.ip_unblocked", actor, map[string]any{"cidr": cidr})
	}
	return unblocked, notFound, nil
}

func (s *Server) listLockedAccountsAPI(w http.ResponseWriter, _ *http.Request, ctx context.Context) {
	rows, _, err := s.listLockedAccounts(ctx, func(value int64) string { return time.Unix(value, 0).UTC().Format(time.RFC3339) })
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Locked accounts could not be loaded.", "")
		return
	}
	items := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		items = append(items, map[string]string{"kind": row[0], "id": row[1], "locked_until": row[3]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
}

func (s *Server) listIPBlocksAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, expired bool) {
	page, limit, ok := parseAllowlistPage(w, r)
	if !ok {
		return
	}
	filter := "released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
	args := []any{time.Now().UTC().Unix()}
	if expired {
		filter = "released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?"
	}
	var total int
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM security_ip_blocks WHERE `+filter), args...).Scan(&total); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "IP blocks could not be loaded.", "")
		return
	}
	queryArgs := append(args, limit, (page-1)*limit)
	items := make([]ipBlock, 0, min(limit, total))
	err := serverRows(ctx, s.db, s.profileQuery(`SELECT ip,cidr,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by FROM security_ip_blocks WHERE `+filter+` ORDER BY blocked_at DESC,cidr LIMIT ? OFFSET ?`), queryArgs, func(rows *sql.Rows) error {
		for rows.Next() {
			var item ipBlock
			var blockedAt int64
			var expiresAt sql.NullInt64
			if err := rows.Scan(&item.IP, &item.CIDR, &item.Type, &item.Reason, &blockedAt, &expiresAt, &item.OffenseCount, &item.AutoBlocked, &item.BlockedBy); err != nil {
				return err
			}
			item.BlockedAt = time.Unix(blockedAt, 0).UTC()
			if expiresAt.Valid {
				expires := time.Unix(expiresAt.Int64, 0).UTC()
				item.ExpiresAt = &expires
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "IP blocks could not be loaded.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items, "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": (total + limit - 1) / limit}})
}

func (s *Server) createIPBlockAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var input struct {
		CIDR   string `json:"cidr"`
		Type   string `json:"type"`
		Reason string `json:"reason"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "The block request is invalid.", "")
		return
	}
	item, err := s.insertIPBlock(ctx, r, input.CIDR, input.Type, input.Reason, principal.Username, strconv.FormatInt(principal.ID, 10))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": item})
}

func (s *Server) handleSingleIPBlockAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal) {
	cidr, err := normalizeBlockCIDR(strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/"))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid IP address or CIDR is required.", "")
		return
	}
	if r.Method == http.MethodGet {
		item, err := s.loadIPBlock(ctx, cidr)
		if errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The IP block was not found.", "")
			return
		}
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The IP block could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
		return
	}
	if r.Method == http.MethodPatch {
		s.updateSingleIPBlockAPI(w, r, ctx, principal, cidr)
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	result, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET released_at=?,released_by=? WHERE cidr=? AND released_at IS NULL`), time.Now().UTC().Unix(), principal.Username, cidr)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The IP block could not be removed.", "")
		return
	}
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The IP block was not found.", "")
		return
	}
	s.auditRequest(r, "security.ip_unblocked", principal.Username, map[string]any{"cidr": cidr})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"removed": true}})
}

func (s *Server) updateSingleIPBlockAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal, cidr string) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var input struct {
		Extend    *string `json:"extend"`
		Permanent *bool   `json:"permanent"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Exactly one valid block update is required.", "")
		return
	}
	extending := input.Extend != nil && input.Permanent == nil
	permanent := input.Extend == nil && input.Permanent != nil && *input.Permanent
	if !extending && !permanent {
		writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Exactly one valid block update is required.", "")
		return
	}
	item, err := s.loadIPBlock(ctx, cidr)
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The IP block was not found.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The IP block could not be loaded.", "")
		return
	}
	if permanent {
		_, err = serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET block_type='permanent',expires_at=NULL WHERE cidr=?`), cidr)
		if err == nil {
			item.Type, item.ExpiresAt = "permanent", nil
		}
	} else {
		duration, parseErr := parseIPBlockExtension(*input.Extend)
		if parseErr != nil {
			writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Extension must be between one minute and 365 days, using m, h or d.", "")
			return
		}
		base := time.Now().UTC()
		if item.ExpiresAt != nil && item.ExpiresAt.After(base) {
			base = *item.ExpiresAt
		}
		expires := base.Add(duration)
		_, err = serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET block_type='extended',expires_at=? WHERE cidr=?`), expires.Unix(), cidr)
		if err == nil {
			item.Type, item.ExpiresAt = "extended", &expires
		}
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The IP block could not be updated.", "")
		return
	}
	newExpiry := "never"
	if item.ExpiresAt != nil {
		newExpiry = item.ExpiresAt.Format(time.RFC3339)
	}
	s.auditRequest(r, "security.ip_block_extended", principal.Username, map[string]any{"cidr": cidr, "new_expiry": newExpiry, "reason": item.Reason})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
}

func parseIPBlockExtension(value string) (time.Duration, error) {
	if len(value) < 2 {
		return 0, fmt.Errorf("invalid duration")
	}
	unit := value[len(value)-1]
	amount, err := strconv.ParseInt(value[:len(value)-1], 10, 64)
	if err != nil || amount < 1 {
		return 0, fmt.Errorf("invalid duration")
	}
	var duration time.Duration
	switch unit {
	case 'm':
		if amount > 365*24*60 {
			return 0, fmt.Errorf("duration out of range")
		}
		duration = time.Duration(amount) * time.Minute
	case 'h':
		if amount > 365*24 {
			return 0, fmt.Errorf("duration out of range")
		}
		duration = time.Duration(amount) * time.Hour
	case 'd':
		if amount > 365 {
			return 0, fmt.Errorf("duration out of range")
		}
		duration = time.Duration(amount) * 24 * time.Hour
	default:
		return 0, fmt.Errorf("invalid duration")
	}
	if duration < time.Minute || duration > 365*24*time.Hour {
		return 0, fmt.Errorf("duration out of range")
	}
	return duration, nil
}

func (s *Server) insertIPBlock(ctx context.Context, request *http.Request, value, blockType, reason, actor, blockedBy string) (ipBlock, error) {
	cidr, err := normalizeBlockCIDR(value)
	if err != nil {
		return ipBlock{}, err
	}
	if blockType == "" {
		blockType = "permanent"
	}
	if blockType != "temporary" && blockType != "extended" && blockType != "permanent" {
		return ipBlock{}, fmt.Errorf("block type must be temporary, extended, or permanent")
	}
	if len(reason) > 500 {
		return ipBlock{}, fmt.Errorf("reason must be 500 characters or fewer")
	}
	if reason = strings.TrimSpace(reason); reason == "" {
		reason = "Manually blocked by Server Admin"
	}
	if actor == "" {
		actor, blockedBy = "admin", ""
	}
	if ip, parseErr := netip.ParsePrefix(cidr); parseErr == nil && s.isAllowlisted(net.IP(ip.Addr().AsSlice())) {
		return ipBlock{}, fmt.Errorf("trusted allowlisted addresses cannot be blocked")
	}
	now := time.Now().UTC()
	var expiry any
	var expiryTime *time.Time
	switch blockType {
	case "temporary":
		duration, parseErr := time.ParseDuration(s.cfg.Server.Security.IPBlock.FirstDuration)
		if parseErr != nil || duration <= 0 {
			duration = time.Hour
		}
		expiryValue := now.Add(duration)
		expiry = expiryValue.Unix()
		expiryTime = &expiryValue
	case "extended":
		expiryValue := now.Add(24 * time.Hour)
		expiry = expiryValue.Unix()
		expiryTime = &expiryValue
	}
	address, _ := netip.ParsePrefix(cidr)
	ipValue := address.Addr().String()
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		archive := s.profileQuery(`INSERT INTO security_ip_block_history(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by,released_at,released_by,archived_at) SELECT cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by,released_at,released_by,? FROM security_ip_blocks WHERE cidr=? AND (released_at IS NOT NULL OR (block_type<>'permanent' AND expires_at IS NOT NULL AND expires_at<=?))`)
		if _, err := tx.ExecContext(ctx, archive, now.Unix(), cidr, now.Unix()); err != nil {
			return err
		}
		removeArchived := s.profileQuery(`DELETE FROM security_ip_blocks WHERE cidr=? AND (released_at IS NOT NULL OR (block_type<>'permanent' AND expires_at IS NOT NULL AND expires_at<=?))`)
		if _, err := tx.ExecContext(ctx, removeArchived, cidr, now.Unix()); err != nil {
			return err
		}
		statement := s.profileQuery(`INSERT INTO security_ip_blocks(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(cidr) DO UPDATE SET ip=excluded.ip,block_type=excluded.block_type,reason=excluded.reason,blocked_at=excluded.blocked_at,expires_at=excluded.expires_at,offense_count=0,auto_blocked=FALSE,blocked_by=excluded.blocked_by,released_at=NULL,released_by=''`)
		_, err := tx.ExecContext(ctx, statement, cidr, ipValue, blockType, reason, now.Unix(), expiry, 0, false, blockedBy)
		return err
	})
	if err != nil {
		return ipBlock{}, err
	}
	s.auditRequest(request, "security.ip_blocked", actor, map[string]any{"cidr": cidr, "reason": reason, "type": blockType})
	return ipBlock{IP: ipValue, CIDR: cidr, Type: blockType, Reason: reason, BlockedAt: now, ExpiresAt: expiryTime, BlockedBy: actor}, nil
}

func normalizeBlockCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Zone() == "" {
		prefix = prefix.Masked()
		minimum := 8
		if prefix.Addr().Is6() {
			minimum = 16
		}
		if prefix.Bits() < minimum {
			return "", fmt.Errorf("CIDR is too broad to block")
		}
		return prefix.String(), nil
	}
	if address, err := netip.ParseAddr(value); err == nil && address.Zone() == "" {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()).String(), nil
	}
	return "", fmt.Errorf("enter a valid IP address or CIDR")
}

func (s *Server) loadIPBlock(ctx context.Context, cidr string) (ipBlock, error) {
	var item ipBlock
	var blockedAt int64
	var expiresAt sql.NullInt64
	err := serverRow(ctx, s.db, s.profileQuery(`SELECT ip,cidr,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by FROM security_ip_blocks WHERE cidr=? AND released_at IS NULL`), cidr).Scan(&item.IP, &item.CIDR, &item.Type, &item.Reason, &blockedAt, &expiresAt, &item.OffenseCount, &item.AutoBlocked, &item.BlockedBy)
	if err != nil {
		return ipBlock{}, err
	}
	item.BlockedAt = time.Unix(blockedAt, 0).UTC()
	if expiresAt.Valid {
		expires := time.Unix(expiresAt.Int64, 0).UTC()
		item.ExpiresAt = &expires
	}
	return item, nil
}

func (s *Server) handleUnlockAccountAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	kind := chi.URLParam(r, "kind")
	table, ok := map[string]string{"user": "users", "admin": "admins"}[kind]
	if !ok {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Account kind must be user or admin.", "")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Account ID must be a positive integer.", "")
		return
	}
	if err := s.unlockAccount(ctx, kind, table, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The account was not found.", "")
			return
		}
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The account could not be unlocked.", "")
		return
	}
	s.auditRequest(r, "security.account_unlocked", principal.Username, map[string]any{"kind": kind, "id": id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"unlocked": true}})
}

func (s *Server) unlockAccount(ctx context.Context, kind, table string, id int64) error {
	var exists int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT 1 FROM `+table+` WHERE id=?`), id).Scan(&exists); err != nil {
		return err
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE `+table+` SET locked_until=NULL,failed_attempts=0 WHERE id=?`), id); err != nil {
		return err
	}
	_, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM account_login_failures WHERE account_kind=? AND account_id=?`), kind, id)
	return err
}

func (s *Server) listLockedAccounts(ctx context.Context, formatTime func(int64) string) ([][]string, []formOption, error) {
	rows := make([][]string, 0)
	options := make([]formOption, 0)
	now := time.Now().UTC().Unix()
	for _, identity := range []struct{ kind, table string }{{"admin", "admins"}, {"user", "users"}} {
		err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,username,locked_until FROM `+identity.table+` WHERE locked_until IS NOT NULL AND locked_until > ? ORDER BY locked_until DESC`), []any{now}, func(accounts *sql.Rows) error {
			for accounts.Next() {
				var id, until int64
				var username string
				if err := accounts.Scan(&id, &username, &until); err != nil {
					return err
				}
				duration := formatTime(until)
				if until == math.MaxInt64 {
					duration = "Permanent"
				}
				rows = append(rows, []string{identity.kind, strconv.FormatInt(id, 10), username, duration})
				options = append(options, formOption{Value: identity.kind + ":" + strconv.FormatInt(id, 10), Label: identity.kind + " — " + username})
			}
			return accounts.Err()
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return rows, options, nil
}

func (s *Server) cleanupExpiredIPBlocks(ctx context.Context) error {
	if s.db == nil || !s.db.HasServerStore() {
		return errors.New("IP block database is unavailable")
	}
	now := time.Now().UTC().Unix()
	_, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET released_at=?,released_by='expiry' WHERE released_at IS NULL AND block_type IN ('temporary','extended') AND expires_at IS NOT NULL AND expires_at <= ?`), now, now)
	return err
}

func (s *Server) purgeExpiredIPBlocks(ctx context.Context) (int64, error) {
	result, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM security_ip_blocks WHERE released_at IS NULL AND block_type='temporary' AND expires_at IS NOT NULL AND expires_at <= ?`), time.Now().UTC().Unix())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Server) handleAdminIPBlocksPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "security_admin.ip_blocks."+key) }
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, translate("form_expired"))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/blocked-ips/expired/delete") {
			if _, err := s.purgeExpiredIPBlocks(ctx); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
				return
			}
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/blocked-ips?saved=1", http.StatusSeeOther)
			return
		}
		principal, _ := s.auth.Authenticate(r)
		if strings.HasSuffix(r.URL.Path, "/blocked-ips/bulk") {
			if r.FormValue("action") != "unblock" {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, translate("invalid_operation"))
				return
			}
			unblocked, _, err := s.unblockIPBlocks(ctx, r, principal.Username, r.PostForm["ip"])
			if errors.Is(err, errInvalidIPBlockBatch) {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, translate("invalid_block"))
				return
			}
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
				return
			}
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/blocked-ips?saved=1&unblocked="+strconv.Itoa(unblocked), http.StatusSeeOther)
			return
		}
		switch r.FormValue("operation") {
		case "block":
			if _, err := s.insertIPBlock(ctx, r, r.FormValue("cidr"), r.FormValue("type"), r.FormValue("reason"), principal.Username, strconv.FormatInt(principal.ID, 10)); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_block"))
				return
			}
		case "unblock":
			cidr, err := normalizeBlockCIDR(strings.ReplaceAll(r.FormValue("cidr"), "_", "/"))
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_block"))
				return
			}
			if _, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET released_at=?,released_by=? WHERE cidr=? AND released_at IS NULL`), time.Now().UTC().Unix(), principal.Username, cidr); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
				return
			}
		default:
			s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_operation"))
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	rows, options, err := s.loadIPBlocksForPage(ctx, r)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("load_failed"))
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		message = translate("saved")
		if r.URL.Query().Get("unblocked") != "" {
			message += " (" + r.URL.Query().Get("unblocked") + ")"
		}
	}
	exportPath := "/server/" + s.cfg.Server.AdminPath + "/security/blocked-ips/export"
	page := adminPageData{Title: translate("title"), Lead: translate("lead"), SectionTitle: translate("entries"), Headers: []string{translate("ip"), translate("cidr"), translate("type"), translate("reason"), translate("expiry"), translate("source")}, Rows: rows, ListEmpty: translate("empty"), Message: message,
		Cards:        []pageCard{{ID: "export-json", Title: i18n.Translate(lang, "server_admin.logs.download_json"), URL: exportPath + "?format=json"}, {ID: "export-csv", Title: i18n.Translate(lang, "server_admin.logs.download_csv"), URL: exportPath + "?format=csv"}},
		Form:         &adminForm{Action: r.URL.Path, Submit: translate("block"), SubmitName: "operation", SubmitValue: "block", Fields: []adminFormField{{Name: "cidr", Label: translate("cidr"), Required: true}, {Name: "type", Label: translate("type"), Value: "permanent", Options: []formOption{{Value: "temporary", Label: translate("temporary")}, {Value: "extended", Label: translate("extended")}, {Value: "permanent", Label: translate("permanent"), Selected: true}}}, {Name: "reason", Label: translate("reason")}}},
		TertiaryForm: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/security/blocked-ips/expired/delete", Heading: "Expired block history", Submit: "Purge expired blocks"}}
	if len(options) > 0 {
		page.SecondaryForm = &adminForm{Action: r.URL.Path, Submit: translate("unblock"), SubmitName: "operation", SubmitValue: "unblock", Fields: []adminFormField{{Name: "cidr", Label: translate("unblock_entry"), Options: options}}}
		page.AdditionalForms = append(page.AdditionalForms, adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/security/blocked-ips/bulk", Heading: translate("unblock") + " selected", Submit: translate("unblock"), SubmitName: "action", SubmitValue: "unblock", Fields: []adminFormField{{Name: "ip", Label: translate("unblock_entry"), Type: "checkboxes", Options: options}}})
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminIPBlocksExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "json" {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "errors.bad_request"))
		return
	}
	if s.db == nil || !s.db.HasServerStore() || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "security_admin.ip_blocks.load_failed"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	items := make([]ipBlock, 0)
	err := serverRows(ctx, s.db, s.profileQuery(`SELECT ip,cidr,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by FROM security_ip_blocks WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at > ?) ORDER BY blocked_at DESC`), []any{time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item ipBlock
			var blockedAt int64
			var expiresAt sql.NullInt64
			if err := rows.Scan(&item.IP, &item.CIDR, &item.Type, &item.Reason, &blockedAt, &expiresAt, &item.OffenseCount, &item.AutoBlocked, &item.BlockedBy); err != nil {
				return err
			}
			item.BlockedAt = time.Unix(blockedAt, 0).UTC()
			if expiresAt.Valid {
				expires := time.Unix(expiresAt.Int64, 0).UTC()
				item.ExpiresAt = &expires
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "security_admin.ip_blocks.load_failed"))
		return
	}
	filename := "postelyra-blocked-ips." + format
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := json.NewEncoder(w).Encode(items); err != nil {
			logger.Warnf("blocked IP JSON export failed: %v", err)
		}
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
	for _, item := range items {
		expires := ""
		if item.ExpiresAt != nil {
			expires = item.ExpiresAt.Format(time.RFC3339)
		}
		_ = writer.Write([]string{item.IP, item.CIDR, item.Type, item.Reason, item.BlockedAt.Format(time.RFC3339), expires, strconv.Itoa(item.OffenseCount), strconv.FormatBool(item.AutoBlocked), item.BlockedBy})
	}
	writer.Flush()
}

func (s *Server) handleAdminIPBlockDetailPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "security_admin.ip_blocks."+key) }
	value := strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/")
	cidr, err := normalizeBlockCIDR(value)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, translate("invalid_block"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, translate("form_expired"))
			return
		}
		principal, _ := s.auth.Authenticate(r)
		action := chi.URLParam(r, "action")
		if action == "" {
			action = strings.TrimPrefix(r.URL.Path, "/server/"+s.cfg.Server.AdminPath+"/security/blocked-ips/"+chi.URLParam(r, "ip")+"/")
		}
		switch action {
		case "delete":
			result, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET released_at=?,released_by=? WHERE cidr=? AND released_at IS NULL`), time.Now().UTC().Unix(), principal.Username, cidr)
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
				return
			}
			count, err := result.RowsAffected()
			if err != nil || count == 0 {
				s.writeFailure(w, r, http.StatusNotFound, translate("invalid_block"))
				return
			}
			s.auditRequest(r, "security.ip_unblocked", principal.Username, map[string]any{"cidr": cidr})
		case "extend":
			duration, err := parseIPBlockExtension(r.FormValue("duration"))
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_block"))
				return
			}
			item, err := s.loadIPBlock(ctx, cidr)
			if err != nil {
				s.writeFailure(w, r, http.StatusNotFound, translate("invalid_block"))
				return
			}
			base := time.Now().UTC()
			if item.ExpiresAt != nil && item.ExpiresAt.After(base) {
				base = *item.ExpiresAt
			}
			expires := base.Add(duration)
			if _, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET block_type='extended',expires_at=? WHERE cidr=?`), expires.Unix(), cidr); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
				return
			}
			s.auditRequest(r, "security.ip_block_extended", principal.Username, map[string]any{"cidr": cidr, "new_expiry": expires.Format(time.RFC3339), "reason": item.Reason})
		case "permanent":
			item, err := s.loadIPBlock(ctx, cidr)
			if err != nil {
				s.writeFailure(w, r, http.StatusNotFound, translate("invalid_block"))
				return
			}
			if _, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET block_type='permanent',expires_at=NULL WHERE cidr=?`), cidr); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
				return
			}
			s.auditRequest(r, "security.ip_block_extended", principal.Username, map[string]any{"cidr": cidr, "new_expiry": "never", "reason": item.Reason})
		default:
			w.Header().Set("Allow", "GET, POST")
			s.writeFailure(w, r, http.StatusMethodNotAllowed, translate("invalid_operation"))
			return
		}
		if action == "delete" {
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/blocked-ips?saved=1", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	item, err := s.loadIPBlock(ctx, cidr)
	if errors.Is(err, sql.ErrNoRows) {
		s.writeFailure(w, r, http.StatusNotFound, translate("invalid_block"))
		return
	}
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("load_failed"))
		return
	}
	expires := translate("permanent")
	if item.ExpiresAt != nil {
		expires = s.formatPageTime(r, *item.ExpiresAt, false)
	}
	source := translate("admin_source")
	if item.AutoBlocked {
		source = translate("automatic_source")
	}
	fields := []pageField{
		{Label: translate("ip"), Value: item.IP},
		{Label: translate("cidr"), Value: item.CIDR},
		{Label: translate("type"), Value: translate(item.Type)},
		{Label: translate("reason"), Value: item.Reason},
		{Label: translate("blocked_at"), Value: s.formatPageTime(r, item.BlockedAt, false)},
		{Label: translate("expiry"), Value: expires},
		{Label: translate("offense_count"), Value: strconv.Itoa(item.OffenseCount)},
		{Label: translate("source"), Value: source},
	}
	entries, err := s.readAuditPageEntries(map[string]string{"search": cidr})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("load_failed"))
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		entries = nil
	}
	rows := make([][]string, 0)
	allowed := map[string]bool{"security.ip_blocked": true, "security.ip_unblocked": true, "security.ip_block_extended": true}
	for _, entry := range entries {
		if !allowed[entry.Event] || !strings.Contains(auditString(entry.Details["cidr"]), cidr) && !strings.Contains(entry.Target, cidr) {
			continue
		}
		rows = append(rows, []string{entry.Time, entry.Event, entry.Actor, entry.Result})
	}
	path := r.URL.Path
	page := adminPageData{Title: translate("detail_title"), Lead: translate("detail_lead"), Fields: fields, Cards: []pageCard{{ID: "audit-search", Title: translate("audit_search"), Body: []string{translate("audit_search_lead")}, URL: "/server/" + s.cfg.Server.AdminPath + "/logs/audit?search=" + strings.ReplaceAll(cidr, "/", "%2F")}}, SectionTitle: translate("related_events"), Headers: []string{translate("time"), translate("event"), translate("actor"), translate("result")}, Rows: rows, ListEmpty: translate("no_related_events"), Message: "", Form: &adminForm{Heading: translate("unblock"), Action: path + "/delete", Submit: translate("unblock"), Fields: []adminFormField{}}, SecondaryForm: &adminForm{Heading: translate("extend"), Action: path + "/extend", Submit: translate("extend"), Fields: []adminFormField{{Name: "duration", Label: translate("duration"), Required: true, Value: "24h"}}}, TertiaryForm: &adminForm{Heading: translate("permanent"), Action: path + "/permanent", Submit: translate("permanent"), Fields: []adminFormField{}}}
	if r.URL.Query().Get("saved") == "1" {
		page.Message = translate("saved")
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) loadIPBlocksForPage(ctx context.Context, r *http.Request) ([][]string, []formOption, error) {
	items := make([][]string, 0)
	options := make([]formOption, 0)
	err := serverRows(ctx, s.db, s.profileQuery(`SELECT ip,cidr,block_type,reason,expires_at,auto_blocked FROM security_ip_blocks WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at > ?) ORDER BY blocked_at DESC`), []any{time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var ip, cidr, blockType, reason string
			var expiry sql.NullInt64
			var auto bool
			if err := rows.Scan(&ip, &cidr, &blockType, &reason, &expiry, &auto); err != nil {
				return err
			}
			expires := "Permanent"
			if expiry.Valid {
				expires = s.formatPageTime(r, time.Unix(expiry.Int64, 0), false)
			}
			source := "Admin"
			if auto {
				source = "Automatic"
			}
			items = append(items, []string{ip, cidr, blockType, reason, expires, source})
			options = append(options, formOption{Value: strings.ReplaceAll(cidr, "/", "_"), Label: cidr + " — " + reason})
		}
		return rows.Err()
	})
	return items, options, err
}

func (s *Server) handleAdminLockedAccountsPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "security_admin.locked_accounts."+key) }
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, translate("form_expired"))
			return
		}
		parts := []string{chi.URLParam(r, "kind"), chi.URLParam(r, "id")}
		if strings.Contains(r.URL.Path, "/locked-accounts/user/") {
			parts[0] = "user"
		} else if strings.Contains(r.URL.Path, "/locked-accounts/admin/") {
			parts[0] = "admin"
		}
		if len(parts) != 2 {
			s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_account"))
			return
		}
		table, ok := map[string]string{"user": "users", "admin": "admins"}[parts[0]]
		id, err := strconv.ParseInt(parts[1], 10, 64)
		if !ok || err != nil || id < 1 {
			s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_account"))
			return
		}
		if err := s.unlockAccount(ctx, parts[0], table, id); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
			return
		}
		s.auditRequest(r, "security.account_unlocked", adminActor(s.auth, r), map[string]any{"kind": parts[0], "id": id})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/locked-accounts?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	rows, _, err := s.listLockedAccounts(ctx, func(value int64) string { return s.formatPageTime(r, time.Unix(value, 0), false) })
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("load_failed"))
		return
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = translate("saved")
	}
	page := adminPageData{Title: translate("title"), Lead: translate("lead"), SectionTitle: translate("entries"), Headers: []string{translate("kind"), translate("id"), translate("username"), translate("locked_until")}, Rows: rows, ListEmpty: translate("empty"), Message: message}
	for _, row := range rows {
		if len(row) < 3 {
			continue
		}
		page.AdditionalForms = append(page.AdditionalForms, adminForm{
			Action:  "/server/" + s.cfg.Server.AdminPath + "/security/locked-accounts/" + row[0] + "/" + row[1] + "/unlock",
			Heading: row[0] + " · " + row[2], Submit: translate("unlock"),
		})
	}
	s.renderAdminPage(w, r, page)
}

func adminActor(authenticator Authenticator, r *http.Request) string {
	if authenticator != nil {
		if principal, ok := authenticator.Authenticate(r); ok && principal.Username != "" {
			return principal.Username
		}
	}
	return "admin"
}

func (s *Server) isIPBlocked(ip net.IP) (bool, error) {
	if ip == nil || s.db == nil || !s.db.HasServerStore() || s.cfg == nil || s.cfg.Server.Security.IPBlock.Enabled == nil || !bool(*s.cfg.Server.Security.IPBlock.Enabled) {
		return false, nil
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false, nil
	}
	address = address.Unmap()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	blocked := false
	err := serverRows(ctx, s.db, s.profileQuery(`SELECT cidr FROM security_ip_blocks WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`), []any{time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var cidr string
			if err := rows.Scan(&cidr); err != nil {
				return err
			}
			prefix, err := netip.ParsePrefix(cidr)
			if err == nil && prefix.Contains(address) {
				blocked = true
				return nil
			}
		}
		return rows.Err()
	})
	return blocked, err
}

func (s *Server) releaseAutoIPBlock(ip net.IP) {
	if ip == nil || s.db == nil || !s.db.HasServerStore() {
		return
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return
	}
	cidr := netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen()).String()
	if _, err := serverExec(context.Background(), s.db, s.profileQuery(`UPDATE security_ip_blocks SET released_at=?,released_by='allowlist' WHERE cidr=? AND auto_blocked=TRUE AND released_at IS NULL`), time.Now().UTC().Unix(), cidr); err != nil {
		logger.Warn("allowlisted IP automatic block could not be released")
		return
	}
	logger.Security("security.allowlisted_block_released", ip.String())
}

func (s *Server) releaseAutoIPBlocksWithinCIDR(cidr string) {
	if s.db == nil || !s.db.HasServerStore() {
		return
	}
	trusted, err := netip.ParsePrefix(cidr)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var releases []string
	err = serverRows(ctx, s.db, s.profileQuery(`SELECT cidr FROM security_ip_blocks WHERE auto_blocked=TRUE`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var blocked string
			if err := rows.Scan(&blocked); err != nil {
				return err
			}
			prefix, err := netip.ParsePrefix(blocked)
			if err == nil && trusted.Contains(prefix.Addr().Unmap()) {
				releases = append(releases, blocked)
			}
		}
		return rows.Err()
	})
	if err != nil {
		logger.Warn("allowlisted automatic IP blocks could not be read for release")
		return
	}
	for _, blocked := range releases {
		if _, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_ip_blocks SET released_at=?,released_by='allowlist' WHERE cidr=? AND auto_blocked=TRUE AND released_at IS NULL`), time.Now().UTC().Unix(), blocked); err != nil {
			logger.Warn("allowlisted automatic IP block could not be released")
			return
		}
		logger.Security("security.allowlisted_block_released", blocked)
	}
}
