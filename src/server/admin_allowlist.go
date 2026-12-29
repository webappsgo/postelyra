package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type adminAllowlistRecord struct {
	ID          int64
	CIDR        string
	Description string
	AddedBy     string
	AddedAt     int64
}

type allowlistEntryView struct {
	ID          string     `json:"id"`
	CIDR        string     `json:"cidr"`
	Description string     `json:"description"`
	AddedAt     *time.Time `json:"added_at,omitempty"`
	AddedBy     string     `json:"added_by"`
}

const adminAllowlistRefreshInterval = time.Second

func (s *Server) reloadAdminAllowlist() error {
	if s == nil || s.db == nil || !s.db.HasServerStore() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entries := make([]adminAllowlistRecord, 0)
	err := serverRows(ctx, s.db, s.profileQuery(`SELECT id,cidr,description,added_by,added_at FROM security_allowlist ORDER BY id`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var entry adminAllowlistRecord
			if err := rows.Scan(&entry.ID, &entry.CIDR, &entry.Description, &entry.AddedBy, &entry.AddedAt); err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	s.allowlistMu.Lock()
	s.allowlistAdmin = entries
	s.allowlistLoadedAt = time.Now().UTC()
	s.allowlistMu.Unlock()
	return nil
}

func (s *Server) refreshAdminAllowlistIfStale() bool {
	if s == nil || s.db == nil || !s.db.HasServerStore() {
		return true
	}
	s.allowlistMu.RLock()
	stale := time.Since(s.allowlistLoadedAt) >= adminAllowlistRefreshInterval
	s.allowlistMu.RUnlock()
	if !stale {
		return true
	}
	s.allowlistRefreshMu.Lock()
	defer s.allowlistRefreshMu.Unlock()
	s.allowlistMu.RLock()
	stale = time.Since(s.allowlistLoadedAt) >= adminAllowlistRefreshInterval
	s.allowlistMu.RUnlock()
	if !stale {
		return true
	}
	return s.reloadAdminAllowlist() == nil
}

func (s *Server) isAllowlisted(ip net.IP) bool {
	if ip == nil || s.cfg == nil {
		return false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	adminEntriesFresh := s.refreshAdminAllowlistIfStale()
	s.allowlistMu.RLock()
	configured := append([]config.AllowlistConfigEntry(nil), s.cfg.Server.Security.Allowlist...)
	adminEntries := append([]adminAllowlistRecord(nil), s.allowlistAdmin...)
	s.allowlistMu.RUnlock()
	for _, entry := range configured {
		if prefix, err := netip.ParsePrefix(entry.CIDR); err == nil && prefix.Contains(address) {
			return true
		}
	}
	if !adminEntriesFresh {
		return false
	}
	for _, entry := range adminEntries {
		if prefix, err := netip.ParsePrefix(entry.CIDR); err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (s *Server) currentAllowlistEntries(ctx context.Context) ([]allowlistEntryView, error) {
	if s == nil || s.cfg == nil {
		return nil, fmt.Errorf("server configuration is unavailable")
	}
	s.allowlistMu.RLock()
	configured := append([]config.AllowlistConfigEntry(nil), s.cfg.Server.Security.Allowlist...)
	s.allowlistMu.RUnlock()
	entries := make([]allowlistEntryView, 0, len(configured))
	for index, entry := range configured {
		entries = append(entries, allowlistEntryView{ID: "config-" + strconv.Itoa(index), CIDR: entry.CIDR, Description: entry.Description, AddedBy: "config"})
	}
	if s.db == nil || !s.db.HasServerStore() {
		return entries, nil
	}
	err := serverRows(ctx, s.db, s.profileQuery(`SELECT id,cidr,description,added_by,added_at FROM security_allowlist ORDER BY id`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var record adminAllowlistRecord
			if err := rows.Scan(&record.ID, &record.CIDR, &record.Description, &record.AddedBy, &record.AddedAt); err != nil {
				return err
			}
			addedAt := time.Unix(record.AddedAt, 0).UTC()
			entries = append(entries, allowlistEntryView{ID: "admin-" + strconv.FormatInt(record.ID, 10), CIDR: record.CIDR, Description: record.Description, AddedAt: &addedAt, AddedBy: record.AddedBy})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *Server) handleAdminAllowlistPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "admin.allowlist."+key) }
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, translate("form_expired"))
			return
		}
		principal, _ := s.auth.Authenticate(r)
		operation := r.FormValue("operation")
		if strings.HasSuffix(r.URL.Path, "/security/allowlist/check") {
			operation = "check"
		}
		switch operation {
		case "add":
			cidr, err := config.NormalizeAllowlistCIDR(r.FormValue("cidr"))
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_entry"))
				return
			}
			if err := s.addAdminAllowlistEntry(r.Context(), r, cidr, r.FormValue("description"), principal.Username); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
				return
			}
			message = translate("added")
		case "check":
			ip, err := netip.ParseAddr(strings.TrimSpace(r.FormValue("ip")))
			if err != nil || ip.Zone() != "" {
				message = translate("invalid_check_ip")
			} else {
				match := s.allowlistMatch(ip.Unmap())
				if match == nil {
					message = translate("check_not_allowlisted")
				} else {
					message = i18n.TranslateFormat(lang, "admin.allowlist.check_allowlisted", map[string]string{"ip": ip.String(), "cidr": match.CIDR, "description": match.Description})
				}
			}
		default:
			s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_operation"))
			return
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, translate("method_not_allowed"))
		return
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("saved") == "removed" {
		message = translate("removed")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	entries, err := s.currentAllowlistEntries(ctx)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("load_failed"))
		return
	}
	rows := make([][]string, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, []string{entry.ID, entry.CIDR, entry.Description, entry.AddedBy})
	}
	page := adminPageData{
		Title: translate("title"), Lead: translate("lead"), SectionTitle: translate("entries"),
		Paragraphs: []string{translate("notice")}, Headers: []string{translate("id"), translate("cidr"), translate("description"), translate("source")},
		Rows: rows, ListEmpty: translate("empty"), Message: message,
		Form: &adminForm{Action: r.URL.Path, Submit: translate("add"), SubmitName: "operation", SubmitValue: "add", Fields: []adminFormField{
			{Name: "cidr", Label: translate("cidr"), Required: true},
			{Name: "description", Label: translate("description")},
		}},
		TertiaryForm: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/security/allowlist/check", Submit: translate("check"), SubmitName: "operation", SubmitValue: "check", Fields: []adminFormField{{Name: "ip", Label: translate("check_ip"), Required: true}}},
	}
	for _, entry := range entries {
		page.AdditionalForms = append(page.AdditionalForms, adminForm{
			Action:  "/server/" + s.cfg.Server.AdminPath + "/security/allowlist/" + entry.ID + "/delete",
			Heading: entry.CIDR + " · " + entry.AddedBy, Submit: translate("remove"),
		})
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminAllowlistRemovePage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "admin.allowlist."+key) }
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, translate("form_expired"))
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	if err := s.removeAllowlistEntry(r.Context(), r, chi.URLParam(r, "id"), principal.Username); err != nil {
		if errors.Is(err, errAllowlistEntryNotFound) {
			s.writeFailure(w, r, http.StatusNotFound, translate("invalid_remove"))
			return
		}
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("save_failed"))
		return
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/allowlist?saved=removed", http.StatusSeeOther)
}

func (s *Server) addAdminAllowlistEntry(ctx context.Context, request *http.Request, cidr, description, actor string) error {
	if s.db == nil || !s.db.HasServerStore() {
		return fmt.Errorf("allowlist storage is unavailable")
	}
	description = strings.TrimSpace(description)
	if description == "" {
		description = "(no description)"
	}
	if actor == "" {
		actor = "admin"
	}
	now := time.Now().UTC().Unix()
	var id int64
	if s.db.Driver() == "pgx" {
		err := serverRow(ctx, s.db, s.profileQuery(`INSERT INTO security_allowlist (cidr,description,added_by,added_at) VALUES (?,?,?,?) RETURNING id`), cidr, description, actor, now).Scan(&id)
		if err != nil {
			return err
		}
	} else {
		result, err := serverExec(ctx, s.db, s.profileQuery(`INSERT INTO security_allowlist (cidr,description,added_by,added_at) VALUES (?,?,?,?)`), cidr, description, actor, now)
		if err != nil {
			return err
		}
		id, err = result.LastInsertId()
		if err != nil {
			return err
		}
	}
	s.allowlistMu.Lock()
	s.allowlistAdmin = append(s.allowlistAdmin, adminAllowlistRecord{ID: id, CIDR: cidr, Description: description, AddedBy: actor, AddedAt: now})
	s.allowlistLoadedAt = time.Now().UTC()
	s.allowlistMu.Unlock()
	s.releaseAutoIPBlocksWithinCIDR(cidr)
	s.auditRequest(request, "security.ip_allowlisted", actor, map[string]interface{}{"cidr": cidr, "description": description, "added_by": actor})
	return nil
}

var (
	errAllowlistConfigUnavailable = errors.New("configuration allowlist storage is unavailable")
	errAllowlistEntryNotFound     = errors.New("allowlist entry was not found")
)

func (s *Server) removeAllowlistEntry(ctx context.Context, request *http.Request, id, actor string) error {
	if actor == "" {
		actor = "admin"
	}
	if strings.HasPrefix(id, "config-") {
		index, err := strconv.Atoi(strings.TrimPrefix(id, "config-"))
		s.allowlistMu.Lock()
		defer s.allowlistMu.Unlock()
		if err != nil || index < 0 || index >= len(s.cfg.Server.Security.Allowlist) {
			return errAllowlistEntryNotFound
		}
		remaining := append([]config.AllowlistConfigEntry(nil), s.cfg.Server.Security.Allowlist...)
		removed := remaining[index]
		remaining = append(remaining[:index], remaining[index+1:]...)
		if s.clusterConfigMode() {
			candidate, err := cloneConfig(s.cfg)
			if err != nil {
				return errAllowlistConfigUnavailable
			}
			candidate.Server.Security.Allowlist = remaining
			if err := s.persistClusterConfigSnapshot(ctx, candidate, actor); err != nil {
				return errAllowlistConfigUnavailable
			}
		} else {
			rateLimitConfigWriteMu.Lock()
			writeErr := config.UpdateAllowlistConfig(remaining)
			rateLimitConfigWriteMu.Unlock()
			if writeErr != nil {
				return errAllowlistConfigUnavailable
			}
		}
		s.cfg.Server.Security.Allowlist = remaining
		s.auditRequest(request, "security.ip_allowlist_removed", actor, map[string]interface{}{"cidr": removed.CIDR, "removed_by": actor})
		return nil
	}
	if !strings.HasPrefix(id, "admin-") || s.db == nil || !s.db.HasServerStore() {
		return errAllowlistEntryNotFound
	}
	recordID, err := strconv.ParseInt(strings.TrimPrefix(id, "admin-"), 10, 64)
	if err != nil || recordID < 1 {
		return errAllowlistEntryNotFound
	}
	var cidr string
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT cidr FROM security_allowlist WHERE id=?`), recordID).Scan(&cidr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errAllowlistEntryNotFound
		}
		return err
	}
	result, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM security_allowlist WHERE id=?`), recordID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return fmt.Errorf("allowlist entry changed before removal")
	}
	s.allowlistMu.Lock()
	for index := range s.allowlistAdmin {
		if s.allowlistAdmin[index].ID == recordID {
			s.allowlistAdmin = append(s.allowlistAdmin[:index], s.allowlistAdmin[index+1:]...)
			break
		}
	}
	s.allowlistLoadedAt = time.Now().UTC()
	s.allowlistMu.Unlock()
	s.auditRequest(request, "security.ip_allowlist_removed", actor, map[string]interface{}{"cidr": cidr, "removed_by": actor})
	return nil
}

func (s *Server) allowlistMatch(address netip.Addr) *allowlistEntryView {
	if s == nil || s.cfg == nil {
		return nil
	}
	s.allowlistMu.RLock()
	configured := append([]config.AllowlistConfigEntry(nil), s.cfg.Server.Security.Allowlist...)
	adminEntries := append([]adminAllowlistRecord(nil), s.allowlistAdmin...)
	s.allowlistMu.RUnlock()
	for index, entry := range configured {
		if prefix, err := netip.ParsePrefix(entry.CIDR); err == nil && prefix.Contains(address) {
			return &allowlistEntryView{ID: "config-" + strconv.Itoa(index), CIDR: entry.CIDR, Description: entry.Description, AddedBy: "config"}
		}
	}
	for _, entry := range adminEntries {
		if prefix, err := netip.ParsePrefix(entry.CIDR); err == nil && prefix.Contains(address) {
			addedAt := time.Unix(entry.AddedAt, 0).UTC()
			return &allowlistEntryView{ID: "admin-" + strconv.FormatInt(entry.ID, 10), CIDR: entry.CIDR, Description: entry.Description, AddedAt: &addedAt, AddedBy: entry.AddedBy}
		}
	}
	return nil
}

func (s *Server) handleAdminAllowlistAPI(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		if ipValue := chi.URLParam(r, "ip"); ipValue != "" {
			ip, err := netip.ParseAddr(ipValue)
			if err != nil || ip.Zone() != "" {
				writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid IP address is required.", "")
				return
			}
			match := s.allowlistMatch(ip.Unmap())
			data := map[string]any{"ip": ip.String(), "allowlisted": match != nil}
			if match != nil {
				data["match"] = match
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
			return
		}
		page, limit, ok := parseAllowlistPage(w, r)
		if !ok {
			return
		}
		entries, err := s.currentAllowlistEntries(ctx)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Allowlist entries could not be loaded.", "")
			return
		}
		total := len(entries)
		start := (page - 1) * limit
		if start > total {
			start = total
		}
		end := min(start+limit, total)
		pages := 0
		if total > 0 {
			pages = (total + limit - 1) / limit
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": entries[start:end], "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages}})
		return
	}
	if r.Method == http.MethodPost {
		var input struct {
			CIDR        string `json:"cidr"`
			Description string `json:"description"`
		}
		if !decodeAllowlistJSON(w, r, &input) {
			return
		}
		cidr, err := config.NormalizeAllowlistCIDR(input.CIDR)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), "")
			return
		}
		principal, _ := s.apiPrincipalForRequest(r)
		if err := s.addAdminAllowlistEntry(ctx, r, cidr, input.Description, principal.Username); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The allowlist entry could not be saved.", "")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"cidr": cidr, "description": normalizedAllowlistDescription(input.Description), "added_by": principal.Username}})
		return
	}
	if r.Method == http.MethodDelete {
		principal, _ := s.apiPrincipalForRequest(r)
		if err := s.removeAllowlistEntry(ctx, r, chi.URLParam(r, "id"), principal.Username); err != nil {
			if errors.Is(err, errAllowlistConfigUnavailable) {
				writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The allowlist entry could not be removed.", "")
				return
			}
			if errors.Is(err, errAllowlistEntryNotFound) {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The allowlist entry was not found.", "")
				return
			}
			writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The allowlist entry could not be removed.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"removed": true}})
		return
	}
	writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
}

func parseAllowlistPage(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	page, limit := 1, 250
	var err error
	if value := r.URL.Query().Get("page"); value != "" {
		page, err = strconv.Atoi(value)
		if err != nil || page < 1 || page > 1_000_000 {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Page must be a positive number no greater than 1000000.", "")
			return 0, 0, false
		}
	}
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 250 {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Limit must be between 1 and 250.", "")
			return 0, 0, false
		}
	}
	return page, limit, true
}

func decodeAllowlistJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "The request body is invalid.", "")
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "The request body is invalid.", "")
		return false
	}
	return true
}

func normalizedAllowlistDescription(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "(no description)"
	}
	return value
}
