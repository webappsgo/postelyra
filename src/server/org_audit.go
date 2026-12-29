package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

const (
	defaultOrgAuditRetentionDays = 730
	minimumOrgAuditRetentionDays = 90
	maximumOrgAuditRetentionDays = 36500
	maximumOrgAuditExportEvents  = 10000
	maximumOrgAuditExportBytes   = 8 << 20
)

var errInvalidOrganizationAuditFilter = errors.New("invalid organization audit filter")

type organizationAuditEvent struct {
	ID         int64           `json:"id"`
	OrgID      int64           `json:"org_id"`
	OrgSlug    string          `json:"org_slug"`
	EventType  string          `json:"event_type"`
	ActorType  string          `json:"actor_type"`
	ActorID    *int64          `json:"actor_id,omitempty"`
	TargetType string          `json:"target_type,omitempty"`
	TargetID   string          `json:"target_id,omitempty"`
	Details    json.RawMessage `json:"details"`
	CreatedAt  time.Time       `json:"created_at"`
}

type organizationAuditListResponse struct {
	Items      []organizationAuditEvent `json:"items"`
	NextCursor string                   `json:"next_cursor,omitempty"`
}

type organizationAuditRetention struct {
	RetentionDays int       `json:"retention_days"`
	MinimumDays   int       `json:"minimum_days"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
}

type organizationAuditRetentionPatch struct {
	RetentionDays *int `json:"retention_days"`
}

type organizationAuditExportRequest struct {
	Format    string `json:"format"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	EventType string `json:"event_type,omitempty"`
	Actor     string `json:"actor,omitempty"`
	Target    string `json:"target,omitempty"`
	Query     string `json:"q,omitempty"`
}

type organizationAuditExportResponse struct {
	ID          string    `json:"id"`
	Format      string    `json:"format"`
	Hash        string    `json:"hash"`
	CreatedAt   time.Time `json:"created_at"`
	DownloadURL string    `json:"download_url"`
}

type organizationAuditExportDocument struct {
	ExportInfo struct {
		OrgSlug    string `json:"org_slug"`
		ExportedAt string `json:"exported_at"`
		ExportedBy string `json:"exported_by"`
		DateRange  struct {
			From string `json:"from"`
			To   string `json:"to"`
		} `json:"date_range"`
		TotalEvents int    `json:"total_events"`
		Hash        string `json:"hash"`
	} `json:"export_info"`
	Events []organizationAuditEvent `json:"events"`
}

type storedOrganizationAuditExport struct {
	Format  string `json:"format"`
	Hash    string `json:"hash"`
	Content string `json:"content"`
}

type organizationAuditPageView struct {
	Events []organizationAuditPageEvent
	Query  organizationAuditExportRequest
	Next   string
}

type organizationAuditPageEvent struct {
	CreatedAt string
	EventType string
	Actor     string
	Target    string
	Details   string
}

func (s *Server) handleOrganizationAuditPage(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, "Organization audit access is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.ID < 1 || (principal.Kind != "user" && principal.Kind != "admin") {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to review organization audit events.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if errors.Is(err, ErrResourceNotFound) && principal.Kind == "admin" {
		settings, err = s.organizationAuditSnapshotSettings(ctx, slug)
	}
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if principal.Kind != "admin" && settings.Role != "owner" && settings.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins may read audit events.")
		return
	}
	if principal.Kind == "admin" {
		s.auditRequest(r, "admin.org_audit_viewed", settings.Slug, map[string]any{"org_id": settings.ID})
	}
	items, next, err := s.listOrganizationAuditEvents(ctx, settings.ID, r)
	if err != nil {
		if errors.Is(err, errInvalidOrganizationAuditFilter) {
			s.writeFailure(w, r, http.StatusBadRequest, "Audit filters or cursor are invalid.")
		} else {
			s.writeFailure(w, r, http.StatusInternalServerError, "Audit events could not be loaded.")
		}
		return
	}
	pageQuery := r.URL.Query()
	pageQuery.Set("cursor", next)
	view := &organizationAuditPageView{Query: organizationAuditExportRequest{From: r.URL.Query().Get("from"), To: r.URL.Query().Get("to"), EventType: r.URL.Query().Get("event_type"), Actor: r.URL.Query().Get("actor"), Target: r.URL.Query().Get("target"), Query: r.URL.Query().Get("q")}}
	if next != "" {
		view.Next = pageQuery.Encode()
	}
	for _, item := range items {
		actor := item.ActorType
		if item.ActorID != nil {
			actor += ":" + strconv.FormatInt(*item.ActorID, 10)
		}
		view.Events = append(view.Events, organizationAuditPageEvent{CreatedAt: s.formatPageTime(r, item.CreatedAt, false), EventType: item.EventType, Actor: actor, Target: strings.Trim(strings.TrimSpace(item.TargetType+":"+item.TargetID), ":"), Details: string(item.Details)})
	}
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "organization_management.audit."+key) }
	s.renderPage(w, r, "about", pageData{Lang: lang, Title: tr("title"), Description: tr("description"), Lead: tr("lead"), Parent: "/orgs/" + slug + "/security", ParentLabel: i18n.Translate(lang, "organization_management.security.section"), SectionTitle: tr("events_title"), ListEmpty: tr("empty"), OrgAudit: view, OrgAuditExportAction: "/orgs/" + slug + "/security/audit/export"})
}

func (s *Server) handleOrganizationAuditExportPage(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, "Organization audit export is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.ID < 1 || (principal.Kind != "user" && principal.Kind != "admin") {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to export organization audit events.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if principal.Kind != "admin" && settings.Role != "owner" && settings.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins may export audit events.")
		return
	}
	request := organizationAuditExportRequest{Format: r.FormValue("format"), From: r.FormValue("from"), To: r.FormValue("to"), EventType: r.FormValue("event_type"), Actor: r.FormValue("actor"), Target: r.FormValue("target"), Query: r.FormValue("q")}
	encoded, err := json.Marshal(request)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Audit export could not be generated.")
		return
	}
	apiRequest := r.Clone(ctx)
	apiRequest.Body = io.NopCloser(bytes.NewReader(encoded))
	apiRequest.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	s.createOrganizationAuditExport(recorder, apiRequest, ctx, settings, principal)
	if recorder.Code != http.StatusCreated {
		s.writeFailure(w, r, recorder.Code, "Audit export could not be generated. Check the format and date range, then try again.")
		return
	}
	var result struct {
		Data organizationAuditExportResponse `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Audit export could not be generated.")
		return
	}
	stored, content, err := s.loadOrganizationAuditExport(ctx, settings.ID, result.Data.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The generated audit export could not be loaded.")
		return
	}
	contentType, extension := organizationAuditExportContentType(stored.Format)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=organization-audit-%s.%s", result.Data.ID, extension))
	w.Header().Set("X-Export-SHA256", result.Data.Hash)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func (s *Server) handleOrganizationAuditAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, chi.URLParam(r, "slug"))
	if errors.Is(err, ErrResourceNotFound) && principal.Kind == "admin" {
		settings, err = s.organizationAuditSnapshotSettings(ctx, chi.URLParam(r, "slug"))
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if principal.Kind != "admin" && settings.Role != "owner" && settings.Role != "admin" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins may read audit events.", "")
		return
	}
	if principal.Kind == "admin" {
		s.auditRequest(r, "admin.org_audit_viewed", settings.Slug, map[string]any{"org_id": settings.ID})
	}
	items, next, err := s.listOrganizationAuditEvents(ctx, settings.ID, r)
	if err != nil {
		if errors.Is(err, errInvalidOrganizationAuditFilter) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Audit filters or cursor are invalid.", "")
		} else {
			writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit events could not be loaded.", "")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationAuditListResponse{Items: items, NextCursor: next}})
}

func (s *Server) handleOrganizationAuditRetentionAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, chi.URLParam(r, "slug"))
	if errors.Is(err, ErrResourceNotFound) && principal.Kind == "admin" && r.Method == http.MethodGet {
		settings, err = s.organizationAuditSnapshotSettings(ctx, chi.URLParam(r, "slug"))
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if r.Method == http.MethodGet {
		if principal.Kind != "admin" && settings.Role != "owner" && settings.Role != "admin" {
			writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins may read audit retention.", "")
			return
		}
		if principal.Kind == "admin" {
			s.auditRequest(r, "admin.org_audit_viewed", settings.Slug, map[string]any{"org_id": settings.ID, "resource": "retention"})
		}
		retention, err := s.organizationAuditRetention(ctx, settings.ID)
		if err != nil {
			writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit retention could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": retention})
		return
	}
	if principal.Kind != "user" || settings.Role != "owner" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only the organization owner may update audit retention.", "")
		return
	}
	var patch organizationAuditRetentionPatch
	if err := decodeStrictJSON(r, &patch); err != nil || patch.RetentionDays == nil || *patch.RetentionDays < minimumOrgAuditRetentionDays || *patch.RetentionDays > maximumOrgAuditRetentionDays {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Retention must be between 90 and 36500 days.", "")
		return
	}
	encoded, err := json.Marshal(map[string]int{"retention_days": *patch.RetentionDays})
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit retention could not be saved.", "")
		return
	}
	now := time.Now().UTC().Unix()
	statement := `INSERT INTO org_audit_settings(org_id,retention_days,updated_at) VALUES(?,?,?) ON CONFLICT(org_id) DO UPDATE SET retention_days=excluded.retention_days,updated_at=excluded.updated_at`
	if s.db.Driver() == "mysql" {
		statement = `INSERT INTO org_audit_settings(org_id,retention_days,updated_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE retention_days=VALUES(retention_days),updated_at=VALUES(updated_at)`
	}
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.profileQuery(statement), settings.ID, *patch.RetentionDays, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.profileQuery(`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,actor_id,details,created_at) VALUES(?,?,?,?,?,?,?)`), settings.ID, settings.Slug, "org.audit_retention_updated", principal.Kind, principal.ID, string(encoded), now)
		return err
	})
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit retention could not be saved.", "")
		return
	}
	s.dispatchOrganizationEmailNotification(ctx, settings.ID, "org.audit_retention_updated")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationAuditRetention{RetentionDays: *patch.RetentionDays, MinimumDays: minimumOrgAuditRetentionDays, UpdatedAt: time.Unix(now, 0).UTC()}})
}

func (s *Server) organizationAuditSnapshotSettings(ctx context.Context, slug string) (organizationSettings, error) {
	var settings organizationSettings
	settings.Slug = slug
	settings.Name = slug
	settings.Role = "admin"
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT org_id FROM org_audit_events WHERE org_slug=? ORDER BY created_at DESC,id DESC LIMIT 1`), slug).Scan(&settings.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return organizationSettings{}, ErrResourceNotFound
	}
	if err != nil {
		return organizationSettings{}, err
	}
	return settings, nil
}

func (s *Server) handleOrganizationAuditExportAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, chi.URLParam(r, "slug"))
	if errors.Is(err, ErrResourceNotFound) && principal.Kind == "admin" && r.Method == http.MethodGet {
		settings, err = s.organizationAuditSnapshotSettings(ctx, chi.URLParam(r, "slug"))
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if principal.Kind != "admin" && settings.Role != "owner" && settings.Role != "admin" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins may export audit events.", "")
		return
	}
	if principal.Kind == "admin" {
		s.auditRequest(r, "admin.org_audit_viewed", settings.Slug, map[string]any{"org_id": settings.ID, "resource": "audit_export"})
	}
	if r.Method == http.MethodPost {
		s.createOrganizationAuditExport(w, r, ctx, settings, principal)
		return
	}
	s.downloadOrganizationAuditExport(w, r, ctx, settings.ID)
}

func (s *Server) createOrganizationAuditExport(w http.ResponseWriter, r *http.Request, ctx context.Context, settings organizationSettings, principal Principal) {
	var request organizationAuditExportRequest
	if err := decodeStrictJSON(r, &request); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Audit export request is invalid.", "")
		return
	}
	request.Format = strings.ToLower(strings.TrimSpace(request.Format))
	if request.Format != "json" && request.Format != "csv" && request.Format != "pdf" {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Export format must be json, csv, or pdf.", "")
		return
	}
	if err := validateOrgAuditRange(request.From, request.To); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Audit export date range is invalid.", "")
		return
	}
	query := url.Values{}
	query.Set("limit", "100")
	if request.From != "" {
		query.Set("from", request.From)
	}
	if request.To != "" {
		query.Set("to", request.To)
	}
	if request.EventType != "" {
		query.Set("event_type", request.EventType)
	}
	if request.Actor != "" {
		query.Set("actor", request.Actor)
	}
	if request.Target != "" {
		query.Set("target", request.Target)
	}
	if request.Query != "" {
		query.Set("q", request.Query)
	}
	listRequest := &http.Request{URL: &url.URL{RawQuery: query.Encode()}}
	events := make([]organizationAuditEvent, 0)
	for {
		page, next, err := s.listOrganizationAuditEvents(ctx, settings.ID, listRequest)
		if err != nil {
			if errors.Is(err, errInvalidOrganizationAuditFilter) {
				writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Audit export filters are invalid.", "")
			} else {
				writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit export could not be generated.", "")
			}
			return
		}
		events = append(events, page...)
		if len(events) > maximumOrgAuditExportEvents {
			writeBearerError(w, http.StatusRequestEntityTooLarge, "EXPORT_TOO_LARGE", "The filtered audit export exceeds the 10000 event limit.", "")
			return
		}
		if next == "" {
			break
		}
		query.Set("cursor", next)
		listRequest.URL.RawQuery = query.Encode()
	}
	content, err := renderOrganizationAuditExport(settings, principal, request, events, time.Now().UTC())
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit export could not be generated.", "")
		return
	}
	if len(content) > maximumOrgAuditExportBytes {
		writeBearerError(w, http.StatusRequestEntityTooLarge, "EXPORT_TOO_LARGE", "The generated audit export exceeds the 8 MiB limit.", "")
		return
	}
	hash := sha256.Sum256(content)
	hashText := hex.EncodeToString(hash[:])
	exportIDBytes := make([]byte, 16)
	if _, err := rand.Read(exportIDBytes); err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit export could not be stored.", "")
		return
	}
	exportID := hex.EncodeToString(exportIDBytes)
	stored, err := json.Marshal(storedOrganizationAuditExport{Format: request.Format, Hash: hashText, Content: base64.RawStdEncoding.EncodeToString(content)})
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit export could not be stored.", "")
		return
	}
	createdAt := time.Now().UTC()
	if _, err := usersExec(ctx, s.db, s.profileQuery(`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at) VALUES(?,?,?,?,?,?,?,?,?)`), settings.ID, settings.Slug, "org.audit_export_created", principal.Kind, principal.ID, "audit_export", exportID, string(stored), createdAt.Unix()); err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit export could not be stored.", "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": organizationAuditExportResponse{ID: exportID, Format: request.Format, Hash: "sha256:" + hashText, CreatedAt: createdAt, DownloadURL: strings.TrimSuffix(r.URL.Path, "/") + "/" + exportID}})
}

func (s *Server) downloadOrganizationAuditExport(w http.ResponseWriter, r *http.Request, ctx context.Context, orgID int64) {
	exportID := chi.URLParam(r, "export_id")
	stored, content, err := s.loadOrganizationAuditExport(ctx, orgID, exportID)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrResourceNotFound) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Audit export was not found.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Audit export could not be loaded.", "")
		return
	}
	contentType, extension := organizationAuditExportContentType(stored.Format)
	if contentType == "" {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Stored audit export format is invalid.", "")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=organization-audit-%s.%s", exportID, extension))
	w.Header().Set("X-Export-SHA256", "sha256:"+stored.Hash)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func (s *Server) loadOrganizationAuditExport(ctx context.Context, orgID int64, exportID string) (storedOrganizationAuditExport, []byte, error) {
	if len(exportID) != 32 {
		return storedOrganizationAuditExport{}, nil, ErrResourceNotFound
	}
	if _, err := hex.DecodeString(exportID); err != nil {
		return storedOrganizationAuditExport{}, nil, ErrResourceNotFound
	}
	var details string
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT details FROM org_audit_events WHERE org_id=? AND event_type='org.audit_export_created' AND target_type='audit_export' AND target_id=?`), orgID, exportID).Scan(&details)
	if errors.Is(err, sql.ErrNoRows) {
		return storedOrganizationAuditExport{}, nil, ErrResourceNotFound
	}
	if err != nil {
		return storedOrganizationAuditExport{}, nil, err
	}
	var stored storedOrganizationAuditExport
	if err := json.Unmarshal([]byte(details), &stored); err != nil {
		return storedOrganizationAuditExport{}, nil, err
	}
	content, err := base64.RawStdEncoding.DecodeString(stored.Content)
	if err != nil {
		return storedOrganizationAuditExport{}, nil, err
	}
	digest := sha256.Sum256(content)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(stored.Hash)) != 1 {
		return storedOrganizationAuditExport{}, nil, errors.New("stored audit export integrity check failed")
	}
	return stored, content, nil
}

func validateOrgAuditRange(from, to string) error {
	if from == "" && to == "" {
		return nil
	}
	var fromTime, toTime time.Time
	if from != "" {
		stamp, _, err := parseOrgAuditDate(from, false)
		if err != nil {
			return err
		}
		fromTime = time.Unix(stamp, 0).UTC()
	}
	if to != "" {
		stamp, exclusive, err := parseOrgAuditDate(to, true)
		if err != nil {
			return err
		}
		toTime = time.Unix(stamp, 0).UTC()
		if exclusive {
			toTime = toTime.Add(-time.Second)
		}
	}
	if !fromTime.IsZero() && !toTime.IsZero() && fromTime.After(toTime) {
		return errors.New("start date is after end date")
	}
	return nil
}

func renderOrganizationAuditExport(settings organizationSettings, principal Principal, request organizationAuditExportRequest, events []organizationAuditEvent, exportedAt time.Time) ([]byte, error) {
	encodedEvents, err := json.Marshal(events)
	if err != nil {
		return nil, err
	}
	eventHash := sha256.Sum256(encodedEvents)
	document := organizationAuditExportDocument{Events: events}
	document.ExportInfo.OrgSlug = settings.Slug
	document.ExportInfo.ExportedAt = exportedAt.UTC().Format(time.RFC3339)
	document.ExportInfo.ExportedBy = principal.Username
	document.ExportInfo.DateRange.From = request.From
	document.ExportInfo.DateRange.To = request.To
	document.ExportInfo.TotalEvents = len(events)
	document.ExportInfo.Hash = "sha256:" + hex.EncodeToString(eventHash[:])
	switch request.Format {
	case "json":
		return json.MarshalIndent(document, "", "  ")
	case "csv":
		return renderOrganizationAuditCSV(events)
	case "pdf":
		return renderOrganizationAuditPDF(document)
	default:
		return nil, errors.New("unsupported export format")
	}
}

func renderOrganizationAuditCSV(events []organizationAuditEvent) ([]byte, error) {
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	if err := writer.Write([]string{"id", "org_id", "org_slug", "event_type", "actor_type", "actor_id", "target_type", "target_id", "details", "created_at"}); err != nil {
		return nil, err
	}
	for _, event := range events {
		actorID := ""
		if event.ActorID != nil {
			actorID = strconv.FormatInt(*event.ActorID, 10)
		}
		if err := writer.Write([]string{strconv.FormatInt(event.ID, 10), strconv.FormatInt(event.OrgID, 10), event.OrgSlug, event.EventType, event.ActorType, actorID, event.TargetType, event.TargetID, string(event.Details), event.CreatedAt.UTC().Format(time.RFC3339)}); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	return output.Bytes(), writer.Error()
}

func renderOrganizationAuditPDF(document organizationAuditExportDocument) ([]byte, error) {
	lines := []string{"Organization audit export: " + document.ExportInfo.OrgSlug, "Exported at: " + document.ExportInfo.ExportedAt, "Events: " + strconv.Itoa(document.ExportInfo.TotalEvents), "Events hash: " + document.ExportInfo.Hash, ""}
	for _, event := range document.Events {
		actorID := "-"
		if event.ActorID != nil {
			actorID = strconv.FormatInt(*event.ActorID, 10)
		}
		lines = append(lines, fmt.Sprintf("%s | %s | %s:%s | %s", event.CreatedAt.Format(time.RFC3339), event.EventType, event.ActorType, actorID, string(event.Details)))
	}
	return generateSimplePDF(lines), nil
}

func generateSimplePDF(lines []string) []byte {
	const linesPerPage = 48
	pageCount := (len(lines) + linesPerPage - 1) / linesPerPage
	if pageCount == 0 {
		pageCount = 1
	}
	objects := make([]string, 0, 3+pageCount*2)
	objects = append(objects, "<< /Type /Catalog /Pages 2 0 R >>")
	pageRefs := make([]string, 0, pageCount)
	fontObject := 3 + pageCount*2
	for page := 0; page < pageCount; page++ {
		pageRefs = append(pageRefs, fmt.Sprintf("%d 0 R", 3+page*2))
	}
	objects = append(objects, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(pageRefs, " "), pageCount))
	for page := 0; page < pageCount; page++ {
		pageObject := 3 + page*2
		streamObject := pageObject + 1
		var stream strings.Builder
		stream.WriteString("BT /F1 8 Tf 40 800 Td 11 TL\n")
		start := page * linesPerPage
		end := start + linesPerPage
		if end > len(lines) {
			end = len(lines)
		}
		for _, line := range lines[start:end] {
			line = pdfSafeText(line)
			stream.WriteString("(" + strings.NewReplacer("\\", "\\\\", "(", "\\(", ")", "\\)").Replace(line) + ") Tj T*\n")
		}
		stream.WriteString("ET")
		objects = append(objects,
			fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>", fontObject, streamObject),
			fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream.String()), stream.String()),
		)
	}
	objects = append(objects, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	var output bytes.Buffer
	output.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects)+1)
	for i, object := range objects {
		offsets[i+1] = output.Len()
		fmt.Fprintf(&output, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	xref := output.Len()
	fmt.Fprintf(&output, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, offset := range offsets[1:] {
		fmt.Fprintf(&output, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&output, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xref)
	return output.Bytes()
}

func pdfSafeText(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '?'
		}
		return r
	}, value)
}

func organizationAuditExportContentType(format string) (string, string) {
	switch format {
	case "json":
		return "application/json; charset=utf-8", "json"
	case "csv":
		return "text/csv; charset=utf-8", "csv"
	case "pdf":
		return "application/pdf", "pdf"
	default:
		return "", ""
	}
}

func (s *Server) listOrganizationAuditEvents(ctx context.Context, orgID int64, r *http.Request) ([]organizationAuditEvent, string, error) {
	query := r.URL.Query()
	limit := 50
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			return nil, "", errInvalidOrganizationAuditFilter
		}
		limit = parsed
	}
	conditions := []string{"org_id=?"}
	args := []any{orgID}
	conditions = append(conditions, "event_type<>'org.audit_export_created'")
	if raw := query.Get("from"); raw != "" {
		stamp, _, err := parseOrgAuditDate(raw, false)
		if err != nil {
			return nil, "", errInvalidOrganizationAuditFilter
		}
		conditions = append(conditions, "created_at>=?")
		args = append(args, stamp)
	}
	if raw := query.Get("to"); raw != "" {
		stamp, exclusive, err := parseOrgAuditDate(raw, true)
		if err != nil {
			return nil, "", errInvalidOrganizationAuditFilter
		}
		operator := "<="
		if exclusive {
			operator = "<"
		}
		conditions = append(conditions, "created_at"+operator+"?")
		args = append(args, stamp)
	}
	for _, filter := range []struct{ name, column string }{{"event_type", "event_type"}} {
		if value := strings.TrimSpace(query.Get(filter.name)); value != "" {
			if len(value) > 200 {
				return nil, "", errInvalidOrganizationAuditFilter
			}
			conditions = append(conditions, filter.column+"=?")
			args = append(args, value)
		}
	}
	if target := strings.TrimSpace(query.Get("target")); target != "" {
		if len(target) > 200 {
			return nil, "", errInvalidOrganizationAuditFilter
		}
		conditions = append(conditions, "(target_type=? OR target_id=?)")
		args = append(args, target, target)
	}
	if actor := strings.TrimSpace(query.Get("actor")); actor != "" {
		if len(actor) > 100 {
			return nil, "", errInvalidOrganizationAuditFilter
		}
		if actorID, err := strconv.ParseInt(actor, 10, 64); err == nil {
			conditions = append(conditions, "actor_id=?")
			args = append(args, actorID)
		} else {
			conditions = append(conditions, "actor_type=?")
			args = append(args, actor)
		}
	}
	if search := strings.TrimSpace(query.Get("q")); search != "" {
		if len(search) > 200 {
			return nil, "", errInvalidOrganizationAuditFilter
		}
		pattern := "%" + search + "%"
		conditions = append(conditions, "(event_type LIKE ? OR actor_type LIKE ? OR target_type LIKE ? OR target_id LIKE ? OR details LIKE ?)")
		args = append(args, pattern, pattern, pattern, pattern, pattern)
	}
	if cursor := query.Get("cursor"); cursor != "" {
		createdAt, id, err := parseOrgAuditCursor(cursor)
		if err != nil {
			return nil, "", errInvalidOrganizationAuditFilter
		}
		conditions = append(conditions, "(created_at<? OR (created_at=? AND id<?))")
		args = append(args, createdAt, createdAt, id)
	}
	args = append(args, limit+1)
	statement := `SELECT id,org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at FROM org_audit_events WHERE ` + strings.Join(conditions, " AND ") + ` ORDER BY created_at DESC,id DESC LIMIT ?`
	items := make([]organizationAuditEvent, 0, limit+1)
	err := usersRows(ctx, s.db, s.profileQuery(statement), args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item organizationAuditEvent
			var actorID sql.NullInt64
			var details string
			var createdAt int64
			if err := rows.Scan(&item.ID, &item.OrgID, &item.OrgSlug, &item.EventType, &item.ActorType, &actorID, &item.TargetType, &item.TargetID, &details, &createdAt); err != nil {
				return err
			}
			if actorID.Valid {
				item.ActorID = &actorID.Int64
			}
			if !json.Valid([]byte(details)) {
				details = `{}`
			}
			item.Details = json.RawMessage(details)
			item.CreatedAt = time.Unix(createdAt, 0).UTC()
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > limit {
		last := items[limit-1]
		next = encodeOrgAuditCursor(last.CreatedAt.Unix(), last.ID)
		items = items[:limit]
	}
	return items, next, nil
}

func (s *Server) recentOrganizationAuditEvents(ctx context.Context, orgID int64) ([]organizationAuditEvent, error) {
	events := make([]organizationAuditEvent, 0, 5)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,event_type,created_at FROM org_audit_events WHERE org_id=? AND event_type<>'org.audit_export_created' ORDER BY created_at DESC,id DESC LIMIT 5`), []any{orgID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var event organizationAuditEvent
			var createdAt int64
			if err := rows.Scan(&event.ID, &event.EventType, &createdAt); err != nil {
				return err
			}
			event.CreatedAt = time.Unix(createdAt, 0).UTC()
			events = append(events, event)
		}
		return rows.Err()
	})
	return events, err
}

func (s *Server) organizationAuditRetention(ctx context.Context, orgID int64) (organizationAuditRetention, error) {
	retention := organizationAuditRetention{RetentionDays: defaultOrgAuditRetentionDays, MinimumDays: minimumOrgAuditRetentionDays}
	var days int
	var updatedAt int64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT retention_days,updated_at FROM org_audit_settings WHERE org_id=?`), orgID).Scan(&days, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return retention, nil
	}
	if err != nil {
		return organizationAuditRetention{}, err
	}
	if days < minimumOrgAuditRetentionDays || days > maximumOrgAuditRetentionDays {
		return organizationAuditRetention{}, fmt.Errorf("invalid stored audit retention")
	}
	retention.RetentionDays = days
	retention.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return retention, nil
}

func (s *Server) cleanupOrganizationAuditEvents(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil
	}
	orgIDs := make([]int64, 0)
	err := usersRows(ctx, s.db, `SELECT DISTINCT org_id FROM org_audit_events ORDER BY org_id`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var orgID int64
			if err := rows.Scan(&orgID); err != nil {
				return err
			}
			orgIDs = append(orgIDs, orgID)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	var removed int64
	for _, orgID := range orgIDs {
		retention, err := s.organizationAuditRetention(ctx, orgID)
		if err != nil {
			return err
		}
		cutoff := now.AddDate(0, 0, -retention.RetentionDays).Unix()
		result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM org_audit_events WHERE org_id=? AND created_at<?`), orgID, cutoff)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		removed += count
	}
	if removed > 0 {
		logger.Audit("org.audit_retention_cleanup", "system", map[string]any{"source": "scheduler", "deleted_events": removed, "organizations": len(orgIDs)})
	}
	return nil
}

func parseOrgAuditDate(value string, end bool) (int64, bool, error) {
	if parsed, err := time.Parse("2006-01-02", value); err == nil {
		parsed = parsed.UTC()
		if end {
			return parsed.AddDate(0, 0, 1).Unix(), true, nil
		}
		return parsed.Unix(), false, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return 0, false, err
	}
	return parsed.UTC().Unix(), false, nil
}

func encodeOrgAuditCursor(createdAt, id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(createdAt, 10) + ":" + strconv.FormatInt(id, 10)))
}

func parseOrgAuditCursor(cursor string) (int64, int64, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, 0, err
	}
	parts := strings.Split(string(decoded), ":")
	if len(parts) != 2 {
		return 0, 0, errors.New("invalid cursor")
	}
	createdAt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || createdAt < 0 {
		return 0, 0, errors.New("invalid cursor time")
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id < 1 {
		return 0, 0, errors.New("invalid cursor id")
	}
	return createdAt, id, nil
}
