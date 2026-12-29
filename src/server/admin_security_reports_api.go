package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/logger"
)

type securityReportAPIItem struct {
	TrackingID string    `json:"tracking_id"`
	Severity   string    `json:"severity"`
	Component  string    `json:"component"`
	Status     string    `json:"status"`
	Comment    string    `json:"researcher_comment"`
	Disclosure string    `json:"disclosure_date,omitempty"`
	CVEID      *string   `json:"cve_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type securityReportAPIUpdate struct {
	Status            *string `json:"status"`
	Severity          *string `json:"severity"`
	ResearcherComment *string `json:"researcher_comment"`
	DisclosureDate    *string `json:"disclosure_date"`
	CVEID             *string `json:"cve_id"`
}

func (s *Server) registerSecurityReportAPIRoutes(registry *api.Registry) {
	root := "/api/{api_version}/server/{admin_path}/security/reports"
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: root, OperationID: "listSecurityReports", Summary: "List security reports without encrypted content", Auth: "operator", Listed: false, Response: map[string]any{"data": []securityReportAPIItem{}, "pagination": map[string]any{"page": 1, "limit": 250, "total": 0}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleSecurityReportsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: root + "/{tracking_id}", OperationID: "getSecurityReport", Summary: "Read and audit one security report", Auth: "operator", Listed: false, Response: map[string]any{"data": map[string]any{"tracking_id": "string", "status": "string", "body": map[string]string{}}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleSecurityReportAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: root + "/{tracking_id}", OperationID: "updateSecurityReport", Summary: "Update security report triage state", Auth: "operator", Listed: false, Request: securityReportAPIUpdate{}, Response: map[string]any{"updated": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleSecurityReportAPI)})
}

func (s *Server) handleSecurityReportsAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasServerStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Security report storage is unavailable.", "")
		return
	}
	page, limit, status, ok := securityReportAPIPagination(r)
	if !ok {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_PAGINATION", "Page must be positive, limit must be between 1 and 250, and status must be a supported value.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	where, args := securityReportFilter(status)
	var total int
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM security_reports`+where), args...).Scan(&total); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Security report data is unavailable.", "")
		return
	}
	if (total == 0 && page > 1) || (total > 0 && page-1 > (total-1)/limit) {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_PAGINATION", "The requested page is outside the available results.", "")
		return
	}
	queryArgs := append(append([]any(nil), args...), limit, (page-1)*limit)
	query := `SELECT tracking_id,severity,component,status,researcher_comment,COALESCE(disclosure_date,''),cve_id,created_at,updated_at FROM security_reports` + where + ` ORDER BY created_at DESC,tracking_id DESC LIMIT ? OFFSET ?`
	items := make([]securityReportAPIItem, 0, limit)
	err := serverRows(ctx, s.db, s.profileQuery(query), queryArgs, func(rows *sql.Rows) error {
		for rows.Next() {
			var item securityReportAPIItem
			var cve sql.NullString
			if err := rows.Scan(&item.TrackingID, &item.Severity, &item.Component, &item.Status, &item.Comment, &item.Disclosure, &cve, &item.CreatedAt, &item.UpdatedAt); err != nil {
				return err
			}
			if cve.Valid {
				item.CVEID = &cve.String
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Security report data is unavailable.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items, "pagination": map[string]int{"page": page, "limit": limit, "total": total}})
}

func (s *Server) handleSecurityReportAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasServerStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Security report storage is unavailable.", "")
		return
	}
	id := chi.URLParam(r, "tracking_id")
	if len(id) != 20 || !strings.HasPrefix(id, "sec_") {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested security report could not be found.", "")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.getSecurityReportAPI(w, r, id)
	case http.MethodPatch:
		s.patchSecurityReportAPI(w, r, id)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This request method is not supported.", "")
	}
}

func (s *Server) getSecurityReportAPI(w http.ResponseWriter, r *http.Request, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var encrypted []byte
	var algorithm, severity, component, status, comment, disclosure string
	var cve sql.NullString
	var created, updated time.Time
	err := serverRow(ctx, s.db, s.profileQuery(`SELECT body_enc,body_alg,severity,component,status,researcher_comment,COALESCE(disclosure_date,''),cve_id,created_at,updated_at FROM security_reports WHERE tracking_id=?`), id).Scan(&encrypted, &algorithm, &severity, &component, &status, &comment, &disclosure, &cve, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested security report could not be found.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Security report data is unavailable.", "")
		return
	}
	plain, err := s.decryptSecurityReport(ctx, id, algorithm, encrypted)
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "DECRYPTION_FAILED", "The security report could not be decrypted.", "")
		return
	}
	defer wipeBytes(plain)
	var body map[string]string
	if err := json.Unmarshal(plain, &body); err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INVALID_REPORT", "The security report content is invalid.", "")
		return
	}
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	s.auditRequest(r, "security.report_viewed", principal.Username, map[string]interface{}{"tracking_id": id})
	var cveValue any
	if cve.Valid {
		cveValue = cve.String
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"tracking_id": id, "severity": severity, "component": component, "status": status, "researcher_comment": comment, "disclosure_date": disclosure, "cve_id": cveValue, "created_at": created, "updated_at": updated, "body": body}})
}

func (s *Server) patchSecurityReportAPI(w http.ResponseWriter, r *http.Request, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var patch securityReportAPIUpdate
	if decoder.Decode(&patch) != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The update request is invalid.", "")
		return
	}
	var trailing any
	if !errors.Is(decoder.Decode(&trailing), io.EOF) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The update request is invalid.", "")
		return
	}
	if patch.Status == nil && patch.Severity == nil && patch.ResearcherComment == nil && patch.DisclosureDate == nil && patch.CVEID == nil {
		writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "At least one report field must be provided.", "")
		return
	}
	var oldStatus string
	var oldCVE sql.NullString
	err := serverRow(ctx, s.db, s.profileQuery(`SELECT status,cve_id FROM security_reports WHERE tracking_id=?`), id).Scan(&oldStatus, &oldCVE)
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested security report could not be found.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Security report data is unavailable.", "")
		return
	}
	var currentSeverity, currentComment, currentDisclosure string
	var currentCVE sql.NullString
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT severity,researcher_comment,COALESCE(disclosure_date,''),cve_id FROM security_reports WHERE tracking_id=?`), id).Scan(&currentSeverity, &currentComment, &currentDisclosure, &currentCVE); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Security report data is unavailable.", "")
		return
	}
	if patch.Status != nil {
		oldStatus = strings.TrimSpace(oldStatus)
	} else {
		patch.Status = &oldStatus
	}
	if patch.Severity == nil {
		patch.Severity = &currentSeverity
	}
	if patch.ResearcherComment == nil {
		patch.ResearcherComment = &currentComment
	}
	if patch.DisclosureDate == nil {
		patch.DisclosureDate = &currentDisclosure
	}
	if patch.CVEID == nil {
		value := currentCVE.String
		patch.CVEID = &value
	}
	if len([]rune(*patch.ResearcherComment)) > 2000 || !validSecurityReportSeverity(*patch.Severity) || !validSecurityReportStatus(*patch.Status) {
		writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The report status, severity, or comment is invalid.", "")
		return
	}
	if *patch.DisclosureDate != "" {
		if _, err := time.Parse("2006-01-02", *patch.DisclosureDate); err != nil {
			writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The disclosure date is invalid.", "")
			return
		}
	}
	newCVE := strings.TrimSpace(*patch.CVEID)
	if newCVE != "" && !regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`).MatchString(newCVE) {
		writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The CVE identifier is invalid.", "")
		return
	}
	allowed := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4, "wont_fix": 5}
	if oldStatus == "disclosed" || oldStatus == "wont_fix" || !allowedStatusTransition(allowed, oldStatus, *patch.Status) {
		writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The status transition is invalid.", "")
		return
	}
	closed := any(nil)
	if *patch.Status == "disclosed" || *patch.Status == "wont_fix" {
		closed = time.Now().UTC()
	}
	var cveValue any
	if newCVE != "" {
		cveValue = newCVE
	}
	var changed int64
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE security_reports SET status=?,severity=?,researcher_comment=?,disclosure_date=?,cve_id=?,updated_at=?,closed_at=? WHERE tracking_id=?`), *patch.Status, *patch.Severity, *patch.ResearcherComment, *patch.DisclosureDate, cveValue, time.Now().UTC(), closed, id)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		if *patch.Status == "disclosed" {
			return s.publishSecurityReportAcknowledgment(ctx, tx, id)
		}
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested security report could not be found.", "")
		return
	}
	if err != nil {
		status, code, message := http.StatusServiceUnavailable, "UNAVAILABLE", "The report update could not be saved."
		if *patch.Status == "disclosed" {
			status, code, message = http.StatusInternalServerError, "UPDATE_FAILED", "The report disclosure update could not be completed."
		}
		writeBearerError(w, status, code, message, "")
		return
	}
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	s.auditRequest(r, "security.report_updated", principal.Username, map[string]interface{}{"tracking_id": id, "old_status": oldStatus, "new_status": *patch.Status})
	logger.Security(fmt.Sprintf("security.report_updated tracking_id=%s old_status=%s new_status=%s", id, oldStatus, *patch.Status), "-")
	if newCVE != oldCVE.String && newCVE != "" {
		if err := s.notifySecurityReportCVE(ctx, id, newCVE); err != nil {
			logger.Warn("security report CVE notification failed")
		}
	} else if oldStatus != *patch.Status {
		if err := s.notifySecurityReportStatus(ctx, id, *patch.Status); err != nil {
			logger.Warn("security report status notification failed")
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"updated": true, "tracking_id": id, "status": *patch.Status, "severity": *patch.Severity}})
}

func securityReportAPIPagination(r *http.Request) (int, int, string, bool) {
	page, limit := 1, 250
	if raw := r.URL.Query().Get("page"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			return 0, 0, "", false
		}
		page = parsed
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 250 {
			return 0, 0, "", false
		}
		limit = parsed
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !validSecurityReportStatus(status) {
		return 0, 0, "", false
	}
	return page, limit, status, true
}

func securityReportFilter(status string) (string, []any) {
	if status == "" {
		return "", nil
	}
	return " WHERE status=?", []any{status}
}

func validSecurityReportStatus(status string) bool {
	switch status {
	case "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
		return true
	default:
		return false
	}
}

func validSecurityReportSeverity(severity string) bool {
	switch severity {
	case "critical", "high", "medium", "low", "informational":
		return true
	default:
		return false
	}
}

func (s *Server) publishSecurityReportAcknowledgment(ctx context.Context, tx *sql.Tx, id string) error {
	var preference, credit, severity string
	if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT credit_pref,COALESCE(credit_name,''),severity FROM security_reports WHERE tracking_id=?`), id).Scan(&preference, &credit, &severity); err != nil {
		return err
	}
	if preference == "no" {
		return nil
	}
	if preference == "anon" {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%'`).Scan(&count); err != nil {
			return err
		}
		credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
	}
	_, err := tx.ExecContext(ctx, s.profileQuery(`INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on) VALUES(?,?,?,?) ON CONFLICT(tracking_id) DO NOTHING`), id, credit, severity, time.Now().UTC().Format("2006-01-02"))
	return err
}
