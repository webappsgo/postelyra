package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

var complianceStandards = []string{"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"}

//go:embed compliance_inventory.json
var complianceInventoryJSON []byte

type complianceControlDef struct {
	Standard    string `json:"standard"`
	Label       string `json:"label"`
	Owner       string `json:"owner"`
	Requirement string `json:"requirement"`
}
type complianceControl struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Status      string `json:"status"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}
type complianceFinding struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}
type complianceStandardAssessment struct {
	Standard string              `json:"standard"`
	Enabled  bool                `json:"enabled"`
	Score    *int                `json:"score"`
	Controls []complianceControl `json:"controls"`
	Findings []complianceFinding `json:"findings"`
}

func (s *Server) handleAdminCompliancePage(w http.ResponseWriter, r *http.Request) {
	rows := make([][]string, 0, len(complianceStandards))
	for _, standard := range complianceStandards {
		state := "Disabled"
		if s.cfg.Server.Compliance[standard] {
			state = "Enabled"
		}
		rows = append(rows, []string{standard, state, ""})
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Compliance standard setting saved."
	}
	assessments := s.complianceAssessments()
	findings := [][]string{}
	for _, standard := range assessments {
		if standard.Score == nil {
			continue
		}
		for _, finding := range standard.Findings {
			findings = append(findings, []string{standard.Standard, finding.ID, finding.Severity, finding.Evidence, finding.Remediation})
		}
	}
	data := adminPageData{
		Title: "Compliance", Lead: "Implementation checklist only; this dashboard does not certify legal compliance.", SectionTitle: "Compliance standards",
		Headers: []string{"Standard", "State", "Score"}, Rows: rows, Message: message,
		ListEmpty:     "No compliance standards are defined.",
		Fields:        []pageField{{Label: "Control findings", Value: "Each score uses the product-enforced controls from the versioned AI.md inventory."}},
		Cards:         []pageCard{{ID: "breaches", Title: "Breach log", Body: []string{"Review breach records and their status history."}, URL: "/server/" + s.cfg.Server.AdminPath + "/compliance/breaches"}},
		SecondaryForm: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/compliance/report", Submit: "Generate report", Fields: []adminFormField{{Name: "standard", Label: "Standard (optional)", Options: auditOptions("", append([]string{""}, complianceStandards...))}}},
		Form: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/compliance/standards", Submit: "Save standard", Fields: []adminFormField{
			{Name: "standard", Label: "Standard", Options: auditOptions("gdpr", complianceStandards)},
			{Name: "enabled", Label: "State", Options: auditOptions("false", []string{"true", "false"})},
		}},
	}
	for i := range rows {
		rows[i][2] = assessmentScore(assessments, rows[i][0])
	}
	for _, finding := range findings {
		data.Cards = append(data.Cards, pageCard{ID: "finding-" + finding[1], Title: finding[0] + " · " + finding[1] + " · " + finding[2], Body: []string{"Evidence: " + finding[3], "Remediation: " + finding[4]}})
	}
	for _, report := range s.recentComplianceReports() {
		data.Cards = append(data.Cards, pageCard{ID: "report-" + report[0], Title: "Compliance report " + report[0], Body: []string{"Status: " + report[1]}, URL: "/server/" + s.cfg.Server.AdminPath + "/compliance/report/" + report[0]})
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminComplianceForm(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
		return
	}
	standard := strings.TrimSpace(r.FormValue("standard"))
	enabled := r.FormValue("enabled")
	if !isComplianceStandard(standard) || enabled != "true" && enabled != "false" {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
		return
	}
	principal, _ := s.auth.Authenticate(r)
	if err := s.setComplianceStandard(standard, enabled == "true", principal.Username, r); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, i18n.Translate(lang, "errors.internal"))
		return
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/compliance?saved=1&lang="+url.QueryEscape(lang), http.StatusSeeOther)
}

func (s *Server) handleAdminComplianceStandardsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"standards": s.complianceState()}})
		return
	}
	var input struct {
		Standard string `json:"standard"`
		Enabled  *bool  `json:"enabled"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "The compliance standard request is invalid."})
		return
	}
	if input.Enabled == nil || !isComplianceStandard(input.Standard) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "The compliance standard request is invalid."})
		return
	}
	if err := s.setComplianceStandard(input.Standard, *input.Enabled, principal.Username, r); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "INTERNAL_ERROR", "message": "The compliance standard could not be saved."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"standards": s.complianceState()}})
}

func (s *Server) setComplianceStandard(standard string, enabled bool, actor string, r *http.Request) error {
	previous := s.cfg.Server.Compliance[standard]
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return err
		}
		if candidate.Server.Compliance == nil {
			candidate.Server.Compliance = map[string]bool{}
		}
		candidate.Server.Compliance[standard] = enabled
		if err := s.persistClusterConfigSnapshot(r.Context(), candidate, actor); err != nil {
			return err
		}
	} else {
		if err := config.UpdateComplianceStandard(standard, enabled); err != nil {
			return err
		}
		if s.cfg.Server.Compliance == nil {
			s.cfg.Server.Compliance = map[string]bool{}
		}
		s.cfg.Server.Compliance[standard] = enabled
	}
	if previous != enabled {
		event := "compliance.standard_disabled"
		if enabled {
			event = "compliance.standard_enabled"
		}
		s.auditRequest(r, event, actor, map[string]any{"standard": standard, "previous": previous, "enabled": enabled, "source_ip": profileClientIP(r), "user_agent": complianceUserAgent(r)})
	}
	return nil
}

func (s *Server) complianceState() []map[string]any {
	state := make([]map[string]any, 0, len(complianceStandards))
	for _, standard := range complianceStandards {
		state = append(state, map[string]any{"standard": standard, "enabled": s.cfg.Server.Compliance[standard]})
	}
	return state
}

func isComplianceStandard(standard string) bool {
	for _, candidate := range complianceStandards {
		if standard == candidate {
			return true
		}
	}
	return false
}

func (s *Server) complianceAssessments() []complianceStandardAssessment {
	var inventory []complianceControlDef
	if json.Unmarshal(complianceInventoryJSON, &inventory) != nil {
		return nil
	}
	result := make([]complianceStandardAssessment, 0, len(complianceStandards))
	for _, standard := range complianceStandards {
		assessment := complianceStandardAssessment{Standard: standard, Enabled: s.cfg.Server.Compliance[standard], Controls: []complianceControl{}, Findings: []complianceFinding{}}
		if !assessment.Enabled {
			result = append(result, assessment)
			continue
		}
		passed, partial, failed := 0, 0, 0
		for _, def := range inventory {
			if def.Standard != standard {
				continue
			}
			id := standard + "/" + controlIDPart(def.Label)
			control := complianceControl{ID: id, Label: def.Label, Status: "not_assessed", Evidence: "No deterministic runtime check is defined for this control.", Remediation: def.Requirement}
			if def.Owner == "operator" {
				control.Status = "operator"
				control.Evidence = "Operator-owned control; excluded from the product score."
			}
			if def.Owner == "not_applicable" {
				control.Status = "not_applicable"
				control.Evidence = "The control is marked not applicable in the versioned inventory."
			}
			if status, evidence, remediation, assessed := s.evaluateComplianceControl(def); assessed {
				control.Status, control.Evidence, control.Remediation = status, evidence, remediation
				switch status {
				case "pass":
					passed++
				case "partial":
					partial++
				case "fail":
					failed++
				}
				if status == "partial" || status == "fail" {
					severity := "medium"
					if status == "fail" {
						severity = "high"
					}
					assessment.Findings = append(assessment.Findings, complianceFinding{ID: id, Severity: severity, Evidence: evidence, Remediation: remediation})
				}
			}
			assessment.Controls = append(assessment.Controls, control)
		}
		denominator := passed + partial + failed
		if denominator > 0 {
			score := (100*passed + 50*partial + denominator/2) / denominator
			assessment.Score = &score
		}
		sort.Slice(assessment.Findings, func(i, j int) bool {
			if assessment.Findings[i].Severity != assessment.Findings[j].Severity {
				return assessment.Findings[i].Severity == "high"
			}
			return assessment.Findings[i].ID < assessment.Findings[j].ID
		})
		result = append(result, assessment)
	}
	return result
}

func (s *Server) evaluateComplianceControl(control complianceControlDef) (string, string, string, bool) {
	label := strings.ToLower(control.Label)
	switch {
	case strings.Contains(label, "privacy policy"), strings.Contains(label, "privacy notice"):
		return "pass", "route:/server/privacy", "Review the privacy policy content in the privacy administration page.", true
	case strings.Contains(label, "cookie consent"), label == "consent":
		if s.cfg.Server.Privacy.Consent.ShowUntilAcknowledged {
			return "pass", "server.privacy.consent.show_until_acknowledged", "Keep the consent banner enabled in privacy settings.", true
		}
		return "fail", "server.privacy.consent.show_until_acknowledged=false", "Enable the consent banner in privacy settings.", true
	case strings.Contains(label, "consent tracking"):
		return "pass", "audit_event:compliance.consent_updated", "Keep consent changes logged.", true
	case strings.Contains(label, "opt-out of sale"):
		if s.cfg.Server.Privacy.Data.Sold {
			return "pass", "server.privacy.data.sold=true; route:/server/ccpa", "Keep the opt-out route enabled.", true
		}
		return "pass", "server.privacy.data.sold=false", "Keep the truthful no-sale notice current.", true
	case strings.Contains(label, "dpo contact"), strings.Contains(label, "dpo requirement"):
		if strings.TrimSpace(s.cfg.Server.Contact.DPO.Email) != "" || strings.TrimSpace(s.cfg.Server.Contact.DPO.Name) != "" {
			return "pass", "server.contact.dpo", "Keep the DPO contact current.", true
		}
		return "fail", "server.contact.dpo.empty", "Configure the DPO contact in server contact settings.", true
	case strings.Contains(label, "data export"), strings.Contains(label, "data disclosure"), strings.Contains(label, "access rights"), strings.Contains(label, "data subject rights"):
		return "not_assessed", "route availability is not represented by a health check", "Enable and verify the data export route.", false
	default:
		return "not_assessed", "No deterministic runtime check is defined for this control.", control.Requirement, false
	}
}

func controlIDPart(label string) string {
	var out strings.Builder
	separator := false
	for _, r := range strings.ToLower(label) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			out.WriteRune(r)
			separator = false
		} else if !separator && out.Len() > 0 {
			out.WriteByte('-')
			separator = true
		}
	}
	return strings.Trim(out.String(), "-")
}

func assessmentScore(assessments []complianceStandardAssessment, name string) string {
	for _, assessment := range assessments {
		if assessment.Standard == name {
			if assessment.Score == nil {
				return "Not assessed"
			}
			return fmt.Sprintf("%d%%", *assessment.Score)
		}
	}
	return "—"
}

func (s *Server) handleAdminComplianceAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Authentication is required."})
		return
	}
	base := "/api/" + s.apiVersion() + "/server/" + s.cfg.Server.AdminPath + "/compliance"
	switch {
	case r.URL.Path == base && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"standards": s.complianceAssessments()}})
	case r.URL.Path == base+"/report" && r.Method == http.MethodPost:
		var input struct {
			Standard string `json:"standard"`
		}
		if r.ContentLength != 0 && !decodeProfileJSON(w, r, &input) {
			writeComplianceError(w, 422, "VALIDATION_FAILED", "The report request is invalid.")
			return
		}
		input.Standard = strings.TrimSpace(input.Standard)
		if input.Standard != "" && !isComplianceStandard(input.Standard) {
			writeComplianceError(w, 422, "VALIDATION_FAILED", "The requested standard is not supported.")
			return
		}
		id, err := randomOpaqueID(16)
		if err != nil {
			writeComplianceError(w, 500, "INTERNAL_ERROR", "The report could not be queued.")
			return
		}
		if s.db == nil || !s.db.HasServerStore() {
			writeComplianceError(w, 500, "INTERNAL_ERROR", "The report could not be queued.")
			return
		}
		_, err = serverExec(r.Context(), s.db, s.profileQuery(`INSERT INTO compliance_reports(id,status,standard,created_at,snapshot) VALUES(?,?,?,?,?)`), id, "queued", input.Standard, time.Now().UTC(), "")
		if err != nil {
			writeComplianceError(w, 500, "INTERNAL_ERROR", "The report could not be queued.")
			return
		}
		go s.completeComplianceReport(context.Background(), r, id, input.Standard, principal.Username)
		w.Header().Set("Location", base+"/report/"+id)
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"report_id": id}})
	case strings.HasPrefix(r.URL.Path, base+"/report/") && r.Method == http.MethodGet:
		if s.db == nil || !s.db.HasServerStore() {
			writeComplianceError(w, 500, "INTERNAL_ERROR", "The report store is unavailable.")
			return
		}
		id := chi.URLParam(r, "report_id")
		if id == "" {
			id = path.Base(r.URL.Path)
		}
		var status, snapshot string
		err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT status,snapshot FROM compliance_reports WHERE id=?`), id).Scan(&status, &snapshot)
		if err != nil {
			writeComplianceError(w, 404, "NOT_FOUND", "The report was not found.")
			return
		}
		if status != "ready" {
			writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"report_id": id, "status": status}})
			return
		}
		var data any
		if json.Unmarshal([]byte(snapshot), &data) != nil {
			writeComplianceError(w, 500, "INTERNAL_ERROR", "The report snapshot could not be read.")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": data})
	case r.URL.Path == base+"/breaches" && r.Method == http.MethodPost:
		s.createComplianceBreach(w, r, principal.Username)
	case strings.HasPrefix(r.URL.Path, base+"/breaches/") && r.Method == http.MethodPatch:
		if s.db == nil || !s.db.HasServerStore() {
			writeComplianceError(w, 500, "INTERNAL_ERROR", "The breach store is unavailable.")
			return
		}
		s.updateComplianceBreach(w, r, chi.URLParam(r, "breach_id"), principal.Username)
	case r.URL.Path == base+"/audit" && r.Method == http.MethodGet:
		s.complianceAuditAPI(w, r)
	default:
		writeComplianceError(w, http.StatusNotFound, "NOT_FOUND", "The compliance API route was not found.")
	}
}

func (s *Server) completeComplianceReport(ctx context.Context, request *http.Request, id, standard, actor string) {
	assessments := s.complianceAssessments()
	selected := []complianceStandardAssessment{}
	for _, a := range assessments {
		if standard == "" || a.Standard == standard {
			selected = append(selected, a)
		}
	}
	scores := map[string]*int{}
	findings := []complianceFinding{}
	for _, a := range selected {
		scores[a.Standard] = a.Score
		findings = append(findings, a.Findings...)
	}
	snapshot, err := json.Marshal(map[string]any{"id": id, "generated_at": time.Now().UTC().Format(time.RFC3339), "standards": selected, "scores": scores, "findings": findings})
	if err != nil {
		return
	}
	if _, err = serverExec(ctx, s.db, s.profileQuery(`UPDATE compliance_reports SET status=?,snapshot=? WHERE id=? AND status=?`), "ready", string(snapshot), id, "queued"); err == nil {
		s.auditRequest(request, "compliance.report_generated", actor, map[string]any{"report_id": id, "standard": standard, "target_type": "compliance_report", "target_id": id})
	}
}

func (s *Server) createComplianceBreach(w http.ResponseWriter, r *http.Request, actor string) {
	var in struct {
		OccurredAt      string   `json:"occurred_at"`
		DiscoveredAt    string   `json:"discovered_at"`
		Categories      []string `json:"categories"`
		AffectedCount   int64    `json:"affected_count"`
		Description     string   `json:"description"`
		Containment     string   `json:"containment"`
		Severity        string   `json:"severity"`
		Type            string   `json:"type"`
		Summary         string   `json:"summary"`
		DetectionMethod string   `json:"detection_method"`
	}
	if !decodeProfileJSON(w, r, &in) {
		writeComplianceError(w, 422, "VALIDATION_FAILED", "The breach request is invalid.")
		return
	}
	occurred, e1 := time.Parse(time.RFC3339, in.OccurredAt)
	discovered, e2 := time.Parse(time.RFC3339, in.DiscoveredAt)
	if e1 != nil || e2 != nil || occurred.Location() != time.UTC || discovered.Location() != time.UTC || in.AffectedCount < 0 || len(in.Description) > 10000 || len(in.Containment) > 5000 || len(in.Categories) > 32 || strings.TrimSpace(in.Description) == "" {
		writeComplianceError(w, 422, "VALIDATION_FAILED", "The breach request is invalid.")
		return
	}
	categories := []string{}
	for _, category := range in.Categories {
		value := strings.TrimSpace(category)
		if value == "" || len(value) > 100 || strings.ContainsAny(value, "\r\n\x00") {
			writeComplianceError(w, 422, "VALIDATION_FAILED", "The breach categories are invalid.")
			return
		}
		categories = append(categories, value)
	}
	encoded, _ := json.Marshal(categories)
	id, err := randomOpaqueID(16)
	if err != nil {
		writeComplianceError(w, 500, "INTERNAL_ERROR", "The breach could not be saved.")
		return
	}
	if s.db == nil || !s.db.HasServerStore() {
		writeComplianceError(w, 500, "INTERNAL_ERROR", "The breach could not be saved.")
		return
	}
	now := time.Now().UTC()
	_, err = serverExec(r.Context(), s.db, s.profileQuery(`INSERT INTO compliance_breaches(id,occurred_at,discovered_at,categories,affected_count,description,containment,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`), id, occurred.UTC().Format(time.RFC3339), discovered.UTC().Format(time.RFC3339), string(encoded), in.AffectedCount, in.Description, in.Containment, "detected", now, now)
	if err != nil {
		writeComplianceError(w, 500, "INTERNAL_ERROR", "The breach could not be saved.")
		return
	}
	s.auditRequest(r, "compliance.breach_reported", actor, map[string]any{"breach_id": id, "status": "detected", "affected_count": in.AffectedCount, "categories": categories, "source_ip": profileClientIP(r), "user_agent": complianceUserAgent(r)})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"breach_id": id, "status": "detected"}})
}

func (s *Server) updateComplianceBreach(w http.ResponseWriter, r *http.Request, id, actor string) {
	var in struct {
		Status      string `json:"status"`
		Containment string `json:"containment"`
	}
	if !decodeProfileJSON(w, r, &in) || !validBreachStatus(in.Status) || len(in.Containment) > 5000 {
		writeComplianceError(w, 422, "VALIDATION_FAILED", "The breach update is invalid.")
		return
	}
	var previous string
	err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT status FROM compliance_breaches WHERE id=?`), id).Scan(&previous)
	if err != nil {
		writeComplianceError(w, 404, "NOT_FOUND", "The breach was not found.")
		return
	}
	_, err = serverExec(r.Context(), s.db, s.profileQuery(`UPDATE compliance_breaches SET status=?,containment=?,updated_at=? WHERE id=?`), in.Status, in.Containment, time.Now().UTC(), id)
	if err != nil {
		writeComplianceError(w, 500, "INTERNAL_ERROR", "The breach could not be updated.")
		return
	}
	s.auditRequest(r, "compliance.breach_status_changed", actor, map[string]any{"breach_id": id, "old_status": previous, "new_status": in.Status, "source_ip": profileClientIP(r), "user_agent": complianceUserAgent(r)})
	writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]string{"breach_id": id, "status": in.Status}})
}

func validBreachStatus(value string) bool {
	switch value {
	case "detected", "investigating", "contained", "notifying", "remediated", "resolved":
		return true
	}
	return false
}

func (s *Server) complianceAuditAPI(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			writeComplianceError(w, 422, "VALIDATION_FAILED", "The audit limit must be between 1 and 100.")
			return
		}
		limit = n
	}
	offset := 0
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeComplianceError(w, 422, "VALIDATION_FAILED", "The audit cursor is invalid.")
			return
		}
		offset = n
	}
	event := strings.TrimSpace(r.URL.Query().Get("event"))
	afterRaw, beforeRaw := r.URL.Query().Get("after"), r.URL.Query().Get("before")
	var after, before time.Time
	var err error
	if afterRaw != "" {
		after, err = time.Parse(time.RFC3339, afterRaw)
		if err != nil {
			writeComplianceError(w, 422, "VALIDATION_FAILED", "The time bound is invalid.")
			return
		}
	}
	if beforeRaw != "" {
		before, err = time.Parse(time.RFC3339, beforeRaw)
		if err != nil {
			writeComplianceError(w, 422, "VALIDATION_FAILED", "The time bound is invalid.")
			return
		}
	}
	entries, _, err := logger.ReadLogAt(s.logDirectory, s.auditLogFile(), 500, 0, "compliance.", s.auditLogFile())
	if err != nil {
		writeComplianceError(w, 500, "INTERNAL_ERROR", "The compliance audit log could not be read.")
		return
	}
	result := []map[string]any{}
	for _, line := range entries {
		var raw map[string]any
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		name := auditString(raw["event"])
		if event != "" && name != event {
			continue
		}
		stamp, _ := time.Parse(time.RFC3339, auditString(raw["time"]))
		if !after.IsZero() && !stamp.After(after) || !before.IsZero() && !stamp.Before(before) {
			continue
		}
		entry := map[string]any{"event": name, "timestamp": stamp.UTC().Format(time.RFC3339), "actor": auditString(raw["actor"]), "source_ip": auditString(raw["source_ip"]), "user_agent": auditString(raw["user_agent"]), "details": redactComplianceEvent(raw)}
		result = append(result, entry)
	}
	if offset > len(result) {
		offset = len(result)
	}
	end := min(offset+limit, len(result))
	next := ""
	if end < len(result) {
		next = strconv.Itoa(end)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"entries": result[offset:end], "next_cursor": next}})
}

func randomOpaqueID(n int) (string, error) {
	var b [32]byte
	if n > len(b) {
		return "", fmt.Errorf("invalid ID size")
	}
	if _, err := rand.Read(b[:n]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:n]), nil
}
func complianceUserAgent(r *http.Request) string {
	value := r.UserAgent()
	if len(value) > 512 {
		return value[:512]
	}
	return value
}
func redactComplianceEvent(raw map[string]any) map[string]any {
	out := map[string]any{}
	for key, value := range raw {
		lower := strings.ToLower(key)
		if key == "time" || key == "event" || key == "actor" || key == "source_ip" || key == "user_agent" {
			continue
		}
		if strings.Contains(lower, "email") || strings.Contains(lower, "password") || strings.Contains(lower, "token") || strings.Contains(lower, "description") || strings.Contains(lower, "content") || strings.Contains(lower, "contact") || strings.Contains(lower, "ip") {
			continue
		}
		out[key] = value
	}
	return out
}
func writeComplianceError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func (s *Server) handleAdminComplianceBreaches(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasServerStore() {
		s.writeFailure(w, r, 500, "Breach records are unavailable.")
		return
	}
	data := adminPageData{Title: "Compliance breaches", Lead: "Server administrators see aggregate impact only; affected user identities are never shown.", SectionTitle: "Breach history", Headers: []string{"ID", "Occurred", "Discovered", "Affected count", "Categories", "Status", "Details"}}
	err := serverRows(r.Context(), s.db, s.profileQuery(`SELECT id,occurred_at,discovered_at,categories,affected_count,status,created_at FROM compliance_breaches ORDER BY created_at DESC LIMIT 500`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id, occurred, discovered, categories, status string
			var count int64
			var created time.Time
			if rows.Scan(&id, &occurred, &discovered, &categories, &count, &status, &created) == nil {
				data.Rows = append(data.Rows, []string{id, occurred, discovered, fmt.Sprint(count), categories, status, "/server/" + s.cfg.Server.AdminPath + "/compliance/breaches/" + id})
			}
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, 500, "Breach records are unavailable.")
		return
	}
	data.ListEmpty = "No breaches have been reported."
	data.SecondaryForm = &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/compliance/breaches", Submit: "Report breach", Fields: []adminFormField{{Name: "occurred_at", Label: "Occurred at (RFC3339 UTC)"}, {Name: "discovered_at", Label: "Discovered at (RFC3339 UTC)"}, {Name: "categories", Label: "Affected data categories (one per line)", Type: "textarea"}, {Name: "affected_count", Label: "Estimated affected count", Type: "number"}, {Name: "description", Label: "Description", Type: "textarea"}, {Name: "containment", Label: "Containment steps", Type: "textarea"}}}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminComplianceBreach(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "breach_id")
	var occurred, discovered, categories, description, containment, status string
	var count int64
	err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT occurred_at,discovered_at,categories,affected_count,description,containment,status FROM compliance_breaches WHERE id=?`), id).Scan(&occurred, &discovered, &categories, &count, &description, &containment, &status)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The compliance breach was not found.")
		return
	}
	data := adminPageData{Title: "Breach " + id, Lead: "Breach detail; affected people are represented only by aggregate counts.", SectionTitle: "Breach details", Fields: []pageField{{Label: "Occurred", Value: occurred}, {Label: "Discovered", Value: discovered}, {Label: "Affected count", Value: fmt.Sprint(count)}, {Label: "Categories", Value: categories}, {Label: "Description", Value: description}, {Label: "Status", Value: status}}}
	data.Form = &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/compliance/breaches/" + id, Submit: "Save breach update", Fields: []adminFormField{{Name: "status", Label: "Status", Value: status, Options: auditOptions(status, []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"})}, {Name: "containment", Label: "Containment notes", Type: "textarea", Value: containment}}}
	s.renderAdminPage(w, r, data)
}

func (s *Server) recentComplianceReports() [][]string {
	if s.db == nil || !s.db.HasServerStore() {
		return nil
	}
	result := [][]string{}
	_ = serverRows(context.Background(), s.db, `SELECT id,status FROM compliance_reports ORDER BY created_at DESC LIMIT 10`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id, status string
			if rows.Scan(&id, &status) == nil {
				result = append(result, []string{id, status})
			}
		}
		return rows.Err()
	})
	return result
}

func (s *Server) handleAdminComplianceReportForm(w http.ResponseWriter, r *http.Request) {
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	standard := strings.TrimSpace(r.FormValue("standard"))
	if standard != "" && !isComplianceStandard(standard) {
		s.writeFailure(w, r, http.StatusBadRequest, "The selected standard is invalid.")
		return
	}
	id, err := randomOpaqueID(16)
	if err != nil || s.db == nil || !s.db.HasServerStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The report could not be queued.")
		return
	}
	_, err = serverExec(r.Context(), s.db, s.profileQuery(`INSERT INTO compliance_reports(id,status,standard,created_at,snapshot) VALUES(?,?,?,?,?)`), id, "queued", standard, time.Now().UTC(), "")
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The report could not be queued.")
		return
	}
	principal, _ := s.auth.Authenticate(r)
	go s.completeComplianceReport(context.Background(), r, id, standard, principal.Username)
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/compliance/report/"+id, http.StatusSeeOther)
}

func (s *Server) handleAdminComplianceReportPage(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "report_id")
	var status, snapshot string
	err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT status,snapshot FROM compliance_reports WHERE id=?`), id).Scan(&status, &snapshot)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The compliance report was not found.")
		return
	}
	fields := []pageField{{Label: "Report ID", Value: id}, {Label: "Status", Value: status}}
	if status == "ready" {
		var parsed map[string]any
		if json.Unmarshal([]byte(snapshot), &parsed) == nil {
			if pretty, err := json.MarshalIndent(parsed, "", "  "); err == nil {
				fields = append(fields, pageField{Label: "Immutable snapshot", Value: string(pretty)})
			}
		}
	}
	s.renderAdminPage(w, r, adminPageData{Title: "Compliance report", Lead: "Read-only immutable assessment snapshot.", SectionTitle: "Report", Fields: fields})
}

func (s *Server) handleAdminComplianceBreachForm(w http.ResponseWriter, r *http.Request) {
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	categories := splitLines(r.FormValue("categories"))
	count, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("affected_count")), 10, 64)
	occurred, e1 := time.Parse(time.RFC3339, r.FormValue("occurred_at"))
	discovered, e2 := time.Parse(time.RFC3339, r.FormValue("discovered_at"))
	description := strings.TrimSpace(r.FormValue("description"))
	containment := strings.TrimSpace(r.FormValue("containment"))
	if err != nil || count < 0 || e1 != nil || e2 != nil || occurred.Location() != time.UTC || discovered.Location() != time.UTC || len(description) == 0 || len(description) > 10000 || len(containment) > 5000 || len(categories) > 32 {
		s.writeFailure(w, r, http.StatusBadRequest, "The breach details are invalid.")
		return
	}
	encoded, _ := json.Marshal(categories)
	id, err := randomOpaqueID(16)
	if err != nil || s.db == nil || !s.db.HasServerStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The breach could not be saved.")
		return
	}
	now := time.Now().UTC()
	_, err = serverExec(r.Context(), s.db, s.profileQuery(`INSERT INTO compliance_breaches(id,occurred_at,discovered_at,categories,affected_count,description,containment,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`), id, occurred.UTC().Format(time.RFC3339), discovered.UTC().Format(time.RFC3339), string(encoded), count, description, containment, "detected", now, now)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The breach could not be saved.")
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "compliance.breach_reported", principal.Username, map[string]any{"breach_id": id, "status": "detected", "affected_count": count, "categories": categories})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/compliance/breaches/"+id, http.StatusSeeOther)
}

func (s *Server) handleAdminComplianceBreachUpdateForm(w http.ResponseWriter, r *http.Request) {
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	id := chi.URLParam(r, "breach_id")
	status := r.FormValue("status")
	containment := r.FormValue("containment")
	if !validBreachStatus(status) || len(containment) > 5000 {
		s.writeFailure(w, r, http.StatusBadRequest, "The breach update is invalid.")
		return
	}
	var previous string
	if err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT status FROM compliance_breaches WHERE id=?`), id).Scan(&previous); err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The compliance breach was not found.")
		return
	}
	_, err := serverExec(r.Context(), s.db, s.profileQuery(`UPDATE compliance_breaches SET status=?,containment=?,updated_at=? WHERE id=?`), status, containment, time.Now().UTC(), id)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The breach could not be updated.")
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "compliance.breach_status_changed", principal.Username, map[string]any{"breach_id": id, "old_status": previous, "new_status": status})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/compliance/breaches/"+id, http.StatusSeeOther)
}
