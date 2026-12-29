package server

import (
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) handleAdminSecurityThanks(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusBadRequest, "The form expired. Reload the page and try again.")
			return
		}
		id := r.FormValue("tracking_id")
		if !validSecurityTrackingID(id) {
			s.writeFailure(w, r, http.StatusBadRequest, "Select a valid acknowledgment.")
			return
		}
		credit := strings.TrimSpace(r.FormValue("credit"))
		handle := strings.TrimSpace(r.FormValue("handle"))
		visible := r.FormValue("visible")
		order, err := strconv.Atoi(r.FormValue("sort_order"))
		if credit == "" || len([]rune(credit)) > 120 || len([]rune(handle)) > 120 || (visible != "true" && visible != "false") || err != nil || order < 0 || order > 1000000 {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter a credit name, optional handle, visibility, and sort order from 0 to 1000000.")
			return
		}
		var handleValue any
		if handle != "" {
			handleValue = handle
		}
		result, err := serverExec(r.Context(), s.db, s.profileQuery(`UPDATE security_thanks SET credit=?,handle=?,visible=?,sort_order=? WHERE tracking_id=?`), credit, handleValue, visible == "true", order, id)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Acknowledgment could not be updated.")
			return
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			s.writeFailure(w, r, http.StatusNotFound, "Acknowledgment not found.")
			return
		}
		actor := "admin"
		if s.auth != nil {
			if principal, ok := s.auth.Authenticate(r); ok {
				actor = principal.Username
			}
		}
		s.auditRequest(r, "security.thanks_updated", actor, map[string]interface{}{"tracking_id": id, "visible": visible == "true", "sort_order": order})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/thanks", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
		return
	}
	data := adminPageData{
		Title: "Security acknowledgments", Lead: "Manage public researcher acknowledgments and preserve the researcher's credit preference.",
		SectionTitle: "Acknowledgments", Headers: []string{"Tracking ID", "Researcher", "Handle", "Severity", "Disclosure date", "Visibility", "Order"}, ListEmpty: "No disclosed acknowledgments are available.",
	}
	err := serverRows(r.Context(), s.db, s.profileQuery(`SELECT tracking_id,credit,COALESCE(handle,''),severity,disclosed_on,visible,sort_order FROM security_thanks ORDER BY sort_order,disclosed_on DESC`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id, credit, handle, severity, date string
			var visible bool
			var order int
			if err := rows.Scan(&id, &credit, &handle, &severity, &date, &visible, &order); err != nil {
				return err
			}
			state := "Hidden"
			if visible {
				state = "Visible"
			}
			data.Rows = append(data.Rows, []string{id, credit, handle, severity, date, state, strconv.Itoa(order)})
			data.AdditionalForms = append(data.AdditionalForms, adminForm{Heading: credit + " (" + id + ")", Action: r.URL.Path, Submit: "Save acknowledgment", Fields: []adminFormField{
				{Name: "tracking_id", Type: "hidden", Value: id},
				{Name: "credit", Label: "Public credit", Value: credit, Required: true},
				{Name: "handle", Label: "Public handle", Value: handle},
				{Name: "visible", Label: "Public visibility", Options: []formOption{{Value: "true", Label: "Visible", Selected: visible}, {Value: "false", Label: "Hidden", Selected: !visible}}},
				{Name: "sort_order", Label: "Sort order (lower values appear first)", Value: strconv.Itoa(order), Type: "number", Required: true},
			}})
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Acknowledgments could not be read.")
		return
	}
	s.renderAdminPage(w, r, data)
}

func validSecurityTrackingID(id string) bool {
	if len(id) != 20 || !strings.HasPrefix(id, "sec_") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(id, "sec_"))
	return err == nil
}
