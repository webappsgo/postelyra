package server

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleAdminPrivacyRelayDomains(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Privacy relay-domain storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The relay-domain form is too large or invalid.")
			return
		}
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		now := time.Now().Unix()
		op := r.FormValue("operation")
		switch op {
		case "create":
			domain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(r.FormValue("domain"), ".")))
			if !validPrivacyRelayDomain(domain) {
				s.writeFailure(w, r, http.StatusBadRequest, "Enter a valid fully qualified relay domain.")
				return
			}
			_, err := usersExec(ctx, s.db, s.db.Bind(`INSERT INTO privacy_relay_domains(domain,verified,enabled,created_at,updated_at) VALUES(?,0,0,?,?)`), domain, now, now)
			if err != nil {
				s.writeFailure(w, r, http.StatusConflict, "That relay domain already exists or could not be saved.")
				return
			}
			http.Redirect(w, r, r.URL.Path+"?created=1", http.StatusSeeOther)
			return
		case "verify", "enable", "disable":
			id, err := parsePositiveID(r.FormValue("relay_domain_id"))
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid relay domain.")
				return
			}
			if op == "verify" && r.FormValue("confirm_verified") != "yes" {
				s.writeFailure(w, r, http.StatusBadRequest, "Verify domain control before typing yes to confirm.")
				return
			}
			statement := `UPDATE privacy_relay_domains SET verified=1,updated_at=? WHERE id=?`
			args := []any{now, id}
			if op == "enable" {
				statement = `UPDATE privacy_relay_domains SET enabled=1,updated_at=? WHERE id=? AND verified=1`
				args = []any{now, id}
			}
			if op == "disable" {
				statement = `UPDATE privacy_relay_domains SET enabled=0,updated_at=? WHERE id=?`
				args = []any{now, id}
			}
			result, err := usersExec(ctx, s.db, s.db.Bind(statement), args...)
			if err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, "The relay-domain state could not be changed.")
				return
			}
			affected, _ := result.RowsAffected()
			if affected == 0 {
				s.writeFailure(w, r, http.StatusNotFound, "That verified relay domain was not found.")
				return
			}
			key := op + "d"
			if op == "verify" {
				key = "verified"
			}
			http.Redirect(w, r, r.URL.Path+"?"+key+"=1", http.StatusSeeOther)
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a supported relay-domain operation.")
			return
		}
	}
	data := adminPageData{Title: "Privacy relay domains", Lead: "Manage Postelyra-operated domains used by privacy aliases. Verify domain control before enabling a domain.", SectionTitle: "Relay domains", Headers: []string{"ID", "Domain", "Verified", "Enabled", "Created"}, AdminRoot: "/server/" + s.cfg.Server.AdminPath, Message: queryMessage(r, "created", "The relay domain was added.") + queryMessage(r, "verified", "The domain is marked verified.") + queryMessage(r, "enabled", "The relay domain was enabled.") + queryMessage(r, "disabled", "The relay domain was disabled.")}
	err := usersRows(ctx, s.db, s.db.Bind(`SELECT id,domain,verified,enabled,created_at FROM privacy_relay_domains ORDER BY domain`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int64
			var domain string
			var verified, enabled bool
			var created int64
			if err := rows.Scan(&id, &domain, &verified, &enabled, &created); err != nil {
				return err
			}
			data.Rows = append(data.Rows, []string{formatInt(id), domain, boolLabel(verified), boolLabel(enabled), time.Unix(created, 0).UTC().Format(time.RFC3339)})
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Relay domains could not be loaded.")
		return
	}
	if len(data.Rows) == 0 {
		data.ListEmpty = "No privacy relay domains have been configured."
	}
	data.Form = &adminForm{Action: r.URL.Path, Submit: "Apply relay-domain operation", Fields: []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Add domain", Selected: true}, {Value: "verify", Label: "Mark domain verified"}, {Value: "enable", Label: "Enable verified domain"}, {Value: "disable", Label: "Disable domain"}}}, {Name: "domain", Label: "Fully qualified domain (for add)"}, {Name: "relay_domain_id", Label: "Relay-domain ID"}, {Name: "confirm_verified", Label: "Type yes after verifying domain control"}}}
	s.renderAdminPage(w, r, data)
}

func validPrivacyRelayDomain(domain string) bool {
	if len(domain) < 4 || len(domain) > 253 || strings.Contains(domain, "..") || strings.ContainsAny(domain, " /:@") || !strings.Contains(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
