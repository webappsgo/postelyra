package server

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
)

type trustedRelayIPInput struct {
	IP       string `json:"ip"`
	DomainID int64  `json:"domain_id"`
}

type trustedRelayIPView struct {
	ID        int64     `json:"id"`
	IP        string    `json:"ip"`
	DomainID  int64     `json:"domain_id"`
	Domain    string    `json:"domain"`
	CreatedAt time.Time `json:"created_at"`
}

func trustedRelayIPExists(ctx context.Context, s *Server, orgID int64, ip string) (bool, error) {
	needle := net.ParseIP(ip)
	if needle == nil {
		return false, errors.New("trusted relay IP is invalid")
	}
	exists := false
	err := usersRows(ctx, s.db, s.sqlPanelQuery(`SELECT ip_address FROM org_trusted_relay_ips WHERE org_id=?`), []any{orgID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var stored string
			if err := rows.Scan(&stored); err != nil {
				return err
			}
			if address := net.ParseIP(stored); address != nil && address.Equal(needle) {
				exists = true
			}
		}
		return rows.Err()
	})
	return exists, err
}

func registerOrgTrustedRelayIPRoutes(registry *api.Registry, s *Server) {
	base := "/api/{api_version}/orgs/{slug}/mail/relay-ips"
	for _, route := range []struct {
		method string
		path   string
		id     string
	}{
		{http.MethodGet, base, "listOrgTrustedRelayIPs"},
		{http.MethodPost, base, "createOrgTrustedRelayIP"},
		{http.MethodGet, base + "/{id}", "getOrgTrustedRelayIP"},
		{http.MethodDelete, base + "/{id}", "deleteOrgTrustedRelayIP"},
	} {
		addAPIRoute(registry, api.Route{
			Method: route.method, Path: route.path, OperationID: route.id,
			Summary: "Manage verified organization mail relay IPs", Auth: "token", Listed: true,
			Request: trustedRelayIPInput{}, Response: []trustedRelayIPView{},
			Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgTrustedRelayIPsAPI),
		})
	}
}

func (s *Server) handleOrgTrustedRelayIPsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization relay IP storage is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, role, err := s.loadOrgMemberActor(ctx, chi.URLParam(r, "slug"), principal)
	if err != nil {
		status := http.StatusForbidden
		if errors.Is(err, ErrResourceNotFound) {
			status = http.StatusNotFound
		}
		writeBearerError(w, status, "ORGANIZATION_ACCESS_DENIED", "Organization relay IP access is unavailable.", "")
		return
	}
	if role != "owner" && role != "admin" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins can manage trusted relay IPs.", "")
		return
	}
	if r.Method == http.MethodGet {
		id := int64(0)
		if raw := chi.URLParam(r, "id"); raw != "" {
			id, err = parsePositiveID(raw)
			if err != nil {
				writeBearerError(w, http.StatusBadRequest, "INVALID_ID", "The relay IP ID is invalid.", "")
				return
			}
		}
		query := `SELECT r.id,r.ip_address,r.domain_id,d.domain,r.created_at FROM org_trusted_relay_ips r JOIN mail_domains d ON d.id=r.domain_id WHERE r.org_id=?`
		args := []any{orgID}
		if id > 0 {
			query += ` AND r.id=?`
			args = append(args, id)
		}
		query += ` ORDER BY r.created_at DESC,r.id DESC`
		items := make([]trustedRelayIPView, 0)
		err = usersRows(ctx, s.db, s.sqlPanelQuery(query), args, func(rows *sql.Rows) error {
			for rows.Next() {
				var item trustedRelayIPView
				var createdAt int64
				if scanErr := rows.Scan(&item.ID, &item.IP, &item.DomainID, &item.Domain, &createdAt); scanErr != nil {
					return scanErr
				}
				item.CreatedAt = time.Unix(createdAt, 0).UTC()
				items = append(items, item)
			}
			return rows.Err()
		})
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Trusted relay IPs could not be loaded.", "")
			return
		}
		if id > 0 {
			if len(items) == 0 {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The trusted relay IP was not found.", "")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items[0]})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
		return
	}
	if r.Method == http.MethodPost {
		var input trustedRelayIPInput
		if !decodeMailFeatureJSON(w, r, &input) {
			return
		}
		ip := net.ParseIP(strings.TrimSpace(input.IP))
		if ip == nil || input.DomainID < 1 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_RELAY_IP", "Provide a valid IP address and organization mail domain.", "")
			return
		}
		canonicalIP := ip.String()
		alreadyTrusted, checkErr := trustedRelayIPExists(ctx, s, orgID, canonicalIP)
		if checkErr != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The trusted relay IP could not be checked.", "")
			return
		}
		if alreadyTrusted {
			writeBearerError(w, http.StatusConflict, "CONFLICT", "The organization already trusts this relay IP.", "")
			return
		}
		var domain string
		err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT domain FROM mail_domains WHERE id=? AND org_id=? AND enabled=1 AND verification_status='verified'`), input.DomainID, orgID).Scan(&domain)
		if errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusBadRequest, "DOMAIN_UNAVAILABLE", "Choose a verified, enabled mail domain owned by this organization.", "")
			return
		}
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The organization mail domain could not be checked.", "")
			return
		}
		addresses, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, domain)
		if lookupErr != nil || !resolvedIPMatches(addresses, ip) {
			writeBearerError(w, http.StatusUnprocessableEntity, "DOMAIN_IP_MISMATCH", "The verified mail domain must resolve to the exact relay IP.", "")
			return
		}
		_, err := usersExec(ctx, s.db, s.sqlPanelQuery(`INSERT INTO org_trusted_relay_ips(org_id,domain_id,ip_address,created_by) VALUES(?,?,?,?)`), orgID, input.DomainID, canonicalIP, principal.ID)
		if err != nil {
			if isConflict(err) {
				writeBearerError(w, http.StatusConflict, "CONFLICT", "The organization already trusts this relay IP.", "")
				return
			}
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The trusted relay IP could not be saved.", "")
			return
		}
		var id int64
		err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM org_trusted_relay_ips WHERE org_id=? AND ip_address=?`), orgID, canonicalIP).Scan(&id)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The trusted relay IP was saved but could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": trustedRelayIPView{ID: id, IP: canonicalIP, DomainID: input.DomainID, Domain: domain, CreatedAt: time.Now().UTC()}})
		return
	}
	id, err := parsePositiveID(chi.URLParam(r, "id"))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_ID", "The relay IP ID is invalid.", "")
		return
	}
	result, err := usersExec(ctx, s.db, s.sqlPanelQuery(`DELETE FROM org_trusted_relay_ips WHERE id=? AND org_id=?`), id, orgID)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The trusted relay IP could not be revoked.", "")
		return
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The trusted relay IP was not found.", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOrgTrustedRelayIPsPage(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || s.store == nil || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization relay IP storage is unavailable.")
		return
	}
	principal, authenticated := s.auth.Authenticate(r)
	if !authenticated {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to manage organization relay IPs.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	if org.Role != "owner" && org.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins can manage trusted relay IPs.")
		return
	}
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		ip := net.ParseIP(strings.TrimSpace(r.FormValue("ip")))
		domainID, parseErr := parsePositiveID(r.FormValue("domain_id"))
		if ip == nil || parseErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Provide a valid IP address and organization mail domain.")
			return
		}
		var domain string
		err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT domain FROM mail_domains WHERE id=? AND org_id=? AND enabled=1 AND verification_status='verified'`), domainID, org.ID).Scan(&domain)
		if errors.Is(err, sql.ErrNoRows) {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a verified, enabled mail domain owned by this organization.")
			return
		}
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The organization mail domain could not be checked.")
			return
		}
		addresses, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, domain)
		if lookupErr != nil || !resolvedIPMatches(addresses, ip) {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, "The verified mail domain must resolve to the exact relay IP.")
			return
		}
		alreadyTrusted, checkErr := trustedRelayIPExists(ctx, s, org.ID, ip.String())
		if checkErr != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The trusted relay IP could not be checked.")
			return
		}
		if alreadyTrusted {
			s.writeFailure(w, r, http.StatusConflict, "The organization already trusts this relay IP.")
			return
		}
		_, err = usersExec(ctx, s.db, s.sqlPanelQuery(`INSERT INTO org_trusted_relay_ips(org_id,domain_id,ip_address,created_by) VALUES(?,?,?,?)`), org.ID, domainID, ip.String(), principal.ID)
		if err != nil {
			if isConflict(err) {
				s.writeFailure(w, r, http.StatusConflict, "The organization already trusts this relay IP.")
				return
			}
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The trusted relay IP could not be saved.")
			return
		}
		http.Redirect(w, r, r.URL.Path+"?added=1", http.StatusSeeOther)
		return
	}
	items := make([][]string, 0)
	err = usersRows(ctx, s.db, s.sqlPanelQuery(`SELECT r.ip_address,d.domain,r.created_at FROM org_trusted_relay_ips r JOIN mail_domains d ON d.id=r.domain_id WHERE r.org_id=? ORDER BY r.created_at DESC,r.id DESC`), []any{org.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var ip, domain string
			var createdAt int64
			if scanErr := rows.Scan(&ip, &domain, &createdAt); scanErr != nil {
				return scanErr
			}
			items = append(items, []string{ip, domain, time.Unix(createdAt, 0).UTC().Format(time.RFC3339)})
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Trusted relay IPs could not be loaded.")
		return
	}
	fields := []adminFormField{{Name: "ip", Label: "Relay IP address", Type: "text", Required: true, Pattern: `(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]+`}}
	var domains []formOption
	err = usersRows(ctx, s.db, s.sqlPanelQuery(`SELECT id,domain FROM mail_domains WHERE org_id=? AND enabled=1 AND verification_status='verified' ORDER BY domain`), []any{org.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int64
			var domain string
			if scanErr := rows.Scan(&id, &domain); scanErr != nil {
				return scanErr
			}
			domains = append(domains, formOption{Value: formatInt(id), Label: domain})
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization mail domains could not be loaded.")
		return
	}
	fields = append(fields, adminFormField{Name: "domain_id", Label: "Verified mail domain", Type: "select", Required: true, Options: domains, Help: "The domain's A or AAAA records must resolve to this exact IP."})
	data := pageData{Title: "Trusted relay IPs", Description: "Organization-owned outbound SMTP relay permissions.", Lead: "Only organization owners and admins can manage trusted relay IPs.", Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: "Trusted relay IPs", Headers: []string{"IP address", "Verified mail domain", "Added"}, Rows: items, Form: &adminForm{Action: r.URL.Path, Submit: "Add trusted IP", Fields: fields}}
	if r.URL.Query().Get("added") == "1" {
		data.Message = "The trusted relay IP was added."
	}
	s.renderPage(w, r, "about", data)
}

func resolvedIPMatches(addresses []net.IPAddr, expected net.IP) bool {
	for _, address := range addresses {
		if address.IP.Equal(expected) {
			return true
		}
	}
	return false
}
