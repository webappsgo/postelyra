package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/customdomain"
	"github.com/webappsgo/postelyra/src/database"
)

type reverseProxyRouteInput struct {
	DomainID *int64 `json:"domain_id,omitempty"`
	Upstream string `json:"upstream_url,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
}

func (s *Server) handleReverseProxyRoutesAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasServerStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Reverse proxy route storage is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	id := chi.URLParam(r, "id")
	switch r.Method {
	case http.MethodGet:
		if id == "" {
			items, err := s.db.ListReverseProxyRoutes(ctx, 100, 0)
			if err != nil {
				writeReverseProxyRouteAPIError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": items}})
			return
		}
		item, err := s.db.GetReverseProxyRoute(ctx, id)
		if err != nil {
			writeReverseProxyRouteAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
	case http.MethodPost:
		if id != "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Use the collection route to create a route.", "")
			return
		}
		var input reverseProxyRouteInput
		if !decodeReverseProxyRouteBody(w, r, &input) || input.DomainID == nil || strings.TrimSpace(input.Upstream) == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A custom domain ID and upstream URL are required.", "")
			return
		}
		item, err := s.createReverseProxyRoute(ctx, r, *input.DomainID, input.Upstream)
		if err != nil {
			writeReverseProxyRouteAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": item})
	case http.MethodPatch:
		if id == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A route ID is required.", "")
			return
		}
		var input reverseProxyRouteInput
		if !decodeReverseProxyRouteBody(w, r, &input) || input.DomainID != nil || input.Upstream == "" && input.Enabled == nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Provide an upstream URL or enabled state.", "")
			return
		}
		item, err := s.updateReverseProxyRoute(ctx, r, id, input)
		if err != nil {
			writeReverseProxyRouteAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
	case http.MethodDelete:
		if id == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A route ID is required.", "")
			return
		}
		item, err := s.db.GetReverseProxyRoute(ctx, id)
		if err != nil {
			writeReverseProxyRouteAPIError(w, err)
			return
		}
		if err := s.db.DeleteReverseProxyRoute(ctx, id); err != nil {
			writeReverseProxyRouteAPIError(w, err)
			return
		}
		s.auditReverseProxyRoute(r, "proxy_route_deleted", item, false)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "deleted": true}})
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func decodeReverseProxyRouteBody(w http.ResponseWriter, r *http.Request, input *reverseProxyRouteInput) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func (s *Server) createReverseProxyRoute(ctx context.Context, r *http.Request, domainID int64, upstream string) (database.ReverseProxyRoute, error) {
	domain, normalized, err := s.validateReverseProxyRoute(ctx, domainID, upstream)
	if err != nil {
		return database.ReverseProxyRoute{}, err
	}
	id, err := randomOpaqueID(16)
	if err != nil {
		return database.ReverseProxyRoute{}, err
	}
	created := time.Now().UTC()
	principal, _ := requestAuditMetadata(s.auth, r, nil)
	route := database.ReverseProxyRoute{ID: "proxy_" + id, DomainID: domain.ID, Hostname: domain.Name, Upstream: normalized, Enabled: true, CreatedBy: principal, CreatedAt: created, UpdatedAt: created}
	if err := s.db.CreateReverseProxyRoute(ctx, route); err != nil {
		return database.ReverseProxyRoute{}, err
	}
	s.auditReverseProxyRoute(r, "proxy_route_created", route, false)
	return route, nil
}

func (s *Server) updateReverseProxyRoute(ctx context.Context, r *http.Request, id string, input reverseProxyRouteInput) (database.ReverseProxyRoute, error) {
	current, err := s.db.GetReverseProxyRoute(ctx, id)
	if err != nil {
		return database.ReverseProxyRoute{}, err
	}
	upstream := current.Upstream
	if input.Upstream != "" {
		upstream = input.Upstream
	}
	enabled := current.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	domain, normalized, err := s.validateReverseProxyRoute(ctx, current.DomainID, upstream)
	if err != nil {
		return database.ReverseProxyRoute{}, err
	}
	if domain.Name != current.Hostname {
		return database.ReverseProxyRoute{}, customdomain.ErrNotFound
	}
	updated := time.Now().UTC()
	if err := s.db.UpdateReverseProxyRoute(ctx, id, normalized, enabled, updated); err != nil {
		return database.ReverseProxyRoute{}, err
	}
	current.Upstream = normalized
	current.Enabled = enabled
	current.UpdatedAt = updated
	s.auditReverseProxyRoute(r, "proxy_route_updated", current, true)
	return current, nil
}

func (s *Server) auditReverseProxyRoute(request *http.Request, event string, route database.ReverseProxyRoute, includeEnabled bool) {
	fields := map[string]interface{}{"route_id": route.ID, "domain_id": route.DomainID}
	if includeEnabled {
		fields["enabled"] = route.Enabled
	}
	s.auditRequest(request, event, "", fields)
}

func (s *Server) validateReverseProxyRoute(ctx context.Context, domainID int64, rawUpstream string) (customdomain.Domain, string, error) {
	if s.domains == nil || domainID < 1 {
		return customdomain.Domain{}, "", customdomain.ErrNotFound
	}
	domains, err := s.domains.ListAll(ctx)
	if err != nil {
		return customdomain.Domain{}, "", err
	}
	var domain customdomain.Domain
	for _, item := range domains {
		if item.ID == domainID {
			domain = item
			break
		}
	}
	if domain.ID == 0 || domain.VerificationStatus != "verified" || domain.Status != "active" || strings.HasPrefix(domain.Name, "*.") {
		return customdomain.Domain{}, "", customdomain.ErrNotVerified
	}
	if s.reverseProxyHostnameConflicts(domain.Name) {
		return customdomain.Domain{}, "", customdomain.ErrConflict
	}
	if _, err := s.domains.CertificateForHost(ctx, domain.Name); err != nil {
		return customdomain.Domain{}, "", customdomain.ErrSSLUnavailable
	}
	upstream, err := parseReverseProxyUpstream(rawUpstream)
	if err != nil {
		return customdomain.Domain{}, "", err
	}
	if _, err := resolvePrivateProxyIPs(ctx, systemProxyResolver{}, upstream.Hostname()); err != nil {
		return customdomain.Domain{}, "", err
	}
	return domain, upstream.String(), nil
}

func (s *Server) reverseProxyHostnameConflicts(host string) bool {
	host = normalizeRequestHost(host)
	if host == "" {
		return false
	}
	candidates := append(configuredDomains(), s.learnedURLDomains()...)
	candidates = append(candidates, s.globalACMEDomainSnapshot()...)
	if s.cfg != nil {
		candidates = append(candidates, s.cfg.Server.FQDN)
		if origin, err := url.Parse(strings.TrimSpace(s.cfg.Server.PublicOrigin)); err == nil && origin.Hostname() != "" {
			candidates = append(candidates, origin.Hostname())
		}
	}
	for _, candidate := range candidates {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		if candidate == "" {
			continue
		}
		if normalizeRequestHost(candidate) == host || domainAllowed(host, []string{candidate}) {
			return true
		}
	}
	return s.isConfiguredURLHost(host)
}

func writeReverseProxyRouteAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, customdomain.ErrNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The reverse proxy route or custom domain was not found.", "")
	case errors.Is(err, customdomain.ErrNotVerified), errors.Is(err, customdomain.ErrSSLUnavailable):
		writeBearerError(w, http.StatusConflict, "DOMAIN_UNAVAILABLE", "The custom domain must be active, verified, and covered by a usable certificate.", "")
	case errors.Is(err, customdomain.ErrConflict):
		writeBearerError(w, http.StatusConflict, "HOST_CONFLICT", "The hostname conflicts with a Postelyra host and cannot be proxied.", "")
	case err != nil:
		if strings.Contains(err.Error(), "upstream") || strings.Contains(err.Error(), "hostname") || strings.Contains(err.Error(), "address") {
			writeBearerError(w, http.StatusBadRequest, "INVALID_UPSTREAM", "The upstream must resolve only to permitted private addresses.", "")
			return
		}
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The reverse proxy route operation could not be completed.", "")
	}
}

func (s *Server) handleAdminReverseProxyRoutes(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "admin_reverse_proxy."+key) }
	if s.db == nil || !s.db.HasServerStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, t("storage_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	id := chi.URLParam(r, "id")
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, t("form_invalid"))
			return
		}
		switch r.FormValue("operation") {
		case "create":
			if id != "" {
				s.writeFailure(w, r, http.StatusBadRequest, t("create_from_list"))
				return
			}
			domainID, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("domain_id")), 10, 64)
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, t("domain_invalid"))
				return
			}
			if _, err := s.createReverseProxyRoute(ctx, r, domainID, r.FormValue("upstream_url")); err != nil {
				writeReverseProxyRoutePageError(s, w, r, err)
				return
			}
			http.Redirect(w, r, r.URL.Path+"?created=1", http.StatusSeeOther)
		case "update":
			if id == "" {
				s.writeFailure(w, r, http.StatusBadRequest, t("route_update_missing"))
				return
			}
			enabled, valid := parseForwardBoolean(r.FormValue("enabled"))
			if !valid {
				s.writeFailure(w, r, http.StatusBadRequest, t("state_invalid"))
				return
			}
			if _, err := s.updateReverseProxyRoute(ctx, r, id, reverseProxyRouteInput{Upstream: r.FormValue("upstream_url"), Enabled: &enabled}); err != nil {
				writeReverseProxyRoutePageError(s, w, r, err)
				return
			}
			http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
		case "delete":
			if id == "" || r.FormValue("confirm_delete") != "yes" {
				s.writeFailure(w, r, http.StatusBadRequest, t("delete_confirm"))
				return
			}
			item, err := s.db.GetReverseProxyRoute(ctx, id)
			if err == nil {
				err = s.db.DeleteReverseProxyRoute(ctx, id)
			}
			if err != nil {
				writeReverseProxyRoutePageError(s, w, r, err)
				return
			}
			s.auditRequest(r, "proxy_route_deleted", "", map[string]interface{}{"route_id": item.ID, "domain_id": item.DomainID})
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/proxy/routes?deleted=1", http.StatusSeeOther)
		default:
			s.writeFailure(w, r, http.StatusBadRequest, t("operation_invalid"))
		}
		return
	}
	if id != "" {
		item, err := s.db.GetReverseProxyRoute(ctx, id)
		if err != nil {
			writeReverseProxyRoutePageError(s, w, r, err)
			return
		}
		enabledLabel := t("no")
		if item.Enabled {
			enabledLabel = t("yes")
		}
		page := adminPageData{Title: t("detail_title"), Lead: t("detail_lead"), SectionTitle: t("route_section"), Fields: []pageField{{Label: t("hostname"), Value: item.Hostname}, {Label: t("upstream"), Value: item.Upstream}, {Label: t("enabled"), Value: enabledLabel}}, AdminRoot: "/server/" + s.cfg.Server.AdminPath}
		page.Form = &adminForm{Action: r.URL.Path, Submit: t("save_route"), Fields: []adminFormField{{Name: "operation", Label: t("operation"), Options: []formOption{{Value: "update", Label: t("update_route"), Selected: true}}}, {Name: "upstream_url", Label: t("private_upstream_url"), Required: true, Value: item.Upstream}, {Name: "enabled", Label: t("enabled"), Options: []formOption{{Value: "true", Label: t("yes"), Selected: item.Enabled}, {Value: "false", Label: t("no"), Selected: !item.Enabled}}}}}
		s.renderAdminPage(w, r, page)
		return
	}
	items, err := s.db.ListReverseProxyRoutes(ctx, 100, 0)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		enabledLabel := t("no")
		if item.Enabled {
			enabledLabel = t("yes")
		}
		rows = append(rows, []string{item.Hostname, item.Upstream, enabledLabel, item.ID})
	}
	page := adminPageData{Title: t("list_title"), Lead: t("list_lead"), SectionTitle: t("routes_section"), Headers: []string{t("hostname"), t("upstream"), t("enabled"), t("route_id")}, Rows: rows, AdminRoot: "/server/" + s.cfg.Server.AdminPath, Message: queryMessage(r, "created", t("created")) + queryMessage(r, "updated", t("updated")) + queryMessage(r, "deleted", t("deleted"))}
	if len(rows) == 0 {
		page.ListEmpty = t("empty")
	}
	domains := make([]formOption, 0)
	if s.domains != nil {
		if domainList, err := s.domains.ListAll(ctx); err == nil {
			for _, domain := range domainList {
				if domain.Status == "active" && domain.VerificationStatus == "verified" && !strings.HasPrefix(domain.Name, "*.") {
					domains = append(domains, formOption{Value: strconv.FormatInt(domain.ID, 10), Label: domain.Name})
				}
			}
		}
	}
	page.Form = &adminForm{Action: r.URL.Path, Submit: t("create_route"), Fields: []adminFormField{{Name: "operation", Label: t("operation"), Options: []formOption{{Value: "create", Label: t("create_route"), Selected: true}}}, {Name: "domain_id", Label: t("verified_domain"), Required: true, Options: domains}, {Name: "upstream_url", Label: t("private_upstream_url"), Required: true}}}
	s.renderAdminPage(w, r, page)
}

func writeReverseProxyRoutePageError(s *Server, w http.ResponseWriter, r *http.Request, err error) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "admin_reverse_proxy."+key) }
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, customdomain.ErrNotFound):
		s.writeFailure(w, r, http.StatusNotFound, t("not_found"))
	case errors.Is(err, customdomain.ErrNotVerified), errors.Is(err, customdomain.ErrSSLUnavailable):
		s.writeFailure(w, r, http.StatusConflict, t("domain_unavailable"))
	case errors.Is(err, customdomain.ErrConflict):
		s.writeFailure(w, r, http.StatusConflict, t("host_conflict"))
	default:
		s.writeFailure(w, r, http.StatusBadRequest, t("upstream_invalid"))
	}
}
