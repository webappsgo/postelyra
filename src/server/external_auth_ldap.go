package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type ldapServiceFailure struct {
	count     int
	blockedTo time.Time
}

var ldapServiceFailures = struct {
	sync.Mutex
	items map[string]ldapServiceFailure
}{items: make(map[string]ldapServiceFailure)}

var errLDAPUnavailable = errors.New("LDAP provider is unavailable")

func (s *Server) enabledLDAPProvider(name string) (config.LDAPProviderConfig, bool) {
	if s.cfg == nil || !bool(s.cfg.Server.Auth.LDAP.Enabled) || !configProviderName(name) {
		return config.LDAPProviderConfig{}, false
	}
	for _, provider := range s.cfg.Server.Auth.LDAP.Providers {
		if provider.Name == name && provider.Enabled != nil && bool(*provider.Enabled) {
			return provider, true
		}
	}
	return config.LDAPProviderConfig{}, false
}

func (s *Server) externalLDAPLoginProviders() []externalLoginProvider {
	if s.cfg == nil || !bool(s.cfg.Server.Auth.LDAP.Enabled) {
		return nil
	}
	providers := make([]externalLoginProvider, 0, len(s.cfg.Server.Auth.LDAP.Providers))
	for _, provider := range s.cfg.Server.Auth.LDAP.Providers {
		if provider.Enabled == nil || !bool(*provider.Enabled) || !configProviderName(provider.Name) {
			continue
		}
		displayName := strings.TrimSpace(provider.DisplayName)
		if displayName == "" {
			displayName = provider.Name
		}
		providers = append(providers, externalLoginProvider{Name: provider.Name, DisplayName: displayName})
	}
	return providers
}

func (s *Server) listLDAPLoginProviders(w http.ResponseWriter, r *http.Request) {
	providers := s.externalLDAPLoginProviders()
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"providers": providers}})
		return
	}
	cards := make([]pageCard, 0, len(providers))
	for _, provider := range providers {
		cards = append(cards, pageCard{ID: provider.Name, Title: provider.DisplayName, URL: "/server/auth/ldap/" + provider.Name})
	}
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "ldap_login."+key) }
	s.renderPage(w, r, "about", pageData{Title: tr("chooser_title"), Description: tr("chooser_description"), Lead: tr("chooser_lead"), Cards: cards, ListEmpty: tr("chooser_empty")})
}

func (s *Server) handleLDAPLogin(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.enabledLDAPProvider(chi.URLParam(r, "provider"))
	if !ok {
		s.externalLDAPFailure(w, r, http.StatusUnauthorized)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.handleLDAPLoginAPI(w, r, provider)
		return
	}
	message := ""
	status := http.StatusOK
	username := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			message, status = i18n.Translate(i18n.LangFromRequest(r), "auth.registration.verification_csrf"), http.StatusForbidden
		} else {
			username = strings.TrimSpace(r.FormValue("username"))
			identity, err := s.authenticateLDAP(r.Context(), r, provider, username, r.FormValue("password"))
			if err != nil {
				if errors.Is(err, errLDAPUnavailable) && s.tryLDAPLocalAdminFallback(w, r, username) {
					return
				}
				message, status = i18n.Translate(i18n.LangFromRequest(r), "ldap_login.invalid_credentials"), http.StatusUnauthorized
			} else if s.finishExternalLDAPLogin(w, r, provider, identity) {
				return
			}
		}
	}
	s.renderLDAPLoginPage(w, r, provider, username, message, status)
}

func (s *Server) renderLDAPLoginPage(w http.ResponseWriter, r *http.Request, provider config.LDAPProviderConfig, username, message string, status int) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "ldap_login."+key) }
	displayName := provider.DisplayName
	if displayName == "" {
		displayName = provider.Name
	}
	s.renderPageStatus(w, r, "about", pageData{Title: i18n.TranslateFormat(lang, "ldap_login.title", map[string]string{"provider": displayName}), Description: tr("description"), Lead: tr("lead"), Parent: "/server/auth/ldap", ParentLabel: tr("chooser_title"), SectionTitle: tr("section"), Message: message, Form: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "auth.login"), Fields: []adminFormField{{Name: "username", Label: i18n.Translate(lang, "auth.username"), Value: username, Type: "text", Required: true}, {Name: "password", Label: i18n.Translate(lang, "auth.password"), Type: "password", Required: true}}}}, status)
}

func (s *Server) handleLDAPLoginAPI(w http.ResponseWriter, r *http.Request, provider config.LDAPProviderConfig) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusUnauthorized, "Invalid credentials.")
		return
	}
	identity, err := s.authenticateLDAP(r.Context(), r, provider, strings.TrimSpace(input.Username), input.Password)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			retryAfter := auth.RetryAfterSeconds(err)
			if retryAfter > 0 {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			}
			writeProfileAPIError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
			return
		}
		writeProfileAPIError(w, http.StatusUnauthorized, "Invalid credentials.")
		return
	}
	if s.finishExternalLDAPLogin(w, r, provider, identity) {
		return
	}
	writeProfileAPIError(w, http.StatusUnauthorized, "Invalid credentials.")
}

type externalLDAPIdentity struct {
	ExternalID  string
	Username    string
	Email       string
	DisplayName string
	Groups      []string
}

func (s *Server) finishExternalLDAPLogin(w http.ResponseWriter, r *http.Request, provider config.LDAPProviderConfig, identity externalLDAPIdentity) bool {
	source := "ldap:" + provider.Name
	groupJSON, err := json.Marshal(identity.Groups)
	if err != nil {
		s.externalLDAPFailure(w, r, http.StatusServiceUnavailable)
		return true
	}
	var adminID int64
	var enabled bool
	err = usersRow(r.Context(), s.db, s.externalAuthQuery(`SELECT id,enabled FROM admins WHERE source=? AND external_id=?`), source, identity.ExternalID).Scan(&adminID, &enabled)
	kind, id := "", int64(0)
	if err == nil {
		adminMatch, _ := evaluateProviderGroups(provider, identity.Groups)
		if !enabled {
			s.externalLDAPFailure(w, r, http.StatusUnauthorized)
			return true
		}
		if !adminMatch {
			if err := s.revokeExternalAdminProviderAccess(r.Context(), source, adminID); err != nil {
				s.externalLDAPFailure(w, r, http.StatusServiceUnavailable)
				return true
			}
			s.auditRequest(r, "ldap.admin_revoked", "", map[string]any{"admin_id": adminID, "provider": provider.Name, "groups": identity.Groups})
			s.externalLDAPFailure(w, r, http.StatusUnauthorized)
			return true
		}
		_, err = usersExec(r.Context(), s.db, s.externalAuthQuery(`UPDATE admins SET groups=?,last_sync=?,last_login=? WHERE id=? AND source=? AND external_id=?`), string(groupJSON), time.Now().UTC().Unix(), time.Now().UTC().Unix(), adminID, source, identity.ExternalID)
		kind, id = "admin", adminID
	} else if errors.Is(err, sql.ErrNoRows) {
		var userID int64
		err = usersRow(r.Context(), s.db, s.externalAuthQuery(`SELECT id,enabled FROM users WHERE source=? AND external_id=?`), source, identity.ExternalID).Scan(&userID, &enabled)
		if err == nil {
			if !enabled {
				s.externalLDAPFailure(w, r, http.StatusUnauthorized)
				return true
			}
			_, role := evaluateProviderGroups(provider, identity.Groups)
			var roleID int64
			if err = usersRow(r.Context(), s.db, s.externalAuthQuery(`SELECT id FROM server_roles WHERE name=?`), role).Scan(&roleID); err == nil {
				_, err = usersExec(r.Context(), s.db, s.externalAuthQuery(`UPDATE users SET role_id=?,groups=?,last_sync=?,last_login=? WHERE id=? AND source=? AND external_id=?`), roleID, string(groupJSON), time.Now().UTC().Unix(), time.Now().UTC().Unix(), userID, source, identity.ExternalID)
			}
			kind, id = "user", userID
		} else if errors.Is(err, sql.ErrNoRows) && bool(provider.AutoRegister) {
			adminMatch, _ := evaluateProviderGroups(provider, identity.Groups)
			kind = "user"
			role := "user"
			if adminMatch {
				kind = "admin"
			} else if !bool(s.cfg.Server.Users.Enabled) {
				s.externalLDAPFailure(w, r, http.StatusUnauthorized)
				return true
			} else {
				_, role = evaluateProviderGroups(provider, identity.Groups)
			}
			if err := s.beginExternalOIDCUsernameSelection(w, r, provider.Name, source, identity.ExternalID, kind, identity.Username, identity.Email, identity.DisplayName, identity.Groups, role, ""); err != nil {
				s.externalLDAPFailure(w, r, http.StatusServiceUnavailable)
			}
			return true
		}
	}
	if err != nil {
		s.externalLDAPFailure(w, r, http.StatusUnauthorized)
		return true
	}
	issuer, ok := s.auth.(externalSessionIssuer)
	if !ok {
		s.externalLDAPFailure(w, r, http.StatusServiceUnavailable)
		return true
	}
	result, err := issuer.CompleteExternalLogin(w, r, kind, id, source)
	if err != nil {
		s.externalLDAPFailure(w, r, http.StatusUnauthorized)
		return true
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		status := http.StatusOK
		if result.Requires2FA {
			status = http.StatusAccepted
		}
		writeJSON(w, status, map[string]any{"ok": true, "data": map[string]any{"token": result.Token, "requires_2fa": result.Requires2FA, "partial_token": result.PartialToken, "expires_in": 300}})
		return true
	}
	if result.Requires2FA {
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
	} else if kind == "user" {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath, http.StatusSeeOther)
	}
	return true
}

func (s *Server) authenticateLDAP(ctx context.Context, r *http.Request, provider config.LDAPProviderConfig, username, password string) (externalLDAPIdentity, error) {
	if username == "" || password == "" || len(username) > 255 || len(password) > 4096 || strings.TrimSpace(password) != password {
		return externalLDAPIdentity{}, errors.New("invalid credentials")
	}
	if s.db == nil || !s.db.HasUsersStore() || strings.TrimSpace(provider.UserFilter) == "" || !strings.Contains(provider.UserFilter, "{username}") {
		return externalLDAPIdentity{}, errors.New("directory provider is unavailable")
	}
	limiter, ok := s.auth.(resetRateLimiter)
	if !ok {
		return externalLDAPIdentity{}, errors.New("LDAP login protection is unavailable")
	}
	identityHash := sha256.Sum256([]byte(strings.ToLower(username)))
	limit := s.cfg.Server.RateLimit.Auth.Login
	allowed, retryAfter, err := limiter.AllowRateRequest(r, "auth:ldap:"+provider.Name+":"+clientIPForRateLimit(r)+":"+hex.EncodeToString(identityHash[:]), limit.Requests, time.Duration(limit.Window)*time.Second)
	if err != nil {
		return externalLDAPIdentity{}, err
	}
	if !allowed {
		return externalLDAPIdentity{}, auth.RateLimitError{RetryAfter: retryAfter}
	}
	requestTimeout := ldapDuration(provider.RequestTimeout, 10*time.Second)
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	conn, err := s.dialLDAPProvider(ctx, provider)
	if err != nil {
		return externalLDAPIdentity{}, fmt.Errorf("%w: %v", errLDAPUnavailable, err)
	}
	defer func() { _ = conn.Close() }()
	attributes := provider.Attributes
	usernameAttribute := ldapAttribute(attributes, "username", "uid")
	groupAttribute := ldapAttribute(attributes, "groups", "memberOf")
	filter := strings.ReplaceAll(provider.UserFilter, "{username}", ldap.EscapeFilter(username))
	request := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 3, int(requestTimeout.Seconds()), false, filter, uniqueLDAPAttributes(usernameAttribute, ldapAttribute(attributes, "email", "mail"), ldapAttribute(attributes, "name", "cn"), ldapAttribute(attributes, "external_id", ""), groupAttribute), nil)
	search, err := conn.Search(request)
	if err != nil {
		return externalLDAPIdentity{}, fmt.Errorf("%w: user search failed", errLDAPUnavailable)
	}
	if len(search.Entries) != 1 {
		return externalLDAPIdentity{}, errors.New("directory identity was not found")
	}
	entry := search.Entries[0]
	externalID := entry.GetAttributeValue(ldapAttribute(attributes, "external_id", ""))
	if externalID == "" {
		externalID = entry.DN
	}
	if externalID == "" || len(externalID) > 512 {
		return externalLDAPIdentity{}, errors.New("directory identity is invalid")
	}
	if err := conn.Bind(entry.DN, password); err != nil {
		return externalLDAPIdentity{}, errors.New("invalid directory credentials")
	}
	groups := entry.GetAttributeValues(groupAttribute)
	if len(groups) == 0 {
		groups, err = s.searchLDAPGroups(conn, provider, entry, username)
		if err != nil {
			return externalLDAPIdentity{}, fmt.Errorf("%w: group lookup failed", errLDAPUnavailable)
		}
	}
	email := entry.GetAttributeValue(ldapAttribute(attributes, "email", "mail"))
	if !validEmail(email) {
		email = ""
	}
	displayName := entry.GetAttributeValue(ldapAttribute(attributes, "name", "cn"))
	return externalLDAPIdentity{ExternalID: externalID, Username: entry.GetAttributeValue(usernameAttribute), Email: email, DisplayName: displayName, Groups: normalizeLDAPGroups(groups)}, nil
}

func (s *Server) dialLDAPProvider(ctx context.Context, provider config.LDAPProviderConfig) (*ldap.Conn, error) {
	mode := strings.ToLower(strings.TrimSpace(provider.TLSMode))
	if mode == "" {
		mode = "starttls"
	}
	verify := provider.TLSVerify == nil || bool(*provider.TLSVerify)
	if !verify && s.cfg.Server.Mode != "development" && s.cfg.Server.Mode != "debug" {
		return nil, errors.New("LDAP certificate verification cannot be disabled in production")
	}
	connectTimeout := ldapDuration(provider.ConnectTimeout, 5*time.Second)
	requestTimeout := ldapDuration(provider.RequestTimeout, 10*time.Second)
	servers := append([]string{provider.Server}, provider.FailoverServers...)
	var lastErr error
	for _, address := range servers {
		parsed, err := url.Parse(address)
		if err != nil {
			lastErr = err
			continue
		}
		if mode == "none" && !ldapLoopbackHost(parsed.Hostname()) {
			return nil, errors.New("plaintext LDAP is allowed only for loopback testing")
		}
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), InsecureSkipVerify: !verify}
		conn, err := ldap.DialURL(address, ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}), ldap.DialWithTLSConfig(tlsConfig))
		if err != nil {
			lastErr = err
			continue
		}
		conn.SetTimeout(requestTimeout)
		if mode == "starttls" {
			if err := conn.StartTLS(tlsConfig); err != nil {
				_ = conn.Close()
				lastErr = err
				continue
			}
		}
		if err := s.bindLDAPService(conn, provider); err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = errors.New("LDAP provider has no server addresses")
	}
	return nil, lastErr
}

func (s *Server) tryLDAPLocalAdminFallback(w http.ResponseWriter, r *http.Request, username string) bool {
	if strings.HasPrefix(r.URL.Path, "/api/") || s.db == nil || !s.db.HasUsersStore() || s.auth == nil {
		return false
	}
	var source string
	if err := usersRow(r.Context(), s.db, s.externalAuthQuery(`SELECT source FROM admins WHERE lower(username)=lower(?) OR lower(email)=lower(?) LIMIT 1`), username, username).Scan(&source); err != nil || source != "local" {
		return false
	}
	if err := s.auth.Login(w, r); err != nil {
		return false
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath, http.StatusSeeOther)
	return true
}

func (s *Server) bindLDAPService(conn *ldap.Conn, provider config.LDAPProviderConfig) error {
	key := provider.Name
	ldapServiceFailures.Lock()
	failure := ldapServiceFailures.items[key]
	if time.Now().Before(failure.blockedTo) {
		ldapServiceFailures.Unlock()
		return errors.New("LDAP service account is temporarily backed off")
	}
	ldapServiceFailures.Unlock()
	if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
		delay := ldapDuration(provider.BindFailureBackoff, 30*time.Second)
		ldapServiceFailures.Lock()
		failure.count++
		if failure.count >= 3 {
			failure.blockedTo = time.Now().Add(delay)
			failure.count = 0
		}
		ldapServiceFailures.items[key] = failure
		ldapServiceFailures.Unlock()
		return err
	}
	ldapServiceFailures.Lock()
	delete(ldapServiceFailures.items, key)
	ldapServiceFailures.Unlock()
	return nil
}

func (s *Server) searchLDAPGroups(conn *ldap.Conn, provider config.LDAPProviderConfig, entry *ldap.Entry, username string) ([]string, error) {
	filter := strings.TrimSpace(provider.Attributes["group_filter"])
	if filter == "" && bool(provider.NestedGroups) {
		filter = "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={user_dn}))"
	}
	if filter == "" {
		return nil, nil
	}
	filter = strings.ReplaceAll(filter, "{username}", ldap.EscapeFilter(username))
	filter = strings.ReplaceAll(filter, "{user_dn}", ldap.EscapeFilter(entry.DN))
	attribute := ldapAttribute(provider.Attributes, "group_name", "dn")
	request := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(ldapDuration(provider.RequestTimeout, 10*time.Second).Seconds()), false, filter, []string{attribute}, nil)
	result, err := conn.SearchWithPaging(request, uint32(max(1, min(provider.PageSize, 10000))))
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(result.Entries))
	for _, group := range result.Entries {
		value := group.GetAttributeValue(attribute)
		if value == "" {
			value = group.DN
		}
		groups = append(groups, value)
	}
	return groups, nil
}

func (s *Server) externalLDAPFailure(w http.ResponseWriter, r *http.Request, status int) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeProfileAPIError(w, status, "Invalid credentials.")
		return
	}
	s.writeFailure(w, r, status, i18n.Translate(i18n.LangFromRequest(r), "ldap_login.failure"))
}

func ldapAttribute(attributes map[string]string, key, fallback string) string {
	if value := strings.TrimSpace(attributes[key]); value != "" {
		return value
	}
	return fallback
}

func uniqueLDAPAttributes(values ...string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func normalizeLDAPGroups(values []string) []string {
	seen := make(map[string]bool, len(values))
	groups := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			groups = append(groups, value)
		}
	}
	return groups
}

func ldapDuration(value string, fallback time.Duration) time.Duration {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 || duration > time.Minute {
		return fallback
	}
	return duration
}

func ldapLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	addresses, err := net.LookupIP(host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IsLoopback() {
			return false
		}
	}
	return true
}
