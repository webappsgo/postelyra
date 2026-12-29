package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/customdomain"
)

type setupReadyTestAuth struct{ setupAPIContractStub }

type setupConfigReadyAuth struct{ setupReadyTestAuth }

func (setupConfigReadyAuth) SetupWorkflowStep(string) (int, error) { return 3, nil }

type navigationTestAuth struct{ panelTestAuth }

func (navigationTestAuth) Authenticate(r *http.Request) (Principal, bool) {
	kind := r.Header.Get("X-Test-Identity")
	if kind == "guest" || kind == "user" {
		return Principal{ID: 7, Username: "navigation-user", Kind: kind, Role: "user"}, true
	}
	return Principal{}, false
}

func TestCustomDomainHomeRoutesToOwnerNamespace(t *testing.T) {
	s := testServer()
	request := httptest.NewRequest(http.MethodGet, "http://panel.example.test/", nil)
	request = request.WithContext(context.WithValue(request.Context(), customDomainContextKey{}, customdomain.Domain{OwnerType: "user", OwnerID: 12}))
	response := httptest.NewRecorder()
	s.handleHome(response, request)
	if response.Code != http.StatusTemporaryRedirect || response.Header().Get("Location") != "/users" {
		t.Fatalf("user custom domain home = %d, location %q", response.Code, response.Header().Get("Location"))
	}
}

func TestHomepageDoesNotRenderFeaturesOrBenefits(t *testing.T) {
	s := testServer()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET / = %d", response.Code)
	}
	for _, forbidden := range []string{"feature-list", "No Tracking", "Multiple Engines", "Tor Support", "Manage mail services and configuration", "Review queue status"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("homepage contains feature or benefit content %q", forbidden)
		}
	}
	for _, required := range []string{`class="page-header`, `id="homepage-section-explore"`, `id="homepage-item-explore-sign-in"`, `id="homepage-item-explore-about"`, `id="homepage-item-explore-health"`, `class="hub-list grid"`} {
		if !strings.Contains(response.Body.String(), required) {
			t.Errorf("homepage is missing required structure %q", required)
		}
	}
}

func TestCopyControlsKeepCredentialsInVisibleText(t *testing.T) {
	for _, name := range []string{"template/layout/admin.tmpl", "template/layout/public.tmpl", "static/js/app.js"} {
		content, err := webFiles.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if strings.Contains(string(content), "data-copy-target") || strings.Contains(string(content), "data-copy-value") {
			t.Errorf("%s uses a legacy copy-control attribute", name)
		}
	}
	layout, _ := webFiles.ReadFile("template/layout/public.tmpl")
	for _, required := range []string{
		`id="setup-generated-password" class="copy-value"`,
		`id="api-token-value" class="copy-value"`,
		`type="button" data-js-copy data-copied-label="{{tr .Lang "setup.copied"}}"`,
	} {
		if !strings.Contains(string(layout), required) {
			t.Errorf("layout is missing credential copy contract %q", required)
		}
	}
	app, _ := webFiles.ReadFile("static/js/app.js")
	if !strings.Contains(string(app), `querySelectorAll("[data-js-copy]")`) || !strings.Contains(string(app), `querySelector(".copy-value")`) {
		t.Error("copy handler does not read the visible paired value")
	}
}

func TestLoginTemplateKeepsOperatorTokenInSeparateWriteOnlyForm(t *testing.T) {
	layout, err := webFiles.ReadFile("template/layout/public.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	content := string(layout)
	start := strings.Index(content, `{{ define "login" }}`)
	end := strings.Index(content, `{{ define "admin-security" }}`)
	if start < 0 || end <= start {
		t.Fatal("login template boundaries are missing")
	}
	login := content[start:end]
	if count := strings.Count(login, `action="/server/auth/login"`); count != 2 {
		t.Fatalf("login form count = %d, want separate account and operator forms", count)
	}
	formStart := strings.LastIndex(login, `<form method="post" action="/server/auth/login"`)
	formEnd := strings.Index(login[formStart:], `</form>`)
	if formStart < 0 || formEnd < 0 {
		t.Fatal("operator-token form is missing")
	}
	operatorForm := login[formStart : formStart+formEnd]
	for _, required := range []string{`name="csrf_token"`, `name="redirect"`, `name="server_token"`, `type="password"`} {
		if !strings.Contains(operatorForm, required) {
			t.Errorf("operator-token form is missing %q", required)
		}
	}
	for _, forbidden := range []string{`name="username"`, `name="password"`, `name="server_token" value=`} {
		if strings.Contains(operatorForm, forbidden) {
			t.Errorf("operator-token form includes %q", forbidden)
		}
	}
}

func TestUserSessionRowsRenderIndividualCSRFRevokeForms(t *testing.T) {
	pageTemplates, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	data := pageData{
		Lang:    "en",
		Title:   "Active sessions",
		Headers: []string{"IP address", "Device", "Last active", "Expires"},
		CSRF:    "csrf-value",
		UserSessionRows: []userSessionPageRow{
			{IPAddress: "192.0.2.1", UserAgent: "Browser A", LastActive: "Today", Expires: "Tomorrow", RevokeURL: "/users/security/sessions/session-a/revoke"},
			{IPAddress: "2001:db8::1", UserAgent: "Browser B", LastActive: "Yesterday", Expires: "Next week", RevokeURL: "/users/security/sessions/session-b/revoke"},
		},
	}
	var rendered bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&rendered, "content", data); err != nil {
		t.Fatal(err)
	}
	body := rendered.String()
	if got := strings.Count(body, `<form method="post" action="/users/security/sessions/`); got != 2 {
		t.Fatalf("revoke form count = %d; body: %s", got, body)
	}
	if got := strings.Count(body, `name="csrf_token" value="csrf-value"`); got != 2 {
		t.Fatalf("CSRF field count = %d; body: %s", got, body)
	}
	if strings.Contains(body, `name="session_id"`) || strings.Contains(body, `name="operation"`) {
		t.Fatalf("revoke forms contain fields beyond CSRF token: %s", body)
	}
	for _, want := range []string{"192.0.2.1", "2001:db8::1", "Browser A", "Browser B", `class="btn btn-danger"`} {
		if !strings.Contains(body, want) {
			t.Errorf("session table is missing %q", want)
		}
	}
}

func TestPublicCardsRenderDetailsLinksAndRouteSpecificPOSTFields(t *testing.T) {
	pageTemplates, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	data := pageData{
		Lang: "en",
		CSRF: "csrf-value",
		Cards: []pageCard{
			{
				ID: "member-session", Title: "member", Body: []string{"192.0.2.8"},
				Fields:     []pageField{{Label: "Device", Value: "Example browser"}},
				URL:        "/orgs/acme/security/sessions",
				PostAction: "/orgs/acme/security/sessions/session-a/revoke", PostLabel: "End session",
			},
			{
				ID: "invite", Title: "invitee@example.test", URL: "/orgs/acme/members",
				PostAction: "/orgs/acme/members/invite", PostLabel: "Revoke invitation",
				PostOp: "revoke", PostValue: "42",
			},
		},
	}
	for _, templateName := range []string{"content", "about-content"} {
		var rendered bytes.Buffer
		if err := pageTemplates.ExecuteTemplate(&rendered, templateName, data); err != nil {
			t.Fatalf("render %s: %v", templateName, err)
		}
		body := rendered.String()
		for _, want := range []string{
			`href="/orgs/acme/security/sessions"`, `href="/orgs/acme/members"`,
			"Example browser", `name="csrf_token" value="csrf-value"`,
			`name="operation" value="revoke"`, `name="invite_id" value="42"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s omitted %q: %s", templateName, want, body)
			}
		}
		if got := strings.Count(body, `name="csrf_token" value="csrf-value"`); got != 2 {
			t.Errorf("%s CSRF fields = %d, want one per form", templateName, got)
		}
		if got := strings.Count(body, `name="operation"`); got != 1 {
			t.Errorf("%s operation fields = %d, want invitation action only", templateName, got)
		}
		if got := strings.Count(body, `name="invite_id"`); got != 1 {
			t.Errorf("%s invite ID fields = %d, want invitation action only", templateName, got)
		}
	}
}

func TestWebhookSigningSecretUsesSigningSecretCopy(t *testing.T) {
	pageTemplates, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	data := pageData{
		Lang: "en", Title: "Webhook created", SectionTitle: "Signing secret",
		OneTimeToken: "plwh_example-secret",
	}
	var rendered bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&rendered, "content", data); err != nil {
		t.Fatal(err)
	}
	body := rendered.String()
	for _, want := range []string{"Signing secret", "Save this signing secret now", `id="one-time-token"`, "plwh_example-secret"} {
		if !strings.Contains(body, want) {
			t.Errorf("signing secret page omitted %q: %s", want, body)
		}
	}
	if strings.Contains(body, "Copy and store this token securely") || strings.Contains(body, "New API token") {
		t.Fatalf("webhook signing secret was described as an API token: %s", body)
	}
}

func TestPublicTableAndFormUseDistinctLocalizedHeadings(t *testing.T) {
	pageTemplates, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	data := pageData{
		Lang: "en", Title: "Event webhooks", SectionTitle: "Configured endpoints",
		Headers: []string{"Endpoint"}, Rows: [][]string{{"https://hooks.example.test/events"}},
		Form: &adminForm{Action: "/orgs/acme/mail/webhooks/new", Submit: "Add event webhook"}, CSRF: "csrf-value",
	}
	var rendered bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&rendered, "content", data); err != nil {
		t.Fatal(err)
	}
	body := rendered.String()
	for _, want := range []string{
		`<h2 class="admin-card-heading" id="page-table-heading">Configured endpoints</h2>`,
		`<h2 id="admin-form-primary-heading">Add event webhook</h2>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("public table/form heading missing %q: %s", want, body)
		}
	}
}

func TestPublicNavigationOmitsSingleHomeLinkAndRendersMultiLinkDrawer(t *testing.T) {
	s, _ := newAllowlistTestServer(t)
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	s.cfg.Server.Users.Registration.Mode = "closed"
	s.auth = navigationTestAuth{}
	for _, test := range []struct {
		name, path, identity string
		wantHome             bool
		wantDrawer           bool
	}{
		{name: "guest homepage has multi-link drawer", path: "/", identity: "guest", wantHome: true, wantDrawer: true},
		{name: "guest section has drawer", path: "/server/about", identity: "guest", wantHome: true, wantDrawer: true},
		{name: "signed-in section keeps inline home without a guest drawer", path: "/server/about", identity: "user", wantHome: true},
		{name: "signed-in homepage omits home and guest drawer", path: "/", identity: "user"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", "text/html")
			if test.identity != "" {
				request.Header.Set("X-Test-Identity", test.identity)
			}
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s", test.path, response.Code, compactJSONBody(response.Body.Bytes()))
			}
			if got := strings.Contains(body, `class="nav-link" href="/"`); got != test.wantHome {
				t.Errorf("home link present = %t, want %t", got, test.wantHome)
			}
			if got := strings.Contains(body, `class="nav-checkbox"`); got != test.wantDrawer {
				t.Errorf("navigation checkbox present = %t, want %t", got, test.wantDrawer)
			}
			if strings.Contains(body, `class="nav-link active"`) || strings.Contains(body, ".nav-link.active") {
				t.Error("public navigation uses the removed active class")
			}
		})
	}
}

func TestAccountPagesUseSharedAccountLayout(t *testing.T) {
	s := testServer()
	s.auth = navigationTestAuth{}
	for _, test := range []struct {
		path            string
		templateName    string
		contentTemplate string
	}{
		{path: "/users", templateName: "about"},
		{path: "/users/security", templateName: "preferences"},
		{path: "/users/settings/email", templateName: "user-email-settings", contentTemplate: "user-email-settings-content"},
		{path: "/orgs", templateName: "about"},
		{path: "/orgs/acme/domains", templateName: "about"},
	} {
		path := test.path
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Accept", "text/html")
			request.Header.Set("X-Test-Identity", "user")
			response := httptest.NewRecorder()
			s.renderPageStatus(response, request, test.templateName, pageData{
				Title: "Account settings", ContentTemplate: test.contentTemplate,
				Path: path, Lang: "en", Theme: "light", Items: []string{"true"},
				Principal: Principal{ID: 7, Username: "account-user", Kind: "user"}, UsersEnabled: true, CSRF: "test-csrf",
				Form: &adminForm{}, SecondaryForm: &adminForm{},
			}, http.StatusOK)
			body := response.Body.String()
			if response.Code != http.StatusOK {
				tmpl, err := templates()
				if err != nil {
					t.Fatal(err)
				}
				var rendered bytes.Buffer
				if err := tmpl.ExecuteTemplate(&rendered, "account-layout", pageData{
					Title: "Account settings", ContentTemplate: test.contentTemplate, Path: path, Lang: "en", Theme: "light",
					Items: []string{"true"}, Form: &adminForm{}, SecondaryForm: &adminForm{},
					Principal: Principal{ID: 7, Username: "account-user", Kind: "user"}, UsersEnabled: true, CSRF: "test-csrf",
				}); err != nil {
					t.Fatalf("execute account template: %v", err)
				}
				t.Fatalf("render %s = %d: %s", path, response.Code, body)
			}
			for _, required := range []string{"<!doctype html>", `class="account-subnav`, `id="main-content"`, "Account settings"} {
				if !strings.Contains(body, required) {
					t.Errorf("account page %s is missing shared shell content %q", path, required)
				}
			}
			if path == "/users" && (!strings.Contains(body, `action="/server/auth/logout"`) || !strings.Contains(body, `name="csrf_token" value="`) || !strings.Contains(body, "Sign out")) {
				t.Errorf("signed-in account menu is missing its CSRF-protected sign-out form")
			}
			if strings.Count(strings.ToLower(body), "<!doctype html>") != 1 {
				t.Errorf("account page %s rendered a duplicate document shell", path)
			}
		})
	}
}

func TestAdminLayoutExecutesSharedShell(t *testing.T) {
	tmpl, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	var rendered bytes.Buffer
	data := adminPageData{
		Lang: "en", Direction: "ltr", Theme: "light", BuildStamp: "test", Title: "Server settings",
		BrandTitle: "postelyra", AdminRoot: "/server/administration", Version: "test",
		ServerStatus: "Healthy", ServerStatusClass: "healthy", Path: "/server/administration/settings",
	}
	if err := tmpl.ExecuteTemplate(&rendered, "admin-layout", data); err != nil {
		t.Fatalf("execute admin layout: %v", err)
	}
	for _, required := range []string{"<!doctype html>", `class="page-admin-shell"`, `id="main-content"`, "Server settings"} {
		if !strings.Contains(rendered.String(), required) {
			t.Errorf("admin layout is missing shared shell content %q", required)
		}
	}
}

func (setupReadyTestAuth) CompleteSetup(http.ResponseWriter, *http.Request, SetupInput) (SetupResult, error) {
	return SetupResult{APIToken: "one-time-token"}, nil
}

func TestPreferenceConsentLoginAndLogoutPages(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	cfg := testServer().cfg
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	for _, path := range []string{"/server/preferences", "/server/about", "/server/auth/login"} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "text/html")
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s = %d %q", path, response.Code, response.Header().Get("Content-Type"))
		}
		if path == "/server/preferences" {
			for _, expected := range []string{`name="theme"`, `name="lang"`, `name="consent_form"`, `name="consent_preferences"`, `name="consent_analytics"`, `popovertarget="preference-reset"`, `name="action" value="reset"`} {
				if !strings.Contains(response.Body.String(), expected) {
					t.Errorf("preferences page is missing %q", expected)
				}
			}
			if strings.Contains(response.Body.String(), `action="/server/preferences/theme"`) {
				t.Error("preferences page repeats the header theme toggle")
			}
		}
		if path == "/server/auth/login" {
			for _, expected := range []string{`class="site-brand" href="/"`, `class="site-footer"`} {
				if !strings.Contains(compactJSONBody(response.Body.Bytes()), expected) {
					t.Errorf("login page is missing %q", expected)
				}
			}
			if strings.Contains(compactJSONBody(response.Body.Bytes()), `name="remember_me"`) {
				t.Error("login page exposes unsupported extended sessions")
			}
			if strings.Contains(compactJSONBody(response.Body.Bytes()), `href="/server/auth/password/forgot"`) {
				t.Error("login page shows a standing password recovery link")
			}
		}
		if path == "/server/about" || path == "/server/auth/login" {
			mainClass := `class="page-public site-main"`
			if path == "/server/auth/login" {
				mainClass = `class="page-login site-main"`
			}
			for _, expected := range []string{`data-update-available="Update available"`, `data-update-now="Update now"`, `data-update-later="Later"`, `id="toast-container" class="toast-container" role="status"`, mainClass} {
				if !strings.Contains(response.Body.String(), expected) {
					t.Errorf("%s page is missing %q", path, expected)
				}
			}
		}
	}
	post := func(path string, fields url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fields.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	s.cfg.Server.Privacy.Cookies.Preferences.Enabled = true
	s.cfg.Server.Privacy.Cookies.Analytics.Enabled = true
	if response := post("/server/preferences", url.Values{"csrf_token": {"csrf"}, "consent_form": {"1"}, "consent_preferences": {"1"}, "lang": {"en"}}); response.Code != http.StatusSeeOther || response.Header().Get("Set-Cookie") == "" {
		t.Fatalf("save language preference = %d %s", response.Code, response.Header().Get("Set-Cookie"))
	}
	if response := post("/server/preferences", url.Values{"csrf_token": {"csrf"}, "lang": {"xx"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("unsupported language status = %d", response.Code)
	}
	if response := post("/server/consent", url.Values{"csrf_token": {"csrf"}, "choice": {"decline"}, "return_to": {"/users"}}); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Set-Cookie"), "cookie_consent=") || response.Header().Get("Location") != "/users" {
		t.Fatalf("accept essential consent = %d headers=%v", response.Code, response.Header())
	}
	for _, target := range []string{"//example.test", `/\example.test`, "/users\r\nLocation: https://example.test"} {
		response := post("/server/consent", url.Values{"csrf_token": {"csrf"}, "choice": {"decline"}, "return_to": {target}})
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
			t.Errorf("unsafe consent return target %q = %d location=%q, want safe root redirect", target, response.Code, response.Header().Get("Location"))
		}
	}
	if response := post("/server/consent", url.Values{"csrf_token": {"csrf"}, "choice": {"save"}, "consent_preferences": {"on"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("save consent choices = %d %s", response.Code, response.Body.String())
	} else {
		var consentCookie *http.Cookie
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == "cookie_consent" {
				consentCookie = cookie
			}
		}
		if consentCookie == nil {
			t.Fatal("save consent did not set cookie_consent")
		}
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.AddCookie(consentCookie)
		consent, ok := readCookieConsent(request)
		if !ok || !consent.Preferences || consent.Analytics {
			t.Fatalf("saved consent = %+v, valid=%t", consent, ok)
		}
	}
	if response := post("/server/consent", url.Values{"csrf_token": {"csrf"}, "choice": {"all"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid consent choice status = %d", response.Code)
	}
	if response := post("/server/auth/login", url.Values{"csrf_token": {"csrf"}, "username": {"steward"}, "password": {"password"}}); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration" {
		t.Fatalf("successful login status/location = %d %q", response.Code, response.Header().Get("Location"))
	}
	if response := getLoginFailurePage(s); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `href="/server/auth/password/forgot"`) {
		t.Fatalf("login failure page did not provide the recovery link: %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post("/server/auth/logout", url.Values{"csrf_token": {"csrf"}}); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("logout status/location = %d %q", response.Code, response.Header().Get("Location"))
	} else if response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout Clear-Site-Data = %q", response.Header().Get("Clear-Site-Data"))
	}
}

func getLoginFailurePage(s *Server) *httptest.ResponseRecorder {
	s.cfg.Server.Notifications.Email.Enabled = true
	request := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.renderLoginPage(response, request, "login_failed", false, "")
	return response
}

func TestLoginAndActivationPagesNegotiateTextWithoutExposingTokens(t *testing.T) {
	server := testServer()
	for _, accept := range []string{"text/plain", "application/json"} {
		request := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
		request.Header.Set("Accept", accept)
		response := httptest.NewRecorder()
		server.renderLoginPage(response, request, "", false, "")
		wantType := "text/plain"
		if accept == "application/json" {
			wantType = "application/json"
		}
		if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), wantType) || !strings.Contains(response.Body.String(), "Sign in") {
			t.Fatalf("login response for %s = %d %q %s", accept, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/activate/secret-token-value", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	server.renderUserActivation(response, request, "secret-token-value", "This activation link is invalid or expired.", http.StatusNotFound)
	if response.Code != http.StatusNotFound || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") ||
		!strings.Contains(response.Body.String(), "This activation link is invalid or expired.") || strings.Contains(response.Body.String(), "secret-token-value") {
		t.Fatalf("activation text response = %d %q %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestSetupPagesAndVerificationAPI(t *testing.T) {
	cfg := testServer().cfg
	s := NewWithAuthenticator(cfg, nil, setupReadyTestAuth{})
	get := httptest.NewRecorder()
	s.router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/server/administration/setup", nil))
	if get.Code != http.StatusOK || !strings.Contains(compactJSONBody(get.Body.Bytes()), `id="setup_token" name="setup_token"`) {
		t.Fatalf("GET setup page = %d %s", get.Code, compactJSONBody(get.Body.Bytes()))
	}
	token := "0123456789abcdef0123456789abcdef"
	post := func(path string, fields url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fields.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := post("/server/administration/setup", url.Values{"setup_token": {token}}); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/setup/account") {
		t.Fatalf("verify setup token page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	invalid := url.Values{"csrf_token": {"csrf"}, "setup_token": {token}, "username": {"steward"}, "email": {"admin@example.net"}, "password": {"long-password-123"}, "confirm_password": {"different"}}
	if response := post("/server/administration/setup/account", invalid); response.Code != http.StatusBadRequest {
		t.Fatalf("setup mismatched passwords status = %d", response.Code)
	}
	valid := url.Values{"csrf_token": {"csrf"}, "setup_token": {token}, "username": {"steward"}, "email": {"admin@example.net"}, "password": {"long-password-123"}, "confirm_password": {"long-password-123"}}
	if response := post("/server/administration/setup/account", valid); response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), "adm_01234567890123456789012345678901") {
		t.Fatalf("create setup account before explicit token step = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	tokenPage := url.Values{"csrf_token": {"csrf"}, "setup_token": {token}}
	if response := post("/server/administration/setup/token", tokenPage); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "adm_01234567890123456789012345678901") {
		t.Fatalf("generate setup token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	s.auth = setupConfigReadyAuth{}
	configStep := url.Values{"csrf_token": {"csrf"}, "setup_token": {token}, "token_ack": {"1"}}
	if response := post("/server/administration/setup/config", configStep); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="app_name"`) {
		t.Fatalf("acknowledge setup token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":true`) {
		t.Fatalf("verify setup token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestSafeInternalURLPreservesQueryAndRejectsExternalTargets(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "path", input: "/server/administration/settings", want: "/server/administration/settings"},
		{name: "query", input: "/server/administration/logs?log=access.log&limit=100", want: "/server/administration/logs?log=access.log&limit=100"},
		{name: "relative", input: "server/administration", want: ""},
		{name: "network path", input: "//example.test/path", want: ""},
		{name: "absolute URL", input: "https://example.test/path", want: ""},
		{name: "script URL", input: "javascript:alert(1)", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := string(safeInternalURL(test.input)); got != test.want {
				t.Fatalf("safeInternalURL(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
	tmpl, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	var rendered bytes.Buffer
	data := adminPageData{Lang: "en", Title: "Server logs", AdminRoot: "/server/administration", Path: "/server/administration/logs", Theme: "dark", Cards: []pageCard{{ID: "download-json", Title: "Download JSON", URL: "/server/administration/logs?format=json&limit=100"}}}
	if err := tmpl.ExecuteTemplate(&rendered, "admin-layout", data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered.String(), `href="/server/administration/logs?format=json&amp;limit=100"`) {
		t.Fatalf("admin card query was not rendered as a query delimiter: %s", rendered.String())
	}
}

func TestStaticLocaleManifestRobotsSitemapAndSynthesizedOfflineResponse(t *testing.T) {
	s := testServer()
	for _, test := range []struct {
		path, contentType string
		status            int
	}{{"/static/css/common.css", "text/css", http.StatusOK}, {"/static/css/components.css", "text/css", http.StatusOK}, {"/static/css/public.css", "text/css", http.StatusOK}, {"/static/css/admin.css", "text/css", http.StatusOK}, {"/static/missing.css", "text/plain", http.StatusNotFound}, {"/static/sw.js", "text/plain", http.StatusNotFound}, {"/static/js/sw.js", "text/plain", http.StatusNotFound}, {"/static/manifest.webmanifest", "text/plain", http.StatusNotFound}, {"/manifest.webmanifest", "text/plain", http.StatusNotFound}, {"/locales/en.json", "application/json", http.StatusOK}, {"/locales/unsupported.json", "text/plain", http.StatusNotFound}, {"/manifest.json", "application/manifest+json", http.StatusOK}, {"/sw.js", "text/javascript", http.StatusOK}, {"/favicon.ico", "image/svg+xml", http.StatusOK}, {"/robots.txt", "text/plain", http.StatusOK}, {"/sitemap.xml", "application/xml", http.StatusOK}, {"/offline.html", "text/plain", http.StatusNotFound}} {
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != test.status || !strings.Contains(response.Header().Get("Content-Type"), test.contentType) {
			t.Errorf("GET %s = (%d,%q), want (%d,%q)", test.path, response.Code, response.Header().Get("Content-Type"), test.status, test.contentType)
		}
	}
	for _, path := range []string{"/manifest.json", "/sw.js"} {
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Header().Get("Cache-Control") != "no-cache" || response.Header().Get("ETag") == "" {
			t.Errorf("GET %s cache headers = %q etag %q", path, response.Header().Get("Cache-Control"), response.Header().Get("ETag"))
		}
		if path == "/sw.js" && (strings.Contains(compactJSONBody(response.Body.Bytes()), "__ASSET_STAMP__") || !strings.Contains(compactJSONBody(response.Body.Bytes()), assetStamp())) {
			t.Errorf("service worker build stamp was not rendered: %s", compactJSONBody(response.Body.Bytes()))
		}
		if path == "/manifest.json" && !strings.Contains(compactJSONBody(response.Body.Bytes()), "/static/icon.svg?v="+assetStamp()) {
			t.Errorf("manifest icon URL is not build stamped: %s", compactJSONBody(response.Body.Bytes()))
		}
	}
}

func TestSitemapFeedsAndRobotRules(t *testing.T) {
	s := testServer()
	s.cfg.Server.FQDN = "mail.example.test"
	s.cfg.Web.Robots.Allow = []string{"/server/docs/"}
	s.cfg.Web.Robots.Deny = []string{"/server/"}
	sitemap := httptest.NewRecorder()
	s.router.ServeHTTP(sitemap, httptest.NewRequest(http.MethodGet, "http://mail.example.test/sitemap.xml", nil))
	body := sitemap.Body.String()
	if sitemap.Code != http.StatusOK || sitemap.Header().Get("Cache-Control") != "public, max-age=300" || !strings.Contains(body, "<priority>1.0</priority>") || !strings.Contains(body, "<lastmod>") || !strings.Contains(body, "<changefreq>") || !strings.Contains(body, "http://mail.example.test/server/docs/swagger") || strings.Contains(body, "http://mail.example.test/server/about") {
		t.Fatalf("robots-aware sitemap = %d headers=%v body=%s", sitemap.Code, sitemap.Header(), body)
	}
	if got := robotsAllowsPath(config.RobotsConfig{Allow: []string{"/server/docs/"}, Deny: []string{"/server/"}}, "/server/docs/swagger"); !got {
		t.Fatal("more-specific allow rule did not override the broader deny rule")
	}
	for _, test := range []struct {
		path, contentType, root string
	}{{"/feed.xml", "application/atom+xml", "<feed "}, {"/rss.xml", "application/rss+xml", "<rss "}} {
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://mail.example.test"+test.path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), test.contentType) || !strings.Contains(response.Body.String(), test.root) || !strings.Contains(response.Body.String(), "http://mail.example.test") || response.Header().Get("ETag") == "" || response.Header().Get("Last-Modified") == "" {
			t.Fatalf("GET %s = %d %q %s", test.path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
		if test.path == "/rss.xml" && strings.Contains(response.Body.String(), "lastBuildDate") {
			t.Fatalf("empty RSS feed includes lastBuildDate: %s", response.Body.String())
		}
		conditional := httptest.NewRequest(http.MethodGet, "http://mail.example.test"+test.path, nil)
		conditional.Header.Set("If-None-Match", response.Header().Get("ETag"))
		cached := httptest.NewRecorder()
		s.router.ServeHTTP(cached, conditional)
		if cached.Code != http.StatusNotModified {
			t.Fatalf("conditional GET %s = %d, want 304", test.path, cached.Code)
		}
		weak := httptest.NewRequest(http.MethodGet, "http://mail.example.test"+test.path, nil)
		weak.Header.Set("If-None-Match", "W/"+response.Header().Get("ETag"))
		weakResponse := httptest.NewRecorder()
		s.router.ServeHTTP(weakResponse, weak)
		if weakResponse.Code != http.StatusNotModified {
			t.Fatalf("weak conditional GET %s = %d, want 304", test.path, weakResponse.Code)
		}
		precedence := httptest.NewRequest(http.MethodGet, "http://mail.example.test"+test.path, nil)
		precedence.Header.Set("If-None-Match", `"different"`)
		precedence.Header.Set("If-Modified-Since", response.Header().Get("Last-Modified"))
		precedenceResponse := httptest.NewRecorder()
		s.router.ServeHTTP(precedenceResponse, precedence)
		if precedenceResponse.Code != http.StatusOK {
			t.Fatalf("If-None-Match precedence for %s = %d, want 200", test.path, precedenceResponse.Code)
		}
	}
}

func TestStaticAssetCachingUsesBuildStamp(t *testing.T) {
	s := testServer()
	stamped := httptest.NewRecorder()
	s.router.ServeHTTP(stamped, httptest.NewRequest(http.MethodGet, "/static/css/common.css?v="+assetStamp(), nil))
	if stamped.Code != http.StatusOK || stamped.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("stamped static asset = %d cache %q", stamped.Code, stamped.Header().Get("Cache-Control"))
	}
	unstamped := httptest.NewRecorder()
	s.router.ServeHTTP(unstamped, httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil))
	if unstamped.Code != http.StatusOK || unstamped.Header().Get("Cache-Control") != "no-cache" || unstamped.Header().Get("ETag") == "" {
		t.Fatalf("unstamped static asset = %d cache %q etag %q", unstamped.Code, unstamped.Header().Get("Cache-Control"), unstamped.Header().Get("ETag"))
	}
	if unstamped.Header().Get("X-Build") != assetStamp() {
		t.Fatalf("static response X-Build = %q", unstamped.Header().Get("X-Build"))
	}
}

func TestHTMLResponseCarriesAssetStampAndVersionPurgeCookie(t *testing.T) {
	s := testServer()
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("ETag") == "" {
		t.Fatalf("HTML response headers = %d cache %q etag %q", response.Code, response.Header().Get("Cache-Control"), response.Header().Get("ETag"))
	}
	var buildCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "postelyra_build" {
			buildCookie = cookie
			break
		}
	}
	if buildCookie == nil || buildCookie.Value != assetStamp() {
		t.Fatalf("HTML build cookie = %#v", response.Result().Cookies())
	}
	if !strings.Contains(compactJSONBody(response.Body.Bytes()), "/static/css/common.css?v="+assetStamp()) {
		t.Fatalf("HTML stylesheet URL is not build stamped: %s", compactJSONBody(response.Body.Bytes()))
	}
	if response.Header().Get("X-Offline-Cache") != "public" {
		t.Fatalf("public page offline eligibility = %q", response.Header().Get("X-Offline-Cache"))
	}
	variant := response.Header().Get("X-Offline-Variant")
	if !regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`).MatchString(variant) {
		t.Fatalf("public page offline variant = %q", variant)
	}
	if response.Header().Get("Vary") != "Cookie, Accept-Language" || !strings.Contains(response.Body.String(), `<meta name="offline-variant" content="`+variant+`">`) {
		t.Fatalf("public offline variant metadata missing: vary=%q body=%s", response.Header().Get("Vary"), response.Body.String())
	}
	private := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	private.AddCookie(&http.Cookie{Name: "user_session", Value: "session-value"})
	privateResponse := httptest.NewRecorder()
	s.router.ServeHTTP(privateResponse, private)
	if privateResponse.Header().Get("X-Offline-Cache") != "" {
		t.Fatalf("page with owner cookie was marked offline cacheable: %q", privateResponse.Header().Get("X-Offline-Cache"))
	}
	privacy := httptest.NewRecorder()
	s.router.ServeHTTP(privacy, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if privacy.Header().Get("X-Offline-Cache") != "" || privacy.Header().Get("X-Offline-Variant") != "" {
		t.Fatalf("form page was marked offline cacheable: cache=%q variant=%q", privacy.Header().Get("X-Offline-Cache"), privacy.Header().Get("X-Offline-Variant"))
	}
	stale := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	stale.Header.Set("Accept", "text/html")
	stale.AddCookie(&http.Cookie{Name: "postelyra_build", Value: "old-build"})
	staleResponse := httptest.NewRecorder()
	s.router.ServeHTTP(staleResponse, stale)
	if staleResponse.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("stale build response Clear-Site-Data = %q", staleResponse.Header().Get("Clear-Site-Data"))
	}
}

func TestServiceWorkerAndPageUsePersistedOfflineVariants(t *testing.T) {
	worker, err := webFiles.ReadFile("static/js/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	pageScript, err := webFiles.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, contract := range []string{
		`const VARIANT_KEY = "/__offline/current-variant"`,
		`/__offline/${variant}`,
		`X-Offline-Variant`,
		`X-Offline-Cache`,
		`OFFLINE_VARIANT`,
	} {
		if !strings.Contains(string(worker), contract) {
			t.Errorf("service worker is missing offline-variant contract %q", contract)
		}
	}
	if strings.Contains(string(worker), "OFFLINE_CONTEXT") || strings.Contains(string(worker), "ignoreVary") {
		t.Fatal("service worker still relies on client contexts or Cache API Vary overrides")
	}
	for _, contract := range []string{"async function fetchNavigation(request)", "const deadline = Date.now() + NAV_TIMEOUT_MS", "const remaining = deadline - Date.now()", "if (remaining <= 0) throw error", "fetchNavigation(request)"} {
		if !strings.Contains(string(worker), contract) {
			t.Errorf("service worker is missing bounded navigation retry contract %q", contract)
		}
	}
	if !strings.Contains(string(pageScript), `postMessage({ type: "OFFLINE_VARIANT", variant })`) {
		t.Fatal("page script does not post its offline variant")
	}
}

func TestConfiguredAccentCSSIsGeneratedFromValidatedColor(t *testing.T) {
	s := testServer()
	s.cfg.Web.UI.Accent = "#1177AA"
	assetURL := s.accentCSSURL()
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, assetURL, nil))
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "--color-primary:") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "--color-primary-bg:") || response.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("GET accent stylesheet = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	dark, light, ok := accentThemeColors("#1177AA")
	darkRGB, darkValid := rgbFromHex(dark)
	lightRGB, lightValid := rgbFromHex(light)
	if !ok || !darkValid || !lightValid || contrastRatio(darkRGB, [3]float64{40.0 / 255, 42.0 / 255, 54.0 / 255}) < 4.5 || contrastRatio(lightRGB, [3]float64{1, 1, 1}) < 4.5 {
		t.Fatalf("theme-adjusted accent colors = %q %q valid=%v", dark, light, ok)
	}
	if _, _, ok := accentThemeColors("invalid"); ok {
		t.Fatal("invalid accent color was accepted")
	}
	s.cfg.Web.UI.Accent = "#1177AB"
	if s.accentCSSURL() == assetURL {
		t.Fatal("accent asset URL did not change when its configuration changed")
	}
}

func TestRuntimeCSSUsesConfigurationETagAndImmutableVersion(t *testing.T) {
	s := testServer()
	s.cfg.Server.Notifications.WebUI.Duration = 0
	s.cfg.Server.Notifications.WebUI.WarningDuration = 9
	s.cfg.Web.UI.Accent = "#1177AA"
	url := s.runtimeCSSURL()
	if !strings.Contains(url, "?v=") {
		t.Fatalf("runtime CSS URL has no config version: %q", url)
	}
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, url, nil))
	if response.Code != http.StatusOK || response.Header().Get("ETag") == "" || !strings.Contains(response.Header().Get("Cache-Control"), "immutable") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "--toast-duration: 0s") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "--toast-duration-warning: 9s") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "--color-primary:") {
		t.Fatalf("runtime CSS response = status %d, headers %v, body %q", response.Code, response.Header(), compactJSONBody(response.Body.Bytes()))
	}
	conditional := httptest.NewRequest(http.MethodGet, url, nil)
	conditional.Header.Set("If-None-Match", response.Header().Get("ETag"))
	notModified := httptest.NewRecorder()
	s.router.ServeHTTP(notModified, conditional)
	if notModified.Code != http.StatusNotModified {
		t.Fatalf("conditional runtime CSS status = %d", notModified.Code)
	}
}

func TestPublicPagesRenderConfiguredBrandingSEOAndFailClosedRobots(t *testing.T) {
	cfg := testServer().cfg
	cfg.Server.Branding.Title = "Mail Operations"
	cfg.Server.Branding.Tagline = "Reliable delivery"
	cfg.Server.Branding.Description = "Manage mail infrastructure."
	cfg.Server.SEO.Keywords = []string{"mail", "delivery"}
	cfg.Server.SEO.Author = "Example Org"
	cfg.Server.SEO.OpenGraph.Enabled = true
	cfg.Server.SEO.OpenGraph.Type = "website"
	cfg.Server.SEO.Twitter.Enabled = true
	cfg.Server.SEO.Twitter.Card = "summary_large_image"
	cfg.Server.SEO.Verification.Google = strings.Repeat("a", 43)
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	public := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(public, request)
	for _, expected := range []string{`<title>Mail Operations - Postelyra mail platform</title>`, `name="keywords" content="mail, delivery"`, `name="author" content="Example Org"`, `name="robots" content="index,follow"`, `property="og:site_name" content="Mail Operations"`, `name="google-site-verification" content="` + strings.Repeat("a", 43)} {
		if public.Code != http.StatusOK || !strings.Contains(compactJSONBody(public.Body.Bytes()), expected) {
			t.Errorf("public homepage missing %q: status=%d", expected, public.Code)
		}
	}
	if public.Header().Get("X-Robots-Tag") != "index, follow" {
		t.Errorf("public X-Robots-Tag = %q", public.Header().Get("X-Robots-Tag"))
	}
	private := httptest.NewRecorder()
	s.router.ServeHTTP(private, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if private.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Errorf("health X-Robots-Tag = %q", private.Header().Get("X-Robots-Tag"))
	}
}
