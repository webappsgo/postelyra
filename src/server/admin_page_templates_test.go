package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminPageTemplatesCoverRegisteredHTMLRoutes(t *testing.T) {
	server := testServer()
	adminRoot := "/server/" + server.cfg.Server.AdminPath
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	registered, checked := 0, 0
	err := chi.Walk(server.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodGet || !strings.HasPrefix(route, adminRoot) || strings.HasSuffix(route, "/notifications/ws") || strings.HasSuffix(route, "/download") {
			return nil
		}
		registered++
		routePath := parameter.ReplaceAllString(route, "page-test")
		name, ok := adminPageTemplateForPath(adminRoot, routePath)
		if !ok {
			t.Errorf("GET route %q has no route-specific page template", route)
			return nil
		}
		tmpl, err := adminPageTemplate(name)
		if err != nil {
			t.Errorf("GET route %q page template %q does not parse: %v", route, name, err)
			return nil
		}
		data := adminPageData{AdminRoot: adminRoot, Path: routePath, Lang: "en"}
		var rendered bytes.Buffer
		if err := tmpl.ExecuteTemplate(&rendered, "base", data); err != nil {
			t.Errorf("GET route %q page template %q does not execute: %v", route, name, err)
			return nil
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatalf("walk server routes: %v", err)
	}
	if checked != registered {
		t.Fatalf("checked %d of %d registered admin HTML routes", checked, registered)
	}
	if checked == 0 {
		t.Fatal("no registered admin HTML routes were checked")
	}
}

func TestAdminPageTemplateMappingsHaveUniquePatternsAndFiles(t *testing.T) {
	patterns := make(map[string]string, len(adminPageTemplateRoutes))
	for _, route := range adminPageTemplateRoutes {
		if previous, exists := patterns[route.pattern]; exists {
			t.Errorf("admin page route %q is mapped by both %q and %q", route.pattern, previous, route.file)
			continue
		}
		patterns[route.pattern] = route.file
		if _, err := webFiles.ReadFile("template/admin/" + route.file + ".tmpl"); err != nil {
			t.Errorf("admin page route %q references missing template %q: %v", route.pattern, route.file, err)
		}
	}
}

func TestAdminPageTemplateMappingsHaveRegisteredPageRoutes(t *testing.T) {
	server := testServer()
	server.cfg.Server.Users.Enabled = config.Boolean(true)
	server.refreshRoutes()
	adminRoot := "/server/" + server.cfg.Server.AdminPath
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	registered := []string{}
	if err := chi.Walk(server.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodGet && method != http.MethodPost || route != adminRoot && !strings.HasPrefix(route, adminRoot+"/") || strings.HasSuffix(route, "/notifications/ws") {
			return nil
		}
		registered = append(registered, parameter.ReplaceAllString(strings.TrimPrefix(route, adminRoot), "*"))
		return nil
	}); err != nil {
		t.Fatalf("walk server routes: %v", err)
	}
	for _, route := range adminPageTemplateRoutes {
		matched := false
		for _, path := range registered {
			if adminPageTemplatePathMatches(route.pattern, path) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("admin page template mapping %q (%q) has no registered GET or POST route", route.pattern, route.file)
		}
	}
}

func TestAdminPageTemplatePathRejectsUnmappedAndForeignRoutes(t *testing.T) {
	for _, path := range []string{
		"/server/administration/not-a-page",
		"/server/administrationx/settings",
		"/server/another/settings",
	} {
		if name, ok := adminPageTemplateForPath("/server/administration", path); ok {
			t.Errorf("path %q unexpectedly maps to template %q", path, name)
		}
	}
}

func TestAdminBreadcrumbsFollowRouteHierarchy(t *testing.T) {
	root := "/server/administration"
	tests := []struct {
		name  string
		path  string
		title string
		want  []adminBreadcrumb
	}{
		{name: "dashboard has no breadcrumb", path: root, title: "Dashboard"},
		{
			name: "section page uses its current title", path: root + "/settings", title: "Settings",
			want: []adminBreadcrumb{{Label: "Dashboard", Href: root}, {Label: "Settings", Current: true}},
		},
		{
			name: "nested server page links to its section", path: root + "/backup/restore", title: "Restore backup",
			want: []adminBreadcrumb{{Label: "Dashboard", Href: root}, {Label: "Backup", Href: root + "/backup"}, {Label: "Restore backup", Current: true}},
		},
		{
			name: "network breadcrumb links to its page", path: root + "/network/tor", title: "Tor",
			want: []adminBreadcrumb{{Label: "Dashboard", Href: root}, {Label: "Network", Href: root + "/network"}, {Label: "Tor", Current: true}},
		},
		{
			name: "admin account section keeps username plain", path: root + "/alice/profile/security", title: "Security",
			want: []adminBreadcrumb{{Label: "Dashboard", Href: root}, {Label: "alice"}, {Label: "Security", Current: true}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := adminBreadcrumbs(root, test.path, test.title, "en"); !reflect.DeepEqual(got, test.want) {
				t.Errorf("adminBreadcrumbs() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestAdminBreadcrumbSectionLabelsAreLocalized(t *testing.T) {
	sections := map[string]bool{}
	for _, route := range adminPageTemplateRoutes {
		parts := splitAdminTemplatePath(route.pattern)
		if len(parts) > 1 && parts[0] != "*" {
			sections[parts[0]] = true
		}
	}
	for section := range sections {
		for _, lang := range []string{"en", "es", "de", "fr", "it", "ar"} {
			label := adminBreadcrumbSectionLabel(lang, section)
			if label == section || strings.HasPrefix(label, "server_admin.") {
				t.Errorf("section %q has no translated breadcrumb label for %s: %q", section, lang, label)
			}
		}
	}
}

func TestAdminBreadcrumbsRenderFullTrailInLayout(t *testing.T) {
	server := testServer()
	path := "/server/" + server.cfg.Server.AdminPath + "/backup/restore"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.renderAdminPage(response, request, adminPageData{Title: "Restore backup"})
	if response.Code != http.StatusOK {
		t.Fatalf("render admin page = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, fragment := range []string{
		`<nav class="breadcrumb"`,
		`href="/server/administration">Dashboard</a>`,
		`href="/server/administration/backup">Backup</a>`,
		`aria-current="page">Restore backup</span>`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("admin breadcrumb is missing %q", fragment)
		}
	}
}

func TestAdminSidebarDoesNotPersistDisclosureStateOrOfferCollapseAll(t *testing.T) {
	sidebar, err := webFiles.ReadFile("template/partial/admin/sidebar.tmpl")
	if err != nil {
		t.Fatalf("read admin sidebar template: %v", err)
	}
	for _, forbidden := range []string{"data-admin-nav-group", "server_admin.shell.collapse_all"} {
		if strings.Contains(string(sidebar), forbidden) {
			t.Errorf("admin sidebar template still contains %q", forbidden)
		}
	}

	app, err := webFiles.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatalf("read frontend application script: %v", err)
	}
	for _, forbidden := range []string{"setupAdminNavigationState", "postelyra-admin-navigation-v1", "data-admin-nav-group"} {
		if strings.Contains(string(app), forbidden) {
			t.Errorf("frontend application script still contains %q", forbidden)
		}
	}
}

func TestAdminSidebarLinksEveryProjectMailPage(t *testing.T) {
	sidebar, err := webFiles.ReadFile("template/partial/admin/sidebar.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{
		"/mail/domains",
		"/mail/domains/aliases",
		"/mail/relay-domains",
		"/mail/transports",
		"/mail/aliases",
		"/mail/migrations/procmail",
		"/mail/services",
		"/mail/queue",
		"/mail/logs",
		"/mail/stats",
		"/mail/graphs",
		"/mail/reports",
		"/mail/diagnostics",
		"/mail/users",
	} {
		if !strings.Contains(string(sidebar), `href="{{ .AdminRoot }}`+route+`"`) {
			t.Errorf("admin sidebar is missing project mail page link %q", route)
		}
	}
}

func TestAdminSidebarLinksFail2banPage(t *testing.T) {
	sidebar, err := webFiles.ReadFile("template/partial/admin/sidebar.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sidebar), `href="{{ .AdminRoot }}/logs/security/fail2ban"`) {
		t.Fatal("admin sidebar is missing the Fail2ban page link")
	}
}
