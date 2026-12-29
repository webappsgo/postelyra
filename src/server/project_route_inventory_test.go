package server

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

func TestProjectPageAndAPIRoutesMatchIDEAInventories(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Users.Enabled = config.Boolean(true)
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	data, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	pageRoutes, apiRoutes := parseIDEARouteInventories(string(data))
	if len(pageRoutes) == 0 || len(apiRoutes) == 0 {
		t.Fatalf("IDEA.md route inventories are incomplete: pages=%d APIs=%d", len(pageRoutes), len(apiRoutes))
	}
	mountedPages := map[string]bool{}
	if err := chi.Walk(s.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		mountedPages[method+" "+route] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, route := range pageRoutes {
		route = strings.ReplaceAll(route, "{admin_path}", s.cfg.Server.AdminPath)
		if !mountedPages[route] {
			t.Errorf("IDEA.md page route is not mounted: %s", route)
		}
	}
	expectedPages := map[string]bool{}
	for _, route := range pageRoutes {
		route = strings.ReplaceAll(route, "{admin_path}", s.cfg.Server.AdminPath)
		expectedPages[route] = true
	}
	adminRoot := "/server/" + s.cfg.Server.AdminPath
	for route := range mountedPages {
		isMailAction := strings.HasPrefix(route, "POST "+adminRoot+"/mail/") ||
			strings.HasPrefix(route, "POST "+adminRoot+"/domains") ||
			strings.HasPrefix(route, "POST /orgs/") && strings.Contains(route, "/mail/")
		if isMailAction && !expectedPages[route] {
			t.Errorf("product page action route is missing from IDEA.md: %s", route)
			continue
		}
		if !strings.HasPrefix(route, "GET /users") && !strings.HasPrefix(route, "GET /orgs") &&
			!strings.HasPrefix(route, "GET "+adminRoot+"/mail/") &&
			!strings.HasPrefix(route, "GET "+adminRoot+"/domains") &&
			route != "GET "+adminRoot+"/users" && route != "GET "+adminRoot+"/orgs" {
			continue
		}
		if route == "GET /users/notifications/ws" {
			continue
		}
		if !expectedPages[route] {
			t.Errorf("product page route is missing from IDEA.md: %s", route)
		}
	}
	mountedAPIs := map[string]bool{}
	for _, route := range s.apiRoutes.Routes() {
		path := strings.ReplaceAll(route.Path, "{api_version}", s.cfg.Server.APIVersion)
		path = strings.ReplaceAll(path, "{admin_path}", s.cfg.Server.AdminPath)
		mountedAPIs[route.Method+" "+path] = true
	}
	for _, route := range apiRoutes {
		route = strings.ReplaceAll(route, "{api_version}", s.cfg.Server.APIVersion)
		route = strings.ReplaceAll(route, "{admin_path}", s.cfg.Server.AdminPath)
		if !mountedAPIs[route] {
			t.Errorf("IDEA.md API route is not registered: %s", route)
		}
	}
	projectAPIs := map[string]bool{}
	for _, route := range apiRoutes {
		if strings.HasPrefix(route, "/api/{api_version}/mail") || strings.Contains(route, "/orgs/{slug}/mail/") {
			route = strings.ReplaceAll(route, "{api_version}", s.cfg.Server.APIVersion)
			projectAPIs[route] = true
		}
	}
	for route := range mountedAPIs {
		if strings.HasPrefix(route, "/api/"+s.cfg.Server.APIVersion+"/mail") || strings.Contains(route, "/orgs/{slug}/mail/") {
			if !projectAPIs[route] {
				t.Errorf("product API route is missing from IDEA.md: %s", route)
			}
		}
	}
}

func TestRequiredAdminPagesDoNotFailServerSide(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	data, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	routes := parseRequiredAdminPageRoutes(string(data))
	if len(routes) < 20 {
		t.Fatalf("AI.md admin page inventory is unexpectedly small: %d", len(routes))
	}
	adminRoot := "/server/" + s.cfg.Server.AdminPath
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	registered := make([]string, 0)
	err = chi.Walk(s.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodGet && (route == adminRoot || strings.HasPrefix(route, adminRoot+"/")) && !strings.HasSuffix(route, "/notifications/ws") && !isAdminDownloadRoute(route) {
			registered = append(registered, route)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk admin routes: %v", err)
	}
	expected := make([]string, 0, len(routes))
	for _, route := range routes {
		route = strings.ReplaceAll(route, "{admin_path}", s.cfg.Server.AdminPath)
		if strings.HasSuffix(route, "/billing") {
			continue
		}
		expected = append(expected, route)
	}
	ideaData, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	ideaPages, _ := parseIDEARouteInventories(string(ideaData))
	for _, route := range ideaPages {
		method, path, found := strings.Cut(route, " ")
		path = strings.ReplaceAll(path, "{admin_path}", s.cfg.Server.AdminPath)
		if found && method == http.MethodGet && (path == adminRoot || strings.HasPrefix(path, adminRoot+"/")) {
			expected = append(expected, path)
		}
	}
	for _, route := range expected {
		matched := false
		for _, registeredRoute := range registered {
			if routePatternsOverlap(parameter, route, registeredRoute) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("documented admin GET route is not registered: %s", route)
		}
	}
	for _, route := range registered {
		matched := false
		for _, expectedRoute := range expected {
			if routePatternsOverlap(parameter, expectedRoute, route) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("registered admin GET route is absent from AI.md and IDEA.md page inventories: %s", route)
		}
	}
	for _, route := range routes {
		route = strings.ReplaceAll(route, "{admin_path}", s.cfg.Server.AdminPath)
		route = strings.ReplaceAll(route, "{admin_username}", "admin")
		route = strings.ReplaceAll(route, "{username}", "admin")
		route = strings.ReplaceAll(route, "{user_id}", "1")
		route = strings.ReplaceAll(route, "{id}", "1")
		route = strings.ReplaceAll(route, "{domain}", "example.test")
		route = strings.ReplaceAll(route, "{slug}", "example")
		route = strings.ReplaceAll(route, "{node_id}", "node-1")
		route = strings.ReplaceAll(route, "{node}", "missing-node")
		route = strings.ReplaceAll(route, "{task_id}", "backup_daily")
		route = strings.ReplaceAll(route, "{report_id}", "missing-report")
		route = strings.ReplaceAll(route, "{breach_id}", "missing-breach")
		route = strings.ReplaceAll(route, "{provider}", "missing-provider")
		route = strings.ReplaceAll(route, "{token}", "missing-token")
		request := httptest.NewRequest(http.MethodGet, route, nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code == http.StatusInternalServerError {
			t.Errorf("GET %s = %d %s", route, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
}

func TestMountedAdminPostActionsMatchAIAndIDEAInventories(t *testing.T) {
	s, _ := newRecoveryTestServer(t)

	aiData, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	ideaData, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	expected := make(map[string]bool)
	for _, route := range parseAIWebActionRoutes(string(aiData)) {
		if strings.Contains(route, "{kind}") {
			kinds := []string{"oidc", "ldap", "saml"}
			if strings.Contains(route, "/security/locked-accounts/") {
				kinds = []string{"user", "admin"}
			}
			for _, kind := range kinds {
				expected[strings.ReplaceAll(route, "{kind}", kind)] = true
			}
			continue
		}
		expected[route] = true
	}
	pageRoutes, _ := parseIDEARouteInventories(string(ideaData))
	for _, route := range pageRoutes {
		if strings.HasPrefix(route, "POST ") {
			expected[route] = true
		}
	}

	adminRoot := "/server/" + s.cfg.Server.AdminPath
	documentedAdmin := make(map[string]bool)
	for route := range expected {
		route = strings.ReplaceAll(route, "{admin_path}", s.cfg.Server.AdminPath)
		method, path, ok := strings.Cut(route, " ")
		if ok && method == http.MethodPost && (path == adminRoot || strings.HasPrefix(path, adminRoot+"/")) {
			documentedAdmin[canonicalAdminRoutePattern(path)] = true
		}
	}
	mountedAdmin := make(map[string]bool)
	if err := chi.Walk(s.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodPost || route != adminRoot && !strings.HasPrefix(route, adminRoot+"/") {
			return nil
		}
		mountedAdmin[canonicalAdminRoutePattern(route)] = true
		return nil
	}); err != nil {
		t.Fatalf("walk admin POST actions: %v", err)
	}
	for route := range documentedAdmin {
		if !mountedAdmin[route] {
			t.Errorf("documented admin POST action is not mounted: POST %s", route)
		}
	}
	for route := range mountedAdmin {
		if !documentedAdmin[route] {
			t.Errorf("mounted admin POST action is absent from AI.md and IDEA.md inventories: POST %s", route)
		}
	}
}

func parseAIWebActionRoutes(markdown string) []string {
	scanner := bufio.NewScanner(strings.NewReader(markdown))
	inActionTable := false
	inAdminWebActions := false
	var routes []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#### Admin web actions") {
			inAdminWebActions = true
			inActionTable = false
			continue
		}
		if inAdminWebActions && strings.HasPrefix(line, "#### ") {
			inAdminWebActions = false
		}
		if !strings.HasPrefix(line, "|") {
			inActionTable = false
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) == 0 {
			continue
		}
		firstCell := strings.TrimSpace(cells[0])
		if strings.HasPrefix(firstCell, "Web action") {
			inActionTable = true
			continue
		}
		if !inActionTable && !inAdminWebActions || !strings.HasPrefix(firstCell, "`") || !strings.HasSuffix(firstCell, "`") {
			continue
		}
		route := strings.Trim(firstCell, "`")
		if strings.HasPrefix(route, "POST ") {
			routes = append(routes, route)
		}
	}
	return routes
}

func TestParseAIWebActionRoutesIncludesAdminContinuationRows(t *testing.T) {
	markdown := strings.Join([]string{
		"#### Admin web actions (HTML, no JavaScript)",
		"| Web action | Form fields | Paired API route |",
		"|------------|-------------|------------------|",
		"| `POST /server/{admin_path}/before` | none | N/A |",
		"**Backup-page action discriminator:** both forms post to one route.",
		"| `POST /server/{admin_path}/backup` | `action=create_backup` | N/A |",
		"#### Admin downloads",
		"| `POST /server/{admin_path}/not-an-action` | none | N/A |",
	}, "\n")

	routes := parseAIWebActionRoutes(markdown)
	want := []string{"POST /server/{admin_path}/before", "POST /server/{admin_path}/backup"}
	if len(routes) != len(want) || routes[0] != want[0] || routes[1] != want[1] {
		t.Fatalf("parsed admin web actions = %#v, want %#v", routes, want)
	}
}

func canonicalAdminRoutePattern(route string) string {
	return adminRouteParameterPattern.ReplaceAllString(route, "{}")
}

var adminRouteParameterPattern = regexp.MustCompile(`\{[^}]+\}`)

func isAdminDownloadRoute(route string) bool {
	return strings.HasSuffix(route, "/download") ||
		strings.HasSuffix(route, "/security/blocked-ips/export") ||
		strings.Contains(route, "/compliance/breaches/") && strings.HasSuffix(route, "/report") ||
		strings.Contains(route, "/compliance/report/")
}

func parseRequiredAdminPageRoutes(markdown string) []string {
	scanner := bufio.NewScanner(strings.NewReader(markdown))
	inventory, table := false, false
	routes := []string{}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if inventory && line == "#### Admin downloads" {
			break
		}
		if strings.HasPrefix(line, "### ") {
			if inventory && line != "### Required Admin Pages" {
				break
			}
			inventory = line == "### Required Admin Pages"
			table = false
			continue
		}
		if !inventory || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 4 {
			continue
		}
		method, route := strings.TrimSpace(cells[1]), strings.TrimSpace(cells[0])
		if strings.HasPrefix(route, "Route") {
			table = true
			continue
		}
		if !table || method != "GET" || !strings.HasPrefix(route, "`") || !strings.HasSuffix(route, "`") {
			continue
		}
		routes = append(routes, strings.Trim(route, "`"))
	}
	routes = append(routes, []string{
		"/server/{admin_path}/setup",
		"/server/{admin_path}/web/robots",
		"/server/{admin_path}/web/security",
		"/server/{admin_path}/web/well-known",
		"/server/{admin_path}/moderation/users/{id}",
	}...)
	return routes
}

func routePatternsOverlap(parameter *regexp.Regexp, first, second string) bool {
	firstParts := strings.Split(strings.Trim(first, "/"), "/")
	secondParts := strings.Split(strings.Trim(second, "/"), "/")
	if len(firstParts) != len(secondParts) {
		return false
	}
	for index := range firstParts {
		if parameter.MatchString(firstParts[index]) || parameter.MatchString(secondParts[index]) {
			continue
		}
		if firstParts[index] != secondParts[index] {
			return false
		}
	}
	return true
}

func parseIDEARouteInventories(markdown string) ([]string, []string) {
	scanner := bufio.NewScanner(strings.NewReader(markdown))
	section := ""
	var pages, apis []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "### ") {
			section = strings.TrimSpace(strings.TrimPrefix(line, "### "))
			continue
		}
		if !strings.HasPrefix(line, "|") || section != "Page routes" && section != "API routes" {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 3 {
			continue
		}
		methodIndex, pathIndex := 0, 1
		if section == "Page routes" {
			pathIndex, methodIndex = 0, 1
		}
		method := strings.TrimSpace(cells[methodIndex])
		path := strings.TrimSpace(cells[pathIndex])
		if method == "Method" || method == "---" || !strings.HasPrefix(path, "`") || !strings.HasSuffix(path, "`") {
			continue
		}
		path = strings.Trim(path, "`")
		path, _, _ = strings.Cut(path, "?")
		if section == "Page routes" {
			for _, value := range strings.FieldsFunc(method, func(r rune) bool { return r == '/' || r == ',' }) {
				method := strings.TrimSpace(value)
				if method != "" && method != "GET" && method != "HEAD" {
					pages = append(pages, method+" "+path)
				} else if method != "" {
					pages = append(pages, method+" "+path)
				}
			}
			continue
		}
		for _, value := range strings.FieldsFunc(method, func(r rune) bool { return r == '/' || r == ',' }) {
			apis = append(apis, strings.TrimSpace(value)+" "+path)
		}
	}
	return pages, apis
}

func TestMultiUserSetupRefreshesConditionalRoutes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})

	assertRoutes := func(wantMounted bool) {
		t.Helper()
		mounted := map[string]bool{}
		if err := chi.Walk(s.router, func(_, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			mounted[route] = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, route := range []string{
			"/server/auth/register",
			"/server/administration/users",
			"/server/administration/users/invites",
		} {
			if mounted[route] != wantMounted {
				t.Errorf("route %s mounted=%v, want %v", route, mounted[route], wantMounted)
			}
		}
		apiMounted := false
		for _, route := range s.apiRoutes.Routes() {
			if route.OperationID == "registerUser" {
				apiMounted = true
				break
			}
		}
		if apiMounted != wantMounted {
			t.Errorf("regular-user registration API mounted=%v, want %v", apiMounted, wantMounted)
		}
	}

	assertRoutes(false)
	cfg.Server.Users.Enabled = config.Boolean(true)
	s.refreshRoutes()
	assertRoutes(true)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/register", nil)
	response := httptest.NewRecorder()
	s.ServeHTTP(response, request)
	if response.Code == http.StatusNotFound {
		t.Fatal("registration route remained unavailable after multi-user activation")
	}
	cfg.Server.Users.Enabled = config.Boolean(false)
	s.refreshRoutes()
	assertRoutes(false)
	request = httptest.NewRequest(http.MethodGet, "/server/auth/register", nil)
	response = httptest.NewRecorder()
	s.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled registration route = %d, want 404", response.Code)
	}
}
