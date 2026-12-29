package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIConfigProtectsBearerCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	cfg := &cliConfig{}
	cfg.Auth.Token = "usr_sensitive"
	if err := saveConfig(path, cfg); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("config permissions = %v, err = %v", info.Mode().Perm(), err)
	}
	loaded, err := loadConfig(path)
	if err != nil || loaded.Auth.Token != "usr_sensitive" {
		t.Fatalf("loadConfig token = %q, err = %v", loaded.Auth.Token, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "unsafe permissions") {
		t.Fatalf("loadConfig with loose mode error = %v", err)
	}
}

func TestTokenResolutionPriorityAndSecureTokenFile(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "cli.yml")
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("file-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &cliConfig{}
	cfg.Auth.Token = "config-token"
	t.Setenv("POSTELYRA_TOKEN", "ignored-environment-token")
	for _, test := range []struct {
		flags flags
		want  string
	}{{flags{token: "flag-token"}, "flag-token"}, {flags{tokenFile: filepath.Join(dir, "token")}, "file-token"}, {flags{}, "ignored-environment-token"}} {
		got, err := resolveToken(test.flags, cfg, configPath)
		if err != nil || got != test.want {
			t.Errorf("resolveToken = %q, %v, want %q", got, err, test.want)
		}
	}
	withoutConfigToken := &cliConfig{}
	t.Setenv("POSTELYRA_TOKEN", "")
	got, err := resolveToken(flags{}, withoutConfigToken, configPath)
	if err != nil || got != "file-token" {
		t.Fatalf("fallback token file = %q, %v", got, err)
	}
	if err := os.Chmod(filepath.Join(dir, "token"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(filepath.Join(dir, "token")); err == nil {
		t.Fatal("readTokenFile accepted a world-readable token")
	}
}

func TestResourcePathsAndURLValidation(t *testing.T) {
	for _, test := range []struct {
		resource string
		user     string
		want     string
	}{{"domains", "", "users/domains"}, {"domains", "@alice", "users/alice/domains"}, {"domains", "+acme", "orgs/acme/domains"}, {"domains", "acme", "orgs/acme/domains"}} {
		got, err := resourcePath(test.resource, test.user)
		if err != nil || got != test.want {
			t.Errorf("resourcePath(%q, %q) = %q, %v, want %q", test.resource, test.user, got, err, test.want)
		}
	}
	if _, err := resourcePath("../secrets", ""); err == nil {
		t.Fatal("resourcePath accepted traversal")
	}
	for _, raw := range []string{"https://mail.example", "http://127.0.0.1:8080/base"} {
		if err := validateServerURL(raw); err != nil {
			t.Errorf("validateServerURL(%q): %v", raw, err)
		}
	}
	for _, raw := range []string{"mail.example", "ftp://mail.example", "https://user:pass@mail.example", "https://mail.example?token=x"} {
		if err := validateServerURL(raw); err == nil {
			t.Errorf("validateServerURL(%q) accepted invalid URL", raw)
		}
	}
}

func TestAPIClientUsesClusterFailoverAndRevocationClearsToken(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer primary.Close()
	cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" && r.Header.Get("Authorization") != "Bearer usr_token" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"postelyra","status":"healthy","cluster":{"primary":"","nodes":[]}}}`))
	}))
	defer cluster.Close()
	cfg := &cliConfig{}
	cfg.Server.Primary = primary.URL
	cfg.Server.Cluster = []string{cluster.URL}
	dataPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := saveConfig(dataPath, cfg); err != nil {
		t.Fatal(err)
	}
	session := &clusterSession{}
	c := apiClient{cfg: cfg, cfgPath: dataPath, token: "usr_token", session: session}
	data, _, err := c.request(context.Background(), http.MethodGet, "/api/v1/server/healthz", nil)
	if err != nil || !json.Valid(data) || cfg.Server.Primary != primary.URL || session.preferred != cluster.URL {
		t.Fatalf("cluster failover returned %s, primary %q, err %v", data, cfg.Server.Primary, err)
	}

	revoked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"code":"TOKEN_REVOKED","error":"revoked"}`))
	}))
	defer revoked.Close()
	cfg.Server.Primary = revoked.URL
	cfg.Auth.Token = "usr_token"
	c.token = "usr_token"
	session.preferred = ""
	_, _, err = c.request(context.Background(), http.MethodGet, "/api/v1/users/profile", nil)
	if err == nil || cfg.Auth.Token != "" {
		t.Fatalf("revoked response err = %v, cached token = %q", err, cfg.Auth.Token)
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"code":"TOKEN_INVALID","error":"invalid"}`))
	}))
	defer invalid.Close()
	cfg.Server.Primary = invalid.URL
	cfg.Auth.Token = "usr_token"
	c.token = "usr_token"
	_, _, err = c.request(context.Background(), http.MethodGet, "/api/v1/users/profile", nil)
	if err == nil || cfg.Auth.Token != "" || c.token != "" || exitCode(err) != 77 {
		t.Fatalf("invalid response err = %v, cached token = %q, active token = %q", err, cfg.Auth.Token, c.token)
	}
}

func TestAPIClientDiscoversAndPersistsClusterNodesFromHealth(t *testing.T) {
	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/server/healthz":
			_, _ = fmt.Fprintf(w, `{"status":"healthy","cluster":{"primary":%q,"nodes":[%q,"https://node-two.example.test"]}}`, serverURL, serverURL)
		case "/api/v1/server/about":
			_, _ = w.Write([]byte(`{"ok":true,"data":{"version":"test"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	serverURL = server.URL

	configPath := filepath.Join(t.TempDir(), "cli.yml")
	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	cfg.Server.APIVersion = "v1"
	if err := saveConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	client := apiClient{cfg: cfg, cfgPath: configPath, timeout: time.Second}
	if _, _, err := client.request(context.Background(), http.MethodGet, apiPath(cfg, "server/about"), nil); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Server.Cluster) != 1 || cfg.Server.Cluster[0] != "https://node-two.example.test" {
		t.Fatalf("discovered cluster nodes = %#v", cfg.Server.Cluster)
	}
	reloaded, err := loadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Server.Cluster) != 1 || reloaded.Server.Cluster[0] != cfg.Server.Cluster[0] || reloaded.Server.LastDiscovery.IsZero() {
		t.Fatalf("persisted cluster state = %#v", reloaded.Server)
	}
}

func TestClientRunHelpVersionAndLogout(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	cfg := &cliConfig{}
	cfg.Auth.Token = "stored-token"
	if err := saveConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(configPath), "token"), []byte("token-file"), 0600); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := run([]string{"--version"}, strings.NewReader(""), &output, &strings.Builder{}); err != nil || !strings.Contains(output.String(), Version) {
		t.Fatalf("version output = %q, %v", output.String(), err)
	}
	output.Reset()
	if err := run([]string{"--help"}, strings.NewReader(""), &output, &strings.Builder{}); err != nil || !strings.Contains(output.String(), "Commands:") || !strings.Contains(output.String(), "Screen-reader users should use CLI commands") || !strings.Contains(output.String(), "TUI redraws the screen") || strings.Contains(output.String(), "display.mode: tui") {
		t.Fatalf("help output = %q, %v", output.String(), err)
	}
	if err := run([]string{"--color=purple", "--config", configPath}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{}); err == nil {
		t.Fatal("run accepted an unsupported color mode")
	}
	if err := run([]string{"--config", configPath, "logout"}, strings.NewReader(""), &output, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(configPath)
	if err != nil || loaded.Auth.Token != "" {
		t.Fatalf("logout left config token %q, %v", loaded.Auth.Token, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), "token")); !os.IsNotExist(err) {
		t.Fatalf("logout left token file, stat error = %v", err)
	}
}

func TestShellIntegrationAndContextualCompletion(t *testing.T) {
	previousName := name
	name = "postelyra-cli"
	t.Cleanup(func() { name = previousName })
	t.Setenv("SHELL", "/bin/zsh")
	if got := detectShell(); got != "zsh" {
		t.Fatalf("detected shell = %q", got)
	}
	for shell, want := range map[string]string{
		"bash":       "complete -o nospace",
		"zsh":        "#compdef 'postelyra-cli'",
		"fish":       "commandline -ct",
		"powershell": "Register-ArgumentCompleter",
	} {
		body, err := shellCompletions(shell, filepath.Base(name))
		if err != nil || !strings.Contains(body, want) || !strings.Contains(body, "__complete") {
			t.Errorf("%s completions = %q, %v", shell, body, err)
		}
	}
	if _, err := shellCompletions("sh", "postelyra-cli"); exitCode(err) != 2 {
		t.Fatalf("sh programmable completions error = %v", err)
	}
	init, err := shellInit("fish", "postelyra-cli")
	if err != nil || !strings.Contains(init, "| source") {
		t.Fatalf("fish init = %q, %v", init, err)
	}
	if got := completionCandidates([]string{"--admin", "users", ""}); !containsString(got, "list") || !containsString(got, "create") {
		t.Fatalf("admin user suggestions = %#v", got)
	}
	if got := completionCandidates([]string{"--color", "o"}); !containsString(got, "auto") || !containsString(got, "on") || !containsString(got, "off") {
		t.Fatalf("color mode suggestions = %#v", got)
	}
	var output strings.Builder
	if err := printCompletionCandidates(&output, []string{"--", "--admin", ""}); err != nil || !strings.Contains(output.String(), "backup") {
		t.Fatalf("root completion output = %q, %v", output.String(), err)
	}
}

func TestAdminCommandsUseOperatorAPIPathsAndMethods(t *testing.T) {
	var method, path string
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		var readErr error
		body, readErr = io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read admin request body: %v", readErr)
		}
		if r.URL.Path != "/api/v1/server/healthz" && r.Header.Get("Authorization") != "Bearer admin-token" {
			t.Errorf("admin Authorization header = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"success":true}}`))
	}))
	defer server.Close()
	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	cfg.Server.APIVersion = "v1"
	cfg.Server.AdminPath = "control-panel"
	client := apiClient{cfg: cfg, token: "admin-token", timeout: time.Second}
	var output strings.Builder
	if err := runAdminCommand([]string{"server", "status"}, cfg, client, &output); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet || path != "/api/v1/server/healthz" {
		t.Fatalf("admin status request = %s %s", method, path)
	}
	if err := runAdminCommand([]string{"users", "list"}, cfg, client, &output); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet || path != "/api/v1/server/control-panel/moderation/users" {
		t.Fatalf("admin user list request = %s %s", method, path)
	}
	settings := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(settings, []byte(`{"app_name":"postelyra"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runAdminCommand([]string{"server", "config", "set", settings}, cfg, client, &output); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPatch || path != "/api/v1/server/control-panel/settings" || string(body) != `{"app_name":"postelyra"}` {
		t.Fatalf("admin config update = %s %s body=%s", method, path, body)
	}
	if validAdminPath("../control") || validAdminPath("control/panel") || !validAdminPath("control-panel_1") {
		t.Fatal("admin path validation accepted invalid path segments")
	}
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func TestClientRunStatusAndLogin(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" && r.URL.Path != "/api/v1/server/auth/check" && r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		if r.URL.Path == "/api/autodiscover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"postelyra"}}`))
			return
		}
		if r.URL.Path == "/api/v1/server/auth/check" && r.Header.Get("Authorization") != "Bearer login-token" {
			t.Errorf("login authorization = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"healthy"}}`))
	}))
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	var output strings.Builder
	if err := run([]string{"--config", configPath, "--server", server.URL, "status"}, strings.NewReader(""), &output, &strings.Builder{}); err != nil || !strings.Contains(output.String(), "healthy") {
		t.Fatalf("status result = %q, %v", output.String(), err)
	}
	output.Reset()
	loginInput := server.URL + "\nlogin-token\n"
	if err := run([]string{"--config", configPath, "login"}, strings.NewReader(loginInput), &output, &strings.Builder{}); err != nil || !strings.Contains(output.String(), "Login successful") {
		t.Fatalf("login result = %q, %v", output.String(), err)
	}
	loaded, err := loadConfig(configPath)
	if err != nil || loaded.Auth.Token != "login-token" {
		t.Fatalf("saved login token = %q, %v", loaded.Auth.Token, err)
	}
}

func TestClientServerEnvironmentDoesNotPersist(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" && r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"postelyra"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"healthy"}}`))
	}))
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	cfg := &cliConfig{}
	cfg.Server.Primary = "http://127.0.0.1:1"
	cfg.Output.Format = "table"
	cfg.Server.Timeout = "5s"
	if err := saveConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POSTELYRA_SERVER_PRIMARY", server.URL)
	t.Setenv("POSTELYRA_TOKEN", "ignored-environment-token")
	var stdout, stderr strings.Builder
	if err := run([]string{"--config", configPath, "status"}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("run with server environment variable: %v", err)
	}
	if !strings.Contains(stdout.String(), "healthy") || json.Valid([]byte(stdout.String())) {
		t.Fatalf("CLI did not use its configured table output: %q", stdout.String())
	}
	updated, err := loadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Server.Primary != "http://127.0.0.1:1" || updated.Server.Timeout != "5s" || updated.Output.Format != "table" {
		t.Fatalf("process environment values were persisted: %#v", updated)
	}
}

func TestClientOutputPathsAndHelpers(t *testing.T) {
	if got := configuredTimeout(&cliConfig{}); got != 30*time.Second {
		t.Fatalf("default timeout = %s", got)
	}
	cfg := &cliConfig{}
	cfg.Server.Timeout = "20s"
	if got := configuredTimeout(cfg); got != 20*time.Second {
		t.Fatalf("configured timeout = %s", got)
	}
	if got := uniqueURLs([]string{"https://one/", "https://one", "", " https://two/ "}); len(got) != 2 || got[0] != "https://one" || got[1] != "https://two" {
		t.Fatalf("uniqueURLs = %#v", got)
	}
	if got := apiPath(cfg, "/users/profile"); got != "/api/v1/users/profile" {
		t.Fatalf("apiPath = %q", got)
	}
	var output strings.Builder
	if err := writeResponse(&output, []byte(`"plain value"`), "plain"); err != nil || strings.TrimSpace(output.String()) != "plain value" {
		t.Fatalf("plain output = %q, %v", output.String(), err)
	}
	output.Reset()
	if err := writeResponse(&output, []byte(`not-json`), "json"); err != nil || strings.TrimSpace(output.String()) != "not-json" {
		t.Fatalf("fallback output = %q, %v", output.String(), err)
	}
	output.Reset()
	if err := writeResponse(&output, []byte(`[{"id":1,"email":"member@example.test"}]`), "table"); err != nil || !strings.Contains(output.String(), "email") || !strings.Contains(output.String(), "member@example.test") || strings.Contains(output.String(), "{") {
		t.Fatalf("table output = %q, %v", output.String(), err)
	}
	output.Reset()
	if err := writeResponse(&output, []byte(`{"status":"healthy"}`), "plain"); err != nil || strings.TrimSpace(output.String()) != "status: healthy" {
		t.Fatalf("plain object output = %q, %v", output.String(), err)
	}
	if exitCode(usageError{err: os.ErrInvalid}) != 2 || exitCode(apiError{Status: http.StatusUnauthorized}) != 77 || exitCode(os.ErrInvalid) != 1 {
		t.Fatal("exitCode did not classify usage, authentication, and other errors")
	}
}

func TestResolveClientColorPrecedence(t *testing.T) {
	for _, test := range []struct {
		name       string
		cliSet     bool
		cli        string
		env        string
		hasEnv     bool
		configured string
		wantConfig *bool
		wantForce  *bool
	}{
		{name: "config preference", configured: "yes", wantConfig: boolPointer(true)},
		{name: "environment overrides config", env: "no", hasEnv: true, configured: "yes", wantConfig: boolPointer(false)},
		{name: "CLI overrides environment", cliSet: true, cli: "yes", env: "no", hasEnv: true, wantConfig: boolPointer(true), wantForce: boolPointer(true)},
		{name: "explicit auto resets config", cliSet: true, cli: "auto", configured: "yes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			configured, force, err := resolveClientColor(test.cliSet, test.cli, test.env, test.hasEnv, test.configured)
			if err != nil || !sameBool(configured, test.wantConfig) || !sameBool(force, test.wantForce) {
				t.Fatalf("resolveClientColor() = (%v, %v, %v)", configured, force, err)
			}
		})
	}
	if _, _, err := resolveClientColor(false, "", "", false, "purple"); err == nil {
		t.Fatal("invalid configured color was accepted")
	}
}

func TestResolveClientEmojiPrecedence(t *testing.T) {
	for _, test := range []struct {
		name, environment, configured string
		want                          *bool
	}{
		{name: "config enabled", configured: "true", want: boolPointer(true)},
		{name: "environment overrides config", environment: "false", configured: "true", want: boolPointer(false)},
		{name: "auto leaves terminal default", configured: "auto"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveClientEmoji(test.environment, test.configured)
			if err != nil || !sameBool(got, test.want) {
				t.Fatalf("resolveClientEmoji() = (%v, %v)", got, err)
			}
		})
	}
	if _, err := resolveClientEmoji("purple", "auto"); err == nil {
		t.Fatal("invalid environment emoji preference was accepted")
	}
}

func TestColorizedTableStylesOnlyHeader(t *testing.T) {
	var output strings.Builder
	data := []byte(`[{"id":1,"name":"example"}]`)
	if err := writeResponse(&output, data, "table", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "\x1b[38;5;") || !strings.Contains(output.String(), "example") {
		t.Fatalf("colorized table output = %q", output.String())
	}
	if strings.Contains(strings.SplitN(output.String(), "\n", 2)[1], "\x1b[") {
		t.Fatalf("table rows should remain plain: %q", output.String())
	}
}

func boolPointer(value bool) *bool { return &value }

func sameBool(left, right *bool) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

func TestRunWriteCommandCreatesAndUpdatesResources(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/api/v1/server/healthz" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"cluster":{"nodes":[]}}`))
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type = %q", r.Header.Get("Content-Type"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"saved":true}}`))
	}))
	defer server.Close()

	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	cfg.Server.APIVersion = "v1"
	client := apiClient{cfg: cfg}
	requestFile := filepath.Join(t.TempDir(), "payload.json")
	if err := os.WriteFile(requestFile, []byte(`{"name":"example.test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	f := flags{user: "@alice", output: "json"}
	if err := runWriteCommand([]string{"create", "domains", requestFile}, f, cfg, client, &output); err != nil {
		t.Fatalf("create command: %v", err)
	}
	if err := runWriteCommand([]string{"update", "domains", "domain-1", requestFile}, f, cfg, client, &output); err != nil {
		t.Fatalf("update command: %v", err)
	}
	want := []string{"GET /api/v1/server/healthz", "POST /api/v1/users/alice/domains", "PATCH /api/v1/users/alice/domains/domain-1"}
	if len(requests) != len(want) {
		t.Fatalf("write requests = %#v", requests)
	}
	for i := range want {
		if requests[i] != want[i] {
			t.Errorf("request[%d] = %q, want %q", i, requests[i], want[i])
		}
	}
	if !strings.Contains(output.String(), `"saved": true`) {
		t.Fatalf("write command output = %q", output.String())
	}
}

func TestRunWriteCommandRejectsInvalidInputBeforeRequest(t *testing.T) {
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requestCount++
	}))
	defer server.Close()
	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	client := apiClient{cfg: cfg}
	file := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(file, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		command []string
		want    string
	}{
		{name: "create requires a file", command: []string{"create", "domains"}, want: "usage: create"},
		{name: "update requires an id and file", command: []string{"update", "domains", "domain-1"}, want: "usage: update"},
		{name: "invalid JSON", command: []string{"create", "domains", file}, want: "not valid JSON"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := runWriteCommand(test.command, flags{}, cfg, client, &strings.Builder{})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("runWriteCommand error = %v, want containing %q", err, test.want)
			}
		})
	}
	if requestCount != 0 {
		t.Fatalf("invalid commands made %d requests", requestCount)
	}
}
