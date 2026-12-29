package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type failingAdminWriter struct{}

func (failingAdminWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestShellCommandDispatchAndAdminClientDefaults(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		var output strings.Builder
		if err := handleShellCommand("completions", []string{shell}, &output); err != nil || output.Len() == 0 {
			t.Errorf("%s completions = %q, %v", shell, output.String(), err)
		}
	}
	for _, shell := range []string{"bash", "fish", "sh", "powershell"} {
		var output strings.Builder
		if err := handleShellCommand("init", []string{shell}, &output); err != nil || output.Len() == 0 {
			t.Errorf("%s shell init = %q, %v", shell, output.String(), err)
		}
	}
	if err := handleShellCommand("completions", []string{"bash", "zsh"}, io.Discard); err == nil {
		t.Fatal("too many shell arguments were accepted")
	}
	if err := handleShellCommand("unknown", nil, io.Discard); err == nil {
		t.Fatal("unknown shell command was accepted")
	}
	if err := handleShellCommand("completions", []string{"unsupported-shell"}, io.Discard); err == nil {
		t.Fatal("unsupported shell was accepted")
	}
	if err := handleShellCommand("completions", []string{"bash"}, failingAdminWriter{}); err == nil {
		t.Fatal("shell completion output failure was ignored")
	}
	if err := handleShellCommand("init", []string{"bash"}, failingAdminWriter{}); err == nil {
		t.Fatal("shell init output failure was ignored")
	}
	cfg := &cliConfig{}
	client := clientForAdmin(cfg, flags{adminPath: "control", user: "+acme"}, "/tmp/cli.yml", "admin-token", nil)
	if client.cfgPath != "/tmp/cli.yml" || client.token != "admin-token" || client.user != "+acme" || cfg.Server.AdminPath != "control" {
		t.Fatalf("admin client override = %#v", client)
	}
	defaulted := clientForAdmin(&cliConfig{}, flags{}, "", "", nil)
	if defaulted.cfg.Server.AdminPath != "administration" {
		t.Fatalf("default admin path = %q", defaulted.cfg.Server.AdminPath)
	}
}

func TestAdminRequestCommandValidationAndHTTPMethods(t *testing.T) {
	var method, path string
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		body = string(data)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"result":"done"}}`))
	}))
	defer server.Close()
	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	cfg.Server.APIVersion = "v1"
	client := apiClient{cfg: cfg, token: "admin-token", timeout: time.Second}
	var output strings.Builder
	for _, args := range [][]string{{}, {"GET"}, {"TRACE", "users"}, {"GET", "../secrets"}, {"GET", "users?token=x"}, {"GET", "users//tokens"}} {
		if err := runAdminRequestCommand(args, cfg, client, &output); err == nil {
			t.Errorf("admin request arguments %q were accepted", args)
		}
	}
	if method != "" {
		t.Fatalf("invalid admin request reached server: %s %s", method, path)
	}
	file := filepath.Join(t.TempDir(), "payload.json")
	if err := os.WriteFile(file, []byte(`{"enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runAdminRequestCommand([]string{"PATCH", "server/settings", file}, cfg, client, &output); err != nil {
		t.Fatalf("admin PATCH request: %v", err)
	}
	if method != http.MethodPatch || path != "/api/v1/server/settings" || body != `{"enabled":true}` || !strings.Contains(output.String(), `"result": "done"`) {
		t.Fatalf("admin request = %s %s body=%q output=%q", method, path, body, output.String())
	}
}

func TestAdminResourceMapHelpAndQueryFiles(t *testing.T) {
	resources := map[string]string{
		"domains": "mail/domains", "mailboxes": "mail/users", "aliases": "mail/domains/aliases",
		"forwards": "mail/forwards", "mail": "mail/services", "logs": "logs", "ssl": "ssl",
		"nodes": "nodes", "orgs": "orgs", "metrics": "metrics", "security": "security/tokens",
		"network": "network/geoip", "invites": "users/invites",
	}
	for name, want := range resources {
		if got, ok := adminResourcePath(name); !ok || got != want {
			t.Errorf("adminResourcePath(%q) = %q, %v", name, got, ok)
		}
	}
	if _, ok := adminResourcePath("unsupported"); ok {
		t.Fatal("unknown admin resource was accepted")
	}
	for _, topic := range []string{"server", "all"} {
		var help strings.Builder
		if err := printAdminHelp(&help, topic); err != nil || !strings.Contains(help.String(), "Usage:") {
			t.Errorf("admin help %q = %q, %v", topic, help.String(), err)
		}
	}
	path := filepath.Join(t.TempDir(), "query.json")
	if err := os.WriteFile(path, []byte(`{"limit":"10","q":"alice"}`), 0600); err != nil {
		t.Fatal(err)
	}
	query, err := readAdminQueryFile(path)
	if err != nil || query != "limit=10&q=alice" {
		t.Fatalf("admin query file = %q, %v", query, err)
	}
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAdminQueryFile(path); err == nil {
		t.Fatal("non-object query JSON was accepted")
	}
}

func TestAdminInviteBackupAndResourceOperations(t *testing.T) {
	type requestRecord struct {
		method string
		path   string
		body   string
	}
	var requests []requestRecord
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		requests = append(requests, requestRecord{method: r.Method, path: r.URL.Path, body: string(data)})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"result":"done"}}`))
	}))
	defer server.Close()
	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	cfg.Server.APIVersion = "v1"
	cfg.Server.AdminPath = "control"
	client := apiClient{cfg: cfg, token: "admin-token", timeout: time.Second}
	file := filepath.Join(t.TempDir(), "payload.json")
	if err := os.WriteFile(file, []byte(`{"enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	for _, args := range [][]string{{"list"}, {"create", file}, {"get", "invite-1"}, {"revoke", "invite-1"}} {
		if err := runAdminInvitesCommand(args, "server/control", cfg, client, &output); err != nil {
			t.Errorf("admin invite command %q: %v", args, err)
		}
	}
	for _, args := range [][]string{{"list"}, {"create"}, {"create", file}, {"get", "backup-1"}, {"delete", "backup-1"}, {"restore", file}, {"test", file}, {"settings"}, {"settings", "set", file}} {
		if err := runAdminBackupCommand(args, cfg, client, &output); err != nil {
			t.Errorf("admin backup command %q: %v", args, err)
		}
	}
	for _, args := range [][]string{{"domains", "list"}, {"domains", "get", "one"}, {"domains", "delete", "one"}, {"domains", "create", file}, {"domains", "update", "one", file}} {
		if err := runAdminResourceCommand(args, cfg, client, &output); err != nil {
			t.Errorf("admin resource command %q: %v", args, err)
		}
	}
	adminOperations := func() []requestRecord {
		operations := make([]requestRecord, 0, len(requests))
		for _, request := range requests {
			if request.path != "/api/v1/server/healthz" {
				operations = append(operations, request)
			}
		}
		return operations
	}
	operations := adminOperations()
	if len(operations) != 18 {
		t.Fatalf("admin operation request count = %d, records = %#v", len(operations), operations)
	}
	want := []requestRecord{
		{http.MethodGet, "/api/v1/server/control/users/invites", ""},
		{http.MethodPost, "/api/v1/server/control/users/invites", `{"enabled":true}`},
		{http.MethodGet, "/api/v1/server/control/users/invites/invite-1", ""},
		{http.MethodDelete, "/api/v1/server/control/users/invites/invite-1", ""},
		{http.MethodGet, "/api/v1/server/control/backup", ""},
		{http.MethodPost, "/api/v1/server/control/backup", `{}`},
		{http.MethodPost, "/api/v1/server/control/backup", `{"enabled":true}`},
		{http.MethodGet, "/api/v1/server/control/backup/backup-1", ""},
		{http.MethodDelete, "/api/v1/server/control/backup/backup-1", ""},
		{http.MethodPost, "/api/v1/server/control/backup/restore", `{"enabled":true}`},
		{http.MethodPost, "/api/v1/server/control/backup/test", `{"enabled":true}`},
		{http.MethodGet, "/api/v1/server/control/backup/settings", ""},
		{http.MethodPatch, "/api/v1/server/control/backup/settings", `{"enabled":true}`},
		{http.MethodGet, "/api/v1/server/control/mail/domains", ""},
		{http.MethodGet, "/api/v1/server/control/mail/domains/one", ""},
		{http.MethodDelete, "/api/v1/server/control/mail/domains/one", ""},
		{http.MethodPost, "/api/v1/server/control/mail/domains", `{"enabled":true}`},
		{http.MethodPatch, "/api/v1/server/control/mail/domains/one", `{"enabled":true}`},
	}
	for i := range want {
		if operations[i] != want[i] {
			t.Errorf("request[%d] = %#v, want %#v", i, operations[i], want[i])
		}
	}
	for _, args := range [][]string{{"list"}, {"get", "42"}, {"create", file}, {"delete", "42", file}, {"enable", "42"}, {"disable", "42"}} {
		if err := runAdminUsersCommand(args, cfg, client, &output); err != nil {
			t.Errorf("admin user command %q: %v", args, err)
		}
	}
	for _, args := range [][]string{{"about"}, {"version"}, {"config", "get"}, {"logs"}} {
		if err := runAdminServerCommand(args, cfg, client, &output); err != nil {
			t.Errorf("admin server command %q: %v", args, err)
		}
	}
	if operations = adminOperations(); len(operations) != 28 {
		t.Fatalf("additional admin request count = %d", len(operations))
	}
	for _, args := range [][]string{{}, {"unknown"}, {"list", "extra"}} {
		if err := runAdminUsersCommand(args, cfg, client, &output); err == nil {
			t.Errorf("invalid user administration command %q was accepted", args)
		}
	}
	for _, errArgs := range [][]string{{}, {"unknown"}, {"list", "extra"}} {
		if err := runAdminInvitesCommand(errArgs, "server/control", cfg, client, &output); err == nil {
			t.Errorf("invalid invite command %q was accepted", errArgs)
		}
	}
	for _, errArgs := range [][]string{{}, {"unknown"}, {"restore"}, {"settings", "set"}} {
		if err := runAdminBackupCommand(errArgs, cfg, client, &output); err == nil {
			t.Errorf("invalid backup command %q was accepted", errArgs)
		}
	}
	for _, errArgs := range [][]string{{}, {"unknown", "list"}, {"domains", "list", "extra"}} {
		if err := runAdminResourceCommand(errArgs, cfg, client, &output); err == nil {
			t.Errorf("invalid resource command %q was accepted", errArgs)
		}
	}
}
