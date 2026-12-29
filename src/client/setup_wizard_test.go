package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestSetupWizardStartsOnlyWithoutConfiguredServer(t *testing.T) {
	if !setupWizardRequired(nil) || !setupWizardRequired(&cliConfig{}) {
		t.Fatal("setup wizard was not required without a configured server")
	}
	cfg := &cliConfig{}
	cfg.Server.Primary = "https://mail.example.test"
	if setupWizardRequired(cfg) {
		t.Fatal("setup wizard was required despite a configured server")
	}
}

func TestSetupWizardTUIHidesTokenAndCapturesSaveChoices(t *testing.T) {
	model := tuiModel{mode: "wizard", wizardStep: 1, loginToken: "secret-token", wizardSave: true}
	view := model.View()
	if strings.Contains(view, "secret-token") || !strings.Contains(view, "••••••••••••") || !strings.Contains(view, "[x] Save to configuration") {
		t.Fatalf("setup wizard leaked token or omitted choices: %q", view)
	}
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyTab})
	model = updated.(tuiModel)
	if model.wizardStep != 2 {
		t.Fatalf("Tab did not move wizard to save option: step=%d", model.wizardStep)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeySpace})
	model = updated.(tuiModel)
	if model.wizardSave {
		t.Fatal("Space did not toggle save preference")
	}
}

func TestSetupWizardTestsAndPersistsSelectedProfile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("unexpected request path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"cluster":{"nodes":[]}}}`))
	}))
	defer server.Close()

	configRoot := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	profile := filepath.Join(t.TempDir(), "staging.yml")
	cfg := &cliConfig{}
	model := tuiModel{
		mode: "wizard", wizardStep: 4, wizardSave: true, wizardDefault: true,
		loginServer: server.URL, cfgPath: profile, cfg: cfg,
		flags: flags{configFile: profile},
	}
	model.completeSetupWizard()
	if model.mode != "result" || model.messageErr || cfg.Server.Primary != server.URL {
		t.Fatalf("setup wizard completion = %#v; config=%#v", model, cfg)
	}
	loadedProfile, err := loadConfig(profile)
	if err != nil || loadedProfile.Server.Primary != server.URL {
		t.Fatalf("selected profile=%#v err=%v", loadedProfile, err)
	}
	loadedDefault, err := loadConfig(filepath.Join(configRoot, "webappsgo", "postelyra", "cli.yml"))
	if err != nil || loadedDefault.Server.Primary != server.URL {
		t.Fatalf("default profile=%#v err=%v", loadedDefault, err)
	}
}

func TestSetupWizardFailedConnectionDoesNotSave(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "profile.yml")
	cfg := &cliConfig{}
	model := tuiModel{
		mode: "wizard", wizardStep: 4, wizardSave: true,
		loginServer: "http://127.0.0.1:1", cfgPath: configPath, cfg: cfg,
	}
	model.completeSetupWizard()
	if model.mode != "wizard" || model.wizardError == "" {
		t.Fatalf("failed connection left setup wizard: %#v", model)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("failed setup saved config: err=%v", err)
	}
}
