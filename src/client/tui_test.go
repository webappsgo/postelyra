package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

func TestTUIMenuCoversEveryClientCommand(t *testing.T) {
	model := tuiModel{commands: tuiCommands, cfg: &cliConfig{}}
	view := model.View()
	for _, command := range []string{"Login", "Logout", "Status", "Test connection", "List resource", "Get resource", "Create resource", "Update resource", "Delete resource", "Quit"} {
		if !strings.Contains(view, command) {
			t.Errorf("TUI menu does not expose %q", command)
		}
	}
}

func TestTUILoginHidesTokenInput(t *testing.T) {
	model := tuiModel{mode: "login", loginStep: 1, loginServer: "https://mail.example", loginToken: "secret-token"}
	view := model.View()
	if strings.Contains(view, "secret-token") || !strings.Contains(view, "••••••••••••") {
		t.Fatalf("login view leaked or failed to mask token: %q", view)
	}
}

func TestTUICommandSelectionOpensArgumentView(t *testing.T) {
	model := tuiModel{cursor: 4, commands: tuiCommands, cfg: &cliConfig{}}
	updated, _ := model.updateMenu(tea.KeyMsg{Type: tea.KeyEnter})
	got := updated.(tuiModel)
	if got.mode != "input" || !strings.Contains(got.View(), "List resource RESOURCE") {
		t.Fatalf("list selection = mode %q, view %q", got.mode, got.View())
	}
}

func TestTUIViewAdaptsToTerminalWidth(t *testing.T) {
	narrow := tuiModel{width: 39}
	if got := narrow.View(); !strings.Contains(got, "at least 40 columns") {
		t.Fatalf("narrow terminal view = %q", got)
	}
	compact := tuiModel{width: 50, commands: tuiCommands, cfg: &cliConfig{}}
	if got := compact.View(); !strings.Contains(got, "postelyra\n") || strings.Contains(got, "────────") {
		t.Fatalf("compact terminal view = %q", got)
	}
}

func TestTUILoginInputValidationAndSuccessfulLogin(t *testing.T) {
	configPath := t.TempDir() + "/client.yml"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/server/healthz":
			_, _ = w.Write([]byte(`{"cluster":{"nodes":[]}}`))
		case "/api/v1/server/auth/check":
			if r.Method != http.MethodGet {
				t.Errorf("authentication check method = %s", r.Method)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer valid-token" {
				t.Errorf("authorization = %q", got)
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"kind":"operator"}}`))
		default:
			t.Errorf("unexpected request = %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := &cliConfig{}
	model := tuiModel{cfgPath: configPath, cfg: cfg, mode: "login", loginServer: "not a URL"}
	updated, _ := model.updateLoginInput(tea.KeyMsg{Type: tea.KeyEnter})
	invalid := updated.(tuiModel)
	if !invalid.messageErr || invalid.loginStep != 0 {
		t.Fatalf("invalid URL state = %#v", invalid)
	}

	model = tuiModel{cfgPath: configPath, cfg: cfg, mode: "login", loginServer: server.URL, loginStep: 1}
	updated, _ = model.updateLoginInput(tea.KeyMsg{Type: tea.KeyEnter})
	missingToken := updated.(tuiModel)
	if !missingToken.messageErr || !strings.Contains(missingToken.message, "token is required") {
		t.Fatalf("empty-token state = %#v", missingToken)
	}

	model.loginToken = "valid-token"
	updated, _ = model.updateLoginInput(tea.KeyMsg{Type: tea.KeyEnter})
	loggedIn := updated.(tuiModel)
	if loggedIn.mode != "result" || loggedIn.messageErr || loggedIn.loginToken != "" || cfg.Auth.Token != "valid-token" {
		t.Fatalf("successful login state = %#v, config token = %q", loggedIn, cfg.Auth.Token)
	}
	loaded, err := loadConfig(configPath)
	if err != nil || loaded.Auth.Token != "valid-token" || loaded.Server.Primary != server.URL {
		t.Fatalf("persisted login config = %#v, err = %v", loaded, err)
	}
}

func TestTUIInputAndResultTransitions(t *testing.T) {
	model := tuiModel{mode: "login", loginStep: 0, loginServer: "https://one.example"}
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyTab})
	model = updated.(tuiModel)
	if model.loginStep != 1 {
		t.Fatalf("login tab step = %d", model.loginStep)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	model = updated.(tuiModel)
	if model.loginToken != "x" {
		t.Fatalf("login token after text input = %q", model.loginToken)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	model = updated.(tuiModel)
	if model.loginToken != "" {
		t.Fatalf("login token after backspace = %q", model.loginToken)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(tuiModel)
	if model.mode != "" || model.loginToken != "" {
		t.Fatalf("login escape state = %#v", model)
	}

	model = tuiModel{mode: "input", cursor: 4}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(tuiModel)
	if model.mode != "result" || !model.messageErr || !strings.Contains(model.message, "Enter the arguments") {
		t.Fatalf("empty command input state = %#v", model)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(tuiModel)
	if model.mode != "" || model.message != "" || model.messageErr {
		t.Fatalf("result dismissal state = %#v", model)
	}

	model = tuiModel{mode: "input", cursor: 4, input: "domains"}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(tuiModel)
	if model.mode != "" || model.input != "" {
		t.Fatalf("input escape state = %#v", model)
	}
}

func TestTUIControlCAndEnvironmentDisplayModes(t *testing.T) {
	model := tuiModel{commands: tuiCommands, cfg: &cliConfig{}}
	_, command := model.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if command == nil {
		t.Fatal("Ctrl+C did not request quit")
	}
	model.width = 80
	if view := model.View(); !strings.Contains(view, "────────") {
		t.Fatalf("wide view lacks separator: %q", view)
	}
	t.Setenv("NO_COLOR", "1")
	if view := model.View(); !strings.HasPrefix(view, "postelyra CLI\n") || strings.Contains(view, "────────") {
		t.Fatalf("NO_COLOR view = %q", view)
	}
}

func TestTUIColorPreferenceRespectsPlainMode(t *testing.T) {
	previousProfile := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.TrueColor)
	t.Cleanup(func() { lipgloss.SetColorProfile(previousProfile) })
	t.Setenv("NO_COLOR", "")
	model := tuiModel{commands: tuiCommands, cfg: &cliConfig{}, width: 80, colorSet: true}
	plain := model.View()
	if strings.Contains(plain, "\x1b[") || strings.Contains(plain, "────────") {
		t.Fatalf("plain TUI contains color or decorated separator: %q", plain)
	}
	model.useColor = true
	colored := model.View()
	if !strings.Contains(colored, "\x1b[") {
		t.Fatalf("colored TUI did not use terminal palette styles: %q", colored)
	}
}
