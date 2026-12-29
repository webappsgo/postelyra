package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/common/theme"
)

type tuiModel struct {
	cfgPath       string
	cfg           *cliConfig
	flags         flags
	language      string
	commands      []string
	cursor        int
	width         int
	mode          string
	input         string
	loginStep     int
	loginServer   string
	loginToken    string
	loginError    string
	wizardStep    int
	wizardSave    bool
	wizardDefault bool
	wizardError   string
	message       string
	messageErr    bool
	useColor      bool
	colorSet      bool
	cluster       *clusterSession
	revoked       bool
	resumeMode    string
	resumeInput   string
}

// TUIStyles contains semantic terminal colors from the shared palette.
type TUIStyles struct {
	Base, Title, Selected, Error, Success, Warning, Muted, Border lipgloss.Style
}

// StylesFromTerminalPalette maps semantic colors to ANSI-safe TUI styles.
func StylesFromTerminalPalette(palette theme.TerminalPalette) TUIStyles {
	return TUIStyles{
		Base:     lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Foreground)),
		Title:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true),
		Selected: lipgloss.NewStyle().Reverse(true),
		Error:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Error)),
		Success:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Success)),
		Warning:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Warning)),
		Muted:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted)),
		Border:   lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Border)),
	}
}

var tuiCommands = []string{"Login", "Logout", "Status", "Test connection", "List resource", "Get resource", "Create resource", "Update resource", "Delete resource", "Quit"}

func localizedTUICommands(language string) []string {
	keys := []string{"login", "logout", "status", "test", "list", "get", "create", "update", "delete", "quit"}
	commands := make([]string, len(keys))
	for index, key := range keys {
		commands[index] = i18n.Translate(language, "cli.menu_"+key)
	}
	return commands
}

func runTUI(cfgPath string, cfg *cliConfig, f flags) error {
	model := tuiModel{
		cfgPath:  cfgPath,
		cfg:      cfg,
		flags:    f,
		language: f.language,
		commands: localizedTUICommands(f.language),
		useColor: f.useColor,
		colorSet: true,
		cluster:  &clusterSession{},
	}
	if draft, err := loadTUIDraft(cfgPath); err == nil && draft.Input != "" {
		model.mode, model.cursor, model.input = "input", draft.Cursor, draft.Input
	}
	if setupWizardRequired(cfg) {
		model.mode = "wizard"
		model.wizardSave = true
	}
	program := tea.NewProgram(model, tea.WithInput(os.Stdin), tea.WithOutput(os.Stdout))
	_, err := program.Run()
	return err
}

func setupWizardRequired(cfg *cliConfig) bool {
	return cfg == nil || cfg.addressRejected || strings.TrimSpace(clientPrimary(cfg)) == ""
}

func (m tuiModel) Init() tea.Cmd { return nil }

func (m tuiModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
	case tea.KeyMsg:
		if msg.Type == tea.KeyCtrlC {
			return m, tea.Quit
		}
		switch m.mode {
		case "input":
			return m.updateCommandInput(msg)
		case "login":
			return m.updateLoginInput(msg)
		case "wizard":
			return m.updateSetupWizard(msg)
		case "result":
			if msg.Type == tea.KeyEnter || msg.Type == tea.KeyEsc || msg.String() == "q" {
				m.mode, m.message, m.messageErr = "", "", false
				if m.resumeMode != "" {
					m.mode, m.input = m.resumeMode, m.resumeInput
					m.resumeMode, m.resumeInput = "", ""
					_ = removeTUIDraft(m.cfgPath)
				} else {
					m.input = ""
				}
			}
		case "revoked":
			switch strings.ToLower(msg.String()) {
			case "r":
				m.mode, m.loginStep, m.loginServer, m.loginToken, m.loginError = "login", 1, clientPrimary(m.cfg), "", ""
			case "q":
				return m, tea.Quit
			}
		default:
			return m.updateMenu(msg)
		}
	}
	return m, nil
}

func (m tuiModel) updateSetupWizard(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		return m, tea.Quit
	case tea.KeyTab, tea.KeyDown, tea.KeySpace:
		if m.wizardStep == 2 {
			m.wizardSave = !m.wizardSave
		} else if m.wizardStep == 3 {
			m.wizardDefault = !m.wizardDefault
		} else if msg.Type == tea.KeyTab && m.wizardStep < 4 {
			m.wizardStep++
		}
	case tea.KeyUp:
		if m.wizardStep == 2 {
			m.wizardSave = !m.wizardSave
		} else if m.wizardStep == 3 {
			m.wizardDefault = !m.wizardDefault
		} else if m.wizardStep > 0 {
			m.wizardStep--
		}
	case tea.KeyEnter:
		if m.wizardStep == 0 {
			if err := validateServerURL(m.loginServer, m.language); err != nil {
				m.wizardError = err.Error()
				return m, nil
			}
		}
		if m.wizardStep < 4 {
			m.wizardStep++
			m.wizardError = ""
			return m, nil
		}
		m.completeSetupWizard()
	case tea.KeyBackspace, tea.KeyDelete:
		switch m.wizardStep {
		case 0:
			if len(m.loginServer) > 0 {
				m.loginServer = m.loginServer[:len(m.loginServer)-1]
			}
		case 1:
			if len(m.loginToken) > 0 {
				m.loginToken = m.loginToken[:len(m.loginToken)-1]
			}
		}
	case tea.KeyRunes:
		switch m.wizardStep {
		case 0:
			m.loginServer += msg.String()
		case 1:
			m.loginToken += msg.String()
		}
	}
	return m, nil
}

func (m *tuiModel) completeSetupWizard() {
	server := strings.TrimRight(strings.TrimSpace(m.loginServer), "/")
	if err := validateServerURL(server, m.language); err != nil {
		m.wizardError = err.Error()
		return
	}
	if err := testWizardConnection(server, m.loginToken, m.cfg, m.language); err != nil {
		m.wizardError = cliTranslate(m.language, "wizard_connection_failed") + ": " + localizeClientError(err, m.language).Error()
		return
	}
	if err := applyWizardSettings(m.cfgPath, m.cfg, server, m.loginToken, m.wizardSave, m.wizardDefault, m.flags.configFile != ""); err != nil {
		m.wizardError = err.Error()
		return
	}
	m.loginToken = ""
	m.mode = "result"
	m.showMessage(i18n.Translate(m.language, "cli.wizard_connection_successful"), false)
}

func (m tuiModel) updateMenu(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(m.commands)-1 {
			m.cursor++
		}
	case "enter":
		switch m.cursor {
		case 0:
			m.mode, m.loginStep, m.loginServer, m.loginToken, m.loginError = "login", 0, clientPrimary(m.cfg), "", ""
		case 1:
			m.cfg.Auth.Token = ""
			if err := saveConfig(m.cfgPath, m.cfg); err != nil {
				m.showMessage(err.Error(), true)
			} else {
				_ = os.Remove(filepath.Join(filepath.Dir(m.cfgPath), "token"))
				m.showMessage(i18n.Translate(m.language, "cli.tui_logged_out"), false)
			}
		case 2:
			m.execute([]string{"status"})
		case 3:
			m.execute([]string{"test"})
		case 4, 5, 6, 7, 8:
			m.mode, m.input = "input", ""
		default:
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m tuiModel) updateCommandInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.mode, m.input = "", ""
	case tea.KeyEnter:
		args := strings.Fields(m.input)
		if len(args) == 0 {
			m.showMessage(i18n.Translate(m.language, "cli.tui_enter_arguments"), true)
			return m, nil
		}
		command := []string{}
		switch m.cursor {
		case 4:
			command = append([]string{"list"}, args...)
		case 5:
			command = append([]string{"get"}, args...)
		case 6:
			command = append([]string{"create"}, args...)
		case 7:
			command = append([]string{"update"}, args...)
		case 8:
			command = append([]string{"delete"}, args...)
		}
		m.execute(command)
	case tea.KeyBackspace, tea.KeyDelete:
		if len(m.input) > 0 {
			m.input = m.input[:len(m.input)-1]
		}
	case tea.KeyRunes, tea.KeySpace:
		m.input += msg.String()
	}
	return m, nil
}

func (m tuiModel) updateLoginInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.loginToken = ""
		if m.revoked {
			m.mode = "revoked"
		} else {
			m.mode = ""
		}
	case tea.KeyTab:
		if m.loginStep == 0 {
			m.loginStep = 1
		} else {
			m.loginStep = 0
		}
	case tea.KeyEnter:
		if m.loginStep == 0 {
			if err := validateServerURL(m.loginServer, m.language); err != nil {
				m.showMessage(err.Error(), true)
				return m, nil
			}
			m.loginStep = 1
		} else {
			m.login()
		}
	case tea.KeyBackspace, tea.KeyDelete:
		if m.loginStep == 0 && len(m.loginServer) > 0 {
			m.loginServer = m.loginServer[:len(m.loginServer)-1]
		} else if m.loginStep == 1 && len(m.loginToken) > 0 {
			m.loginToken = m.loginToken[:len(m.loginToken)-1]
		}
	case tea.KeyRunes, tea.KeySpace:
		if m.loginStep == 0 {
			m.loginServer += msg.String()
		} else {
			m.loginToken += msg.String()
		}
	}
	return m, nil
}

func (m *tuiModel) login() {
	if m.loginToken == "" {
		m.loginError = i18n.Translate(m.language, "cli.tui_token_required")
		if !m.revoked {
			m.showMessage(m.loginError, true)
		}
		return
	}
	server := strings.TrimRight(strings.TrimSpace(m.loginServer), "/")
	cfg := *m.cfg
	cfg.Server.Primary = server
	client := apiClient{cfg: &cfg, cfgPath: m.cfgPath, token: m.loginToken, timeout: configuredTimeout(&cfg), language: m.language, session: m.cluster}
	if _, _, err := client.request(context.Background(), http.MethodGet, apiPath(&cfg, "server/auth/check"), nil); err != nil {
		m.loginError = i18n.Translate(m.language, "cli.tui_auth_check_failed") + ": " + localizeClientError(err, m.language).Error()
		if m.revoked {
			m.loginToken = ""
			m.loginStep = 1
		} else {
			m.showMessage(m.loginError, true)
		}
		return
	}
	cfg.Auth.Token = m.loginToken
	if err := saveConfig(m.cfgPath, &cfg); err != nil {
		m.loginError = localizeClientError(err, m.language).Error()
		if !m.revoked {
			m.showMessage(m.loginError, true)
		}
		return
	}
	*m.cfg = cfg
	m.loginToken, m.loginError, m.mode = "", "", "result"
	if m.revoked {
		m.revoked = false
	}
	m.showMessage(i18n.Translate(m.language, "cli.tui_login_successful"), false)
}

func (m *tuiModel) execute(command []string) {
	args := []string{"--config", m.cfgPath, "--output", "json"}
	if server := clientPrimary(m.cfg); server != "" {
		args = append(args, "--server", server)
	}
	if m.flags.token != "" {
		args = append(args, "--token", m.flags.token)
	} else if m.cfg.Auth.Token != "" {
		args = append(args, "--token", m.cfg.Auth.Token)
	}
	if m.flags.user != "" {
		args = append(args, "--user", m.flags.user)
	}
	if m.language != "" {
		args = append(args, "--lang", m.language)
	}
	args = append(args, command...)
	var stdout, stderr bytes.Buffer
	err := runWithSession(args, os.Stdin, &stdout, &stderr, m.cluster)
	if updated, loadErr := loadConfig(m.cfgPath); loadErr == nil {
		runtimeServer := m.cfg.runtimeServer
		*m.cfg = *updated
		if m.cfg.Server.Primary == "" {
			m.cfg.runtimeServer = runtimeServer
		}
	}
	var apiErr apiError
	if errors.As(err, &apiErr) && invalidClientTokenCode(apiErr.Code) {
		m.revoked = true
		m.resumeMode, m.resumeInput = m.mode, m.input
		if m.mode == "input" && m.input != "" {
			if saveErr := saveTUIDraft(m.cfgPath, m.cursor, m.input); saveErr != nil {
				slog.Warn("preserve CLI TUI draft after token revocation", "error", saveErr)
			}
		}
		m.mode = "revoked"
		m.message = i18n.Translate(m.language, "cli.tui_revoked_message")
		m.messageErr = true
		return
	}
	result := strings.TrimSpace(stdout.String())
	if err != nil {
		result = strings.TrimSpace(stderr.String())
		if result == "" {
			result = err.Error()
		}
	}
	if result == "" {
		result = i18n.Translate(m.language, "cli.tui_no_response")
	}
	m.showMessage(result, err != nil)
}

func (m *tuiModel) showMessage(message string, isErr bool) {
	m.mode, m.message, m.messageErr = "result", message, isErr
}

func (m tuiModel) View() string {
	if m.width > 0 && m.width < 40 {
		return i18n.Translate(m.language, "cli.tui_small_terminal") + "\n"
	}
	var b strings.Builder
	styles := StylesFromTerminalPalette(theme.TerminalPaletteDark)
	title := i18n.Translate(m.language, "cli.tui_title")
	if m.useColor {
		title = styles.Title.Render(title)
	}
	if m.width >= 80 || m.width == 0 {
		b.WriteString(title + "\n")
		separator := strings.Repeat("─", min(m.width, 60))
		if m.useColor {
			separator = styles.Border.Render(separator)
		}
		b.WriteString(separator + "\n")
	} else if m.width >= 60 {
		b.WriteString(title + "\n")
		b.WriteString(i18n.Translate(m.language, "cli.tui_description") + "\n")
	} else {
		b.WriteString("postelyra\n")
	}
	if m.colorSet && !m.useColor || !m.colorSet && (os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb") {
		b.Reset()
		b.WriteString(i18n.Translate(m.language, "cli.tui_title") + "\n")
	}
	switch m.mode {
	case "wizard":
		b.WriteString(i18n.Translate(m.language, "cli.wizard_title") + "\n\n")
		b.WriteString(i18n.Translate(m.language, "cli.wizard_lead") + "\n\n")
		fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(m.language, "cli.wizard_server_url"), m.loginServer)
		fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(m.language, "cli.wizard_api_token_optional"), strings.Repeat("•", len(m.loginToken)))
		saveMark, defaultMark := " ", " "
		if m.wizardSave {
			saveMark = "x"
		}
		if m.wizardDefault {
			defaultMark = "x"
		}
		fmt.Fprintf(&b, "[%s] %s\n[%s] %s\n\n", saveMark, i18n.Translate(m.language, "cli.wizard_save_configuration"), defaultMark, i18n.Translate(m.language, "cli.wizard_set_default_server"))
		if m.wizardStep == 4 {
			fmt.Fprintf(&b, "[%s]\n", i18n.Translate(m.language, "cli.wizard_test_connection"))
		}
		if m.wizardError != "" {
			b.WriteString("\n" + m.wizardError + "\n")
		}
		b.WriteString(i18n.Translate(m.language, "cli.wizard_controls") + "\n")
	case "login":
		b.WriteString(i18n.Translate(m.language, "cli.tui_connect_lead") + "\n\n")
		if m.loginStep == 0 {
			fmt.Fprintf(&b, "%s: %s▏\n\n", i18n.Translate(m.language, "cli.wizard_server_url"), m.loginServer)
		} else {
			fmt.Fprintf(&b, "%s: %s\n%s: %s▏\n\n", i18n.Translate(m.language, "cli.wizard_server_url"), m.loginServer, i18n.Translate(m.language, "cli.wizard_api_token_optional"), strings.Repeat("•", len(m.loginToken)))
		}
		if m.loginError != "" {
			b.WriteString(m.loginError + "\n\n")
		}
		b.WriteString(i18n.Translate(m.language, "cli.tui_login_controls") + "\n")
	case "input":
		commandKey := map[int]string{4: "list", 5: "get", 6: "create", 7: "update", 8: "delete"}[m.cursor]
		label := i18n.Translate(m.language, "cli.menu_"+commandKey)
		arguments := map[int]string{4: "RESOURCE", 5: "RESOURCE ID", 6: "RESOURCE FILE", 7: "RESOURCE ID FILE", 8: "RESOURCE ID"}[m.cursor]
		fmt.Fprintf(&b, "%s %s\n\n%s: %s▏\n\n%s\n", label, arguments, i18n.Translate(m.language, "cli.tui_arguments"), m.input, i18n.Translate(m.language, "cli.tui_run_controls"))
	case "result":
		if m.messageErr {
			b.WriteString(i18n.Translate(m.language, "cli.tui_error_title") + "\n\n")
		} else {
			b.WriteString(i18n.Translate(m.language, "cli.tui_result_title") + "\n\n")
		}
		b.WriteString(m.message)
		b.WriteString("\n\n" + i18n.Translate(m.language, "cli.tui_result_controls") + "\n")
	case "revoked":
		b.WriteString(i18n.Translate(m.language, "cli.tui_revoked_message") + "\n\n")
		if m.loginError != "" {
			b.WriteString(m.loginError + "\n\n")
		}
		b.WriteString(i18n.Translate(m.language, "cli.tui_revoked_prompt") + "\n")
	default:
		b.WriteString(i18n.Translate(m.language, "cli.tui_select_command") + "\n\n")
		for i, command := range m.commands {
			marker := "  "
			if i == m.cursor {
				marker = "› "
			}
			item := marker + command
			if m.useColor && i == m.cursor {
				item = styles.Selected.Render(item)
			}
			fmt.Fprintln(&b, item)
		}
		b.WriteString("\n" + i18n.Translate(m.language, "cli.tui_menu_controls") + "\n")
		if clientPrimary(m.cfg) == "" {
			b.WriteString(i18n.Translate(m.language, "cli.tui_no_server") + "\n")
		}
	}
	return b.String()
}
