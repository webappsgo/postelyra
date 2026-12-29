package server

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) fail2banRules() (string, string) {
	filter := "[Definition]\n" +
		"failregex = ^\\S+ \\[security\\] Failed login attempt from <HOST> for user .*$\n" +
		"            ^\\S+ \\[security\\] Rate limit exceeded from <HOST>$\n"
	jail := fmt.Sprintf("[postelyra]\nenabled = true\nfilter = postelyra\nlogpath = %s/security.log\nmaxretry = 5\n", s.logDirectory)
	return filter, jail
}

func (s *Server) handleAdminFail2banPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "admin_fail2ban."+key) }
	if s.cfg == nil || s.cfg.Log.Security.Type != "fail2ban" {
		s.writeFailure(w, r, http.StatusConflict, t("format_required"))
		return
	}
	filter, jail := s.fail2banRules()
	root := "/server/" + s.cfg.Server.AdminPath
	page := adminPageData{
		Title:        t("title"),
		Lead:         t("lead"),
		SectionTitle: t("section"),
		Headers:      []string{t("file"), t("configuration")},
		Rows:         [][]string{{"postelyra.conf", filter}, {"postelyra.local", jail}},
		Fields: []pageField{
			{Label: t("download_filter"), Value: fail2banDownloadURL(root, "filter")},
			{Label: t("download_jail"), Value: fail2banDownloadURL(root, "jail")},
		},
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminFail2banDownload(w http.ResponseWriter, r *http.Request) {
	if s.cfg == nil || s.cfg.Log.Security.Type != "fail2ban" {
		s.writeFailure(w, r, http.StatusConflict, i18n.Translate(i18n.LangFromRequest(r), "admin_fail2ban.format_required"))
		return
	}
	filter, jail := s.fail2banRules()
	part := r.URL.Query().Get("part")
	filename, content := "", ""
	switch part {
	case "filter":
		filename, content = "postelyra.conf", filter
	case "jail":
		filename, content = "postelyra.local", jail
	default:
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "errors.bad_request"))
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+"\"")
	writeResponse(w, []byte(content))
}

func (s *Server) handleAdminLogFormatTestPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	input := logFormatTestRequest{}
	page := adminPageData{
		Title: "Log Format Preview",
		Lead:  "Render one sample log entry without writing to a log or contacting a sink.",
		Form: &adminForm{Action: r.URL.Path, Heading: "Preview a log format", Submit: "Preview", Fields: []adminFormField{
			{Name: "kind", Label: "Log kind", Type: "select", Required: true, Value: input.Kind, Options: selectedOptions(input.Kind, "access", "server", "error", "audit", "security", "debug")},
			{Name: "type", Label: "Format", Required: true, Value: input.Type},
			{Name: "custom", Label: "Custom access format", Value: input.Custom},
		}},
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		input = logFormatTestRequest{Kind: r.FormValue("kind"), Type: r.FormValue("type"), Custom: r.FormValue("custom")}
		line, err := renderLogSample(input.Kind, input.Type, input.Custom)
		if err != nil {
			page.StatusCode = http.StatusUnprocessableEntity
			page.Message = "The selected log format is invalid."
		} else {
			page.SectionTitle = "Rendered sample"
			page.Fields = append(page.Fields, pageField{Label: "Sample", Value: line})
		}
		page.Form.Fields[0].Value = input.Kind
		page.Form.Fields[1].Value = input.Type
		page.Form.Fields[2].Value = input.Custom
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminFail2banAPI(w http.ResponseWriter, r *http.Request) {
	if s.cfg == nil || s.cfg.Log.Security.Type != "fail2ban" {
		writeProfileAPIError(w, http.StatusConflict, "Fail2ban rules require the security log format to be fail2ban.")
		return
	}
	filter, jail := s.fail2banRules()
	if part := r.URL.Query().Get("part"); part != "" {
		filename, content := "", ""
		switch part {
		case "filter":
			filename, content = "postelyra.conf", filter
		case "jail":
			filename, content = "postelyra.local", jail
		default:
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "part must be filter or jail")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+"\"")
		writeResponse(w, []byte(content))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"filter": map[string]string{"file": "postelyra.conf", "install_to": "/etc/fail2ban/filter.d/", "content": filter},
			"jail":   map[string]string{"file": "postelyra.local", "install_to": "/etc/fail2ban/jail.d/", "content": jail},
		},
	})
}

func fail2banDownloadURL(base, part string) string {
	return base + "/logs/security/fail2ban/download?" + url.Values{"part": []string{part}}.Encode()
}
