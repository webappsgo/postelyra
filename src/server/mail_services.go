package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	service "github.com/webappsgo/postelyra/src/svcmgr"
)

var (
	errMailServiceNotFound  = errors.New("mail service is not installed")
	errMailServiceNoManager = errors.New("mail service manager is unavailable")
	errMailServiceNoAccess  = errors.New("mail service control requires root privileges")
)

type MailServiceStatus struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	Enabled       bool   `json:"enabled"`
	Version       string `json:"version,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
}

type mailServiceController interface {
	List(context.Context) ([]MailServiceStatus, error)
	Apply(context.Context, string, string) (MailServiceStatus, error)
}

type systemMailServiceController struct{}

type mailServiceSpec struct {
	name        string
	units       []string
	versionArgs []string
}

var mailServices = []mailServiceSpec{
	{name: "postfix", units: []string{"postfix"}, versionArgs: []string{"postconf", "mail_version"}},
	{name: "dovecot", units: []string{"dovecot"}, versionArgs: []string{"dovecot", "--version"}},
	{name: "spamassassin", units: []string{"spamassassin", "spamd"}, versionArgs: []string{"spamassassin", "--version"}},
	{name: "rspamd", units: []string{"rspamd"}, versionArgs: []string{"rspamd", "--version"}},
	{name: "clamav", units: []string{"clamd", "clamav-daemon"}, versionArgs: []string{"clamscan", "--version"}},
	{name: "fail2ban", units: []string{"fail2ban", "fail2ban-server"}, versionArgs: []string{"fail2ban-client", "--version"}},
}

func (systemMailServiceController) List(ctx context.Context) ([]MailServiceStatus, error) {
	manager, managerErr := service.Detect()
	kind := ""
	if managerErr == nil {
		kind = manager.Kind
	}
	items := make([]MailServiceStatus, 0, len(mailServices))
	for _, spec := range mailServices {
		unit := findMailServiceUnit(ctx, kind, spec)
		version := mailServiceVersion(ctx, spec)
		if unit == "" && version == "" {
			continue
		}
		status := MailServiceStatus{Name: spec.name, State: "unavailable", Version: version}
		if kind != "" && unit != "" {
			if detected, err := inspectMailService(ctx, kind, spec.name, unit); err == nil {
				status = detected
				status.Version = version
			}
		}
		items = append(items, status)
	}
	return items, nil
}

func (systemMailServiceController) Apply(ctx context.Context, name, action string) (MailServiceStatus, error) {
	if os.Geteuid() != 0 {
		return MailServiceStatus{}, errMailServiceNoAccess
	}
	spec, ok := mailServiceByName(name)
	if !ok {
		return MailServiceStatus{}, errMailServiceNotFound
	}
	manager, err := service.Detect()
	if err != nil {
		return MailServiceStatus{}, errMailServiceNoManager
	}
	unit := findMailServiceUnit(ctx, manager.Kind, spec)
	if unit == "" {
		return MailServiceStatus{}, errMailServiceNotFound
	}
	if err := controlMailService(ctx, manager.Kind, unit, action); err != nil {
		return MailServiceStatus{}, err
	}
	status, err := inspectMailService(ctx, manager.Kind, name, unit)
	if err != nil {
		return MailServiceStatus{}, err
	}
	status.Version = mailServiceVersion(ctx, spec)
	return status, nil
}

func mailServiceByName(name string) (mailServiceSpec, bool) {
	for _, spec := range mailServices {
		if spec.name == name {
			return spec, true
		}
	}
	return mailServiceSpec{}, false
}

func findMailServiceUnit(ctx context.Context, kind string, spec mailServiceSpec) string {
	for _, unit := range spec.units {
		switch kind {
		case "systemd":
			output, err := runMailServiceCommand(ctx, "systemctl", "show", unit, "--property=LoadState", "--value")
			if err == nil && strings.TrimSpace(output) == "loaded" {
				return unit
			}
		case "openrc", "sysv":
			if mailServicePathExists(filepath.Join("/etc/init.d", unit)) {
				return unit
			}
		case "rc.d":
			for _, directory := range []string{"/etc/rc.d", "/usr/local/etc/rc.d"} {
				if mailServicePathExists(filepath.Join(directory, unit)) {
					return unit
				}
			}
		case "runit":
			if mailServicePathExists(filepath.Join("/var/service", unit)) || mailServicePathExists(filepath.Join("/etc/sv", unit, "run")) {
				return unit
			}
		case "s6":
			if mailServicePathExists(filepath.Join("/run/service", unit)) || mailServicePathExists(filepath.Join("/etc/s6-overlay/s6-rc.d", unit, "run")) {
				return unit
			}
		default:
			if mailServicePathExists(filepath.Join("/etc/init.d", unit)) || mailServicePathExists(filepath.Join("/etc/rc.d", unit)) {
				return unit
			}
		}
	}
	return ""
}

func inspectMailService(ctx context.Context, kind, name, unit string) (MailServiceStatus, error) {
	status := MailServiceStatus{Name: name, State: "stopped"}
	switch kind {
	case "systemd":
		output, err := runMailServiceCommand(ctx, "systemctl", "show", unit,
			"--property=ActiveState", "--property=UnitFileState", "--property=ActiveEnterTimestamp", "--value")
		if err != nil {
			return MailServiceStatus{}, errMailServiceNoManager
		}
		values := strings.Split(strings.TrimSpace(output), "\n")
		if len(values) > 0 && values[0] == "active" {
			status.State = "running"
		}
		if len(values) > 1 && values[1] == "enabled" {
			status.Enabled = true
		}
		if len(values) > 2 {
			if since, err := time.Parse("Mon 2006-01-02 15:04:05 MST", strings.TrimSpace(values[2])); err == nil && status.State == "running" {
				status.UptimeSeconds = int64(time.Since(since).Seconds())
			}
		}
	case "openrc":
		if _, err := runMailServiceCommand(ctx, "rc-service", unit, "status"); err == nil {
			status.State = "running"
		}
		if output, err := runMailServiceCommand(ctx, "rc-update", "show", "default"); err == nil && strings.Contains(output, unit) {
			status.Enabled = true
		}
	case "rc.d":
		if _, err := runMailServiceCommand(ctx, "service", unit, "onestatus"); err == nil {
			status.State = "running"
		}
		if output, err := runMailServiceCommand(ctx, "sysrc", "-n", unit+"_enable"); err == nil && strings.TrimSpace(output) == "YES" {
			status.Enabled = true
		}
	case "sysv":
		if _, err := runMailServiceCommand(ctx, filepath.Join("/etc/init.d", unit), "status"); err == nil {
			status.State = "running"
		}
		for _, directory := range []string{"/etc/rc2.d", "/etc/rc3.d", "/etc/rc5.d"} {
			if matches, _ := filepath.Glob(filepath.Join(directory, "S*"+unit)); len(matches) > 0 {
				status.Enabled = true
				break
			}
		}
	case "runit":
		servicePath := filepath.Join("/var/service", unit)
		status.Enabled = mailServicePathExists(servicePath)
		if output, err := runMailServiceCommand(ctx, "sv", "status", servicePath); err == nil {
			if strings.HasPrefix(strings.TrimSpace(output), "run:") {
				status.State = "running"
			}
		}
	case "s6":
		servicePath := filepath.Join("/run/service", unit)
		if output, err := runMailServiceCommand(ctx, "s6-svstat", servicePath); err == nil && strings.Contains(strings.ToLower(output), "up") {
			status.State = "running"
			status.Enabled = true
		}
	default:
		return MailServiceStatus{}, errMailServiceNoManager
	}
	return status, nil
}

func controlMailService(ctx context.Context, kind, unit, action string) error {
	var command string
	var args []string
	switch kind {
	case "systemd":
		command, args = "systemctl", []string{action, unit}
	case "openrc":
		switch action {
		case "enable":
			command, args = "rc-update", []string{"add", unit, "default"}
		case "disable":
			command, args = "rc-update", []string{"del", unit, "default"}
		default:
			command, args = "rc-service", []string{unit, action}
		}
	case "rc.d":
		switch action {
		case "enable":
			command, args = "sysrc", []string{unit + "_enable=YES"}
		case "disable":
			command, args = "sysrc", []string{unit + "_enable=NO"}
		default:
			command, args = "service", []string{unit, action}
		}
	case "sysv":
		switch action {
		case "enable":
			command, args = "update-rc.d", []string{unit, "defaults"}
		case "disable":
			command, args = "update-rc.d", []string{unit, "disable"}
		default:
			command, args = filepath.Join("/etc/init.d", unit), []string{action}
		}
	case "runit":
		servicePath := filepath.Join("/var/service", unit)
		switch action {
		case "start":
			command, args = "sv", []string{"up", servicePath}
		case "stop":
			command, args = "sv", []string{"down", servicePath}
		case "enable":
			if !mailServicePathExists(servicePath) {
				if err := os.Symlink(filepath.Join("/etc/sv", unit), servicePath); err != nil && !os.IsExist(err) {
					return err
				}
			}
			command, args = "sv", []string{"up", servicePath}
		case "disable":
			if _, err := runMailServiceCommand(ctx, "sv", "down", servicePath); err != nil {
				return err
			}
			target, err := os.Readlink(servicePath)
			if err == nil && target == filepath.Join("/etc/sv", unit) {
				return os.Remove(servicePath)
			}
			return nil
		case "reload":
			command, args = "sv", []string{"hup", servicePath}
		}
	case "s6":
		servicePath := filepath.Join("/run/service", unit)
		switch action {
		case "start":
			command, args = "s6-svc", []string{"-u", servicePath}
		case "stop":
			command, args = "s6-svc", []string{"-d", servicePath}
		case "enable", "disable":
			return errors.New("service enablement is provisioned by the host s6 configuration")
		case "reload":
			return errors.New("reload is not supported by this service manager")
		}
	default:
		return errMailServiceNoManager
	}
	if command == "" {
		return errors.New("mail service operation is not supported")
	}
	_, err := runMailServiceCommand(ctx, command, args...)
	return err
}

func mailServiceVersion(ctx context.Context, spec mailServiceSpec) string {
	if len(spec.versionArgs) == 0 {
		return ""
	}
	output, err := runMailServiceCommand(ctx, spec.versionArgs[0], spec.versionArgs[1:]...)
	if err != nil {
		return ""
	}
	version := strings.TrimSpace(strings.SplitN(output, "\n", 2)[0])
	if len(version) > 128 {
		version = version[:128]
	}
	return version
}

func runMailServiceCommand(ctx context.Context, command string, args ...string) (string, error) {
	commandCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, command, args...)
	output := &mailServiceOutput{limit: 4096}
	cmd.Stdout = output
	cmd.Stderr = output
	err := cmd.Run()
	if output.exceeded {
		return "", errors.New("mail service command output exceeded limit")
	}
	return strings.TrimSpace(output.String()), err
}

type mailServiceOutput struct {
	strings.Builder
	limit    int
	exceeded bool
}

func (b *mailServiceOutput) Write(data []byte) (int, error) {
	if b.Len()+len(data) > b.limit {
		b.exceeded = true
		allowed := b.limit - b.Len()
		if allowed > 0 {
			_, _ = b.Builder.Write(data[:allowed])
		}
		return len(data), nil
	}
	return b.Builder.Write(data)
}

func (s *Server) handleMailServicesAPI(w http.ResponseWriter, r *http.Request) {
	if s.mailServices == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail service management is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		services, err := s.mailServices.List(ctx)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail service information is not available.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": services})
		return
	}
	name := chi.URLParam(r, "name")
	if _, ok := mailServiceByName(name); !ok {
		writeBearerError(w, http.StatusNotFound, "SERVICE_NOT_FOUND", "The requested mail service is not supported.", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var input struct {
		Running *bool `json:"running"`
		Enabled *bool `json:"enabled"`
		Reload  *bool `json:"reload"`
	}
	if err := decodeStrictJSON(r, &input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Choose one running, enabled, or reload action.", "")
		return
	}
	actions := 0
	action := ""
	if input.Running != nil {
		actions++
		if *input.Running {
			action = "start"
		} else {
			action = "stop"
		}
	}
	if input.Enabled != nil {
		actions++
		if *input.Enabled {
			action = "enable"
		} else {
			action = "disable"
		}
	}
	if input.Reload != nil {
		actions++
		if *input.Reload {
			action = "reload"
		}
	}
	if actions != 1 || action == "" {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Choose one running, enabled, or reload action.", "")
		return
	}
	status, err := s.mailServices.Apply(ctx, name, action)
	if err != nil {
		code, message, httpStatus := "SERVICE_ACTION_FAILED", "The mail service operation could not be completed.", http.StatusServiceUnavailable
		switch {
		case errors.Is(err, errMailServiceNotFound):
			code, message, httpStatus = "SERVICE_NOT_FOUND", "The requested mail service is not installed.", http.StatusNotFound
		case errors.Is(err, errMailServiceNoManager):
			code, message = "SERVICE_MANAGER_UNAVAILABLE", "The mail service manager is not available."
		case errors.Is(err, errMailServiceNoAccess):
			code, message, httpStatus = "INSUFFICIENT_PRIVILEGES", "Mail service control requires operating system privileges.", http.StatusForbidden
		}
		writeBearerError(w, httpStatus, code, message, "")
		return
	}
	if principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal); ok {
		s.auditRequest(r, "mail.service_changed", principal.Username, map[string]interface{}{"service": name, "operation": action})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": status})
}

func (s *Server) handleAdminMailServices(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "server_admin.mail_services."+key) }
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		if r.FormValue("confirm") != "yes" {
			s.writeFailure(w, r, http.StatusBadRequest, translate("confirm"))
			return
		}
		name, operation := r.FormValue("service"), r.FormValue("operation")
		if _, ok := mailServiceByName(name); !ok || !validMailServiceOperation(operation) {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		if s.mailServices == nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, translate("unavailable"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if _, err := s.mailServices.Apply(ctx, name, operation); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, translate("action_failed"))
			return
		}
		if principal, ok := s.auth.Authenticate(r); ok {
			s.auditRequest(r, "mail.service_changed", principal.Username, map[string]interface{}{"service": name, "operation": operation})
		}
		http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
		return
	}
	items := []MailServiceStatus{}
	if s.mailServices != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		var err error
		items, err = s.mailServices.List(ctx)
		cancel()
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, translate("unavailable"))
			return
		}
	}
	rows := make([][]string, 0, len(items))
	options := make([]formOption, 0, len(items))
	for _, item := range items {
		rows = append(rows, []string{item.Name, item.State, booleanWord(item.Enabled, lang), item.Version, strconv.FormatInt(item.UptimeSeconds, 10)})
		options = append(options, formOption{Value: item.Name, Label: item.Name})
	}
	page := adminPageData{
		Title: translate("title"), Lead: translate("lead"), SectionTitle: translate("services"),
		Headers: []string{translate("name"), translate("state"), translate("enabled"), translate("version"), translate("uptime")},
		Rows:    rows, ListEmpty: translate("empty"), Message: queryMessage(r, "updated", translate("updated")),
		Form: &adminForm{Action: r.URL.Path, Submit: translate("apply"), Fields: []adminFormField{
			{Name: "service", Label: translate("name"), Options: options},
			{Name: "operation", Label: translate("operation"), Options: []formOption{{Value: "start", Label: translate("start")}, {Value: "stop", Label: translate("stop")}, {Value: "enable", Label: translate("enable")}, {Value: "disable", Label: translate("disable")}, {Value: "reload", Label: translate("reload")}}},
			{Name: "confirm", Label: translate("confirm")},
		}},
	}
	s.renderAdminPage(w, r, page)
}

func mailServicePathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func validMailServiceOperation(operation string) bool {
	switch operation {
	case "start", "stop", "enable", "disable", "reload":
		return true
	default:
		return false
	}
}

func booleanWord(value bool, lang string) string {
	if value {
		return i18n.Translate(lang, "health.enabled")
	}
	return i18n.Translate(lang, "health.disabled")
}

func decodeStrictJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON")
	}
	return nil
}
