package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	"github.com/tursodatabase/libsql-client-go/libsql"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	_ "modernc.org/sqlite"
)

type databaseSettingsInput struct {
	Driver   string          `json:"driver"`
	URL      string          `json:"url"`
	Token    json.RawMessage `json:"token"`
	Host     string          `json:"host"`
	Port     int             `json:"port"`
	Name     string          `json:"name"`
	Username string          `json:"username"`
	Password json.RawMessage `json:"password"`
	SSLMode  string          `json:"ssl_mode"`
}

func (s *Server) registerDatabaseSettingsRoutes(registry *api.Registry) {
	for _, route := range []api.Route{
		{Method: http.MethodPut, Path: "/api/{api_version}/server/{admin_path}/settings/database", OperationID: "updateDatabaseSettings", Summary: "Replace database connection settings", Auth: "operator", Listed: false, Request: databaseSettingsInput{}, Response: map[string]any{"saved": true, "restart_required": true, "driver": "sqlite"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleDatabaseSettingsAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/settings/database/test", OperationID: "testDatabaseSettings", Summary: "Test a database connection without saving", Auth: "operator", Listed: false, Request: databaseSettingsInput{}, Response: map[string]any{"ok": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleDatabaseSettingsTestAPI)},
	} {
		addAPIRoute(registry, route)
	}
}

func databaseSettingsFromInput(in databaseSettingsInput) (config.DatabaseSettings, *string, *string, error) {
	password, err := decodeDatabaseSecret(in.Password)
	if err != nil {
		return config.DatabaseSettings{}, nil, nil, err
	}
	token, err := decodeDatabaseSecret(in.Token)
	if err != nil {
		return config.DatabaseSettings{}, nil, nil, err
	}
	return config.DatabaseSettings{Driver: in.Driver, URL: in.URL, Host: in.Host, Port: in.Port, Name: in.Name, Username: in.Username, SSLMode: in.SSLMode}, password, token, nil
}

func decodeDatabaseSecret(raw json.RawMessage) (*string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if string(raw) == "null" {
		empty := ""
		return &empty, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, errors.New("secret must be a string or null")
	}
	if value == "" {
		return nil, nil
	}
	return &value, nil
}

func (s *Server) handleDatabaseSettingsAPI(w http.ResponseWriter, r *http.Request) {
	var input databaseSettingsInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&input); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "error": map[string]string{"code": "VALIDATION_FAILED", "message": "Database settings are invalid."}})
		return
	}
	settings, password, token, inputErr := databaseSettingsFromInput(input)
	if inputErr != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "error": map[string]string{"code": "VALIDATION_FAILED", "message": "Database settings are invalid."}})
		return
	}
	if err := config.SaveDatabaseSettings(settings, password, token); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "error": map[string]string{"code": "VALIDATION_FAILED", "message": err.Error()}})
		return
	}
	actor := "admin"
	if s.auth != nil {
		if principal, ok := s.auth.Authenticate(r); ok {
			actor = principal.Username
		}
	}
	s.auditRequest(r, "config.updated", actor, map[string]any{"keys": []string{"db.driver", "db.url", "db.host", "db.port", "db.name", "db.username", "db.password", "db.token", "db.sslmode"}})
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "restart_required": true, "driver": settings.Driver})
}

func (s *Server) handleDatabaseSettingsTestAPI(w http.ResponseWriter, r *http.Request) {
	var input databaseSettingsInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&input); err != nil {
		databaseSettingsFailure(w)
		return
	}
	settings, password, token, inputErr := databaseSettingsFromInput(input)
	if inputErr != nil {
		databaseSettingsFailure(w)
		return
	}
	if password == nil {
		settings.Password = s.cfg.Server.Database.Password
	} else {
		settings.Password = *password
	}
	if token == nil {
		settings.Token = s.cfg.Server.Database.Token
	} else {
		settings.Token = *token
	}
	if err := config.ValidateDatabaseSettings(settings); err != nil {
		databaseSettingsFailure(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := probeDatabase(ctx, settings, s.cfg.Server.Database.DBDir); err != nil {
		databaseSettingsFailure(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func databaseSettingsFailure(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "error": map[string]string{"code": "VALIDATION_FAILED", "message": "The database connection could not be verified."}})
}

func probeDatabase(ctx context.Context, settings config.DatabaseSettings, dbDir string) (probeErr error) {
	driver := settings.Driver
	if driver == "postgres" {
		driver = "pgx"
	}
	if driver == "mysql" {
		driver = "mysql"
	}
	if driver == "mssql" {
		driver = "sqlserver"
	}
	cfg := config.DatabaseConfig{Driver: driver, URL: settings.URL, Host: settings.Host, Port: settings.Port, Name: settings.Name, Username: settings.Username, Password: settings.Password, Token: settings.Token, SSLMode: settings.SSLMode, DBDir: dbDir}
	if driver == "libsql" {
		dsn := cfg.DSN()
		if dsn == "" {
			return errors.New("invalid connection")
		}
		options := []libsql.Option{}
		if settings.Token != "" {
			options = append(options, libsql.WithAuthToken(settings.Token))
		}
		connector, err := libsql.NewConnector(dsn, options...)
		if err != nil {
			return errors.New("connection failed")
		}
		db := sql.OpenDB(connector)
		defer func() { probeErr = errors.Join(probeErr, db.Close()) }()
		return db.PingContext(ctx)
	}
	dsn := cfg.DSN()
	if dsn == "" {
		return errors.New("invalid connection")
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return errors.New("connection failed")
	}
	defer func() { probeErr = errors.Join(probeErr, db.Close()) }()
	return db.PingContext(ctx)
}

func (s *Server) handleAdminDatabasePage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "server_admin.database_settings."+key) }
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, tr("csrf"))
			return
		}
		settings, pass, token, err := databaseSettingsForm(r, s.cfg.Server.Database)
		if err != nil {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, err.Error())
			return
		}
		if err = config.SaveDatabaseSettings(settings, pass, token); err != nil {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, err.Error())
			return
		}
		actor := "admin"
		if s.auth != nil {
			if principal, ok := s.auth.Authenticate(r); ok {
				actor = principal.Username
			}
		}
		s.auditRequest(r, "config.updated", actor, map[string]any{"keys": []string{"db.driver", "db.url", "db.host", "db.port", "db.name", "db.username", "db.password", "db.token", "db.sslmode"}})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/database?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(lang, "errors.method_not_allowed"))
		return
	}
	settings := s.cfg.Server.Database
	displayDriver := settings.Driver
	if displayDriver == "pgx" {
		displayDriver = "postgres"
	}
	if displayDriver == "sqlserver" {
		displayDriver = "mssql"
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = tr("saved")
	}
	if r.URL.Query().Get("test") == "ok" {
		message = tr("test_ok")
	}
	if r.URL.Query().Get("test") == "failed" {
		message = tr("test_failed")
	}
	fields := []adminFormField{{Name: "driver", Label: tr("driver"), Options: selectedOptions(displayDriver, "sqlite", "libsql", "postgres", "mysql", "mssql"), Required: true}, {Name: "url", Label: tr("url"), Value: redactDatabaseURL(settings.URL)}}
	if displayDriver == "libsql" {
		fields = append(fields, adminFormField{Name: "token", Label: tr("token"), Type: "password", Help: tr("keep_secret")})
	}
	if displayDriver == "postgres" || displayDriver == "mysql" || displayDriver == "mssql" {
		fields = append(fields, adminFormField{Name: "host", Label: tr("host"), Value: settings.Host})
	}
	fields = append(fields, adminFormField{Name: "port", Label: tr("port"), Type: "number", Value: strconv.Itoa(settings.Port)}, adminFormField{Name: "name", Label: tr("name"), Value: settings.Name}, adminFormField{Name: "username", Label: tr("username"), Value: settings.Username}, adminFormField{Name: "password", Label: tr("password"), Type: "password", Help: tr("keep_secret")}, adminFormField{Name: "ssl_mode", Label: tr("ssl_mode"), Options: selectedOptions(settings.SSLMode, "disable", "prefer", "require", "verify-ca", "verify-full")})
	s.renderAdminPage(w, r, adminPageData{Title: tr("title"), Lead: tr("lead"), SectionTitle: tr("settings"), Message: message, Fields: []pageField{{Label: tr("current_driver"), Value: displayDriver}}, Form: &adminForm{Action: r.URL.Path, Submit: tr("save"), Fields: fields}, SecondaryForm: &adminForm{Action: r.URL.Path + "/test", Submit: tr("test"), Fields: fields}})
}

func (s *Server) handleAdminDatabaseTestPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	csrfMessage := i18n.Translate(lang, "server_admin.database_settings.csrf")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(i18n.LangFromRequest(r), "errors.method_not_allowed"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, csrfMessage)
		return
	}
	settings, pass, token, err := databaseSettingsForm(r, s.cfg.Server.Database)
	ok := false
	if err == nil {
		settings.Password = *pass
		settings.Token = *token
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		err = probeDatabase(ctx, settings, s.cfg.Server.Database.DBDir)
		cancel()
		ok = err == nil
	}
	result := "failed"
	if ok {
		result = "ok"
	}
	clone := databaseTestResultRequest(r, result)
	s.handleAdminDatabasePage(w, clone)
}

func databaseSettingsForm(r *http.Request, current config.DatabaseConfig) (config.DatabaseSettings, *string, *string, error) {
	rawURL := r.FormValue("url")
	if databaseURLHasCredentialsForPage(current.URL) && rawURL == redactDatabaseURL(current.URL) {
		rawURL = current.URL
	}
	port := 0
	var err error
	if value := strings.TrimSpace(r.FormValue("port")); value != "" {
		port, err = strconv.Atoi(value)
	}
	if err != nil {
		return config.DatabaseSettings{}, nil, nil, errors.New("invalid port")
	}
	pass := r.FormValue("password")
	token := r.FormValue("token")
	settings := config.DatabaseSettings{Driver: r.FormValue("driver"), URL: rawURL, Host: r.FormValue("host"), Port: port, Name: r.FormValue("name"), Username: r.FormValue("username"), SSLMode: r.FormValue("ssl_mode")}
	if pass == "" {
		pass = current.Password
	}
	if token == "" {
		token = current.Token
	}
	if err := config.ValidateDatabaseSettings(settings); err != nil {
		return settings, nil, nil, err
	}
	return settings, &pass, &token, nil
}

func redactDatabaseURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if parsed.User != nil {
		parsed.User = url.User("xxxxx")
	}
	query := parsed.Query()
	for key := range query {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			query.Set(key, "xxxxx")
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func databaseURLHasCredentialsForPage(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		return true
	}
	query := parsed.Query()
	for key, values := range query {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			for _, value := range values {
				if value != "" {
					return true
				}
			}
		}
	}
	return false
}

func databaseTestResultRequest(r *http.Request, result string) *http.Request {
	clone := r.Clone(r.Context())
	clone.Method = http.MethodGet
	target := *r.URL
	query := target.Query()
	query.Set("test", result)
	target.RawQuery = query.Encode()
	clone.URL = &target
	return clone
}
