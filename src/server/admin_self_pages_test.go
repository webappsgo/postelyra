package server

import (
	"bytes"
	"crypto"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestAdminSelfPagesRenderAndPersistOwnSettings(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Timezone = "UTC"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	hash, err := auth.HashPassword("admin password for page tests")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (username,email,password,enabled) VALUES ('panel-user','admin@example.test',?,1)`, hash); err != nil {
		t.Fatal(err)
	}
	identity, err := auth.New(db, cfg)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	loginRequest := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=panel-user&password=admin+password+for+page+tests"))
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.RemoteAddr = "192.0.2.15:1234"
	loginResponse := httptest.NewRecorder()
	if err := identity.Login(loginResponse, loginRequest); err != nil {
		t.Fatalf("Login: %v", err)
	}
	cookies := loginResponse.Result().Cookies()
	server := NewWithDependencies(cfg, db, identity, nil)
	for _, path := range []string{
		"/server/administration/panel-user/profile",
		"/server/administration/panel-user/preferences",
		"/server/administration/panel-user/notifications",
		"/server/administration/panel-user/profile/security",
		"/server/administration/security",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "csrf_token") {
			t.Errorf("GET %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
		if path == "/server/administration/panel-user/profile" && !strings.Contains(response.Body.String(), `name="new_password"`) {
			t.Errorf("GET %s does not render the password-change form", path)
		}
	}
	csrfRequest := httptest.NewRequest(http.MethodPost, "/", nil)
	for _, cookie := range cookies {
		csrfRequest.AddCookie(cookie)
	}
	csrf := identity.CSRFToken(csrfRequest)
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		values.Set("csrf_token", csrf)
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		return response
	}
	profilePath := "/server/administration/panel-user/profile"
	if response := post(profilePath, url.Values{"username": {"settings"}}); response.Code != http.StatusConflict || !strings.Contains(compactJSONBody(response.Body.Bytes()), "That username is already in use.") {
		t.Fatalf("reserved profile username = %d, want taken-name conflict: %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post(profilePath, url.Values{"username": {"renamed-admin"}}); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/renamed-admin/profile?saved=1" {
		t.Fatalf("profile update = %d %q %s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	entity, err := openpgp.NewEntity("Admin", "", "admin@example.test", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, DefaultHash: crypto.SHA256, Time: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	var public bytes.Buffer
	publicWriter, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.Serialize(publicWriter); err != nil {
		t.Fatal(err)
	}
	if err := publicWriter.Close(); err != nil {
		t.Fatal(err)
	}
	renamedProfilePath := "/server/administration/renamed-admin/profile"
	if response := post(renamedProfilePath, url.Values{"username": {"renamed-admin"}, "security_public_key": {public.String()}}); response.Code != http.StatusSeeOther {
		t.Fatalf("register profile security key = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var storedPublicKey string
	if err := testUsersStore(t, db).QueryRow(`SELECT public_key FROM admin_security_keys WHERE admin_id=1`).Scan(&storedPublicKey); err != nil || storedPublicKey != public.String() {
		t.Fatalf("stored admin security key = %q, error %v", storedPublicKey, err)
	}
	if response := post(renamedProfilePath, url.Values{"username": {"renamed-admin"}, "security_public_key": {"invalid key"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid profile security key = %d, want 400", response.Code)
	}
	if response := post(renamedProfilePath, url.Values{"username": {"renamed-admin"}, "security_public_key": {""}}); response.Code != http.StatusSeeOther {
		t.Fatalf("remove profile security key = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT public_key FROM admin_security_keys WHERE admin_id=1`).Scan(&storedPublicKey); err != sql.ErrNoRows {
		t.Fatalf("removed admin security key query error = %v, want no row", err)
	}
	preferencesPath := "/server/administration/renamed-admin/preferences"
	if response := post(preferencesPath, url.Values{"theme": {"light"}, "font_size": {"large"}, "reduce_motion": {"true"}, "date_format": {"DD/MM/YYYY"}, "time_format": {"12h"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("preferences update = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	notificationsPath := "/server/administration/renamed-admin/notifications"
	if response := post(notificationsPath, url.Values{"webui_backup_complete": {"true"}, "email_backup_complete": {"true"}, "webui_admin_logout": {"false"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("notifications update = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var username, theme, fontSize, dateFormat, timeFormat, notifications string
	var reduceMotion int
	if err := testUsersStore(t, db).QueryRow(`SELECT a.username,p.theme,p.font_size,p.reduce_motion,p.date_format,p.time_format,p.notifications FROM admins a JOIN admin_preferences p ON p.admin_id=a.id WHERE a.email='admin@example.test'`).Scan(&username, &theme, &fontSize, &reduceMotion, &dateFormat, &timeFormat, &notifications); err != nil {
		t.Fatal(err)
	}
	if username != "renamed-admin" || theme != "light" || fontSize != "large" || reduceMotion != 1 || dateFormat != "DD/MM/YYYY" || timeFormat != "12h" || !strings.Contains(notifications, `"admin_logout":false`) || !strings.Contains(notifications, `"backup_complete":true`) {
		t.Fatalf("saved admin settings = %q %q %q %d %q %q notifications=%s", username, theme, fontSize, reduceMotion, dateFormat, timeFormat, notifications)
	}
}
