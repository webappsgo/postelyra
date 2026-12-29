package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
)

func TestSecurityKeypairAdminPageRendersAllNoJavaScriptActions(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/keypair?status=%3Cscript%3E", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("keypair page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, action := range []string{"generate", "publish", "rotate", "export", "import", "delete"} {
		if !strings.Contains(response.Body.String(), "/security/keypair/"+action) {
			t.Errorf("keypair page omits the %q action path", action)
		}
	}
	if !strings.Contains(response.Body.String(), "/security/secrets/installation_secret/rotate") {
		t.Fatal("keypair page omits installation-secret rotation")
	}
	if strings.Contains(compactJSONBody(response.Body.Bytes()), "<script>") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "&lt;script&gt;") {
		t.Fatal("keypair page did not escape its status message")
	}
	if !strings.Contains(compactJSONBody(response.Body.Bytes()), `enctype="multipart/form-data"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="password"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="confirm"`) {
		t.Fatal("keypair page omitted the no-JavaScript import or confirmation form")
	}
	for _, want := range []string{`<!doctype html>`, `lang="en"`, `data-theme=`, `id="navigation"`, `name="csrf_token"`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("keypair page missing shared shell marker %q", want)
		}
	}

	method := httptest.NewRecorder()
	s.handleSecurityKeypairAdmin(method, httptest.NewRequest(http.MethodPut, "/server/administration/security/keypair", nil))
	if method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported keypair method = %d, want 405", method.Code)
	}
	private := httptest.NewRecorder()
	s.handleSecurityPrivateKeyExport(private, httptest.NewRequest(http.MethodGet, "/server/administration/security/keypair/export", nil))
	if private.Code != http.StatusMethodNotAllowed {
		t.Fatalf("private-key export method = %d, want 405", private.Code)
	}
}

func TestSecurityKeypairActionsRequireCSRFAndRejectInvalidActions(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	hash, err := auth.HashPassword("keypair test admin password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,enabled) VALUES (7,'panel-user',?,1)`, hash); err != nil {
		t.Fatal(err)
	}
	post := func(path string, fields url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fields.Encode()))
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := post("/server/administration/security/keypair/generate", url.Values{"csrf_token": {"invalid"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("keypair action with invalid CSRF = %d", response.Code)
	}
	if response := post("/server/administration/security/keypair/rotate", url.Values{"csrf_token": {"csrf"}, "password": {"incorrect password"}, "confirm": {"ROTATE PGP KEY"}, "reason": {"testing sensitive route"}}); response.Code != http.StatusUnauthorized {
		t.Fatalf("keypair rotate with incorrect password = %d", response.Code)
	}
	if response := post("/server/administration/security/keypair/delete", url.Values{"csrf_token": {"csrf"}, "password": {"keypair test admin password"}, "reason": {"testing sensitive route"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("keypair delete without typed confirmation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post("/server/administration/security/keypair/delete", url.Values{"csrf_token": {"csrf"}, "confirm": {"DELETE PGP KEY"}, "password": {"keypair test admin password"}, "reason": {"testing sensitive route"}}); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "security/keypair?status=") {
		t.Fatalf("confirmed keypair delete = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
}

func TestSecurityPrivateKeyExportRejectsInvalidCSRFPasswordAndReason(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	hash, err := auth.HashPassword("key export test admin password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,enabled) VALUES (7,'panel-user',?,1)`, hash); err != nil {
		t.Fatal(err)
	}
	post := func(fields url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/keypair/export", strings.NewReader(fields.Encode()))
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.handleSecurityPrivateKeyExport(response, request)
		return response
	}
	if response := post(url.Values{"csrf_token": {"invalid"}, "password": {"key export test admin password"}, "confirm": {"EXPORT PGP KEY"}, "reason": {"audit review"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("private-key export with invalid CSRF = %d", response.Code)
	}
	if response := post(url.Values{"csrf_token": {"csrf"}, "password": {"incorrect password"}, "confirm": {"EXPORT PGP KEY"}, "reason": {"audit review"}}); response.Code != http.StatusUnauthorized {
		t.Fatalf("private-key export with incorrect password = %d", response.Code)
	}
	if response := post(url.Values{"csrf_token": {"csrf"}, "password": {"key export test admin password"}, "confirm": {"EXPORT PGP KEY"}, "reason": {"short"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("private-key export with invalid reason = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post(url.Values{"csrf_token": {"csrf"}, "password": {"key export test admin password"}, "confirm": {"wrong"}, "reason": {"audit review"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("private-key export with invalid typed confirmation = %d", response.Code)
	}
}

func TestSecurityPrivateKeyExportRateLimit(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := s.reserveSecurityPrivateExport(t.Context(), 17, now); err != nil {
		t.Fatalf("first export reservation: %v", err)
	}
	if err := s.reserveSecurityPrivateExport(t.Context(), 17, now.Add(securityPrivateExportInterval-time.Second)); err == nil {
		t.Fatal("second export reservation inside the rate window was accepted")
	}
	if err := s.reserveSecurityPrivateExport(t.Context(), 17, now.Add(securityPrivateExportInterval)); err != nil {
		t.Fatalf("export reservation after one hour: %v", err)
	}
	var last int64
	if err := testUsersStore(t, db).QueryRow(`SELECT last_export_at FROM security_private_key_exports WHERE admin_id=17`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if last != now.Add(securityPrivateExportInterval).Unix() {
		t.Fatalf("recorded export time = %d, want %d", last, now.Add(securityPrivateExportInterval).Unix())
	}
}
