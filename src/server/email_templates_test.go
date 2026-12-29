package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func useEmailTemplateConfig(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := config.GetConfigPath()
	config.SetConfigPath(path)
	t.Cleanup(func() { config.SetConfigPath(previous) })
	return directory
}

func TestEmailDefaultsAreEmbeddedAssets(t *testing.T) {
	entries, err := embeddedEmailTemplates.ReadDir("template/email")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 || len(defaultEmailTemplates) != len(entries) {
		t.Fatalf("embedded email template count = %d assets, %d loaded defaults", len(entries), len(defaultEmailTemplates))
	}
	for _, entry := range entries {
		name := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		item, ok := defaultEmailTemplates[name]
		if !ok || item.Name != name || item.Custom {
			t.Errorf("embedded default %q was not loaded correctly: %#v", name, item)
		}
	}
}

func TestDiskLowTemplateUsesCanonicalOperationalVariables(t *testing.T) {
	item, ok := defaultEmailTemplates["disk_low"]
	if !ok {
		t.Fatal("disk_low default email template is missing")
	}
	if err := validateEmailTemplate(item); err != nil {
		t.Fatalf("disk_low default email template is invalid: %v", err)
	}
	for _, variable := range []string{"{path}", "{used_percent}", "{free}", "{threshold_percent}"} {
		if !strings.Contains(item.Body, variable) {
			t.Errorf("disk_low template does not include AI.md variable %s", variable)
		}
	}
	for _, variable := range []string{"{used_percentage}", "{free_space}", "{threshold}"} {
		if strings.Contains(item.Body, variable) {
			t.Errorf("disk_low template contains noncanonical variable %s", variable)
		}
	}
	preview, err := previewEmailTemplate(item, nil)
	if err != nil {
		t.Fatalf("disk_low default email template preview failed: %v", err)
	}
	for _, value := range []string{"90%", "1 GiB", "85%"} {
		if !strings.Contains(preview.Body, value) {
			t.Errorf("disk_low template preview does not include sample value %q", value)
		}
	}
}

func TestEmailTemplateSaveLoadAndReset(t *testing.T) {
	directory := useEmailTemplateConfig(t)
	item := emailTemplate{Name: "welcome", Subject: "Hello {app_name}", Body: "Welcome {app_name} ({fqdn}) for {recipient_email}. Sign in at {login_url}."}
	if err := saveEmailTemplate(item); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadEmailTemplate("welcome")
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Custom || loaded.Subject != item.Subject || loaded.Body != item.Body {
		t.Fatalf("loaded template = %#v", loaded)
	}
	info, err := os.Stat(filepath.Join(directory, "template", "email", "welcome.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("template mode = %o, want 600", info.Mode().Perm())
	}
	if err := resetEmailTemplate("welcome"); err != nil {
		t.Fatal(err)
	}
	loaded, err = loadEmailTemplate("welcome")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Custom || !strings.Contains(loaded.Body, "{recipient_email}") {
		t.Fatalf("reset template = %#v", loaded)
	}
}

func TestEmailTemplateValidationAndPreview(t *testing.T) {
	invalid := []emailTemplate{
		{Name: "welcome", Subject: "Hello", Body: "Welcome {recipient_username}."},
		{Name: "welcome", Subject: "Hello", Body: "Welcome {unknown_variable} {recipient_email}."},
		{Name: "welcome", Subject: "Hello", Body: "Welcome {recipient_email"},
	}
	for _, item := range invalid {
		if err := validateEmailTemplate(item); err == nil {
			t.Errorf("validateEmailTemplate(%#v) succeeded", item)
		}
	}
	preview, err := previewEmailTemplate(emailTemplate{Name: "test", Subject: "Hi {recipient_email}", Body: "From {app_name}."}, map[string]string{"recipient_email": "test@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Subject != "Hi test@example.net" || preview.Body != "From postelyra." {
		t.Fatalf("preview = %#v", preview)
	}
	if _, err := previewEmailTemplate(emailTemplate{Name: "test", Subject: "Hi", Body: "Body"}, map[string]string{"unexpected": "value"}); err == nil {
		t.Fatal("preview accepted an unknown variable override")
	}
}

func TestAccountEmailRequiresIdentityAndVisibleLink(t *testing.T) {
	item := emailTemplate{Name: "password_reset", Subject: "Reset {app_name}", Body: "This email was sent to {recipient_email} from {app_name} ({fqdn}). If you did not request this, ignore this message."}
	if err := validateEmailTemplate(item); err == nil || !strings.Contains(err.Error(), "visible plaintext link") {
		t.Fatalf("account email validation error = %v, want missing visible link", err)
	}
	item.Body += " Reset the password at {reset_link}."
	if err := validateEmailTemplate(item); err != nil {
		t.Fatalf("valid password reset template rejected: %v", err)
	}
}

func TestEmailTemplateRejectsSymlinkedStorage(t *testing.T) {
	directory := useEmailTemplateConfig(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(directory, "template")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := emailTemplatePath("welcome"); err == nil {
		t.Fatal("accepted symlinked template root")
	}
}

func TestAdminEmailTemplatePagesAndAPI(t *testing.T) {
	useEmailTemplateConfig(t)
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := func(method, path, body string, browser bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Content-Type", "application/json")
		if browser {
			request.Header.Set("X-Test-Identity", "admin")
			request.Header.Set("Accept", "text/html")
			if method == http.MethodPost {
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		} else {
			request.Header.Set("Authorization", "Bearer adm_test-token")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if page := request(http.MethodGet, "/server/administration/email/templates", "", true); page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "welcome") {
		t.Fatalf("GET email templates page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	if page := request(http.MethodGet, "/server/administration/email/templates/welcome", "", true); page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Edit the subject") || strings.Contains(compactJSONBody(page.Body.Bytes()), "Send test email") || !strings.Contains(compactJSONBody(page.Body.Bytes()), `href="/server/administration/email"`) || !strings.Contains(compactJSONBody(page.Body.Bytes()), "SMTP is unavailable") {
		t.Fatalf("GET email template page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	form := "csrf_token=csrf&subject=Hello+%7Bapp_name%7D&body=Welcome+%7Brecipient_email%7D+to+%7Bapp_name%7D+at+%7Bfqdn%7D.+Visit+%7Blogin_url%7D."
	if page := request(http.MethodPost, "/server/administration/email/templates/welcome", form, true); page.Code != http.StatusSeeOther {
		t.Fatalf("POST email template page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	base := "/api/v1/server/administration/email/templates"
	if response := request(http.MethodGet, base, "", false); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"name":"welcome"`) {
		t.Fatalf("GET email templates API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, base+"/welcome", "", false); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"custom":true`) {
		t.Fatalf("GET email template API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	preview := request(http.MethodPost, base+"/welcome/preview", `{"subject":"Hello {app_name}","body":"For {app_name}, {recipient_email} at {fqdn}. Sign in at {login_url}.","values":{"recipient_email":"person@example.test"}}`, false)
	if preview.Code != http.StatusOK || !strings.Contains(compactJSONBody(preview.Body.Bytes()), "Hello postelyra") || !strings.Contains(compactJSONBody(preview.Body.Bytes()), "person@example.test") {
		t.Fatalf("POST email template preview API = %d %s", preview.Code, compactJSONBody(preview.Body.Bytes()))
	}
	invalidTest := request(http.MethodPost, base+"/welcome/test", `{"to":"not-an-email"}`, false)
	if invalidTest.Code != http.StatusUnprocessableEntity || !strings.Contains(compactJSONBody(invalidTest.Body.Bytes()), `"error":"INVALID_RECIPIENT"`) {
		t.Fatalf("POST email template test with invalid recipient = %d %s", invalidTest.Code, compactJSONBody(invalidTest.Body.Bytes()))
	}
	unavailableTest := request(http.MethodPost, base+"/welcome/test", `{"to":"person@example.test"}`, false)
	if unavailableTest.Code != http.StatusServiceUnavailable || !strings.Contains(compactJSONBody(unavailableTest.Body.Bytes()), `"error":"SMTP_UNAVAILABLE"`) {
		t.Fatalf("POST email template test without SMTP = %d %s", unavailableTest.Code, compactJSONBody(unavailableTest.Body.Bytes()))
	}
	updated := request(http.MethodPut, base+"/welcome", `{"subject":"Updated {app_name}","body":"For {app_name}, {recipient_email} at {fqdn}, visit {login_url}."}`, false)
	if updated.Code != http.StatusOK || !strings.Contains(compactJSONBody(updated.Body.Bytes()), "Updated {app_name}") {
		t.Fatalf("PUT email template API = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	if response := request(http.MethodPost, base+"/welcome/reset", "", false); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":true`) {
		t.Fatalf("POST email template reset API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	invalid := request(http.MethodPost, base+"/unknown/preview", `{"subject":"Hello","body":"Body"}`, false)
	if invalid.Code != http.StatusNotFound || !strings.Contains(compactJSONBody(invalid.Body.Bytes()), `"error":"NOT_FOUND"`) {
		t.Fatalf("invalid template preview status = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	if restored, err := loadEmailTemplate("welcome"); err != nil || restored.Custom {
		t.Fatalf("email template reset result = %#v, %v", restored, err)
	}
}
