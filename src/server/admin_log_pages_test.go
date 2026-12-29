package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminFail2banPageUsesSelectedLocale(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Log.Security.Type = "fail2ban"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/security/fail2ban?lang=fr", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)

	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("Fail2ban page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, expected := range []string{"Règles Fail2ban", "Copier", "Télécharger le filtre", "Télécharger la jail"} {
		if !strings.Contains(body, expected) {
			t.Errorf("French Fail2ban page is missing %q", expected)
		}
	}
	for _, untranslated := range []string{"Download filter", "Download jail", ">Copy<"} {
		if strings.Contains(body, untranslated) {
			t.Errorf("French Fail2ban page contains untranslated text %q", untranslated)
		}
	}
}
