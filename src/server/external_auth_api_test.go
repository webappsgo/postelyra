package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

type externalAPIExchangeTestAuth struct{ panelTestAuth }

func (externalAPIExchangeTestAuth) CompleteExternalLogin(http.ResponseWriter, *http.Request, string, int64, string) (auth.ExternalLoginResult, error) {
	return auth.ExternalLoginResult{Token: "native-session-token"}, nil
}

func TestExternalSAMLAPIExchangeIsPendingSingleUseAndExpires(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.auth = externalAPIExchangeTestAuth{}
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate}}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,role,enabled) VALUES('exchange-admin','','admin',1)`); err != nil {
		t.Fatal(err)
	}
	requestID, err := randomExternalValue(32)
	if err != nil {
		t.Fatal(err)
	}
	start := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/saml/workforce", nil)
	if err := server.beginExternalAPIExchange(start, "saml:workforce", requestID, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	exchange := func(id string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/saml/workforce/exchange", strings.NewReader(`{"request_id":"`+id+`"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		return response
	}
	pending := exchange(requestID)
	if pending.Code != http.StatusAccepted || !strings.Contains(compactJSONBody(pending.Body.Bytes()), `"status":"pending"`) {
		t.Fatalf("pending SAML API exchange = %d %s", pending.Code, compactJSONBody(pending.Body.Bytes()))
	}
	if err := server.completeExternalAPIExchange(start, externalValueHash(requestID), "saml:workforce", "admin", 1); err != nil {
		t.Fatal(err)
	}
	var codeHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT code_hash FROM external_auth_api_exchanges WHERE request_id_hash=?`, externalValueHash(requestID)).Scan(&codeHash); err != nil || codeHash == "" {
		t.Fatalf("completed API exchange code hash = %q, %v", codeHash, err)
	}
	completed := exchange(requestID)
	if completed.Code != http.StatusOK || !strings.Contains(compactJSONBody(completed.Body.Bytes()), `"token":"native-session-token"`) {
		t.Fatalf("completed SAML API exchange = %d %s", completed.Code, compactJSONBody(completed.Body.Bytes()))
	}
	if replay := exchange(requestID); replay.Code != http.StatusBadRequest {
		t.Fatalf("consumed SAML API exchange replay status = %d %s", replay.Code, compactJSONBody(replay.Body.Bytes()))
	}
	if consumed := exchange(requestID); consumed.Code != http.StatusBadRequest {
		t.Fatalf("consumed SAML API exchange status = %d", consumed.Code)
	}
	expiredID, err := randomExternalValue(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.beginExternalAPIExchange(start, "saml:workforce", expiredID, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if expired := exchange(expiredID); expired.Code != http.StatusGone {
		t.Fatalf("expired SAML API exchange status = %d %s", expired.Code, compactJSONBody(expired.Body.Bytes()))
	}
}
