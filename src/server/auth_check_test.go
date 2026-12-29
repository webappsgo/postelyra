package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthCheckReturnsMappedTokenKindWithoutEchoingToken(t *testing.T) {
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	request := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	for _, test := range []struct {
		token string
		kind  string
	}{{"adm_test-token", "operator"}, {"usr_rw-token", "user"}, {"org_rw-token", "owner"}} {
		response := request(test.token)
		if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"kind":"`+test.kind+`"`) || strings.Contains(compactJSONBody(response.Body.Bytes()), test.token) {
			t.Errorf("check for %s = %d %s", test.kind, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	if response := request(""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated check = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
