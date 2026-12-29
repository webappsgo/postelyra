package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

func TestUserPasswordAPIAppliesSharedPolicyAndHistory(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Security.Password = config.PasswordPolicy{MinLength: 8, HistoryCount: 1}
	initialHash, err := auth.HashPassword("Initial account password 123!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'panel-user','user@example.test',?,1,1)`, initialHash); err != nil {
		t.Fatal(err)
	}
	change := func(current, next string) *httptest.ResponseRecorder {
		body := `{"current_password":"` + current + `","new_password":"` + next + `"}`
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/password", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer usr_rw-token")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	response := change("Initial account password 123!", "Replacement account password 456!")
	if response.Code != http.StatusOK {
		t.Fatalf("change account password = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var encoded string
	var changedAt int64
	var temporary int
	if err := testUsersStore(t, db).QueryRow(`SELECT password,password_changed_at,temporary_password FROM users WHERE id=7`).Scan(&encoded, &changedAt, &temporary); err != nil {
		t.Fatal(err)
	}
	if valid, err := auth.VerifyPassword(encoded, "Replacement account password 456!"); err != nil || !valid || changedAt == 0 || temporary != 0 {
		t.Fatalf("updated account credential: valid=%t changed_at=%d temporary=%d err=%v", valid, changedAt, temporary, err)
	}
	response = change("Replacement account password 456!", "Initial account password 123!")
	if response.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(response.Body.Bytes()), "used recently") {
		t.Fatalf("reused password response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
