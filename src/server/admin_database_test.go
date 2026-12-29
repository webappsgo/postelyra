package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDatabaseSettingsInputSecretSemantics(t *testing.T) {
	var omitted databaseSettingsInput
	if err := json.Unmarshal([]byte(`{"driver":"postgres","host":"db.example.test","port":5432}`), &omitted); err != nil {
		t.Fatal(err)
	}
	_, password, token, err := databaseSettingsFromInput(omitted)
	if err != nil || password != nil || token != nil {
		t.Fatalf("omitted secrets = %v, %v, %v", password, token, err)
	}
	var cleared databaseSettingsInput
	if err := json.Unmarshal([]byte(`{"driver":"postgres","host":"db.example.test","port":5432,"password":null,"token":null}`), &cleared); err != nil {
		t.Fatal(err)
	}
	_, password, token, err = databaseSettingsFromInput(cleared)
	if err != nil || password == nil || token == nil || *password != "" || *token != "" {
		t.Fatalf("null secrets should clear: %v, %v, %v", password, token, err)
	}
	var empty databaseSettingsInput
	if err := json.Unmarshal([]byte(`{"driver":"postgres","host":"db.example.test","port":5432,"password":"","token":""}`), &empty); err != nil {
		t.Fatal(err)
	}
	_, password, token, err = databaseSettingsFromInput(empty)
	if err != nil || password != nil || token != nil {
		t.Fatalf("empty secrets should preserve values: %v, %v, %v", password, token, err)
	}
	var malformed databaseSettingsInput
	if err := json.Unmarshal([]byte(`{"password":42}`), &malformed); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := databaseSettingsFromInput(malformed); err == nil {
		t.Fatal("non-string secret was accepted")
	}
}

func TestDatabaseSettingsFailureDoesNotExposeCredentials(t *testing.T) {
	response := httptest.NewRecorder()
	databaseSettingsFailure(response)
	if strings.Contains(response.Body.String(), "password") || strings.Contains(response.Body.String(), "token") {
		t.Fatalf("failure response leaked secret field details: %s", response.Body.String())
	}
}

func TestDatabaseTestResultRendersWithoutReplayingSavePost(t *testing.T) {
	request := httptest.NewRequest("POST", "/server/admin/database/test?keep=1", nil)
	result := databaseTestResultRequest(request, "ok")
	if result.Method != "GET" {
		t.Fatalf("test result method = %s, want GET", result.Method)
	}
	if got := result.URL.Query().Get("test"); got != "ok" {
		t.Fatalf("test result query = %q", got)
	}
	if got := result.URL.Query().Get("keep"); got != "1" {
		t.Fatalf("existing query lost: %q", got)
	}
	if request.Method != "POST" {
		t.Fatalf("original request was mutated to %s", request.Method)
	}
}
