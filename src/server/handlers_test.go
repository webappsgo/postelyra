package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteJSONEncodingFailureUsesCanonicalErrorEnvelope(t *testing.T) {
	response := httptest.NewRecorder()
	writeJSON(response, 200, make(chan int))
	body := response.Body.String()
	var envelope map[string]any
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		t.Fatalf("encoding failure response is invalid JSON: %v", err)
	}
	if response.Code != 500 || envelope["ok"] != false || envelope["error"] != "INTERNAL_ERROR" || strings.Contains(body, `"error":{"`) {
		t.Fatalf("encoding failure response = %d %s", response.Code, body)
	}
}
