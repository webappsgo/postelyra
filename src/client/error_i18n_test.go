package main

import (
	"context"
	"strings"
	"testing"
)

func TestClientConfigurationErrorsUseSelectedLocale(t *testing.T) {
	client := apiClient{cfg: &cliConfig{}, language: "es"}
	_, _, err := client.request(context.Background(), "GET", "/api/v1/users", nil)
	if err == nil || !strings.Contains(err.Error(), "No hay un servidor configurado") {
		t.Fatalf("missing-server error = %v", err)
	}
	if got := cliTranslate("fr", "error_interactive_terminal"); !strings.Contains(got, "terminal") {
		t.Fatalf("French terminal guidance = %q", got)
	}
}
