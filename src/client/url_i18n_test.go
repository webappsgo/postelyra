package main

import (
	"strings"
	"testing"
)

func TestServerURLValidationUsesSelectedLocale(t *testing.T) {
	err := validateServerURL("relative", "es")
	if err == nil || !strings.Contains(err.Error(), "URL http o https absoluta") {
		t.Fatalf("Spanish URL validation error = %v", err)
	}
	err = validateServerURL("https://user:password@example.test", "fr")
	if err == nil || !strings.Contains(err.Error(), "identifiants") {
		t.Fatalf("French URL validation error = %v", err)
	}
}
