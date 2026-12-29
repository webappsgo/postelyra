package server

import (
	"bytes"
	"io"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestNativeSMTPBuildAgentDSNUsesRFC3464AndSuppressesLoops(t *testing.T) {
	original := []byte("From: sender@example.net\r\nTo: missing@example.test\r\n\r\nbody\r\n")
	dsn, err := nativeSMTPBuildAgentDSN("sender@example.net", []string{"missing@example.test"}, original, "mx.example.test", time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(dsn))
	if err != nil {
		t.Fatal(err)
	}
	contentType := parsed.Header.Get("Content-Type")
	if !strings.Contains(contentType, "multipart/report") || !strings.Contains(contentType, "report-type=delivery-status") {
		t.Fatalf("DSN Content-Type = %q", contentType)
	}
	if parsed.Header.Get("Auto-Submitted") != "auto-replied" || strings.Contains(strings.ToLower(parsed.Header.Get("Auto-Submitted")), "auto-generated") {
		t.Fatalf("DSN Auto-Submitted = %q", parsed.Header.Get("Auto-Submitted"))
	}
	body, err := io.ReadAll(parsed.Body)
	if err != nil || !bytes.Contains(body, []byte("Final-Recipient: rfc822; missing@example.test")) || !bytes.Contains(body, []byte("Status: 5.1.1")) {
		t.Fatalf("DSN report body missing permanent recipient status: err=%v", err)
	}
	if !nativeSMTPIsDSNOrAutoSubmitted([]byte("Auto-Submitted: auto-replied\r\nFrom: sender@example.net\r\n\r\nbody\r\n")) {
		t.Fatal("auto-submitted input did not suppress a DSN")
	}
	if !nativeSMTPIsDSNOrAutoSubmitted(dsn) {
		t.Fatal("delivery-status input did not suppress a DSN")
	}
}
