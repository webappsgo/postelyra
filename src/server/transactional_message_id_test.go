package server

import (
	"strings"
	"testing"
	"time"
)

func TestBuildEmailMessageUsesSafeTransactionalMessageID(t *testing.T) {
	message, _, err := buildEmailMessage("", "sender@example.test", "recipient@example.net", "postelyra.example.test", emailContent{
		Subject: "Transactional message", Body: "Hello", MessageID: "msg_abcdef0123456789",
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(message), "Message-ID: <msg_abcdef0123456789@postelyra.example.test>") {
		t.Fatal("transactional message identifier was not used in the Message-ID header")
	}
	if _, _, err := buildEmailMessage("", "sender@example.test", "recipient@example.net", "postelyra.example.test", emailContent{
		Subject: "Transactional message", Body: "Hello", MessageID: "msg_foo\r\nBcc: attacker@example.net",
	}, time.Now().UTC()); err == nil {
		t.Fatal("unsafe transactional message identifier was accepted")
	}
}
