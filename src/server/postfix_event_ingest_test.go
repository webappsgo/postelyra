package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestParsePostfixMailLifecycleLines(t *testing.T) {
	tests := []struct {
		name      string
		line      string
		eventType string
		messageID string
	}{
		{name: "message correlation", line: "Dec  6 12:00:00 mail postfix/cleanup[123]: ABC123: message-id=<msg_abcdefgh1234567890@postelyra.example>", messageID: "msg_abcdefgh1234567890"},
		{name: "sent", line: "Dec  6 12:00:01 mail postfix/smtp[124]: ABC123: to=<person@example.net>, relay=mx.example.net[192.0.2.1]:25, delay=1, delays=0.1/0/0.2/0.7, dsn=2.0.0, status=sent (250 2.0.0 delivered)", eventType: "delivered"},
		{name: "deferred", line: "Dec  6 12:00:02 mail postfix/smtp[125]: ABC123: to=<person@example.net>, relay=mx.example.net[192.0.2.1]:25, delay=1, delays=0.1/0/0.2/0.7, dsn=4.2.0, status=deferred (temporary failure)", eventType: "deferred"},
		{name: "bounced", line: "Dec  6 12:00:03 mail postfix/smtp[126]: ABC123: to=<person@example.net>, relay=mx.example.net[192.0.2.1]:25, delay=1, delays=0.1/0/0.2/0.7, dsn=5.1.1, status=bounced (user unknown)", eventType: "bounced"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			record, ok := parsePostfixMailLogLine(test.line)
			if !ok || record.QueueID != "ABC123" || record.EventType != test.eventType || record.MessageID != test.messageID {
				t.Fatalf("parsed record = %#v, ok=%t", record, ok)
			}
		})
	}
	if _, ok := parsePostfixMailLogLine("Dec  6 12:00:00 mail postfix/qmgr[123]: ABC123: removed"); ok {
		t.Fatal("unrelated Postfix line was treated as a delivery event")
	}
}

func TestPostfixLogIngestionCorrelatesEventsAndResumesAtLineBoundary(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "postfix-events.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	message := database.MailMessageInput{ID: "msg_abcdefgh1234567890", OrganizationID: 4, OwnerType: "org", OwnerID: 4,
		RequestHash: strings.Repeat("a", 64), Sender: "sender@example.test", Recipient: "person@example.net", Now: time.Now().UTC()}
	if _, _, err := db.CreateMailMessage(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteMailMessageSubmission(context.Background(), message.OrganizationID, message.ID, "", message.Now); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "mail.log")
	contents := "Dec  6 12:00:00 mail postfix/cleanup[123]: ABC123: message-id=<msg_abcdefgh1234567890@postelyra.example>\n" +
		"Dec  6 12:00:01 mail postfix/smtp[124]: ABC123: to=<person@example.net>, relay=mx.example.net[192.0.2.1]:25, delay=1, delays=0.1/0/0.2/0.7, dsn=2.0.0, status=sent (250 2.0.0 delivered)"
	if err := os.WriteFile(logPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	s := New(cfg, db)
	if err := s.ingestPostfixMailLog(context.Background(), logPath); err != nil {
		t.Fatalf("first log ingestion: %v", err)
	}
	if err := os.WriteFile(logPath, []byte(contents+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.ingestPostfixMailLog(context.Background(), logPath); err != nil {
		t.Fatalf("resumed log ingestion: %v", err)
	}
	events, err := db.ListMailDeliveryEvents(context.Background(), message.OrganizationID, message.ID)
	if err != nil || len(events) != 2 || events[0].Type != "accepted" || events[1].Type != "delivered" {
		t.Fatalf("message events = %#v, err=%v", events, err)
	}
	stored, err := db.GetMailMessage(context.Background(), message.OrganizationID, message.ID)
	if err != nil || stored.State != "delivered" || stored.QueueID != "ABC123" {
		t.Fatalf("correlated message = %#v, err=%v", stored, err)
	}
}
