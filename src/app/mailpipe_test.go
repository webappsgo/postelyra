package app

import (
	"context"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type recordingPrivacyAliasSubmitter struct {
	from, to string
	message  []byte
	err      error
	count    int
}

func TestMailPipeRejectsInvalidInvocationBeforeLoadingServices(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"send", "user@example.test", "sender@example.test"},
		{"receive", "invalid recipient", "sender@example.test"},
	} {
		if err := RunMailPipe(args, strings.NewReader("message")); err == nil {
			t.Fatalf("invalid mailpipe invocation accepted: %#v", args)
		}
	}
	if err := RunMailPipe([]string{"receive", "user@example.test", "sender@example.test", "--unknown-option"}, strings.NewReader("message")); err == nil || !strings.Contains(err.Error(), "configuration") {
		t.Fatalf("invalid mailpipe configuration error = %v", err)
	}
}

func TestPostfixPipeSubmitUsesArgumentVectorAndMessageStdin(t *testing.T) {
	directory := t.TempDir()
	argsFile := filepath.Join(directory, "arguments")
	messageFile := filepath.Join(directory, "message")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$MAILPIPE_ARGS_FILE\"\ncat > \"$MAILPIPE_MESSAGE_FILE\"\n"
	if err := os.WriteFile(filepath.Join(directory, "sendmail"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MAILPIPE_ARGS_FILE", argsFile)
	t.Setenv("MAILPIPE_MESSAGE_FILE", messageFile)
	want := []byte("From: sender@example.test\r\nTo: user@example.test\r\n\r\nbody\r\n")
	if err := (postfixPipeSubmitter{}).Submit(context.Background(), "sender@example.test", "user@example.test", want); err != nil {
		t.Fatalf("submit message with sendmail: %v", err)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(args) != "-i -f sender@example.test -- user@example.test\n" {
		t.Fatalf("sendmail arguments = %q", args)
	}
	message, err := os.ReadFile(messageFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(message) != string(want) {
		t.Fatalf("sendmail stdin = %q", message)
	}
}

func (s *recordingPrivacyAliasSubmitter) Submit(_ context.Context, from, to string, message []byte) error {
	s.from, s.to, s.message = from, to, append([]byte(nil), message...)
	s.count++
	return s.err
}

func TestPrivacyAliasMailPipeForwardsAndRepliesOnlyToOriginalSender(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "alias-pipe.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO mail_domains(id,org_id,domain,owner_type,owner_id,enabled) VALUES(1,5,'mail.example.test','org',5,1)`,
		`INSERT INTO mail_mailboxes(id,org_id,domain_id,local_part,password,enabled) VALUES(2,5,1,'owner','hash',1)`,
		`INSERT INTO privacy_relay_domains(id,domain,verified,enabled,created_at,updated_at) VALUES(3,'relay.example.test',1,1,1,1)`,
		`INSERT INTO privacy_aliases(id,owner_user_id,org_id,mailbox_id,relay_domain_id,address,created_at,updated_at) VALUES(4,6,5,2,3,'p123@relay.example.test',1,1)`,
	} {
		if _, err := db.WriteUsersExec(context.Background(), statement); err != nil {
			t.Fatal(err)
		}
	}
	submitter := &recordingPrivacyAliasSubmitter{}
	incoming := []byte("From: alice@example.net\r\nTo: p123@relay.example.test\r\nSubject: Hello\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello</p>")
	if err := processPrivacyAliasMessage(context.Background(), db, "p123@relay.example.test", "alice@example.net", incoming, submitter); err != nil {
		t.Fatalf("forward privacy alias: %v", err)
	}
	if submitter.count != 1 || submitter.from != "alice@example.net" || submitter.to != "owner@mail.example.test" {
		t.Fatalf("forward envelope from=%q to=%q count=%d", submitter.from, submitter.to, submitter.count)
	}
	forwarded, err := mail.ReadMessage(strings.NewReader(string(submitter.message)))
	if err != nil {
		t.Fatal(err)
	}
	replyAddress := forwarded.Header.Get("Reply-To")
	if replyAddress == "" || !strings.HasSuffix(replyAddress, "@relay.example.test") {
		t.Fatalf("forwarded reply address = %q", replyAddress)
	}
	if got := forwarded.Header.Get("To"); got != "p123@relay.example.test" {
		t.Fatalf("forwarded To header = %q", got)
	}
	if _, err := io.Copy(io.Discard, forwarded.Body); err != nil {
		t.Fatal(err)
	}
	forged := []byte("From: owner@mail.example.test\r\nTo: " + replyAddress + "\r\nSubject: Re: Hello\r\n\r\nNo\r\n")
	if err := processPrivacyAliasMessage(context.Background(), db, replyAddress, "attacker@example.net", forged, submitter); err == nil {
		t.Fatal("reply token accepted a different envelope sender")
	}
	reply := []byte("From: owner@mail.example.test\r\nTo: " + replyAddress + "\r\nReply-To: attacker@example.net\r\nSubject: Re: Hello\r\n\r\nThanks\r\n")
	if err := processPrivacyAliasMessage(context.Background(), db, replyAddress, "owner@mail.example.test", reply, submitter); err != nil {
		t.Fatalf("reply through alias: %v", err)
	}
	if submitter.count != 2 || submitter.from != "p123@relay.example.test" || submitter.to != "alice@example.net" {
		t.Fatalf("reply envelope from=%q to=%q count=%d", submitter.from, submitter.to, submitter.count)
	}
	rewritten, err := mail.ReadMessage(strings.NewReader(string(submitter.message)))
	if err != nil {
		t.Fatal(err)
	}
	if rewritten.Header.Get("From") != "p123@relay.example.test" || rewritten.Header.Get("To") != "alice@example.net" || rewritten.Header.Get("Reply-To") != "" {
		t.Fatalf("reply headers = %#v", rewritten.Header)
	}
}
