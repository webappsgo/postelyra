package app

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os/exec"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/mailrelay"
)

func RunMailPipe(args []string, input io.Reader) (resultErr error) {
	if len(args) < 3 || args[0] != "receive" {
		return errors.New("usage: postelyra mailpipe receive RECIPIENT SENDER [server options]")
	}
	recipient := strings.TrimSpace(args[1])
	sender := strings.TrimSpace(args[2])
	parsedRecipient, err := mail.ParseAddress(recipient)
	if err != nil || parsedRecipient.Address != recipient || len(recipient) > 254 {
		return errors.New("mailpipe recipient is invalid")
	}
	cfg, err := config.Load(args[3:])
	if err != nil {
		return errors.New("mailpipe configuration is invalid")
	}
	db, err := database.Connect(&cfg)
	if err != nil {
		return errors.New("mailpipe database is unavailable")
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close mailpipe database: %w", closeErr))
		}
	}()
	if !db.HasUsersStore() {
		return errors.New("mailpipe user database is unavailable")
	}
	rawMessage, err := io.ReadAll(io.LimitReader(input, mailrelay.MaxMessageBytes+1))
	if err != nil || len(rawMessage) == 0 || len(rawMessage) > mailrelay.MaxMessageBytes {
		return errors.New("mailpipe message is empty or too large")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return processPrivacyAliasMessage(ctx, db, recipient, sender, rawMessage, postfixPipeSubmitter{})
}

type privacyAliasMessageSubmitter interface {
	Submit(context.Context, string, string, []byte) error
}

type postfixPipeSubmitter struct{}

func (postfixPipeSubmitter) Submit(ctx context.Context, from, to string, message []byte) error {
	args := []string{"-i"}
	if from != "" {
		args = append(args, "-f", from)
	}
	args = append(args, "--", to)
	command := exec.CommandContext(ctx, "sendmail", args...)
	command.Stdin = bytes.NewReader(message)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return errors.New("mailpipe transfer agent did not accept the message")
	}
	return nil
}

func processPrivacyAliasMessage(ctx context.Context, db *database.DB, recipient, sender string, rawMessage []byte, submitter privacyAliasMessageSubmitter) error {
	if alias, err := db.GetEnabledPrivacyAlias(ctx, recipient); err == nil {
		return forwardPrivacyAlias(ctx, db, alias, sender, rawMessage, submitter)
	}
	token, relayDomain, ok := splitReplyRecipient(recipient)
	if !ok {
		return errors.New("mailpipe recipient is not an active privacy alias")
	}
	route, err := db.ResolvePrivacyAliasReplyRoute(ctx, token, time.Now().UTC())
	if err != nil || !strings.EqualFold(route.RelayDomain, relayDomain) || !sameAddress(sender, route.MailboxAddress) {
		return errors.New("mailpipe reply route is invalid")
	}
	messageSender, err := headerAddress(rawMessage, "From")
	if err != nil || subtle.ConstantTimeCompare([]byte(strings.ToLower(messageSender)), []byte(strings.ToLower(route.MailboxAddress))) != 1 {
		return errors.New("mailpipe reply sender does not match the alias owner")
	}
	rewritten, err := mailrelay.Reply(rawMessage, route.Address, route.OriginalSender)
	if err != nil {
		return errors.New("mailpipe reply could not be prepared")
	}
	return submitter.Submit(ctx, route.Address, route.OriginalSender, rewritten)
}

func forwardPrivacyAlias(ctx context.Context, db *database.DB, alias database.PrivacyAliasDelivery, sender string, rawMessage []byte, submitter privacyAliasMessageSubmitter) error {
	replyAddress := ""
	token := ""
	if sender != "" {
		parsed, err := mail.ParseAddress(sender)
		if err == nil && parsed.Address == sender {
			token, err = db.CreatePrivacyAliasReplyRoute(ctx, alias.ID, alias.OwnerUserID, sender, time.Now().UTC())
			if err != nil {
				return errors.New("mailpipe reply address could not be created")
			}
			replyAddress = token + "@" + alias.RelayDomain
		}
	}
	forwarded, err := mailrelay.Forward(rawMessage, alias.Address, replyAddress)
	if err != nil {
		if token != "" {
			if revokeErr := db.RevokePrivacyAliasReplyRoute(ctx, token); revokeErr != nil {
				err = errors.Join(err, fmt.Errorf("revoke unused privacy alias reply route: %w", revokeErr))
			}
		}
		return fmt.Errorf("mailpipe forwarded message could not be prepared: %w", err)
	}
	if err := submitter.Submit(ctx, sender, alias.MailboxAddress, forwarded); err != nil {
		if token != "" {
			if revokeErr := db.RevokePrivacyAliasReplyRoute(ctx, token); revokeErr != nil {
				err = errors.Join(err, fmt.Errorf("revoke unused privacy alias reply route: %w", revokeErr))
			}
		}
		return err
	}
	return nil
}

func splitReplyRecipient(address string) (token, domain string, ok bool) {
	local, domain, found := strings.Cut(address, "@")
	if !found || local == "" || domain == "" || !strings.HasPrefix(local, "r") {
		return "", "", false
	}
	return local, domain, true
}

func sameAddress(first, second string) bool {
	return first != "" && second != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(first)), []byte(strings.ToLower(second))) == 1
}

func headerAddress(raw []byte, name string) (string, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	parsed, err := mail.ParseAddress(message.Header.Get(name))
	if err != nil || parsed.Address == "" {
		return "", errors.New("message address header is invalid")
	}
	return parsed.Address, nil
}
