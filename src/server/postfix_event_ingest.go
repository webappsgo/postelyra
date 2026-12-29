package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	postfixMessageIDLogPattern = regexp.MustCompile(`postfix/cleanup\[[0-9]+\]: ([A-Za-z0-9]+): message-id=<([A-Za-z0-9_-]+)@[^>]+>`)
	postfixDeliveryLogPattern  = regexp.MustCompile(`postfix/(?:smtp|lmtp|local|pipe|error)\[[0-9]+\]: ([A-Za-z0-9]+): to=<([^>]*)>,.*status=(sent|deferred|bounced) \((.*)\)`)
)

type postfixMailLogRecord struct {
	QueueID   string
	MessageID string
	Recipient string
	EventType string
	Response  string
}

func parsePostfixMailLogLine(line string) (postfixMailLogRecord, bool) {
	if matched := postfixMessageIDLogPattern.FindStringSubmatch(line); len(matched) == 3 && strings.HasPrefix(matched[2], "msg_") {
		return postfixMailLogRecord{QueueID: matched[1], MessageID: matched[2]}, true
	}
	matched := postfixDeliveryLogPattern.FindStringSubmatch(line)
	if len(matched) != 5 {
		return postfixMailLogRecord{}, false
	}
	eventType := matched[3]
	if eventType == "sent" {
		eventType = "delivered"
	}
	response := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(matched[4]))
	if len(response) > 512 {
		response = response[:512]
	}
	return postfixMailLogRecord{QueueID: matched[1], Recipient: matched[2], EventType: eventType, Response: response}, true
}

func (s *Server) ingestPostfixMailLogs(ctx context.Context) error {
	if s == nil || s.db == nil || !s.db.HasUsersStore() {
		return nil
	}
	paths := []string{"/var/log/mail.log", "/var/log/maillog"}
	found := false
	for _, path := range paths {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return fmt.Errorf("inspect postfix log %s: %w", path, err)
		}
		found = true
		if err := s.ingestPostfixMailLog(ctx, path); err != nil {
			return err
		}
	}
	if !found {
		return nil
	}
	return nil
}

func (s *Server) ingestPostfixMailLog(ctx context.Context, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open postfix log %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat postfix log %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("postfix log %s is not a regular file", path)
	}
	s.postfixLogOffsetMu.Lock()
	defer s.postfixLogOffsetMu.Unlock()
	if s.postfixLogOffsets == nil {
		s.postfixLogOffsets = make(map[string]int64)
	}
	offset, exists := s.postfixLogOffsets[path]
	discardPartial := false
	if !exists || offset > info.Size() {
		offset = max(int64(0), info.Size()-(1<<20))
		discardPartial = offset > 0
	}
	reader := bufio.NewScanner(io.NewSectionReader(file, offset, info.Size()-offset))
	reader.Buffer(make([]byte, 4096), 1<<20)
	position := offset
	first := true
	for reader.Scan() {
		line := reader.Text()
		lineEnd := position + int64(len(line)+1)
		if lineEnd > info.Size() {
			break
		}
		if first && discardPartial {
			position = lineEnd
			first = false
			continue
		}
		position = lineEnd
		first = false
		if err := s.processPostfixMailLogLine(ctx, line); err != nil {
			return err
		}
	}
	if err := reader.Err(); err != nil {
		return fmt.Errorf("read postfix log %s: %w", path, err)
	}
	s.postfixLogOffsets[path] = position
	return nil
}

func (s *Server) processPostfixMailLogLine(ctx context.Context, line string) error {
	record, ok := parsePostfixMailLogLine(line)
	if !ok {
		return nil
	}
	if record.MessageID != "" {
		if err := s.db.LinkMailMessageQueueID(ctx, record.MessageID, record.QueueID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("correlate Postfix queue ID: %w", err)
		}
		return nil
	}
	message, err := s.db.GetMailMessageByQueueID(ctx, record.QueueID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load Postfix message %s: %w", record.QueueID, err)
	}
	if !strings.EqualFold(message.Recipient, record.Recipient) {
		return nil
	}
	digest := sha256.Sum256([]byte(line))
	eventID := "postfix_" + hex.EncodeToString(digest[:])
	if err := s.db.AppendMailDeliveryEvent(ctx, message.OrganizationID, message.ID, eventID, record.EventType, record.Response, time.Now().UTC()); err != nil {
		return fmt.Errorf("record Postfix %s event: %w", record.EventType, err)
	}
	return nil
}
