package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/urlutil"
	"github.com/webappsgo/postelyra/src/database"
)

type mailWebhookPayload struct {
	EventID    string    `json:"event_id"`
	MessageID  string    `json:"message_id"`
	Type       string    `json:"type"`
	Recipient  string    `json:"recipient"`
	Response   string    `json:"response,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

func (s *Server) dispatchMailWebhookDeliveries(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil
	}
	items, err := s.db.ClaimMailWebhookDeliveries(ctx, time.Now().UTC(), 25)
	if err != nil {
		return err
	}
	var dispatchErrors []string
	for _, item := range items {
		if err := s.deliverMailWebhook(ctx, item); err != nil {
			if retryErr := s.db.RetryMailWebhookDelivery(ctx, item.DeliveryID, webhookStatusCode(err), safeWebhookFailure(err), time.Now().UTC()); retryErr != nil {
				dispatchErrors = append(dispatchErrors, "a webhook delivery could not be rescheduled")
			}
			continue
		}
	}
	if len(dispatchErrors) != 0 {
		return fmt.Errorf("%s", strings.Join(dispatchErrors, "; "))
	}
	return nil
}

func (s *Server) deliverMailWebhook(parent context.Context, item database.MailWebhookDelivery) error {
	if s.cfg == nil {
		return fmt.Errorf("webhook configuration is unavailable")
	}
	if err := urlutil.ValidateRemoteURL(item.URL, urlutil.FetchRemoteImageConfig{AllowedSchemes: []string{"https"}, Timeout: 10 * time.Second}); err != nil {
		return fmt.Errorf("webhook target did not pass public HTTPS validation")
	}
	secret, err := s.decryptStoredSecret(parent, item.Secret, "mail_event_webhooks", strconv.FormatInt(item.WebhookID, 10), func(ctx context.Context, expected, replacement string) error {
		result, err := s.db.WriteUsersExec(ctx, `UPDATE mail_event_webhooks SET signing_secret=?,updated_at=? WHERE id=? AND signing_secret=?`, replacement, time.Now().UTC().Unix(), item.WebhookID, expected)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return errors.New("webhook signing secret changed during migration")
		}
		return nil
	})
	if err != nil || secret == "" {
		return fmt.Errorf("webhook signing secret could not be decrypted")
	}
	payload := mailWebhookPayload{EventID: item.Event.ID, MessageID: item.Event.MessageID, Type: item.Event.Type, Recipient: item.Event.Recipient, Response: item.Event.Response, OccurredAt: item.Event.OccurredAt}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("webhook event could not be encoded")
	}
	signature := mailWebhookSignature(item.Event.ID, body, secret)
	requestCtx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, item.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook request could not be created")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Postelyra-Event", item.Event.Type)
	request.Header.Set("X-Postelyra-Delivery", item.Event.ID)
	request.Header.Set("X-Postelyra-Signature", "sha256="+signature)
	response, err := urlutil.NewSafeHTTPSClient(15 * time.Second).Do(request)
	if err != nil {
		return fmt.Errorf("webhook request failed")
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return webhookHTTPError{status: response.StatusCode}
	}
	cancel()
	return completeMailWebhookDelivery(parent, s.db, item.DeliveryID, response.StatusCode, time.Now().UTC())
}

func completeMailWebhookDelivery(parent context.Context, db *database.DB, deliveryID int64, status int, now time.Time) error {
	completionCtx, cancelCompletion := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancelCompletion()
	return db.CompleteMailWebhookDelivery(completionCtx, deliveryID, status, now)
}

func mailWebhookSignature(eventID string, body []byte, secret string) string {
	signature := hmac.New(sha256.New, []byte(secret))
	_, _ = signature.Write([]byte(eventID + "."))
	_, _ = signature.Write(body)
	return hex.EncodeToString(signature.Sum(nil))
}

type webhookHTTPError struct{ status int }

func (e webhookHTTPError) Error() string { return "webhook endpoint returned a non-success status" }
func webhookStatusCode(err error) int {
	var status webhookHTTPError
	if errors.As(err, &status) {
		return status.status
	}
	return 0
}
func safeWebhookFailure(err error) string {
	var status webhookHTTPError
	if errors.As(err, &status) {
		return fmt.Sprintf("endpoint returned HTTP %d", status.status)
	}
	return "request failed or destination validation failed"
}
