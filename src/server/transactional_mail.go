package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

const maxTransactionalMessageBytes = 1 << 20

type transactionalMailRequest struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text,omitempty"`
	HTML    string `json:"html,omitempty"`
}

type transactionalMailComplaintRequest struct{}

func (s *Server) requireTransactionalMailAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
			return
		}
		principal, ok := s.apiPrincipalForRequest(r)
		if !ok {
			s.rejectInvalidBearer(w, r)
			return
		}
		if (principal.Kind != "user" && principal.Kind != "org") || principal.OrgID < 1 || principal.ID < 1 {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A user or organization token with mail scope is required.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method == http.MethodPost {
			if principal.Scope != "mail:send" {
				writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Message submission requires a mail:send token.", `Bearer error="insufficient_scope"`)
				return
			}
		} else if principal.Scope != "mail:send" && principal.Scope != "read" && principal.Scope != "read-write" && principal.Scope != "global" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token cannot read transactional message status.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) registerTransactionalMailRoutes(registry *api.Registry) {
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/mail/send", OperationID: "submitTransactionalMail", Summary: "Submit one tenant-scoped transactional message to the native durable queue", Auth: "token", Listed: true, Request: transactionalMailRequest{}, Response: map[string]any{"message_id": "string", "state": "queued"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireTransactionalMailAPI, s.handleTransactionalMailSubmitAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/mail/messages/{id}", OperationID: "getTransactionalMailStatus", Summary: "Read one owned transactional message state", Auth: "token", Listed: true, Response: database.MailMessage{}, Handler: guardedAPIHandler(s.requireTransactionalMailAPI, s.handleTransactionalMailStatusAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/mail/messages/{id}/events", OperationID: "listTransactionalMailEvents", Summary: "List delivery events for one owned transactional message", Auth: "token", Listed: true, Response: []database.MailDeliveryEvent{}, Handler: guardedAPIHandler(s.requireTransactionalMailAPI, s.handleTransactionalMailEventsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/mail/messages/{id}/complaints", OperationID: "reportTransactionalMailComplaint", Summary: "Report a complaint for one owned transactional message", Auth: "token", Listed: true, Request: transactionalMailComplaintRequest{}, Response: map[string]string{"message_id": "string", "state": "complaint"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireTransactionalMailAPI, s.handleTransactionalMailComplaintAPI)})
}

func (s *Server) handleTransactionalMailSubmitAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Scope != "mail:send" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Message submission requires a mail:send token.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Transactional mail submission is unavailable.", "")
		return
	}
	var input transactionalMailRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTransactionalMessageBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The transactional message request is invalid or too large.", "")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The transactional message request contains trailing data.", "")
		return
	}
	input.From = strings.TrimSpace(input.From)
	input.To = strings.TrimSpace(input.To)
	if !validTransactionalMailRequest(input) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_MESSAGE", "Provide one valid sender, one recipient, a subject, and a text or HTML body.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if !s.organizationOwnsSenderDomain(ctx, principal.OrgID, input.From) {
		writeBearerError(w, http.StatusForbidden, "SENDER_DOMAIN_UNVERIFIED", "The sender domain is not enabled for this organization.", `Bearer error="insufficient_scope"`)
		return
	}
	if suppressed, err := s.mailRecipientSuppressed(ctx, principal.OrgID, input.To); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Recipient suppression status is unavailable.", "")
		return
	} else if suppressed {
		writeBearerError(w, http.StatusConflict, "RECIPIENT_SUPPRESSED", "This recipient is suppressed after a permanent delivery failure or complaint.", "")
		return
	}
	canonical, err := json.Marshal(input)
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The message could not be prepared.", "")
		return
	}
	requestDigest := sha256.Sum256(canonical)
	idempotencyHash := ""
	if key := r.Header.Get("Idempotency-Key"); key != "" {
		if len(key) > 255 || strings.ContainsAny(key, "\r\n\x00") {
			writeBearerError(w, http.StatusBadRequest, "INVALID_IDEMPOTENCY_KEY", "Idempotency-Key must be a single value of at most 255 characters.", "")
			return
		}
		digest := sha256.Sum256([]byte(key))
		idempotencyHash = hex.EncodeToString(digest[:])
	}
	randomID := make([]byte, 24)
	if _, err := rand.Read(randomID); err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "A message identifier could not be generated.", "")
		return
	}
	messageID := "msg_" + base64.RawURLEncoding.EncodeToString(randomID)
	ownerType := principal.Kind
	message, replayed, err := s.db.CreateMailMessage(ctx, database.MailMessageInput{ID: messageID, OrganizationID: principal.OrgID, OwnerType: ownerType, OwnerID: principal.ID, IdempotencyHash: idempotencyHash, RequestHash: hex.EncodeToString(requestDigest[:]), Sender: input.From, Recipient: input.To, Now: time.Now().UTC()})
	if errors.Is(err, database.ErrMailIdempotencyConflict) {
		writeBearerError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used for a different message.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The message could not be recorded.", "")
		return
	}
	if replayed && message.State != "submitting" {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"message_id": message.ID, "state": message.State}})
		return
	}
	content := emailContent{Subject: input.Subject, Body: input.Text, HTMLBody: input.HTML, MessageID: message.ID}
	messageBytes, _, err := buildEmailMessage("", input.From, input.To, s.cfg.Server.FQDN, content, time.Now().UTC())
	if err == nil {
		var encrypted string
		encrypted, err = config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, string(messageBytes))
		if err == nil {
			err = s.db.EnqueueNativeMail(ctx, database.NativeMailQueueInput{
				OrganizationID: principal.OrgID, MessageID: message.ID,
				EnvelopeFrom: input.From, EnvelopeTo: input.To,
				EncryptedMessage: encrypted, MessageSize: int64(len(messageBytes)),
				EncryptionKeyVersion: s.cfg.Server.Security.EncryptionKeyVersion, Now: time.Now().UTC(),
			})
		}
	}
	if err != nil {
		_ = s.db.RejectMailMessageSubmission(ctx, principal.OrgID, message.ID, "The native queue could not durably accept the message.", time.Now().UTC())
		writeBearerError(w, http.StatusServiceUnavailable, "MAIL_QUEUE_UNAVAILABLE", "The native queue could not durably accept the message.", "")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"message_id": message.ID, "state": "queued"}})
}

func (s *Server) handleTransactionalMailStatusAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Transactional message status is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	message, err := s.db.GetMailMessage(ctx, principal.OrgID, chi.URLParam(r, "id"))
	if err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The message was not found.", "")
		return
	}
	if !mailMessageOwnedByPrincipal(message, principal) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The message was not found.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": message})
}

func (s *Server) handleTransactionalMailEventsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Transactional message events are unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	message, err := s.db.GetMailMessage(ctx, principal.OrgID, chi.URLParam(r, "id"))
	if err != nil || !mailMessageOwnedByPrincipal(message, principal) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The message was not found.", "")
		return
	}
	events, err := s.db.ListMailDeliveryEvents(ctx, principal.OrgID, message.ID)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Transactional message events could not be loaded.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": events})
}

func (s *Server) handleTransactionalMailComplaintAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Transactional complaint reporting is unavailable.", "")
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	var input transactionalMailComplaintRequest
	if err := decoder.Decode(&input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The complaint report must be an empty JSON object.", "")
		return
	}
	var trailing any
	if !errors.Is(decoder.Decode(&trailing), io.EOF) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The complaint report contains trailing data.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	messageID := chi.URLParam(r, "id")
	message, err := s.db.GetMailMessage(ctx, principal.OrgID, messageID)
	if err != nil || !mailMessageOwnedByPrincipal(message, principal) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The message was not found.", "")
		return
	}
	digest := sha256.Sum256([]byte(strconv.FormatInt(principal.OrgID, 10) + ":" + messageID))
	eventID := "complaint_" + hex.EncodeToString(digest[:])
	if err := s.db.AppendMailDeliveryEvent(ctx, principal.OrgID, messageID, eventID, "complaint", "Reported by the organization.", time.Now().UTC()); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The complaint event could not be recorded.", "")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"message_id": messageID, "state": "complaint"}})
}

func validTransactionalMailRequest(input transactionalMailRequest) bool {
	from, fromErr := mail.ParseAddress(input.From)
	to, toErr := mail.ParseAddress(input.To)
	return fromErr == nil && toErr == nil && from.Address == input.From && to.Address == input.To &&
		!strings.ContainsAny(input.Subject, "\r\n\x00") && len(input.Subject) > 0 && len(input.Subject) <= 998 &&
		(len(input.Text) > 0 || len(input.HTML) > 0) && len(input.Text) <= maxTransactionalMessageBytes && len(input.HTML) <= maxTransactionalMessageBytes
}

func (s *Server) organizationOwnsSenderDomain(ctx context.Context, organizationID int64, sender string) bool {
	if organizationID < 1 || s.db == nil || !s.db.HasUsersStore() {
		return false
	}
	address, err := mail.ParseAddress(sender)
	if err != nil {
		return false
	}
	separator := strings.LastIndexByte(address.Address, '@')
	if separator < 1 || separator == len(address.Address)-1 {
		return false
	}
	var count int
	if err := usersRow(ctx, s.db, `SELECT COUNT(*) FROM mail_domains WHERE org_id=? AND lower(domain)=lower(?) AND enabled=1 AND verification_status='verified'`, organizationID, address.Address[separator+1:]).Scan(&count); err != nil {
		return false
	}
	return count == 1
}

func (s *Server) mailRecipientSuppressed(ctx context.Context, organizationID int64, recipient string) (bool, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return false, errors.New("mail database is unavailable")
	}
	var count int
	err := usersRow(ctx, s.db, `SELECT COUNT(*) FROM mail_suppressions WHERE org_id=? AND lower(recipient)=lower(?)`, organizationID, recipient).Scan(&count)
	return count != 0, err
}

func mailMessageOwnedByPrincipal(message database.MailMessage, principal Principal) bool {
	if principal.Kind == "org" {
		return message.OwnerType == "org" && message.OwnerID == principal.ID
	}
	return principal.Kind == "user" && message.OwnerType == "user" && message.OwnerID == principal.ID
}
