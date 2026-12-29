package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
)

const orgMailDomainVerificationTTL = 24 * time.Hour

type orgMailDomainVerification struct {
	Domain             string    `json:"domain"`
	VerificationStatus string    `json:"verification_status"`
	VerifiedAt         time.Time `json:"verified_at,omitempty"`
}

type orgMailDomainVerificationInstructions struct {
	Domain             string    `json:"domain"`
	VerificationStatus string    `json:"verification_status"`
	ExpiresAt          time.Time `json:"expires_at"`
	DNSInstructions    struct {
		Type  string `json:"type"`
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"dns_instructions"`
}

func registerOrgMailDomainVerificationRoutes(registry *api.Registry, s *Server) {
	base := "/api/{api_version}/orgs/{slug}/mail/domains/{id}"
	for _, route := range []struct {
		method string
		path   string
		id     string
	}{
		{http.MethodPost, base + "/verification", "issueOrgMailDomainVerification"},
		{http.MethodPost, base + "/verify", "verifyOrgMailDomain"},
	} {
		addAPIRoute(registry, api.Route{
			Method: route.method, Path: route.path, OperationID: route.id,
			Summary: "Verify organization mail-domain ownership", Auth: "token", Listed: true,
			Request: map[string]any{}, Response: map[string]any{},
			Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgMailDomainVerificationAPI),
		})
	}
}

func (s *Server) handleOrgMailDomainVerificationAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization mail-domain storage is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	orgID, role, err := s.loadOrgMemberActor(ctx, chi.URLParam(r, "slug"), principal)
	if err != nil {
		status := http.StatusForbidden
		if errors.Is(err, ErrResourceNotFound) {
			status = http.StatusNotFound
		}
		writeBearerError(w, status, "ORGANIZATION_ACCESS_DENIED", "Organization mail-domain access is unavailable.", "")
		return
	}
	if role != "owner" && role != "admin" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins can verify mail domains.", "")
		return
	}
	domainID, err := parsePositiveID(chi.URLParam(r, "id"))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_DOMAIN_ID", "The mail-domain ID is invalid.", "")
		return
	}
	var domain, status string
	err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT domain,verification_status FROM mail_domains WHERE id=? AND org_id=? AND owner_type='org' AND enabled=1`), domainID, orgID).Scan(&domain, &status)
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The enabled organization mail domain was not found.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The organization mail domain could not be loaded.", "")
		return
	}
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/verification"):
		instructions, issueErr := s.issueOrgMailDomainVerification(ctx, domainID, orgID, domain)
		if issueErr != nil {
			if errors.Is(issueErr, ErrResourceNotFound) {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The enabled organization mail domain was not found.", "")
				return
			}
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "A mail-domain verification challenge could not be issued.", "")
			return
		}
		s.auditRequest(r, "mail.domain.verification.issued", fmt.Sprint(domainID), map[string]any{"org_id": orgID})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": instructions})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/verify"):
		verified, verifyErr := s.verifyOrgMailDomainTXT(ctx, domainID, orgID, domain)
		if verifyErr != nil {
			if errors.Is(verifyErr, errOrgMailDomainTXTNotFound) {
				writeBearerError(w, http.StatusUnprocessableEntity, "TXT_RECORD_MISSING", "The TXT record _verify."+domain+" is missing, expired, or does not match. DNS changes may take time to propagate.", "")
				return
			}
			writeBearerError(w, http.StatusServiceUnavailable, "DNS_LOOKUP_FAILED", "The mail-domain TXT record could not be checked.", "")
			return
		}
		s.auditRequest(r, "mail.domain.verified", fmt.Sprint(domainID), map[string]any{"org_id": orgID})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": verified})
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func (s *Server) issueOrgMailDomainVerification(ctx context.Context, domainID, orgID int64, domain string) (orgMailDomainVerificationInstructions, error) {
	var instructions orgMailDomainVerificationInstructions
	instructions.Domain = domain
	instructions.VerificationStatus = "pending"
	instructions.ExpiresAt = time.Now().UTC().Add(orgMailDomainVerificationTTL)
	instructions.DNSInstructions.Type = "TXT"
	instructions.DNSInstructions.Name = "_verify." + domain
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return instructions, err
	}
	token := "verify_" + base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(token))
	result, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE mail_domains SET verification_status='pending',verification_token_hash=?,verification_expires_at=?,verified_at=NULL WHERE id=? AND org_id=? AND owner_type='org' AND enabled=1`), hex.EncodeToString(digest[:]), instructions.ExpiresAt.Unix(), domainID, orgID)
	if err != nil {
		return instructions, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return instructions, err
	}
	if rows != 1 {
		return instructions, ErrResourceNotFound
	}
	instructions.DNSInstructions.Value = token
	return instructions, nil
}

var errOrgMailDomainTXTNotFound = errors.New("organization mail-domain verification TXT record is absent or invalid")

func (s *Server) verifyOrgMailDomainTXT(ctx context.Context, domainID, orgID int64, domain string) (orgMailDomainVerification, error) {
	return s.verifyOrgMailDomainTXTWithLookup(ctx, domainID, orgID, domain, func(ctx context.Context, name string) ([]string, error) {
		return net.DefaultResolver.LookupTXT(ctx, name)
	})
}

func (s *Server) verifyOrgMailDomainTXTWithLookup(ctx context.Context, domainID, orgID int64, domain string, lookupTXT func(context.Context, string) ([]string, error)) (orgMailDomainVerification, error) {
	var result orgMailDomainVerification
	result.Domain = domain
	var storedHash string
	var expiry sql.NullInt64
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT verification_token_hash,verification_expires_at,verification_status FROM mail_domains WHERE id=? AND org_id=? AND owner_type='org' AND enabled=1`), domainID, orgID).Scan(&storedHash, &expiry, &result.VerificationStatus)
	if err != nil {
		return result, err
	}
	if storedHash == "" || !expiry.Valid || time.Now().UTC().Unix() > expiry.Int64 {
		return result, errOrgMailDomainTXTNotFound
	}
	values, err := lookupTXT(ctx, "_verify."+domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return result, errOrgMailDomainTXTNotFound
		}
		return result, err
	}
	if !orgMailVerificationTXTMatches(values, storedHash) {
		return result, errOrgMailDomainTXTNotFound
	}
	now := time.Now().UTC()
	updateResult, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE mail_domains SET verification_status='verified',verified_at=?,verification_token_hash='',verification_expires_at=NULL WHERE id=? AND org_id=? AND owner_type='org' AND enabled=1 AND verification_token_hash=? AND verification_expires_at>=?`), now.Unix(), domainID, orgID, storedHash, now.Unix())
	if err != nil {
		return result, err
	}
	rows, err := updateResult.RowsAffected()
	if err != nil {
		return result, err
	}
	if rows != 1 {
		return result, errOrgMailDomainTXTNotFound
	}
	result.VerificationStatus = "verified"
	result.VerifiedAt = now
	return result, nil
}

func orgMailVerificationTXTMatches(values []string, storedHash string) bool {
	matched := 0
	for _, value := range values {
		digest := sha256.Sum256([]byte(strings.TrimSpace(value)))
		encoded := hex.EncodeToString(digest[:])
		matched |= subtle.ConstantTimeCompare([]byte(encoded), []byte(storedHash))
	}
	return matched == 1
}

func (s *Server) handleOrgMailDomainVerificationPage(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || s.store == nil || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization mail-domain storage is unavailable.")
		return
	}
	principal, authenticated := s.auth.Authenticate(r)
	if !authenticated {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to verify organization mail domains.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	if org.Role != "owner" && org.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins can verify mail domains.")
		return
	}
	domainID, err := parsePositiveID(chi.URLParam(r, "id"))
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The mail-domain ID is invalid.")
		return
	}
	var domain string
	err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT domain FROM mail_domains WHERE id=? AND org_id=? AND owner_type='org' AND enabled=1`), domainID, org.ID).Scan(&domain)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The enabled organization mail domain was not found.")
		return
	}
	message := "Publish the TXT record shown on the mail-domain DNS page, then verify ownership."
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/verification"):
			instructions, issueErr := s.issueOrgMailDomainVerification(ctx, domainID, org.ID, domain)
			if issueErr != nil {
				if errors.Is(issueErr, ErrResourceNotFound) {
					s.writeFailure(w, r, http.StatusNotFound, "The enabled organization mail domain was not found.")
					return
				}
				s.writeFailure(w, r, http.StatusServiceUnavailable, "A mail-domain verification challenge could not be issued.")
				return
			}
			message = "Publish TXT " + instructions.DNSInstructions.Name + " with value " + instructions.DNSInstructions.Value + ". The challenge expires in 24 hours."
		case strings.HasSuffix(r.URL.Path, "/verify"):
			_, verifyErr := s.verifyOrgMailDomainTXT(ctx, domainID, org.ID, domain)
			if verifyErr != nil {
				if errors.Is(verifyErr, errOrgMailDomainTXTNotFound) {
					message = "The TXT record is missing, expired, or does not match. Check DNS and try again."
				} else {
					message = "The TXT record could not be checked. Try again later."
				}
			} else {
				message = "The mail domain is verified."
			}
		}
	}
	basePath := "/orgs/" + org.Slug + "/mail/domains/" + formatInt(domainID)
	data := pageData{Title: "Verify mail domain", Description: "Prove ownership of this Organization mail domain.", Lead: "Publish a short-lived TXT challenge to verify domain ownership.", Parent: "/orgs/" + org.Slug + "/mail/domains", ParentLabel: "Mail domains", SectionTitle: domain, Message: message, Form: &adminForm{Action: basePath + "/verify", Submit: "Check TXT record"}}
	data.Cards = append(data.Cards, pageCard{ID: "issue-verification", Title: "Issue or rotate challenge", Body: []string{"Creates a new TXT value at _verify." + domain + ". Any previous challenge expires immediately."}, PostAction: basePath + "/verification", PostLabel: "Issue TXT challenge", PostOp: "issue"})
	s.renderPage(w, r, "about", data)
}
