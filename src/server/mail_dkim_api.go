package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

type dkimKeyInput struct {
	Selector string `json:"selector"`
}

type mailDNSPolicyInput struct {
	SPF              string `json:"spf"`
	DMARCPolicy      string `json:"dmarc_policy"`
	SubdomainPolicy  string `json:"subdomain_policy"`
	Percentage       int    `json:"percentage"`
	AggregateAddress string `json:"aggregate_address"`
}

func (s *Server) handleMailDKIMAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || (principal.Kind != "admin" && principal.Kind != "user" && principal.Kind != "org") {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An authorized mail identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	domainID, err := parsePositiveID(chi.URLParam(r, "id"))
	if err != nil || s.store == nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_DOMAIN_ID", "A valid domain ID is required.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgID, err := optionalPositiveID(r.URL.Query().Get("org_id"))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_ORG_ID", "org_id must be a positive integer.", "")
		return
	}
	pathOrgID, err := s.organizationIDFromPath(ctx, r, principal)
	if err != nil {
		writeMailDomainAPIError(w, err)
		return
	}
	orgID, err = mergeOrganizationID(pathOrgID, orgID)
	if err != nil {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization path and request scope do not match.", `Bearer error="insufficient_scope"`)
		return
	}
	if principal.Kind == "org" {
		if orgID > 0 && orgID != principal.OrgID {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token is scoped to another organization.", `Bearer error="insufficient_scope"`)
			return
		}
		orgID = principal.OrgID
	}
	if orgID < 1 {
		writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "A valid org_id is required.", "")
		return
	}
	domain, err := s.store.GetDomain(ctx, principal, orgID, domainID)
	if err != nil {
		writeMailDomainAPIError(w, err)
		return
	}
	dkimStore, ok := s.store.(DKIMStore)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "DKIM storage is not available.", "")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/keys") {
		s.handleMailDKIMKeyCreate(w, r, ctx, principal, domain, dkimStore)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/dns") && !strings.HasSuffix(r.URL.Path, "/dkim/dns") {
		if r.Method == http.MethodPatch {
			var input mailDNSPolicyInput
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			decoder := json.NewDecoder(r.Body)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&input); err != nil {
				writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The DNS policy request body is invalid.", "")
				return
			}
			var trailing any
			if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
				writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The DNS policy request body contains trailing data.", "")
				return
			}
			if err := dkimStore.SaveMailDNSPolicy(ctx, domainID, input.SPF, input.DMARCPolicy, input.SubdomainPolicy, input.Percentage, input.AggregateAddress); err != nil {
				if errors.Is(err, ErrInvalidRequest) {
					writeBearerError(w, http.StatusBadRequest, "INVALID_DNS_POLICY", "The DNS policy values are invalid.", "")
				} else {
					writeMailDomainAPIError(w, err)
				}
				return
			}
			s.auditRequest(r, "mail.dns_policy_updated", principal.Username, map[string]interface{}{"domain_id": domain.ID})
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPatch {
			writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
			return
		}
		records, recordErr := dkimStore.ListMailDNSRecords(ctx, domainID, s.cfg.Server.FQDN)
		if recordErr != nil {
			writeMailDomainAPIError(w, recordErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"domain": domain.Domain, "records": records}})
		return
	}
	record, err := dkimStore.GetDKIMRecord(ctx, domainID)
	if err != nil && !errors.Is(err, ErrResourceNotFound) {
		writeMailDomainAPIError(w, err)
		return
	}
	if r.Method != http.MethodGet {
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
		return
	}
	var dkimTXT map[string]any
	if err == nil {
		dkimTXT = map[string]any{"name": record.Selector + "._domainkey." + domain.Domain, "type": "TXT", "value": "v=DKIM1; k=rsa; p=" + record.PublicKey}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"domain": domain.Domain, "dkim": dkimTXT}})
}

func (s *Server) handleMailDKIMKeyCreate(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal, domain DomainView, store DKIMStore) {
	if r.Method != http.MethodPost || principal.Kind != "admin" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Only Server Admins can generate DKIM signing keys.", `Bearer error="insufficient_scope"`)
		return
	}
	var input dkimKeyInput
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || !validDKIMSelector(input.Selector) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Provide a valid DKIM selector.", "")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The DKIM request body contains trailing data.", "")
		return
	}
	record, err := s.generateMailDKIMKey(ctx, store, domain.ID, input.Selector)
	if err != nil {
		if errors.Is(err, ErrResourceConflict) || errors.Is(err, ErrInvalidRequest) {
			writeMailDomainAPIError(w, err)
		} else {
			writeBearerError(w, http.StatusServiceUnavailable, "KEY_GENERATION_FAILED", "The DKIM key could not be generated and stored securely.", "")
		}
		return
	}
	s.auditRequest(r, "mail.dkim_key_created", principal.Username, map[string]interface{}{"domain_id": domain.ID, "selector": input.Selector})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"selector": record.Selector, "dns_name": record.Selector + "._domainkey." + domain.Domain, "public_key": record.PublicKey}})
}

func (s *Server) generateMailDKIMKey(ctx context.Context, store DKIMStore, domainID int64, selector string) (DKIMRecord, error) {
	if !validDKIMSelector(selector) {
		return DKIMRecord{}, ErrInvalidRequest
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return DKIMRecord{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return DKIMRecord{}, err
	}
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	encrypted, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, privatePEM)
	if err != nil {
		return DKIMRecord{}, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return DKIMRecord{}, err
	}
	record := DKIMRecord{Selector: selector, PublicKey: base64.StdEncoding.EncodeToString(publicDER)}
	if err := store.CreateDKIMKey(ctx, domainID, selector, encrypted, record.PublicKey); err != nil {
		return DKIMRecord{}, err
	}
	return record, nil
}
