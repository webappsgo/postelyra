package server

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/go-chi/chi/v5"
	"github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

type externalSessionReader interface {
	CurrentExternalSession(*http.Request) (auth.ExternalSessionInfo, bool)
}

type externalAPISessionReader interface {
	CurrentExternalAPISession(*http.Request) (auth.ExternalSessionInfo, bool)
}

type samlSLOTransaction struct {
	provider, requestID, accountKind, nameID, sessionIndex string
	accountID, expiresAt                                   int64
}

type samlLogoutRequestWire struct {
	XMLName      xml.Name           `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutRequest"`
	ID           string             `xml:",attr"`
	Version      string             `xml:",attr"`
	IssueInstant time.Time          `xml:",attr"`
	NotOnOrAfter *time.Time         `xml:",attr"`
	Destination  string             `xml:",attr"`
	Issuer       *saml.Issuer       `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameID       *saml.NameID       `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
	SessionIndex *saml.SessionIndex `xml:"SessionIndex"`
}

type samlLogoutResponseWire struct {
	XMLName      xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutResponse"`
	InResponseTo string   `xml:",attr"`
}

func (s *Server) startSAMLSLO(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledSAMLProvider(name)
	if !ok {
		s.writeFailure(w, r, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	reader, ok := s.auth.(externalSessionReader)
	if !ok {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	info, ok := reader.CurrentExternalSession(r)
	if !ok || info.Source != "saml:"+name || info.SAMLNameID == "" {
		s.writeFailure(w, r, http.StatusForbidden, "This session cannot use SAML single logout.")
		return
	}
	if provider.SLOEnabled == nil || !bool(*provider.SLOEnabled) {
		if err := s.auth.Logout(w, r); err != nil {
			s.writeFailure(w, r, http.StatusInternalServerError, "Sign-out failed.")
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	redirectURL, requestID, relay, err := s.createSAMLSLO(r, provider, info)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	if err := s.auth.Logout(w, r); err != nil {
		_, _ = usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM saml_slo_transactions WHERE relay_state_hash=?`), externalValueHash(relay))
		s.writeFailure(w, r, http.StatusInternalServerError, "Sign-out failed.")
		return
	}
	details := samlAccountAuditDetails(info.Principal.Kind, info.Principal.ID)
	details["provider"] = name
	details["initiator"] = "sp"
	s.auditRequest(r, "saml.slo_initiated", "", details)
	_ = requestID
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (s *Server) startSAMLSLOAPI(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledSAMLProvider(name)
	reader, readerOK := s.auth.(externalAPISessionReader)
	if !ok || !readerOK || s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	info, ok := reader.CurrentExternalAPISession(r)
	if !ok || info.Source != "saml:"+name || info.SAMLNameID == "" || info.TokenHash == "" {
		writeProfileAPIError(w, http.StatusForbidden, "This token cannot use SAML single logout.")
		return
	}
	redirectURL := ""
	if provider.SLOEnabled != nil && bool(*provider.SLOEnabled) {
		var relay string
		var err error
		redirectURL, _, relay, err = s.createSAMLSLO(r, provider, info)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
			return
		}
		if _, err := usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM tokens WHERE token_hash=?`), info.TokenHash); err != nil {
			_, _ = usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM saml_slo_transactions WHERE relay_state_hash=?`), externalValueHash(relay))
			writeProfileAPIError(w, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
			return
		}
	} else if _, err := usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM tokens WHERE token_hash=?`), info.TokenHash); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	details := samlAccountAuditDetails(info.Principal.Kind, info.Principal.ID)
	details["provider"] = name
	details["initiator"] = "sp"
	s.auditRequest(r, "saml.slo_initiated", "", details)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"redirect_url": redirectURL}})
}

func (s *Server) createSAMLSLO(r *http.Request, provider config.SAMLProviderConfig, info auth.ExternalSessionInfo) (string, string, string, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return "", "", "", errors.New("SLO storage is unavailable")
	}
	sp, err := s.samlServiceProvider(r, provider)
	if err != nil {
		return "", "", "", err
	}
	sp.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	idpURL := strings.TrimSpace(provider.IDPSLOURL)
	if idpURL == "" {
		idpURL = sp.GetSLOBindingLocation(saml.HTTPRedirectBinding)
	}
	if idpURL == "" {
		return "", "", "", errors.New("IdP SLO endpoint is unavailable")
	}
	relay, err := randomExternalValue(32)
	if err != nil {
		return "", "", "", err
	}
	request, err := sp.MakeLogoutRequest(idpURL, info.SAMLNameID)
	if err != nil {
		return "", "", "", err
	}
	if info.SAMLSessionIndex != "" {
		request.SessionIndex = &saml.SessionIndex{Value: info.SAMLSessionIndex}
	}
	if err := sp.SignLogoutRequest(request); err != nil {
		return "", "", "", err
	}
	redirect := request.Redirect(relay)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC()
	_, err = usersExec(ctx, s.db, s.externalAuthQuery(`INSERT INTO saml_slo_transactions(relay_state_hash,provider,request_id,account_kind,account_id,name_id,session_index,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)`), externalValueHash(relay), provider.Name, request.ID, info.Principal.Kind, info.Principal.ID, info.SAMLNameID, info.SAMLSessionIndex, now.Add(5*time.Minute).Unix(), now.Unix())
	if err != nil {
		return "", "", "", err
	}
	return redirect.String(), request.ID, relay, nil
}

func (s *Server) completeSAMLSLO(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledSAMLProvider(name)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	sp, err := s.samlServiceProvider(r, provider)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	sp.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-out could not be completed.")
		return
	}
	relay := r.FormValue("RelayState")
	if relay == "" || len(relay) > 256 {
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-out could not be completed.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var tx samlSLOTransaction
	err = usersRow(ctx, s.db, s.externalAuthQuery(`SELECT provider,request_id,account_kind,account_id,name_id,session_index,expires_at FROM saml_slo_transactions WHERE relay_state_hash=?`), externalValueHash(relay)).Scan(&tx.provider, &tx.requestID, &tx.accountKind, &tx.accountID, &tx.nameID, &tx.sessionIndex, &tx.expiresAt)
	if err != nil || tx.provider != name || tx.expiresAt <= time.Now().UTC().Unix() {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	if err := sp.ValidateLogoutResponseRequest(r); err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	encoded := r.URL.Query().Get("SAMLResponse")
	var raw []byte
	if encoded == "" {
		encoded = r.PostForm.Get("SAMLResponse")
		raw, err = base64.StdEncoding.DecodeString(encoded)
	} else {
		var compressed []byte
		compressed, err = base64.StdEncoding.DecodeString(encoded)
		if err == nil {
			raw, err = io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
		}
	}
	var response samlLogoutResponseWire
	if err != nil || xml.Unmarshal(raw, &response) != nil || response.InResponseTo != tx.requestID {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	result, err := usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM saml_slo_transactions WHERE relay_state_hash=? AND request_id=? AND expires_at>?`), externalValueHash(relay), tx.requestID, time.Now().UTC().Unix())
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	if n, _ := result.RowsAffected(); n != 1 {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	details := samlAccountAuditDetails(tx.accountKind, tx.accountID)
	details["provider"] = name
	details["initiator"] = "sp"
	s.auditRequest(r, "saml.slo_completed", "", details)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) acceptSAMLSLO(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledSAMLProvider(name)
	if !ok {
		s.writeFailure(w, r, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "SAML sign-out could not be completed.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-out could not be completed.")
		return
	}
	encoded := r.PostForm.Get("SAMLRequest")
	if encoded == "" || len(encoded) > 1<<20 {
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-out could not be completed.")
		return
	}
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-out could not be completed.")
		return
	}
	plain := compressed
	if !bytes.Contains(plain, []byte("LogoutRequest")) {
		plain, err = io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(compressed)), (1<<20)+1))
	}
	if err != nil || len(plain) > 1<<20 {
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-out could not be completed.")
		return
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(plain); err != nil || doc.Root() == nil || doc.Root().Tag != "LogoutRequest" || samlXMLNamespace(doc.Root()) != "urn:oasis:names:tc:SAML:2.0:protocol" {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	sp, err := s.samlServiceProvider(r, provider)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	store := dsig.MemoryX509CertificateStore{}
	for _, descriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, key := range descriptor.KeyDescriptors {
			if key.Use != "" && key.Use != "signing" {
				continue
			}
			for _, certData := range key.KeyInfo.X509Data.X509Certificates {
				der, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(certData.Data))
				if decodeErr != nil {
					continue
				}
				cert, parseErr := x509.ParseCertificate(der)
				if parseErr == nil {
					store.Roots = append(store.Roots, cert)
				}
			}
		}
	}
	if len(store.Roots) == 0 {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	validation := dsig.NewDefaultValidationContext(&store)
	validation.IdAttribute = "ID"
	if _, err := validation.Validate(doc.Root()); err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	var request samlLogoutRequestWire
	if err := xml.Unmarshal(plain, &request); err != nil || request.ID == "" || request.Version != "2.0" || request.Issuer == nil || request.Issuer.Value != sp.IDPMetadata.EntityID || request.NameID == nil || request.NameID.Value == "" || request.Destination != sp.SloURL.String() || time.Since(request.IssueInstant) > 5*time.Minute || time.Until(request.IssueInstant) > 2*time.Minute || request.NotOnOrAfter != nil && !time.Now().Before(*request.NotOnOrAfter) {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM saml_slo_replays WHERE expires_at<=?`), time.Now().UTC().Unix()); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`INSERT INTO saml_slo_replays(request_id,expires_at) VALUES(?,?)`), request.ID, time.Now().UTC().Add(10*time.Minute).Unix()); err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-out could not be completed.")
		return
	}
	adminIDs, userIDs, err := s.terminateSAMLSessions(ctx, name, request.NameID.Value, request.SessionIndex)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	for _, id := range adminIDs {
		details := samlAccountAuditDetails("admin", id)
		details["provider"] = name
		details["initiator"] = "idp"
		s.auditRequest(r, "saml.slo_initiated", "", details)
	}
	for _, id := range userIDs {
		details := samlAccountAuditDetails("user", id)
		details["provider"] = name
		details["initiator"] = "idp"
		s.auditRequest(r, "saml.slo_initiated", "", details)
	}
	if len(adminIDs)+len(userIDs) == 0 {
		s.auditRequest(r, "saml.slo_initiated", "system", map[string]any{"provider": name, "initiator": "idp", "matched_sessions": 0})
	}
	sp.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	responseDestination := strings.TrimSpace(provider.IDPSLOURL)
	if responseDestination == "" {
		responseDestination = sp.GetSLOBindingLocation(saml.HTTPPostBinding)
	}
	if responseDestination == "" {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	response, err := sp.MakeLogoutResponse(responseDestination, request.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-out is temporarily unavailable.")
		return
	}
	page := response.Post(r.PostForm.Get("RelayState"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><title>Signing out</title></head><body>"))
	_, _ = w.Write(page)
	_, _ = w.Write([]byte("</body></html>"))
	for _, id := range adminIDs {
		details := samlAccountAuditDetails("admin", id)
		details["provider"] = name
		details["initiator"] = "idp"
		s.auditRequest(r, "saml.slo_completed", "", details)
	}
	for _, id := range userIDs {
		details := samlAccountAuditDetails("user", id)
		details["provider"] = name
		details["initiator"] = "idp"
		s.auditRequest(r, "saml.slo_completed", "", details)
	}
}

func samlAccountAuditDetails(kind string, accountID int64) map[string]any {
	key := "user_id"
	if kind == "admin" {
		key = "admin_id"
	}
	return map[string]any{key: accountID}
}

func samlXMLNamespace(element *etree.Element) string {
	if element == nil {
		return ""
	}
	if element.Space == "" {
		return element.SelectAttrValue("xmlns", "")
	}
	return element.SelectAttrValue("xmlns:"+element.Space, "")
}

func (s *Server) terminateSAMLSessions(ctx context.Context, provider, nameID string, sessionIndex *saml.SessionIndex) ([]int64, []int64, error) {
	var adminIDs, userIDs []int64
	for _, item := range []struct {
		table, owner string
		target       *[]int64
	}{{"admin_sessions", "admin_id", &adminIDs}, {"user_sessions", "user_id", &userIDs}} {
		query := `SELECT DISTINCT ` + item.owner + ` FROM ` + item.table + ` WHERE source=? AND saml_name_id=?`
		args := []any{"saml:" + provider, nameID}
		if sessionIndex != nil && sessionIndex.Value != "" {
			query += ` AND saml_session_index=?`
			args = append(args, sessionIndex.Value)
		}
		write := s.db.WriteServer
		if item.table == "user_sessions" {
			write = s.db.WriteUsers
		}
		err := write(ctx, func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, s.externalAuthQuery(query), args...)
			if err != nil {
				return err
			}
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					_ = rows.Close()
					return err
				}
				*item.target = append(*item.target, id)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			deleteQuery := `DELETE FROM ` + item.table + ` WHERE source=? AND saml_name_id=?`
			if sessionIndex != nil && sessionIndex.Value != "" {
				deleteQuery += ` AND saml_session_index=?`
			}
			_, err = tx.ExecContext(ctx, s.externalAuthQuery(deleteQuery), args...)
			return err
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return adminIDs, userIDs, nil
}
