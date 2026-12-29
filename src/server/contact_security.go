package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/common/markdown"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

const securityIDWindowSeconds int64 = 172800

const securityAcknowledgmentSentinel = "security_ack_sent"

func (s *Server) securityIDAt(window int64) (string, error) {
	if s.db == nil {
		return "", errors.New("security contact storage is unavailable")
	}
	secret, err := s.db.EnsureAppSecret("installation_secret")
	if err != nil {
		return "", err
	}
	defer wipeBytes(secret)
	return securityIDAtSecret(secret, window)
}

func securityIDAtSecret(secret []byte, window int64) (string, error) {
	mac := hmac.New(sha256.New, secret)
	if _, err := fmt.Fprintf(mac, "%d", window); err != nil {
		return "", err
	}
	return hex.EncodeToString(mac.Sum(nil))[:16], nil
}

func (s *Server) previousInstallationSecret() ([]byte, bool) {
	if s.db == nil || !s.db.HasServerStore() {
		return nil, false
	}
	var encoded, expiry string
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), "installation_secret_previous").Scan(&encoded); err != nil {
		return nil, false
	}
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), "installation_secret_previous_until").Scan(&expiry); err != nil {
		return nil, false
	}
	until, err := time.Parse(time.RFC3339Nano, expiry)
	if err != nil || !time.Now().UTC().Before(until) {
		return nil, false
	}
	secret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(secret) != 32 {
		wipeBytes(secret)
		return nil, false
	}
	return secret, true
}

func (s *Server) validSecurityID(value string) bool {
	if len(value) != 16 || strings.Trim(value, "0123456789abcdef") != "" {
		return false
	}
	window := time.Now().UTC().Unix() / securityIDWindowSeconds
	for _, candidateWindow := range []int64{window, window - 1} {
		candidate, err := s.securityIDAt(candidateWindow)
		if err == nil && subtle.ConstantTimeCompare([]byte(candidate), []byte(value)) == 1 {
			return true
		}
		previous, ok := s.previousInstallationSecret()
		if ok {
			candidate, err = securityIDAtSecret(previous, candidateWindow)
			wipeBytes(previous)
			if err == nil && subtle.ConstantTimeCompare([]byte(candidate), []byte(value)) == 1 {
				return true
			}
		}
	}
	return false
}

func (s *Server) securityIDWindow(value string) int64 {
	window := time.Now().UTC().Unix() / securityIDWindowSeconds
	for _, candidateWindow := range []int64{window, window - 1} {
		candidate, err := s.securityIDAt(candidateWindow)
		if err == nil && subtle.ConstantTimeCompare([]byte(candidate), []byte(value)) == 1 {
			return candidateWindow
		}
		previous, ok := s.previousInstallationSecret()
		if ok {
			candidate, err = securityIDAtSecret(previous, candidateWindow)
			wipeBytes(previous)
			if err == nil && subtle.ConstantTimeCompare([]byte(candidate), []byte(value)) == 1 {
				return candidateWindow
			}
		}
	}
	return 0
}

func (s *Server) logInvalidSecurityID(r *http.Request, value string) {
	digest := sha256.Sum256([]byte(value))
	logger.Security("security.security_id_invalid id_hash="+hex.EncodeToString(digest[:])[:8]+" ua="+sanitizeSecurityUA(r.UserAgent()), profileClientIP(r))
}

func sanitizeSecurityUA(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if len(value) > 200 {
		return value[:200]
	}
	return value
}

func (s *Server) securityEncryptionKey() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(s.cfg.Server.Security.EncryptionKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("security encryption key is unavailable")
	}
	return key, nil
}

func encryptSecurityValue(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func decryptSecurityValue(key, encrypted []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(encrypted) < gcm.NonceSize() {
		return nil, errors.New("invalid encrypted report")
	}
	return gcm.Open(nil, encrypted[:gcm.NonceSize()], encrypted[gcm.NonceSize():], nil)
}

func (s *Server) decryptStoredSecurityValue(ctx context.Context, trackingID, column string, encrypted []byte) ([]byte, error) {
	if column != "body_enc" && column != "contact_enc" {
		return nil, errors.New("security report field is invalid")
	}
	currentKey, err := s.securityEncryptionKey()
	if err != nil {
		return nil, err
	}
	defer wipeBytes(currentKey)
	plaintext, err := decryptSecurityValue(currentKey, encrypted)
	if err == nil {
		return plaintext, nil
	}
	previousKey, available, err := s.db.LoadPreviousEncryptionKey(ctx, s.cfg.Server.Security.EncryptionKey, time.Now().UTC())
	if err != nil || !available {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=security_reports row_id=%q", trackingID))
		return nil, errors.New("security report value could not be decrypted with an active key")
	}
	previousKeyBytes, err := base64.StdEncoding.DecodeString(previousKey)
	if err != nil || len(previousKeyBytes) != 32 {
		wipeBytes(previousKeyBytes)
		logger.Error(fmt.Sprintf("security.decrypt_failed table=security_reports row_id=%q", trackingID))
		return nil, errors.New("security report value could not be decrypted with an active key")
	}
	defer wipeBytes(previousKeyBytes)
	plaintext, err = decryptSecurityValue(previousKeyBytes, encrypted)
	if err != nil {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=security_reports row_id=%q", trackingID))
		return nil, errors.New("security report value could not be decrypted with an active key")
	}
	replacement, err := encryptSecurityValue(currentKey, plaintext)
	if err != nil {
		wipeBytes(plaintext)
		return nil, errors.New("security report value could not be migrated to the current key")
	}
	query := fmt.Sprintf("UPDATE security_reports SET %s=? WHERE tracking_id=? AND %s=?", column, column)
	result, err := serverExec(ctx, s.db, s.profileQuery(query), replacement, trackingID, encrypted)
	if err != nil {
		wipeBytes(plaintext)
		return nil, err
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		wipeBytes(plaintext)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("security report value changed during key migration")
	}
	return plaintext, nil
}

func (s *Server) storeSecurityReport(ctx context.Context, r *http.Request, fields map[string]string) (string, bool, error) {
	researcherKey, err := loadResearcherPublicKey(ctx, fields["researcher_gpg"])
	if err != nil {
		return "", false, err
	}
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	key, err := s.securityEncryptionKey()
	if err != nil {
		return "", false, err
	}
	body := make(map[string]string, len(fields))
	for _, name := range []string{"researcher_gpg", "component", "endpoint", "severity", "summary", "steps", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure"} {
		body[name] = fields[name]
	}
	body["name"] = fields["name"]
	body["request_user_agent"] = sanitizeSecurityUA(r.UserAgent())
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return "", false, err
	}
	bodyEnc, err := encryptSecurityValue(key, bodyJSON)
	bodyAlg := "aes-256-gcm"
	if public, _, keyErr := s.securityKeypairPublic(ctx); keyErr == nil {
		if entities, parseErr := openpgp.ReadArmoredKeyRing(bytes.NewReader(public)); parseErr == nil && len(entities) > 0 {
			if pgpBody, encryptErr := encryptSecurityPGP(entities[0], bodyJSON); encryptErr == nil {
				bodyEnc = pgpBody
				bodyAlg = "pgp"
				err = nil
			}
		}
	}
	if err != nil {
		return "", false, err
	}
	contactJSON, err := json.Marshal(map[string]string{"email": fields["email"], "researcher_gpg": fields["researcher_gpg"]})
	if err != nil {
		return "", false, err
	}
	contactEnc, err := encryptSecurityValue(key, contactJSON)
	if err != nil {
		return "", false, err
	}
	var randomID [8]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return "", false, err
	}
	trackingID := "sec_" + hex.EncodeToString(randomID[:])
	statusTokenBytes := make([]byte, 32)
	if _, err := rand.Read(statusTokenBytes); err != nil {
		return "", false, err
	}
	statusToken := hex.EncodeToString(statusTokenBytes)
	tokenHash := sha256.Sum256([]byte(statusToken))
	creditPref := fields["credit_preference"]
	creditName := sql.NullString{}
	switch creditPref {
	case "name":
		creditPref = "name"
		creditName = sql.NullString{String: fields["name"], Valid: true}
	case "handle":
		creditPref = "handle"
		creditName = sql.NullString{String: fields["credit_handle"], Valid: true}
	case "anonymous":
		creditPref = "anon"
	default:
		creditPref = "no"
	}
	researcherLanguage := securityResearcherLanguage(s.cfg, r)
	_, err = serverExec(ctx, s.db, s.profileQuery(`INSERT INTO security_reports (tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,researcher_language,credit_pref,credit_name,cve_requested,token_hash,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
		trackingID, s.securityIDWindow(fields["security_id"]), fields["severity"], fields["component"], "received", bodyEnc, bodyAlg, contactEnc, researcherLanguage, creditPref, creditName, fields["cve_requested"] == "true", hex.EncodeToString(tokenHash[:]), time.Now().UTC(), time.Now().UTC())
	if err != nil {
		return "", false, err
	}
	notificationPayload, err := json.Marshal(map[string]any{"report": json.RawMessage(bodyJSON), "contact": json.RawMessage(contactJSON)})
	if err != nil {
		return "", false, err
	}
	maintainersNotified := s.notifySecurityAdministrators(ctx, notificationPayload)
	acknowledgmentSent := false
	settings := s.cfg.Server.Notifications.Email
	if s.emailTransportAvailable() {
		settings = s.runtimeEmailSettings(settings)
		link := s.BuildURL(r, "/server/security/report/"+trackingID+"?token="+statusToken)
		body := i18n.TranslateFormat(researcherLanguage, "security_report_email.ack_body", map[string]string{"tracking_id": trackingID, "status_url": link})
		if link == "" {
			body = ""
		} else if researcherKey != nil {
			ciphertext, encryptErr := encryptSecurityPGP(researcherKey, []byte(body))
			if encryptErr == nil {
				var armored []byte
				armored, encryptErr = armorSecurityMessage(ciphertext)
				wipeBytes(ciphertext)
				if encryptErr == nil {
					body = string(armored)
				}
			}
			if encryptErr != nil {
				body = ""
			}
		}
		appName := s.cfg.Server.AppName
		if appName == "" {
			appName = "postelyra"
		}
		if body != "" && deliverEmail(ctx, settings, fields["email"], emailContent{Subject: "[" + appName + "] " + i18n.Translate(researcherLanguage, "security_report_email.ack_subject"), Body: body}, s.cfg.Server.FQDN) == nil {
			acknowledgmentSent = true
		}
	}
	s.auditRequest(r, "security.report_received", "anonymous", map[string]interface{}{"tracking_id": trackingID, "notified": maintainersNotified, "severity": fields["severity"], "component": sanitizeSecurityComponent(fields["component"])})
	logger.Security(fmt.Sprintf("security.report_received tracking_id=%s notified=%t severity=%s component=%q", trackingID, maintainersNotified, fields["severity"], sanitizeSecurityComponent(fields["component"])), "-")
	return trackingID, acknowledgmentSent, nil
}

func securityResearcherLanguage(cfg *config.Config, r *http.Request) string {
	if r != nil {
		if cookie, err := r.Cookie("lang"); err == nil {
			candidate := strings.ToLower(strings.SplitN(strings.TrimSpace(cookie.Value), "-", 2)[0])
			if i18n.IsSupported(candidate) {
				return candidate
			}
		}
		if code, ok := i18n.MatchAcceptLanguage(r.Header.Get("Accept-Language")); ok {
			return code
		}
	}
	if cfg != nil {
		candidate := strings.ToLower(strings.SplitN(strings.TrimSpace(cfg.Server.I18n.DefaultLanguage), "-", 2)[0])
		if i18n.IsSupported(candidate) {
			return candidate
		}
	}
	return "en"
}

func (s *Server) notifySecurityAdministrators(ctx context.Context, payload []byte) bool {
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() || s.db == nil || !s.db.HasUsersStore() {
		return false
	}
	settings = s.runtimeEmailSettings(settings)
	type recipient struct{ username, email, key string }
	admins := make([]recipient, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT a.username,COALESCE(a.email,''),k.public_key FROM admins a JOIN admin_security_keys k ON k.admin_id=a.id WHERE a.enabled=1 ORDER BY a.id`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item recipient
			if err := rows.Scan(&item.username, &item.email, &item.key); err != nil {
				return err
			}
			admins = append(admins, item)
		}
		return rows.Err()
	})
	if err != nil {
		logger.Warn("security report administrator keys could not be read")
		return false
	}
	appName := s.cfg.Server.AppName
	if appName == "" {
		appName = "postelyra"
	}
	if len(admins) == 0 {
		recipient := strings.TrimSpace(s.cfg.Server.Contact.Admin.Email)
		if recipient == "" {
			recipient = strings.TrimSpace(s.cfg.Server.Contact.Security.Email)
		}
		if recipient == "" {
			return false
		}
		key, keyErr := s.securityEncryptionKey()
		if keyErr != nil {
			return false
		}
		ciphertext, err := encryptSecurityValue(key, payload)
		wipeBytes(key)
		if err != nil {
			return false
		}
		content := emailContent{
			Subject:     "[" + appName + "] Encrypted security report",
			Body:        "A deployed-instance security report was received. The report is attached as AES-256-GCM ciphertext. The server encryption key is required to decrypt it.",
			Attachments: []emailAttachment{{Name: "security-report.enc", ContentType: "application/octet-stream", Data: ciphertext}},
		}
		if err := deliverEmail(ctx, settings, recipient, content, s.cfg.Server.FQDN); err != nil {
			logger.Warn("encrypted security report notification could not be handed to SMTP")
			return false
		}
		return true
	}
	delivered := false
	for _, admin := range admins {
		if admin.email == "" {
			continue
		}
		entity, err := loadResearcherPublicKey(ctx, admin.key)
		if err != nil {
			logger.Warn("security report administrator public key is invalid")
			continue
		}
		ciphertext, err := encryptSecurityPGP(entity, payload)
		if err != nil {
			continue
		}
		armored, err := armorSecurityMessage(ciphertext)
		wipeBytes(ciphertext)
		if err != nil {
			continue
		}
		content := emailContent{Subject: "[" + appName + "] Encrypted security report", Body: string(armored)}
		if err := deliverEmail(ctx, settings, admin.email, content, s.cfg.Server.FQDN); err != nil {
			logger.Warn("encrypted security report notification could not be handed to SMTP")
			continue
		}
		delivered = true
	}
	return delivered
}

func (s *Server) securityExpiry(now time.Time) time.Time {
	configured := strings.TrimSpace(s.cfg.Web.Security.Expires)
	if configured == "" || configured == "{1year}" {
		return now.UTC().AddDate(1, 0, 0)
	}
	if parsed, err := time.Parse(time.RFC3339, configured); err == nil {
		return parsed.UTC()
	}
	if parsed, err := time.Parse("2006-01-02", configured); err == nil {
		return parsed.UTC()
	}
	return now.UTC().AddDate(1, 0, 0)
}

func (s *Server) decryptSecurityReport(ctx context.Context, trackingID, algorithm string, encrypted []byte) ([]byte, error) {
	if algorithm != "pgp" {
		return s.decryptStoredSecurityValue(ctx, trackingID, "body_enc", encrypted)
	}
	entity, _, err := s.securityKeypairPrivate(ctx)
	if err != nil {
		return nil, err
	}
	message, err := openpgp.ReadMessage(bytes.NewReader(encrypted), openpgp.EntityList{entity}, nil, nil)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(message.UnverifiedBody)
}

func (s *Server) handlePGPPublicKey(w http.ResponseWriter, r *http.Request) {
	public, _, err := s.securityKeypairPublic(r.Context())
	if err != nil || len(public) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeResponse(w, public)
}

func sanitizeSecurityComponent(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if len(value) > 255 {
		return value[:255]
	}
	return value
}

func (s *Server) handleSecurityTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if body, ok := s.wellKnownOverride("security.txt"); ok {
		writeResponse(w, body)
		return
	}
	id, idErr := s.securityIDAt(time.Now().UTC().Unix() / securityIDWindowSeconds)
	reportURL := s.cfg.Web.Security.ReportURL
	if reportURL == "" {
		reportURL = "https://github.com/webappsgo/postelyra/security/advisories/new"
	}
	lines := []string{}
	if s.torRequestHost(r) == "" {
		lines = append(lines, "Contact: "+reportURL)
	}
	if idErr == nil && id != "" && s.contactEnabled() {
		contactURL := s.BuildURL(r, "/server/contact?security_id="+id)
		if contactURL != "" {
			lines = append(lines, "Contact: "+contactURL)
		}
	}
	if email := s.contactEmailForRequest(r); email != "" {
		lines = append(lines, "Contact: mailto:"+email)
	}
	policyURL := s.BuildURL(r, "/server/security/policy")
	if policyURL == "" {
		http.Error(w, "Unavailable", http.StatusServiceUnavailable)
		return
	}
	lines = append(lines, "Policy: "+policyURL, "Expires: "+s.securityExpiry(time.Now()).Format("2006-01-02T15:04:05Z"))
	if !anonymityNetworkRequest(s, r) {
		supported := s.cfg.Server.I18n.Supported
		if len(supported) == 0 {
			supported = i18n.DefaultLanguages()
		}
		languages := configuredSecurityLanguages(supported, s.cfg.Server.I18n.DefaultLanguage)
		if len(languages) > 1 {
			lines = append(lines, "Preferred-Languages: "+strings.Join(languages, ", "))
		}
	}
	if s.torRequestHost(r) == "" {
		if public, metadata, keyErr := s.securityKeypairPublic(r.Context()); keyErr == nil && len(public) > 0 {
			keyURL := s.BuildURL(r, "/.well-known/pgp-key.asc")
			if keyURL == "" {
				http.Error(w, "Unavailable", http.StatusServiceUnavailable)
				return
			}
			lines = append(lines, "# Fingerprint: "+metadata.Fingerprint, "Encryption: "+keyURL)
		}
	}
	writeResponse(w, []byte(strings.Join(lines, "\n")+"\n"))
}

func anonymityNetworkRequest(s *Server, r *http.Request) bool {
	if s.torRequestHost(r) != "" || s.i2pRequestHost(r) != "" {
		return true
	}
	host, _, valid := validURLHost(r.Host)
	if !valid {
		return false
	}
	host = strings.ToLower(host)
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func configuredSecurityLanguages(supported []string, defaultLanguage string) []string {
	seen := make(map[string]struct{}, len(supported))
	languages := make([]string, 0, len(supported))
	appendLanguage := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		languages = append(languages, value)
	}
	appendLanguage(defaultLanguage)
	for _, language := range supported {
		appendLanguage(language)
	}
	return languages
}

func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request) {
	id, err := s.securityIDAt(time.Now().UTC().Unix() / securityIDWindowSeconds)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Security information is unavailable.")
		return
	}
	page := pageData{Title: securityPageText(r, "overview_title"), Lead: securityPageText(r, "overview_lead"), SectionTitle: securityPageText(r, "resources"), Paragraphs: []string{i18n.TranslateFormat(i18n.LangFromRequest(r), "server_admin.search.security_pages.expires", map[string]string{"date": s.formatPageTime(r, s.securityExpiry(time.Now()), false)})}}
	if s.contactEnabled() {
		page.Cards = append(page.Cards, pageCard{ID: "report", Title: securityPageText(r, "report_form"), URL: s.BuildPath(r, "/server/contact?security_id="+id), Body: []string{securityPageText(r, "report_form_body")}}, pageCard{ID: "contact", Title: securityPageText(r, "contact_form"), URL: s.BuildPath(r, "/server/contact"), Body: []string{securityPageText(r, "contact_form_body")}})
	}
	reportURL := s.cfg.Web.Security.ReportURL
	if reportURL == "" {
		reportURL = "https://github.com/webappsgo/postelyra/security/advisories/new"
	}
	if s.torRequestHost(r) == "" {
		if public, metadata, keyErr := s.securityKeypairPublic(r.Context()); keyErr == nil && len(public) > 0 {
			page.Cards = append(page.Cards, pageCard{ID: "pgp", Title: securityPageText(r, "openpgp"), URL: s.BuildPath(r, "/.well-known/pgp-key.asc"), Body: []string{i18n.TranslateFormat(i18n.LangFromRequest(r), "server_admin.search.security_pages.fingerprint", map[string]string{"value": metadata.Fingerprint})}})
		}
	}
	if email := s.contactEmailForRequest(r); email != "" {
		page.Cards = append(page.Cards, pageCard{ID: "email", Title: securityPageText(r, "email_contact"), URL: "mailto:" + email, Body: []string{email}})
	}
	if s.torRequestHost(r) == "" {
		page.Cards = append(page.Cards, pageCard{ID: "upstream", Title: securityPageText(r, "source_reporting"), URL: reportURL, Body: []string{securityPageText(r, "private_reporting")}})
	}
	page.Cards = append(page.Cards, pageCard{ID: "policy", Title: securityPageText(r, "policy"), URL: s.BuildPath(r, "/server/security/policy")}, pageCard{ID: "thanks", Title: securityPageText(r, "thanks"), URL: s.BuildPath(r, "/server/security/thanks")}, pageCard{ID: "security-txt", Title: securityPageText(r, "security_txt"), URL: s.BuildPath(r, "/.well-known/security.txt")})
	s.renderPage(w, r, "home", page)
}

func (s *Server) handleSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	policy, err := s.securityPolicy(r.Context())
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The disclosure policy is unavailable.")
		return
	}
	s.renderPage(w, r, "home", pageData{Title: securityPageText(r, "policy"), Lead: securityPageText(r, "policy_lead"), SectionTitle: securityPageText(r, "policy_section"), SafeHTML: markdown.Render(policy)})
}

func (s *Server) handleSecurityThanks(w http.ResponseWriter, r *http.Request) {
	page := pageData{Title: securityPageText(r, "thanks"), Lead: securityPageText(r, "thanks_lead"), SectionTitle: securityPageText(r, "researchers"), Headers: []string{securityPageText(r, "researchers"), securityPageText(r, "handle"), securityPageText(r, "severity"), securityPageText(r, "disclosure_date")}, ListEmpty: securityPageText(r, "no_thanks")}
	err := serverRows(r.Context(), s.db, s.profileQuery(`SELECT credit,COALESCE(handle,''),severity,disclosed_on FROM security_thanks WHERE visible=? ORDER BY sort_order, disclosed_on DESC`), []any{true}, func(rows *sql.Rows) error {
		for rows.Next() {
			var credit, handle, severity, date string
			if rows.Scan(&credit, &handle, &severity, &date) == nil {
				if len(date) >= 4 {
					date = date[:4]
				}
				page.Rows = append(page.Rows, []string{credit, handle, severity, date})
			}
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Security acknowledgments are unavailable.")
		return
	}
	s.renderPage(w, r, "home", page)
}

func (s *Server) handleSecurityStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	trackingID := chi.URLParam(r, "tracking_id")
	token := r.URL.Query().Get("token")
	if len(trackingID) != 20 || !strings.HasPrefix(trackingID, "sec_") || token == "" {
		s.writeFailure(w, r, http.StatusNotFound, "The security report status link is invalid.")
		return
	}
	var tokenHash, status, comment, date sql.NullString
	var closed sql.NullTime
	if err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT token_hash,status,researcher_comment,disclosure_date,closed_at FROM security_reports WHERE tracking_id=?`), trackingID).Scan(&tokenHash, &status, &comment, &date, &closed); err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The security report status link is invalid.")
		return
	}
	got := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare([]byte(tokenHash.String), []byte(hex.EncodeToString(got[:]))) != 1 {
		s.writeFailure(w, r, http.StatusNotFound, "The security report status link is invalid.")
		return
	}
	today := time.Now().UTC().Format("2006-01-02")
	if closed.Valid {
		closedAt := closed.Time
		if !closedAt.IsZero() && time.Since(closedAt) > 30*24*time.Hour {
			s.writeFailure(w, r, http.StatusNotFound, "The security report status link has expired.")
			return
		}
	}
	updated, updateErr := serverExec(r.Context(), s.db, s.profileQuery(`UPDATE security_reports SET token_last_used=? WHERE tracking_id=? AND (token_last_used IS NULL OR token_last_used<?)`), today, trackingID, today)
	if updateErr != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Report status is unavailable.")
		return
	}
	updatedCount, _ := updated.RowsAffected()
	if updatedCount != 1 {
		s.writeFailure(w, r, http.StatusNotFound, "The security report status link is invalid.")
		return
	}
	s.renderPage(w, r, "home", pageData{Title: securityPageText(r, "status_title"), Lead: securityPageText(r, "status_lead"), SectionTitle: securityPageText(r, "report_status"), Fields: []pageField{{Label: securityPageText(r, "tracking_id"), Value: trackingID}, {Label: securityPageText(r, "status"), Value: securityStatusPageLabel(r, status.String)}, {Label: securityPageText(r, "researcher_comment"), Value: comment.String}, {Label: securityPageText(r, "disclosure_date"), Value: date.String}}})
}

func (s *Server) handleSecurityAPI(w http.ResponseWriter, r *http.Request) {
	reportURL := s.cfg.Web.Security.ReportURL
	if reportURL == "" {
		reportURL = "https://github.com/webappsgo/postelyra/security/advisories/new"
	}
	contacts := []map[string]string{}
	if s.torRequestHost(r) == "" {
		contacts = append(contacts, map[string]string{"type": "github", "value": reportURL})
	}
	if s.contactEnabled() {
		id, err := s.securityIDAt(time.Now().UTC().Unix() / securityIDWindowSeconds)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UNAVAILABLE"})
			return
		}
		contacts = append(contacts, map[string]string{"type": "contact_form", "value": s.BuildURL(r, "/server/contact?security_id="+id)})
	}
	if email := s.contactEmailForRequest(r); email != "" {
		contacts = append(contacts, map[string]string{"type": "email", "value": email})
	}
	public, metadata, keyErr := []byte(nil), securityKeyMetadata{}, errors.New("key publishing is unavailable for this request")
	if s.torRequestHost(r) == "" {
		public, metadata, keyErr = s.securityKeypairPublic(r.Context())
	}
	pgp := map[string]any{"available": false, "url": nil, "fingerprint": nil}
	if keyErr == nil && len(public) > 0 {
		pgp = map[string]any{"available": true, "url": s.BuildURL(r, "/.well-known/pgp-key.asc"), "fingerprint": metadata.Fingerprint}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"contacts": contacts, "expires": s.securityExpiry(time.Now()).Format(time.RFC3339), "pgp": pgp, "policy_url": s.BuildURL(r, "/server/security/policy"), "thanks_url": s.BuildURL(r, "/server/security/thanks"), "report_url": func() any {
		if s.contactEnabled() {
			return s.BuildURL(r, "/server/contact")
		}
		return nil
	}()}})
}

func (s *Server) handleSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	policy, err := s.securityPolicy(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UNAVAILABLE"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"policy": policy}})
}

func (s *Server) handleSecurityThanksAPI(w http.ResponseWriter, r *http.Request) {
	type entry struct {
		Credit   string `json:"credit"`
		Handle   string `json:"handle,omitempty"`
		Year     string `json:"year"`
		Severity string `json:"severity"`
	}
	entries := []entry{}
	err := serverRows(r.Context(), s.db, s.profileQuery(`SELECT credit,COALESCE(handle,''),severity,disclosed_on FROM security_thanks WHERE visible=? ORDER BY sort_order,disclosed_on DESC`), []any{true}, func(rows *sql.Rows) error {
		for rows.Next() {
			var e entry
			var date string
			if rows.Scan(&e.Credit, &e.Handle, &e.Severity, &date) == nil {
				if len(date) >= 4 {
					e.Year = date[:4]
				}
				entries = append(entries, e)
			}
		}
		return rows.Err()
	})
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UNAVAILABLE"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": entries}})
}

func securityPageText(r *http.Request, key string) string {
	return i18n.Translate(i18n.LangFromRequest(r), "server_admin.search.security_pages."+key)
}

func securityStatusPageLabel(r *http.Request, value string) string {
	return securityPageText(r, value)
}

func (s *Server) handleSecurityReportsAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !validSecurityReportStatus(status) {
		s.writeFailure(w, r, http.StatusBadRequest, "The report status filter is invalid.")
		return
	}
	query := `SELECT tracking_id,body_enc,body_alg,severity,status,created_at FROM security_reports`
	args := []any{}
	if status != "" {
		query += ` WHERE status=?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC,tracking_id DESC`
	page := adminPageData{Title: i18n.Translate(i18n.LangFromRequest(r), "server_admin.search.security_reports_title"), Lead: securityPageText(r, "reports_lead"), SectionTitle: securityPageText(r, "reports_section"), ListEmpty: securityPageText(r, "no_reports")}
	basePath := "/server/" + s.cfg.Server.AdminPath + "/security/reports"
	page.Cards = append(page.Cards, pageCard{ID: "all-reports", Title: "All reports", URL: s.BuildPath(r, basePath)})
	for _, value := range []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"} {
		page.Cards = append(page.Cards, pageCard{ID: "reports-" + value, Title: securityStatusPageLabel(r, value), URL: s.BuildPath(r, basePath+"?status="+value)})
	}
	err := serverRows(r.Context(), s.db, s.profileQuery(query), args, func(rows *sql.Rows) error {
		for rows.Next() {
			var id, algorithm, severity, status string
			var encrypted []byte
			var created any
			if rows.Scan(&id, &encrypted, &algorithm, &severity, &status, &created) != nil {
				continue
			}
			var summary string
			plain, decryptErr := s.decryptSecurityReport(r.Context(), id, algorithm, encrypted)
			if decryptErr == nil {
				var body map[string]string
				if json.Unmarshal(plain, &body) == nil {
					summary = strings.TrimSpace(body["summary"])
				}
				wipeBytes(plain)
			}
			principal, _ := s.auth.Authenticate(r)
			s.auditRequest(r, "security.report_viewed", principal.Username, map[string]interface{}{"tracking_id": id})
			page.Cards = append(page.Cards, pageCard{ID: "report-" + id, Title: id, URL: s.BuildPath(r, basePath+"/"+id), Body: []string{summary}, Fields: []pageField{{Label: securityPageText(r, "severity"), Value: securityPageText(r, severity)}, {Label: securityPageText(r, "status"), Value: securityStatusPageLabel(r, status)}, {Label: securityPageText(r, "submitted"), Value: fmt.Sprint(created)}}})
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Security reports are unavailable.")
		return
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleSecurityReportAdminDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
		return
	}
	id := chi.URLParam(r, "tracking_id")
	var encrypted, contactEncrypted []byte
	var alg, severity, status, comment, disclosureDate, cveID string
	if err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT body_enc,body_alg,contact_enc,severity,status,COALESCE(researcher_comment,''),COALESCE(disclosure_date,''),COALESCE(cve_id,'') FROM security_reports WHERE tracking_id=?`), id).Scan(&encrypted, &alg, &contactEncrypted, &severity, &status, &comment, &disclosureDate, &cveID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.writeFailure(w, r, http.StatusNotFound, "The requested security report could not be found.")
		} else {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Security reports are unavailable.")
		}
		return
	}
	plain, err := s.decryptSecurityReport(r.Context(), id, alg, encrypted)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The security report could not be decrypted.")
		return
	}
	defer wipeBytes(plain)
	contactPlain, err := s.decryptStoredSecurityValue(r.Context(), id, "contact_enc", contactEncrypted)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Report contact data could not be decrypted.")
		return
	}
	defer wipeBytes(contactPlain)
	var contact map[string]string
	if err := json.Unmarshal(contactPlain, &contact); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Report contact data is invalid.")
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "security.report_viewed", principal.Username, map[string]interface{}{"tracking_id": id})
	var body map[string]string
	if err := json.Unmarshal(plain, &body); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The security report content is invalid.")
		return
	}
	statusOptions := []formOption{}
	for _, value := range []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"} {
		statusOptions = append(statusOptions, formOption{Value: value, Label: securityStatusPageLabel(r, value), Selected: value == status})
	}
	severityOptions := []formOption{}
	for _, value := range []string{"critical", "high", "medium", "low", "informational"} {
		severityOptions = append(severityOptions, formOption{Value: value, Label: securityPageText(r, value), Selected: value == severity})
	}
	page := adminPageData{Title: securityPageText(r, "report"), Lead: securityPageText(r, "detail_lead"), SectionTitle: securityPageText(r, "report"), Fields: []pageField{{Label: securityPageText(r, "tracking_id"), Value: id}, {Label: securityPageText(r, "email_contact"), Value: contact["email"]}, {Label: securityPageText(r, "summary"), Value: body["summary"]}, {Label: securityPageText(r, "report"), Value: string(plain)}}, Form: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/security/reports/" + id, Submit: securityPageText(r, "update"), Fields: []adminFormField{{Name: "status", Label: securityPageText(r, "status"), Options: statusOptions, Required: true}, {Name: "severity", Label: securityPageText(r, "severity"), Options: severityOptions, Required: true}, {Name: "researcher_comment", Label: securityPageText(r, "researcher_comment"), Type: "textarea", Value: comment}, {Name: "disclosure_date", Label: securityPageText(r, "disclosure_date"), Type: "date", Value: disclosureDate}, {Name: "cve_id", Label: securityPageText(r, "cve_id"), Value: cveID}}}}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleSecurityReportAdminUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusBadRequest, "The update request is invalid.")
		return
	}
	id := chi.URLParam(r, "tracking_id")
	var oldStatus string
	var oldCVE sql.NullString
	if err := serverRow(r.Context(), s.db, s.profileQuery(`SELECT status,cve_id FROM security_reports WHERE tracking_id=?`), id).Scan(&oldStatus, &oldCVE); err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The requested security report could not be found.")
		return
	}
	newStatus := r.FormValue("status")
	allowed := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4, "wont_fix": 5}
	severity := r.FormValue("severity")
	cveID := strings.TrimSpace(r.FormValue("cve_id"))
	if cveID != "" && !regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`).MatchString(cveID) {
		s.writeFailure(w, r, http.StatusBadRequest, "The CVE identifier is invalid.")
		return
	}
	severityAllowed := map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "informational": true}
	if oldStatus == "disclosed" || oldStatus == "wont_fix" || !severityAllowed[severity] || !allowedStatusTransition(allowed, oldStatus, newStatus) {
		s.writeFailure(w, r, http.StatusBadRequest, "The status transition or severity is invalid.")
		return
	}
	if len([]rune(r.FormValue("researcher_comment"))) > 2000 {
		s.writeFailure(w, r, http.StatusBadRequest, "The researcher comment is too long.")
		return
	}
	if date := r.FormValue("disclosure_date"); date != "" {
		if _, err := time.Parse("2006-01-02", date); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The disclosure date is invalid.")
			return
		}
	}
	closed := any(nil)
	if newStatus == "disclosed" || newStatus == "wont_fix" {
		closed = time.Now().UTC()
	}
	var cveValue any
	if cveID != "" {
		cveValue = cveID
	}
	err := s.db.WriteServer(r.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.Context(), s.profileQuery(`UPDATE security_reports SET status=?,severity=?,researcher_comment=?,disclosure_date=?,cve_id=?,updated_at=?,closed_at=? WHERE tracking_id=?`), newStatus, severity, r.FormValue("researcher_comment"), r.FormValue("disclosure_date"), cveValue, time.Now().UTC(), closed, id)
		if err == nil && newStatus == "disclosed" {
			var pref, credit, severity string
			err = tx.QueryRowContext(r.Context(), s.profileQuery(`SELECT credit_pref,COALESCE(credit_name,''),severity FROM security_reports WHERE tracking_id=?`), id).Scan(&pref, &credit, &severity)
			if err == nil && pref != "no" {
				if pref == "anon" {
					var count int
					_ = tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%'`).Scan(&count)
					credit = "Anonymous Researcher #" + strconv.Itoa(count+1)
				}
				var existing string
				lookupErr := tx.QueryRowContext(r.Context(), s.profileQuery(`SELECT tracking_id FROM security_thanks WHERE tracking_id=?`), id).Scan(&existing)
				if lookupErr == sql.ErrNoRows {
					_, err = tx.ExecContext(r.Context(), s.profileQuery(`INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on) VALUES(?,?,?,?)`), id, credit, severity, time.Now().UTC().Format("2006-01-02"))
				} else if lookupErr != nil {
					err = lookupErr
				}
			}
		}
		return err
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The report update failed.")
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "security.report_updated", principal.Username, map[string]interface{}{"tracking_id": id, "old_status": oldStatus, "new_status": newStatus, "old_cve_id": oldCVE.String, "new_cve_id": cveID})
	logger.Security(fmt.Sprintf("security.report_updated tracking_id=%s old_status=%s new_status=%s", id, oldStatus, newStatus), "-")
	if cveID != oldCVE.String {
		if cveID != "" {
			if err := s.notifySecurityReportCVE(r.Context(), id, cveID); err != nil {
				logger.Warn("security report CVE notification failed")
			}
		}
	} else if oldStatus != newStatus {
		if err := s.notifySecurityReportStatus(r.Context(), id, newStatus); err != nil {
			logger.Warn("security report status notification failed")
		}
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/reports", http.StatusSeeOther)
}

func (s *Server) notifySecurityReportStatus(ctx context.Context, trackingID, status string) error {
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() {
		return nil
	}
	settings = s.runtimeEmailSettings(settings)
	var encrypted []byte
	var language string
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT contact_enc,researcher_language FROM security_reports WHERE tracking_id=?`), trackingID).Scan(&encrypted, &language); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	plain, err := s.decryptStoredSecurityValue(ctx, trackingID, "contact_enc", encrypted)
	if err != nil {
		return err
	}
	defer wipeBytes(plain)
	var contact struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(plain, &contact); err != nil {
		return err
	}
	if strings.TrimSpace(contact.Email) == "" {
		return nil
	}
	appName := strings.TrimSpace(s.cfg.Server.AppName)
	if appName == "" {
		appName = "postelyra"
	}
	if !i18n.IsSupported(language) {
		language = "en"
	}
	statusLabel := i18n.Translate(language, "server_admin.search.security_pages."+status)
	body := i18n.TranslateFormat(language, "security_report_email.status_body", map[string]string{"tracking_id": trackingID, "status": statusLabel})
	subject := i18n.Translate(language, "security_report_email.status_subject")
	return deliverEmail(ctx, settings, contact.Email, emailContent{Subject: "[" + appName + "] " + subject, Body: body}, s.cfg.Server.FQDN)
}

func (s *Server) notifySecurityReportCVE(ctx context.Context, trackingID, cveID string) error {
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() {
		return nil
	}
	settings = s.runtimeEmailSettings(settings)
	var encrypted []byte
	var status, language string
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT contact_enc,status,researcher_language FROM security_reports WHERE tracking_id=?`), trackingID).Scan(&encrypted, &status, &language); err != nil {
		return err
	}
	plain, err := s.decryptStoredSecurityValue(ctx, trackingID, "contact_enc", encrypted)
	if err != nil {
		return err
	}
	defer wipeBytes(plain)
	var contact struct {
		Email         string `json:"email"`
		ResearcherGPG string `json:"researcher_gpg"`
	}
	if err := json.Unmarshal(plain, &contact); err != nil {
		return err
	}
	if strings.TrimSpace(contact.Email) == "" {
		return nil
	}
	if !i18n.IsSupported(language) {
		language = "en"
	}
	statusLabel := i18n.Translate(language, "server_admin.search.security_pages."+status)
	body := i18n.TranslateFormat(language, "security_report_email.cve_body", map[string]string{"tracking_id": trackingID, "status": statusLabel, "cve_id": cveID})
	if strings.TrimSpace(contact.ResearcherGPG) != "" {
		entities, parseErr := openpgp.ReadArmoredKeyRing(strings.NewReader(contact.ResearcherGPG))
		if parseErr == nil && len(entities) > 0 {
			if encryptedBody, encryptErr := encryptSecurityPGP(entities[0], []byte(body)); encryptErr == nil {
				body = string(encryptedBody)
			}
		}
	}
	appName := strings.TrimSpace(s.cfg.Server.AppName)
	if appName == "" {
		appName = "postelyra"
	}
	subject := i18n.Translate(language, "security_report_email.cve_subject")
	return deliverEmail(ctx, settings, contact.Email, emailContent{Subject: "[" + appName + "] " + subject, Body: body}, s.cfg.Server.FQDN)
}

func allowedStatusTransition(allowed map[string]int, oldStatus, newStatus string) bool {
	oldRank, oldOK := allowed[oldStatus]
	newRank, newOK := allowed[newStatus]
	return oldOK && newOK && newRank >= oldRank
}
