package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

const (
	contactCaptchaFailure  = "CONTACT_CAPTCHA_FAILED"
	contactPurpose         = "This form is only for security reports, terms violations at a URL on this site, DMCA notices and privacy requests. It cannot be used for support, bug reports, feature requests or general questions."
	contactSecurityPointer = "To report a security vulnerability, consult our security policy at /server/security."
	contactGenericFailure  = "Your message could not be sent."
)

var contactLinkPattern = regexp.MustCompile(`(?i)(https?://[^\s<>"']+|www\.[^\s<>"']+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?)`)

type contactRuntimeState struct {
	mu         sync.Mutex
	used       map[string]int64
	strikes    map[string][]int64
	bans       map[string]int64
	limits     map[string][]int64
	duplicates map[string]int64
}

func newContactRuntimeState() *contactRuntimeState {
	return &contactRuntimeState{used: map[string]int64{}, strikes: map[string][]int64{}, bans: map[string]int64{}, limits: map[string][]int64{}, duplicates: map[string]int64{}}
}

type contactField struct {
	Name     string
	Label    string
	Type     string
	Required bool
	Max      int
	Value    string
	Checked  bool
	Options  []contactOption
}

type contactOption struct {
	Value string
	Label string
}

type contactHiddenField struct {
	Name  string
	Value string
}

type contactFormData struct {
	SharedShellData
	Lang            string
	Direction       string
	Theme           string
	Accent          string
	AccentCSSURL    string
	RuntimeCSSURL   string
	BuildStamp      string
	Title           string
	Purpose         string
	Type            string
	Action          string
	Message         string
	Error           bool
	Chooser         bool
	Review          bool
	BrandTitle      string
	FQDN            string
	FormToken       string
	ReviewToken     string
	CaptchaID       string
	CaptchaText     string
	CaptchaProvider string
	CaptchaSiteKey  string
	AbuseEmail      string
	SecurityID      string
	SecurityMode    bool
	Fields          []contactField
	Hidden          []contactHiddenField
	Types           []contactOption
}

func (s *Server) contactEnabled() bool {
	if s.cfg.Server.Pages.Contact.Enabled == nil {
		return true
	}
	return bool(*s.cfg.Server.Pages.Contact.Enabled)
}

func (s *Server) contactStateOrCreate() *contactRuntimeState {
	if s.contactState == nil {
		s.contactState = newContactRuntimeState()
	}
	return s.contactState
}

func (s *Server) handleContactPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	if !s.contactEnabled() {
		s.writeFailure(w, r, http.StatusNotFound, "The contact form is not available.")
		return
	}
	if r.Method == http.MethodGet {
		kind := r.URL.Query().Get("type")
		securityID := r.URL.Query().Get("security_id")
		securityMode := securityID != "" && s.validSecurityID(securityID)
		if securityID != "" && !securityMode {
			s.logInvalidSecurityID(r, securityID)
		}
		if securityMode {
			kind = "security"
		} else if kind != "" && (!validContactType(kind) || kind == "security") {
			kind = ""
		}
		data := s.newContactPage(r, kind, nil, "")
		if securityMode {
			data.SecurityMode = true
			data.SecurityID = securityID
		}
		s.renderContactPage(w, r, data, http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
		return
	}
	if !s.validContactOrigin(r) {
		s.contactStrike(r, profileClientIP(r), "origin")
		s.renderContactPage(w, r, s.newContactPage(r, "", nil, "Please submit the form from this site"), http.StatusBadRequest)
		return
	}
	if err := parseBoundedForm(w, r); err != nil {
		s.contactStrike(r, profileClientIP(r), "shape")
		s.renderContactPage(w, r, s.newContactPage(r, "", nil, contactGenericFailure), http.StatusBadRequest)
		return
	}
	fields := formValuesFromRequest(r)
	kind := fields["type"]
	if kind == "" && s.validSecurityID(fields["security_id"]) {
		kind = "security"
	}
	if kind == "security" && !s.validSecurityID(fields["security_id"]) {
		s.logInvalidSecurityID(r, fields["security_id"])
		kind = ""
	}
	if !validContactType(kind) {
		s.renderContactPage(w, r, s.newContactPage(r, "", nil, contactGenericFailure), http.StatusBadRequest)
		return
	}
	step := fields["step"]
	if step == "" {
		step = "submit"
	}
	status, message, review := s.processContactSubmission(r.Context(), r, kind, fields, step, false)
	data := s.newContactPage(r, kind, fields, message)
	if kind == "security" {
		data.SecurityMode = true
		data.SecurityID = fields["security_id"]
	}
	acknowledgmentSent := review == securityAcknowledgmentSentinel
	if kind == "security" && review == "" && status < 400 && message != "" || kind == "security" && acknowledgmentSent && status < 400 && message != "" {
		data.Message = "We received your report. Your tracking ID is " + message + "."
		if acknowledgmentSent {
			data.Message += " A confirmation email is on its way."
		}
		data.Error = false
	}
	if review != "" && !acknowledgmentSent {
		data.Review = true
		data.ReviewToken = review
		data.Hidden = contactHiddenFields(fields, fields["form_token"], review)
	}
	s.renderContactPage(w, r, data, status)
}

func (s *Server) handleContactAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if !s.contactEnabled() {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "Not found"})
		return
	}
	if r.Method == http.MethodGet {
		kind := r.URL.Query().Get("type")
		securityID := r.URL.Query().Get("security_id")
		securityMode := securityID != "" && s.validSecurityID(securityID)
		if securityID != "" && !securityMode {
			s.logInvalidSecurityID(r, securityID)
		}
		if securityMode {
			kind = "security"
		} else if kind != "" && (!validContactType(kind) || kind == "security") {
			kind = ""
		}
		formToken, err := s.newContactFormToken()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UNAVAILABLE", "message": "The form is unavailable"})
			return
		}
		captcha, err := s.newContactCaptcha(r.Context(), r)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UNAVAILABLE", "message": "The form is unavailable"})
			return
		}
		fields := contactFieldDefinitions(kind)
		data := map[string]any{"fields": fields, "captcha": captcha, "form_token": formToken, "types": contactTypes(), "security_url": s.BuildURL(r, "/server/security"), "abuse_email": s.publicAbuseEmail(r)}
		if securityMode {
			data["security_id"] = securityID
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "Method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&fields); err != nil || fields == nil {
		s.writeContactAPIValidationError(w, r, http.StatusBadRequest, "shape", contactGenericFailure)
		return
	}
	values := make(map[string]string, len(fields))
	for name, raw := range fields {
		var value string
		if name == "confirmed" {
			var checked bool
			if err := json.Unmarshal(raw, &checked); err == nil && checked {
				values[name] = "true"
				continue
			}
		}
		if err := json.Unmarshal(raw, &value); err != nil {
			s.writeContactAPIValidationError(w, r, http.StatusBadRequest, "shape", contactGenericFailure)
			return
		}
		values[name] = value
	}
	kind := values["type"]
	if kind == "security" && !s.validSecurityID(values["security_id"]) {
		s.logInvalidSecurityID(r, values["security_id"])
		kind = ""
	}
	if !validContactType(kind) {
		s.writeContactAPIValidationError(w, r, http.StatusBadRequest, "shape", contactGenericFailure)
		return
	}
	if field, err := contactShapeField(kind, values); err != nil {
		s.writeContactAPIValidationError(w, r, http.StatusBadRequest, field, err.Error())
		return
	}
	step := values["step"]
	if step == "" {
		step = "submit"
	}
	status, message, review := s.processContactSubmission(r.Context(), r, kind, values, step, true)
	if status >= 400 {
		field := "validation"
		if message == contactCaptchaFailure {
			field = "captcha"
			message = "The challenge proof is missing, invalid, expired, or already used. Please retry with the fresh challenge."
		}
		s.writeContactAPIValidationError(w, r, status, field, message)
		return
	}
	if review != "" && review != securityAcknowledgmentSentinel {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"review": map[string]string{"type": kind, "email": values["email"], "subject": contactSubject(values)}, "review_token": review, "confirm_after_seconds": contactReviewMin(s.cfg.Server.Pages.Contact.Antispam)}})
		return
	}
	if kind == "security" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"tracking_id": message}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": s.contactSuccessMessage()}})
}

func (s *Server) writeContactAPIValidationError(w http.ResponseWriter, r *http.Request, status int, field, message string) {
	response := contactAPIError(field, message)
	if fresh, err := s.newContactCaptcha(r.Context(), r); err == nil {
		response["captcha"] = fresh
	}
	if formToken, err := s.newContactFormToken(); err == nil {
		response["form_token"] = formToken
	}
	writeJSON(w, status, response)
}

func contactAPIError(code, message string) map[string]any {
	return map[string]any{"ok": false, "error": map[string]any{"code": "VALIDATION_FAILED", "field": code, "message": message}}
}

func (s *Server) processContactSubmission(ctx context.Context, r *http.Request, kind string, fields map[string]string, step string, api bool) (int, string, string) {
	anti := s.cfg.Server.Pages.Contact.Antispam
	if err := validateContactShape(kind, fields); err != nil {
		s.contactStrike(r, profileClientIP(r), "shape")
		return http.StatusBadRequest, contactGenericFailure, ""
	}
	if step == "edit" {
		return http.StatusOK, "", ""
	}
	if step == "submit" {
		if !s.allowContactSubmission(r, fields["email"], false) {
			return http.StatusTooManyRequests, "Too many requests", ""
		}
		tokenValid, _ := s.consumeContactFormToken(fields["form_token"], contactMinFill(anti), contactMaxAge(anti))
		if !tokenValid {
			s.contactStrike(r, profileClientIP(r), "replay")
			return http.StatusBadRequest, "Please wait a moment and submit again", ""
		}
		dropped := contactHoneypotEnabled(anti) && fields["website"] != ""
		if err := s.verifyContactCaptcha(ctx, r, fields); err != nil {
			s.contactStrike(r, profileClientIP(r), "captcha")
			return http.StatusBadRequest, contactCaptchaFailure, ""
		}
		if err := validateContactContent(s, r, kind, fields, anti); err != nil {
			s.contactStrike(r, profileClientIP(r), "content")
			return http.StatusBadRequest, contactGenericFailure, ""
		}
		review, err := s.newContactReviewToken(kind, fields, dropped)
		if err != nil {
			return http.StatusServiceUnavailable, "The form is unavailable", ""
		}
		return http.StatusOK, "Review your message and confirm before sending.", review
	}
	if step != "confirm" || fields["confirmed"] != "true" {
		return http.StatusBadRequest, "Please read the details and confirm", ""
	}
	valid, dropped := s.consumeContactReviewToken(fields["review_token"], kind, fields, contactReviewMin(anti), contactReviewMax(anti))
	if !valid {
		s.contactStrike(r, profileClientIP(r), "review")
		return http.StatusBadRequest, "Please read the details and confirm", ""
	}
	if !s.allowContactSubmission(r, fields["email"], true) {
		return http.StatusTooManyRequests, "Too many requests", ""
	}
	if s.contactDuplicate(fields) {
		return http.StatusOK, "", ""
	}
	if dropped {
		s.auditRequest(r, "contact.spam_blocked", "anonymous", map[string]interface{}{"reason": "honeypot", "ip": profileClientIP(r)})
		return http.StatusOK, "", ""
	}
	if kind == "security" {
		trackingID, notified, err := s.storeSecurityReport(ctx, r, fields)
		if err != nil {
			logger.Warn("security report could not be stored")
			return http.StatusServiceUnavailable, "The report could not be stored. Please try again later.", ""
		}
		if notified {
			return http.StatusOK, trackingID, securityAcknowledgmentSentinel
		}
		return http.StatusOK, trackingID, ""
	}
	if err := s.deliverContact(ctx, r, kind, fields); err != nil {
		logger.Warn("contact form delivery failed")
		return http.StatusServiceUnavailable, "The report could not be delivered. Please try again later.", ""
	}
	return http.StatusOK, s.contactSuccessMessage(), ""
}

func (s *Server) newContactPage(r *http.Request, kind string, values map[string]string, message string) contactFormData {
	brand := s.cfg.Server.Branding.Title
	if brand == "" {
		brand = s.cfg.Server.AppName
	}
	if brand == "" {
		brand = "postelyra"
	}
	lang := i18n.LangFromRequest(r)
	data := contactFormData{Lang: lang, Direction: i18n.Direction(lang), Theme: themeFromRequest(r, s.cfg.Web.UI.Theme), Accent: s.cfg.Web.UI.Accent, AccentCSSURL: s.accentCSSURL(), RuntimeCSSURL: s.runtimeCSSURL(), BuildStamp: assetStamp(), Title: "Contact and reports", Purpose: contactPurpose, Type: kind, Action: "/server/contact", Message: message, Error: message != "" && message != s.contactSuccessMessage(), BrandTitle: brand, FQDN: s.cfg.Server.FQDN, AbuseEmail: s.publicAbuseEmail(r)}
	if kind == "" {
		data.Chooser = true
		data.Types = contactTypes()
		return data
	}
	formToken, err := s.newContactFormToken()
	if err != nil {
		data.Error = true
		data.Message = "The form is temporarily unavailable. Please try again later."
		return data
	}
	data.FormToken = formToken
	data.CaptchaID, data.CaptchaText, err = s.newContactCaptchaText(r.Context())
	if err != nil {
		data.Error = true
		data.Message = "The form is temporarily unavailable. Please try again later."
		return data
	}
	data.CaptchaProvider = s.contactCaptchaProvider(r)
	data.CaptchaSiteKey = s.cfg.Server.Pages.Contact.CaptchaSiteKey
	data.Fields = renderContactFields(kind, values)
	return data
}

func (s *Server) renderContactPage(w http.ResponseWriter, r *http.Request, data contactFormData, status int) {
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	data.SharedShellData = s.sharedShellData(w, r, data.CSRF)
	data.AbuseEmail = s.publicAbuseEmail(r)
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", contactPageCSP(data.CaptchaProvider))
	w.WriteHeader(status)
	if err := tmpl.ExecuteTemplate(w, "contact-report", data); err != nil {
		return
	}
}

func (s *Server) newContactFormToken() (string, error) {
	secret, err := s.contactSecret()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	issued := time.Now().UTC().Unix()
	nonceText := hex.EncodeToString(nonce)
	mac := hmac.New(sha256.New, secret)
	if _, err := fmt.Fprintf(mac, "contact-form|%d|%s", issued, nonceText); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%s.%s", issued, nonceText, hex.EncodeToString(mac.Sum(nil))), nil
}

func (s *Server) contactSecret() ([]byte, error) {
	if s.db == nil {
		return nil, errors.New("contact storage is unavailable")
	}
	return s.db.EnsureAppSecret("contact_form_secret")
}

func (s *Server) consumeContactFormToken(token string, minimum, maximum int) (bool, string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false, ""
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || len(parts[1]) != 32 {
		return false, ""
	}
	secret, err := s.contactSecret()
	if err != nil {
		return false, ""
	}
	mac := hmac.New(sha256.New, secret)
	if _, err := fmt.Fprintf(mac, "contact-form|%d|%s", issued, parts[1]); err != nil {
		return false, ""
	}
	sig, err := hex.DecodeString(parts[2])
	if err != nil || subtle.ConstantTimeCompare(sig, mac.Sum(nil)) != 1 {
		return false, ""
	}
	age := time.Now().UTC().Unix() - issued
	if age < int64(minimum) || age > int64(maximum) {
		return false, ""
	}
	if !s.markContactNonce(parts[1], issued+int64(maximum)) {
		return false, ""
	}
	return true, parts[1]
}

func (s *Server) newContactCaptcha(ctx context.Context, r *http.Request) (map[string]any, error) {
	id, question, err := s.newContactCaptchaText(ctx)
	if err != nil {
		return nil, err
	}
	simple := map[string]any{"provider": "simple", "captcha_id": id, "question": question}
	provider := s.contactCaptchaProvider(r)
	if provider == "simple" {
		return simple, nil
	}
	return contactCaptchaDescriptor(provider, s.cfg.Server.Pages.Contact.CaptchaSiteKey, id, question), nil
}

func (s *Server) newContactCaptchaText(ctx context.Context) (string, string, error) {
	if s.db == nil {
		return "", "", errors.New("contact storage is unavailable")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	a := int(raw[0]%20) + 1
	b := int(raw[1]%20) + 1
	if a < b && raw[2]%2 == 0 {
		a, b = b, a
	}
	operator := "+"
	answer := a + b
	if raw[2]%2 == 1 {
		operator = "-"
		if a < b {
			a, b = b, a
		}
		answer = a - b
	}
	id := hex.EncodeToString(raw[:16])
	digest := sha256.Sum256([]byte(strconv.Itoa(answer)))
	_, err := serverExec(ctx, s.db, s.profileQuery(`INSERT INTO captcha_challenges (id,answer_hash,expires_at) VALUES (?,?,?)`), id, hex.EncodeToString(digest[:]), time.Now().UTC().Add(10*time.Minute).Unix())
	if err != nil {
		return "", "", err
	}
	return id, fmt.Sprintf("What is %d %s %d?", a, operator, b), nil
}

func (s *Server) verifyContactCaptcha(ctx context.Context, r *http.Request, fields map[string]string) error {
	providerToken := strings.TrimSpace(fields["captcha_response"])
	provider := s.contactCaptchaProvider(r)
	if providerToken != "" {
		if provider == "simple" {
			return errors.New("provider proof is unavailable for this request")
		}
		return s.verifyExternalContactCaptcha(ctx, r, provider, providerToken)
	}
	return s.verifySimpleContactCaptcha(ctx, fields["captcha_id"], fields["captcha_answer"])
}

func (s *Server) verifyExternalContactCaptcha(ctx context.Context, r *http.Request, provider, response string) error {
	return s.verifyExternalContactCaptchaWithClient(ctx, r, provider, response, &http.Client{Timeout: 5 * time.Second})
}

func (s *Server) verifyExternalContactCaptchaWithClient(ctx context.Context, r *http.Request, provider, response string, client *http.Client) error {
	endpoint := ""
	switch provider {
	case "recaptcha":
		endpoint = "https://www.google.com/recaptcha/api/siteverify"
	case "hcaptcha":
		endpoint = "https://api.hcaptcha.com/siteverify"
	default:
		return errors.New("unknown CAPTCHA provider")
	}
	form := url.Values{"secret": {s.cfg.Server.Pages.Contact.CaptchaSecretKey}, "response": {response}}
	if provider == "recaptcha" {
		form.Set("remoteip", profileClientIP(r))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(resp.Body, "close contact CAPTCHA response")
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("CAPTCHA provider rejected the request")
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&result); err != nil || !result.Success {
		return errors.New("CAPTCHA verification failed")
	}
	return nil
}

func (s *Server) verifySimpleContactCaptcha(ctx context.Context, id, answer string) error {
	if len(id) != 32 || len(answer) > 3 {
		return errors.New("invalid captcha")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var stored string
	var expires int64
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT answer_hash,expires_at FROM captcha_challenges WHERE id=?`), id).Scan(&stored, &expires); err != nil {
		return errors.New("invalid captcha")
	}
	digest := sha256.Sum256([]byte(strings.TrimSpace(answer)))
	if expires <= time.Now().UTC().Unix() || subtle.ConstantTimeCompare([]byte(stored), []byte(hex.EncodeToString(digest[:]))) != 1 {
		if _, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM captcha_challenges WHERE id=?`), id); err != nil {
			common.ReportCleanupError("delete invalid contact CAPTCHA", err)
		}
		return errors.New("invalid captcha")
	}
	result, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM captcha_challenges WHERE id=? AND expires_at>?`), id, time.Now().UTC().Unix())
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return errors.New("captcha already used")
	}
	return nil
}

func (s *Server) newContactReviewToken(kind string, fields map[string]string, dropped bool) (string, error) {
	secret, err := s.contactSecret()
	if err != nil {
		return "", err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	issued := time.Now().UTC().Unix()
	flags := "-"
	if dropped {
		flags = "d"
	}
	fieldsCopy := contactReviewFields(fields)
	fieldsCopy["type"] = kind
	hash, err := contactFieldsHash(fieldsCopy)
	if err != nil {
		return "", fmt.Errorf("hash contact review fields: %w", err)
	}
	nonceText := hex.EncodeToString(nonce[:])
	mac := hmac.New(sha256.New, secret)
	if _, err := fmt.Fprintf(mac, "contact-review|%d|%s|%s|%s", issued, nonceText, flags, hash); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%s.%s.%s", issued, nonceText, flags, hex.EncodeToString(mac.Sum(nil))), nil
}

func (s *Server) consumeContactReviewToken(token, kind string, fields map[string]string, minimum, maximum int) (bool, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return false, false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || len(parts[1]) != 32 || (parts[2] != "-" && parts[2] != "d") {
		return false, false
	}
	age := time.Now().UTC().Unix() - issued
	if age < int64(minimum) || age > int64(maximum) {
		return false, false
	}
	secret, err := s.contactSecret()
	if err != nil {
		return false, false
	}
	mac := hmac.New(sha256.New, secret)
	fieldsCopy := contactReviewFields(fields)
	fieldsCopy["type"] = kind
	fieldsHash, err := contactFieldsHash(fieldsCopy)
	if err != nil {
		return false, false
	}
	if _, err := fmt.Fprintf(mac, "contact-review|%d|%s|%s|%s", issued, parts[1], parts[2], fieldsHash); err != nil {
		return false, false
	}
	sig, err := hex.DecodeString(parts[3])
	if err != nil || subtle.ConstantTimeCompare(sig, mac.Sum(nil)) != 1 || !s.markContactNonce(parts[1], issued+int64(maximum)) {
		return false, false
	}
	return true, parts[2] == "d"
}

func contactReviewFields(fields map[string]string) map[string]string {
	copy := make(map[string]string, len(fields))
	for key, value := range fields {
		switch key {
		case "captcha_id", "captcha_answer", "captcha_response", "form_token", "review_token", "step", "confirmed", "website":
			continue
		default:
			copy[key] = value
		}
	}
	return copy
}

func contactFieldsHash(fields map[string]string) (string, error) {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		if _, err := fmt.Fprintf(hash, "%s:%d:%s\n", key, len(fields[key]), fields[key]); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (s *Server) markContactNonce(nonce string, expires int64) bool {
	state := s.contactStateOrCreate()
	state.mu.Lock()
	defer state.mu.Unlock()
	now := time.Now().UTC().Unix()
	for key, until := range state.used {
		if until <= now {
			delete(state.used, key)
		}
	}
	if _, exists := state.used[nonce]; exists || len(state.used) >= 50000 {
		return false
	}
	state.used[nonce] = expires
	return true
}

func (s *Server) allowContactSubmission(r *http.Request, email string, count bool) bool {
	anti := s.cfg.Server.Pages.Contact.Antispam
	state := s.contactStateOrCreate()
	state.mu.Lock()
	defer state.mu.Unlock()
	now := time.Now().UTC().Unix()
	window := int64(contactWindow(anti).Seconds())
	ip := profileClientIP(r)
	if until := state.bans[ip]; until > now {
		return false
	}
	keys := []struct {
		key string
		max int
	}{{"ip:" + ip, contactPerIP(anti)}, {"email:" + strings.ToLower(strings.TrimSpace(email)), contactPerEmail(anti)}, {"global", contactGlobal(anti)}}
	for _, item := range keys {
		values := pruneContactTimes(state.limits[item.key], now-window)
		state.limits[item.key] = values
		if item.max > 0 && len(values) >= item.max {
			return false
		}
	}
	if count {
		for _, item := range keys {
			state.limits[item.key] = append(state.limits[item.key], now)
		}
	}
	return true
}

func (s *Server) contactStrike(request *http.Request, ip, reason string) {
	anti := s.cfg.Server.Pages.Contact.Antispam
	if anti.Strikes <= 0 {
		return
	}
	state := s.contactStateOrCreate()
	state.mu.Lock()
	defer state.mu.Unlock()
	now := time.Now().UTC().Unix()
	window := int64(contactWindow(anti).Seconds())
	strikes := pruneContactTimes(state.strikes[ip], now-window)
	strikes = append(strikes, now)
	state.strikes[ip] = strikes
	if len(strikes) >= anti.Strikes {
		banHours := anti.BanHours
		if banHours <= 0 {
			banHours = 24
		}
		state.bans[ip] = now + int64((time.Duration(banHours) * time.Hour).Seconds())
	}
	s.auditRequest(request, "contact.spam_blocked", "anonymous", map[string]interface{}{"reason": reason, "ip": ip, "severity": "warn", "result": "failure"})
}

func (s *Server) contactDuplicate(fields map[string]string) bool {
	anti := s.cfg.Server.Pages.Contact.Antispam
	hours := anti.DuplicateWindowHours
	if hours <= 0 {
		hours = 24
	}
	normalize := func(value string) string {
		return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
	}
	hash := sha256.Sum256([]byte(normalize(fields["email"]) + "\x00" + normalize(contactSubject(fields)) + "\x00" + normalize(fields["message"])))
	key := hex.EncodeToString(hash[:])
	state := s.contactStateOrCreate()
	state.mu.Lock()
	defer state.mu.Unlock()
	now := time.Now().UTC().Unix()
	for existing, expires := range state.duplicates {
		if expires <= now {
			delete(state.duplicates, existing)
		}
	}
	if _, exists := state.duplicates[key]; exists {
		return true
	}
	if len(state.duplicates) >= 10000 {
		for existing := range state.duplicates {
			delete(state.duplicates, existing)
			break
		}
	}
	state.duplicates[key] = now + int64((time.Duration(hours) * time.Hour).Seconds())
	return false
}

func (s *Server) deliverContact(ctx context.Context, r *http.Request, kind string, fields map[string]string) error {
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() {
		return errors.New("contact email is unavailable")
	}
	settings = s.runtimeEmailSettings(settings)
	recipient, role := s.contactRecipient(kind)
	if recipient == "" {
		return errors.New("contact recipient is unavailable")
	}
	var body strings.Builder
	fmt.Fprintf(&body, "Type: %s\n", kind)
	fmt.Fprintf(&body, "Name: %s\nEmail: %s\n", fields["name"], fields["email"])
	if fields["reported_url"] != "" {
		fmt.Fprintf(&body, "Reported URL: %s\n", fields["reported_url"])
	}
	if fields["reason"] != "" {
		fmt.Fprintf(&body, "Reason: %s\n", fields["reason"])
	}
	if fields["copyrighted_work"] != "" {
		fmt.Fprintf(&body, "Copyrighted work: %s\n", fields["copyrighted_work"])
	}
	if fields["good_faith"] == "true" {
		body.WriteString("Good-faith statement: affirmed\n")
	}
	if fields["accuracy"] == "true" {
		body.WriteString("Accuracy statement: affirmed\n")
	}
	if fields["signature"] != "" {
		fmt.Fprintf(&body, "Signature: %s\n", fields["signature"])
	}
	if fields["request_kind"] != "" {
		fmt.Fprintf(&body, "Request kind: %s\n", fields["request_kind"])
	}
	fmt.Fprintf(&body, "Subject: %s\n\n%s\n", contactSubject(fields), fields["message"])
	content := emailContent{Subject: "[" + s.cfg.Server.AppName + " contact] " + contactSubject(fields), Body: body.String(), ReplyTo: fields["email"]}
	if err := deliverEmail(ctx, settings, recipient, content, s.cfg.Server.FQDN); err != nil {
		return err
	}
	s.auditRequest(r, "contact.report_sent", "anonymous", map[string]interface{}{"type": kind, "role": role})
	return nil
}

func (s *Server) contactRecipient(kind string) (string, string) {
	contact := s.cfg.Server.Contact
	switch kind {
	case "privacy":
		if contact.DPO.Email != "" {
			return contact.DPO.Email, "dpo"
		}
		if contact.General.Email != "" {
			return contact.General.Email, "general"
		}
		return contact.Admin.Email, "admin"
	case "abuse", "dmca":
		if contact.Abuse.Email != "" {
			return contact.Abuse.Email, "abuse"
		}
		if contact.General.Email != "" {
			return contact.General.Email, "general"
		}
		return contact.Admin.Email, "admin"
	default:
		return "", ""
	}
}

func (s *Server) publicAbuseEmail(r *http.Request) string {
	if s.torRequestHost(r) != "" {
		return strings.TrimSpace(s.torConfigSnapshot().ContactEmail)
	}
	if s.cfg.Server.Contact.Abuse.Email != "" {
		return s.cfg.Server.Contact.Abuse.Email
	}
	return s.cfg.Server.Contact.General.Email
}

func (s *Server) contactSuccessMessage() string {
	if s.cfg.Server.Pages.Contact.SuccessMessage != "" {
		return s.cfg.Server.Pages.Contact.SuccessMessage
	}
	return "Thank you. Your report has been submitted."
}

func contactTypes() []contactOption {
	return []contactOption{{Value: "abuse", Label: "Report abuse"}, {Value: "dmca", Label: "Send a DMCA notice"}, {Value: "privacy", Label: "Make a privacy request"}}
}

func validContactType(value string) bool {
	return value == "abuse" || value == "dmca" || value == "privacy" || value == "security"
}

func contactSubject(fields map[string]string) string {
	if fields["type"] == "security" {
		return fields["summary"]
	}
	return strings.TrimSpace(fields["subject"])
}

func contactFieldDefinitions(kind string) []map[string]any {
	result := make([]map[string]any, 0, len(contactFieldSpecs(kind))+1)
	types := []string{"abuse", "dmca", "privacy"}
	if kind == "security" {
		types = append(types, "security")
	}
	result = append(result, map[string]any{"name": "type", "type": "enum", "required": true, "max_length": nil, "required_when": nil, "max_length_when": nil, "options": types})
	for _, field := range contactFieldSpecs(kind) {
		var maxLength any = field.Max
		if field.Max == 0 {
			maxLength = nil
		}
		descriptor := map[string]any{"name": field.Name, "type": field.Type, "required": field.Required, "max_length": maxLength, "required_when": nil, "max_length_when": nil, "options": optionValues(field.Options)}
		if condition := contactRequiredWhen(field.Name); condition != nil {
			descriptor["required"] = false
			descriptor["required_when"] = condition
		}
		if field.Name == "researcher_gpg" {
			descriptor["max_length_when"] = []map[string]any{{"prefix": "https://", "max_length": 2048}}
		}
		result = append(result, descriptor)
	}
	result = append(result, map[string]any{"name": "captcha", "type": "captcha", "required": true, "max_length": nil, "required_when": nil, "max_length_when": nil})
	return result
}

func contactCaptchaDescriptor(provider, siteKey, challengeID, question string) map[string]any {
	simple := map[string]any{"provider": "simple", "captcha_id": challengeID, "question": question}
	if provider == "simple" {
		return simple
	}
	return map[string]any{"provider": provider, "site_key": siteKey, "fallback": simple}
}

func optionValues(options []contactOption) []string {
	result := make([]string, 0, len(options))
	for _, option := range options {
		result = append(result, option.Value)
	}
	return result
}

func contactFieldSpecs(kind string) []contactField {
	fields := []contactField{{Name: "name", Label: "Name", Type: "text", Required: true, Max: 100}, {Name: "email", Label: "Email", Type: "email", Required: true, Max: 254}}
	switch kind {
	case "abuse":
		fields = append(fields, contactField{Name: "reported_url", Label: "Reported URL", Type: "url", Required: true, Max: 2048}, contactField{Name: "reason", Label: "Reason", Type: "select", Required: true, Options: []contactOption{{"illegal_content", "Illegal content"}, {"terms_violation", "Terms violation"}, {"harassment", "Harassment"}, {"malware_phishing", "Malware or phishing"}, {"other", "Other"}}})
	case "dmca":
		fields = append(fields, contactField{Name: "reported_url", Label: "Reported URL", Type: "url", Required: true, Max: 2048}, contactField{Name: "copyrighted_work", Label: "Copyrighted work", Type: "textarea", Required: true, Max: 2000}, contactField{Name: "good_faith", Label: "I have a good-faith belief that this use is not authorized by the copyright owner, its agent or the law", Type: "checkbox", Required: true}, contactField{Name: "accuracy", Label: "The information is accurate and, under penalty of perjury, I am the owner or authorized to act for the owner", Type: "checkbox", Required: true}, contactField{Name: "signature", Label: "Signature", Type: "text", Required: true, Max: 100})
	case "privacy":
		fields = append(fields, contactField{Name: "request_kind", Label: "Request kind", Type: "select", Required: true, Options: []contactOption{{"access", "Access"}, {"export", "Export"}, {"deletion", "Deletion"}, {"correction", "Correction"}, {"opt_out", "Opt out"}, {"other", "Other"}}})
	case "security":
		fields = append(fields,
			contactField{Name: "researcher_gpg", Label: "Researcher GPG", Type: "textarea", Max: 16384},
			contactField{Name: "component", Label: "Affected component", Type: "text", Required: true, Max: 255},
			contactField{Name: "endpoint", Label: "Affected endpoint / URL", Type: "text", Max: 2048},
			contactField{Name: "severity", Label: "Severity (researcher's self-assessment)", Type: "select", Required: true, Options: []contactOption{{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"}, {"informational", "Informational"}}},
			contactField{Name: "summary", Label: "Vulnerability summary", Type: "text", Required: true, Max: 200},
			contactField{Name: "steps", Label: "Steps to reproduce", Type: "textarea", Required: true, Max: 10000},
			contactField{Name: "impact", Label: "Impact", Type: "textarea", Required: true, Max: 5000},
			contactField{Name: "suggested_fix", Label: "Suggested fix", Type: "textarea", Max: 5000},
			contactField{Name: "cve_requested", Label: "CVE requested?", Type: "checkbox"},
			contactField{Name: "disclosure_days", Label: "Disclosure timeline preference (days)", Type: "number"},
			contactField{Name: "credit_preference", Label: "Credit preference", Type: "select", Required: true, Options: []contactOption{{"name", "Yes (real name)"}, {"handle", "Yes (handle)"}, {"no", "No"}, {"anonymous", "Anonymous"}}},
			contactField{Name: "credit_handle", Label: "Credit handle", Type: "text", Max: 100},
			contactField{Name: "coordinated_disclosure", Label: "I agree to coordinated disclosure", Type: "checkbox", Required: true},
		)
	}
	if kind != "" && kind != "security" {
		fields = append(fields, contactField{Name: "subject", Label: "Subject", Type: "text", Required: true, Max: 200}, contactField{Name: "message", Label: "Message", Type: "textarea", Required: true, Max: 5000})
	}
	return fields
}

func renderContactFields(kind string, values map[string]string) []contactField {
	fields := contactFieldSpecs(kind)
	for i := range fields {
		fields[i].Value = values[fields[i].Name]
		fields[i].Checked = values[fields[i].Name] == "true"
	}
	return fields
}

func validateContactShape(kind string, values map[string]string) error {
	if _, err := contactShapeField(kind, values); err != nil {
		return err
	}
	allowed := map[string]bool{"type": true, "form_token": true, "captcha_id": true, "captcha_answer": true, "website": true, "step": true, "review_token": true, "confirmed": true, "good_faith": true, "accuracy": true, "security_id": true, "captcha_response": true, "captcha_proof_conflict": true}
	for _, field := range contactFieldSpecs(kind) {
		allowed[field.Name] = true
	}
	for key := range values {
		if !allowed[key] {
			return fmt.Errorf("unknown field")
		}
	}
	for key, value := range values {
		if !utf8.ValidString(value) {
			return fmt.Errorf("invalid UTF-8 in %s", key)
		}
	}
	for _, field := range contactFieldSpecs(kind) {
		value := strings.TrimSpace(values[field.Name])
		if field.Required && field.Type != "checkbox" && strings.TrimSpace(value) == "" {
			return fmt.Errorf("required field")
		}
		if field.Type == "checkbox" && field.Required && value != "true" {
			return fmt.Errorf("required checkbox")
		}
		if field.Max > 0 && utf8.RuneCountInString(value) > field.Max {
			return fmt.Errorf("field too long")
		}
		if strings.ContainsAny(value, "\x00\r\n") && (field.Name == "name" || field.Name == "email" || field.Name == "subject") {
			return fmt.Errorf("control characters")
		}
		if hasForbiddenUnicode(value) {
			return fmt.Errorf("forbidden unicode")
		}
		if len(value) > 0 && field.Type == "select" && !containsOption(field.Options, value) {
			return fmt.Errorf("invalid option")
		}
	}
	if len(values["email"]) > 0 {
		address, err := mail.ParseAddress(values["email"])
		if err != nil || address.Address != values["email"] || strings.ContainsAny(values["email"], ",;") {
			return fmt.Errorf("invalid email")
		}
	}
	if kind == "abuse" && values["reason"] == "" {
		return fmt.Errorf("reason required")
	}
	if kind == "dmca" && values["copyrighted_work"] == "" {
		return fmt.Errorf("copyrighted work required")
	}
	if kind == "privacy" && values["request_kind"] == "" {
		return fmt.Errorf("request kind required")
	}
	if kind == "security" {
		if values["credit_preference"] == "handle" && strings.TrimSpace(values["credit_handle"]) == "" {
			return fmt.Errorf("credit handle required")
		}
		if values["credit_preference"] != "name" && values["credit_preference"] != "handle" && values["credit_preference"] != "no" && values["credit_preference"] != "anonymous" {
			return fmt.Errorf("invalid credit preference")
		}
		if days := values["disclosure_days"]; days != "" {
			n, err := strconv.Atoi(days)
			if err != nil || n < 1 || n > 3650 {
				return fmt.Errorf("invalid disclosure timeline")
			}
		}
		if gpg := values["researcher_gpg"]; strings.HasPrefix(gpg, "https://") && utf8.RuneCountInString(strings.TrimSpace(gpg)) > 2048 {
			return fmt.Errorf("researcher key URL too long")
		}
		if values["coordinated_disclosure"] != "true" {
			return fmt.Errorf("coordinated disclosure agreement required")
		}
	}
	return nil
}

func containsOption(options []contactOption, value string) bool {
	for _, option := range options {
		if option.Value == value {
			return true
		}
	}
	return false
}

func hasForbiddenUnicode(value string) bool {
	for _, r := range value {
		if r >= 0x200B && r <= 0x200F || r >= 0x202A && r <= 0x202E || r >= 0x2060 && r <= 0x206F || r == 0xFEFF {
			return true
		}
	}
	return false
}

func validateContactContent(s *Server, r *http.Request, kind string, fields map[string]string, anti config.ContactAntispamConfig) error {
	if kind == "security" {
		return nil
	}
	for _, name := range []string{"name", "subject", "message", "reported_url", "copyrighted_work", "signature"} {
		value := fields[name]
		if value == "" {
			continue
		}
		if contactRejectMarkup(anti) && (strings.Contains(value, "<") || strings.Contains(value, ">") || strings.Contains(strings.ToLower(value), "&lt;") || strings.Contains(strings.ToLower(value), "&gt;") || regexp.MustCompile(`(?i)\[(?:/?url|/?img|/?b)\b`).MatchString(value)) {
			return errors.New("markup rejected")
		}
		if name == "name" || name == "subject" {
			if contactLinkPattern.MatchString(value) {
				return errors.New("links are not allowed")
			}
			continue
		}
		links := contactLinkPattern.FindAllString(value, -1)
		if anti.MaxLinks > 0 && len(links) > anti.MaxLinks {
			return errors.New("too many links")
		}
		for _, link := range links {
			if !s.contactHostAllowed(r, link) {
				return errors.New("external links are not allowed")
			}
		}
	}
	if fields["email"] != "" {
		parts := strings.Split(fields["email"], "@")
		if len(parts) == 2 {
			for _, domain := range anti.BlockedEmailDomains {
				if strings.EqualFold(strings.TrimSpace(domain), parts[1]) {
					return errors.New("blocked email domain")
				}
			}
		}
	}
	for _, word := range anti.BlockedWords {
		for _, value := range []string{fields["name"], fields["subject"], fields["message"]} {
			if word != "" && strings.Contains(strings.ToLower(value), strings.ToLower(word)) {
				return errors.New("blocked word")
			}
		}
	}
	if fields["reported_url"] != "" && (kind == "abuse" || kind == "dmca") {
		parsed, err := url.Parse(fields["reported_url"])
		if err != nil || !s.contactHostAllowed(r, fields["reported_url"]) || parsed.Path == "" || parsed.Path == "/" || strings.HasPrefix(parsed.Path, "/api/") || strings.HasPrefix(parsed.Path, "/server/"+s.cfg.Server.AdminPath) || parsed.Path == "/server/contact" {
			return errors.New("reported URL is not allowed")
		}
		routeContext := chi.NewRouteContext()
		if !s.activeRouteSnapshot().router.Match(routeContext, "GET", parsed.Path) {
			return errors.New("reported path does not exist")
		}
	}
	return nil
}

func (s *Server) contactHostAllowed(r *http.Request, value string) bool {
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return false
	}
	return s.isOwnOrigin(parsed.Scheme + "://" + parsed.Host)
}

func contactReviewMin(anti config.ContactAntispamConfig) int {
	if anti.ReviewMinSeconds > 0 {
		return anti.ReviewMinSeconds
	}
	return 2
}
func contactReviewMax(anti config.ContactAntispamConfig) int {
	if anti.ReviewMaxSeconds > 0 {
		return anti.ReviewMaxSeconds
	}
	return 900
}
func contactMinFill(anti config.ContactAntispamConfig) int {
	if anti.MinFillSeconds > 0 {
		return anti.MinFillSeconds
	}
	return 3
}
func contactMaxAge(anti config.ContactAntispamConfig) int {
	if anti.MaxAgeSeconds > 0 {
		return anti.MaxAgeSeconds
	}
	return 43200
}
func contactPerIP(anti config.ContactAntispamConfig) int {
	if anti.PerIP > 0 {
		return anti.PerIP
	}
	return 5
}
func contactPerEmail(anti config.ContactAntispamConfig) int {
	if anti.PerEmail > 0 {
		return anti.PerEmail
	}
	return 3
}
func contactGlobal(anti config.ContactAntispamConfig) int {
	if anti.Global > 0 {
		return anti.Global
	}
	return 60
}
func contactWindow(anti config.ContactAntispamConfig) time.Duration {
	if d, err := time.ParseDuration(anti.Window); err == nil && d > 0 {
		return d
	}
	return time.Hour
}
func pruneContactTimes(values []int64, since int64) []int64 {
	out := values[:0]
	for _, value := range values {
		if value >= since {
			out = append(out, value)
		}
	}
	return out
}

func (s *Server) validContactOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		origin = strings.TrimSpace(r.Header.Get("Referer"))
	}
	fetch := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
	if origin == "" && fetch == "" {
		return false
	}
	if fetch != "" && fetch != "same-origin" {
		return false
	}
	if origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host == "" || !s.isOwnOrigin(parsed.Scheme+"://"+parsed.Host) {
			return false
		}
	}
	return true
}

func formValuesFromRequest(r *http.Request) map[string]string {
	values := make(map[string]string)
	for key, list := range r.Form {
		if len(list) == 0 {
			continue
		}
		switch key {
		case "g-recaptcha-response", "h-captcha-response":
			if values["captcha_response"] != "" && list[0] != "" {
				values["captcha_proof_conflict"] = "true"
			}
			if list[0] != "" {
				values["captcha_response"] = list[0]
			}
		default:
			values[key] = list[0]
		}
	}
	return values
}

func contactHiddenFields(fields map[string]string, formToken, reviewToken string) []contactHiddenField {
	result := []contactHiddenField{}
	keys := []string{"type", "name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "subject", "message", "security_id", "researcher_gpg", "component", "endpoint", "severity", "summary", "steps", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure"}
	for _, key := range keys {
		if value, ok := fields[key]; ok {
			result = append(result, contactHiddenField{Name: key, Value: value})
		}
	}
	result = append(result, contactHiddenField{Name: "form_token", Value: formToken}, contactHiddenField{Name: "review_token", Value: reviewToken}, contactHiddenField{Name: "step", Value: "confirm"})
	return result
}

func contactHoneypotEnabled(anti config.ContactAntispamConfig) bool {
	return anti.Honeypot == nil || bool(*anti.Honeypot)
}

func contactRejectMarkup(anti config.ContactAntispamConfig) bool {
	return anti.RejectMarkup == nil || bool(*anti.RejectMarkup)
}

var contactCaptchaWarnings sync.Map

func (s *Server) contactCaptchaProvider(r *http.Request) string {
	configured := strings.ToLower(strings.TrimSpace(s.cfg.Server.Pages.Contact.Captcha))
	if configured == "" {
		configured = "simple"
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if strings.HasSuffix(host, ".onion") || strings.Contains(host, ".onion:") || strings.HasSuffix(host, ".i2p") || strings.Contains(host, ".i2p:") {
		return "simple"
	}
	if configured == "simple" {
		return "simple"
	}
	if configured != "recaptcha" && configured != "hcaptcha" {
		contactCaptchaWarnOnce("captcha_provider:"+configured, "invalid server.pages.contact.captcha provider; using simple")
		return "simple"
	}
	if s.cfg.Server.Pages.Contact.CaptchaSiteKey == "" {
		contactCaptchaWarnOnce("captcha_site_key", "contact CAPTCHA provider is missing server.pages.contact.captcha_site_key; using simple")
		return "simple"
	}
	if s.cfg.Server.Pages.Contact.CaptchaSecretKey == "" {
		contactCaptchaWarnOnce("captcha_secret_key", "contact CAPTCHA provider is missing server.pages.contact.captcha_secret_key; using simple")
		return "simple"
	}
	return configured
}

func contactCaptchaWarnOnce(key, message string) {
	if _, loaded := contactCaptchaWarnings.LoadOrStore(key, struct{}{}); !loaded {
		logger.Warn(message)
	}
}

func contactPageCSP(provider string) string {
	base := "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-src 'self'; connect-src 'self'"
	switch provider {
	case "recaptcha":
		return "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data: https://www.gstatic.com; style-src 'self'; script-src 'self' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; frame-src 'self' https://www.google.com/recaptcha/; connect-src 'self' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/"
	case "hcaptcha":
		return "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data: https://*.hcaptcha.com; style-src 'self'; script-src 'self' https://hcaptcha.com https://*.hcaptcha.com; frame-src 'self' https://hcaptcha.com https://*.hcaptcha.com; connect-src 'self' https://hcaptcha.com https://*.hcaptcha.com"
	default:
		return base
	}
}

func contactRequiredWhen(name string) map[string]any {
	switch name {
	case "reported_url":
		return map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}
	case "reason":
		return map[string]any{"field": "type", "equals": "abuse"}
	case "copyrighted_work", "good_faith", "accuracy", "signature":
		return map[string]any{"field": "type", "equals": "dmca"}
	case "request_kind":
		return map[string]any{"field": "type", "equals": "privacy"}
	case "credit_handle":
		return map[string]any{"field": "credit_preference", "equals": "handle"}
	default:
		return nil
	}
}

func contactConditionMatches(condition map[string]any, values map[string]string) bool {
	field, _ := condition["field"].(string)
	value := values[field]
	if equals, ok := condition["equals"].(string); ok {
		return value == equals
	}
	if items, ok := condition["in"].([]string); ok {
		for _, item := range items {
			if value == item {
				return true
			}
		}
	}
	return false
}

func contactShapeField(kind string, values map[string]string) (string, error) {
	allowed := map[string]bool{"type": true, "form_token": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "captcha_proof_conflict": true, "website": true, "step": true, "review_token": true, "confirmed": true, "good_faith": true, "accuracy": true, "security_id": true}
	for _, field := range contactFieldSpecs(kind) {
		allowed[field.Name] = true
	}
	for key := range values {
		if !allowed[key] {
			return key, errors.New("unknown field")
		}
		if !utf8.ValidString(values[key]) {
			return key, errors.New("invalid UTF-8")
		}
	}
	for _, field := range contactFieldSpecs(kind) {
		value := strings.TrimSpace(values[field.Name])
		required := field.Required
		if condition := contactRequiredWhen(field.Name); condition != nil {
			required = contactConditionMatches(condition, values)
		}
		if required && field.Type == "checkbox" && value != "true" {
			return field.Name, errors.New("required checkbox")
		}
		if required && field.Type != "checkbox" && value == "" {
			return field.Name, errors.New("required field")
		}
		limit := field.Max
		if field.Name == "researcher_gpg" && strings.HasPrefix(value, "https://") {
			limit = 2048
		}
		if limit > 0 && utf8.RuneCountInString(value) > limit {
			return field.Name, errors.New("field is too long")
		}
		if (field.Name == "name" || field.Name == "email" || field.Name == "subject") && strings.ContainsAny(value, "\x00\r\n") {
			return field.Name, errors.New("control characters")
		}
		if hasForbiddenUnicode(value) {
			return field.Name, errors.New("forbidden Unicode")
		}
		if field.Type == "select" && value != "" && !containsOption(field.Options, value) {
			return field.Name, errors.New("invalid option")
		}
	}
	if email := values["email"]; email != "" {
		address, err := mail.ParseAddress(email)
		if err != nil || address.Address != email || strings.ContainsAny(email, ",;") {
			return "email", errors.New("invalid email")
		}
	}
	if kind == "security" {
		if values["credit_preference"] == "handle" && strings.TrimSpace(values["credit_handle"]) == "" {
			return "credit_handle", errors.New("required field")
		}
		if days := values["disclosure_days"]; days != "" {
			n, err := strconv.Atoi(days)
			if err != nil || n < 1 || n > 3650 {
				return "disclosure_days", errors.New("invalid disclosure timeline")
			}
		}
		if values["coordinated_disclosure"] != "true" {
			return "coordinated_disclosure", errors.New("required checkbox")
		}
	}
	if values["captcha_proof_conflict"] != "" {
		return "captcha", errors.New("multiple provider proofs")
	}
	return "", nil
}
