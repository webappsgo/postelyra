package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestContactFormGoldenFieldSets(t *testing.T) {
	tests := []struct {
		kind string
		want []string
		omit []string
	}{
		{kind: "abuse", want: []string{"name", "email", "reported_url", "reason", "subject", "message", "captcha_id", "captcha_answer", "form_token", "step", "website"}, omit: []string{"copyrighted_work", "good_faith", "accuracy", "signature", "request_kind"}},
		{kind: "dmca", want: []string{"name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha_id", "captcha_answer", "form_token", "step", "website"}, omit: []string{"reason", "request_kind"}},
		{kind: "privacy", want: []string{"name", "email", "request_kind", "subject", "message", "captcha_id", "captcha_answer", "form_token", "step", "website"}, omit: []string{"reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature"}},
		{kind: "security", want: []string{"name", "email", "researcher_gpg", "component", "endpoint", "severity", "summary", "steps", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure", "captcha_id", "captcha_answer", "form_token", "step", "website", "security_id"}, omit: []string{"type", "subject", "message", "reported_url", "reason", "request_kind"}},
	}
	for _, test := range tests {
		t.Run(test.kind, func(t *testing.T) {
			data := contactFormData{Title: "Contact and reports", Purpose: contactPurpose, Type: test.kind, Action: "/server/contact", FormToken: "token", CaptchaID: "challenge", CaptchaText: "What is 1 + 1?", CaptchaProvider: "simple", SecurityMode: test.kind == "security", SecurityID: "securityid", Fields: renderContactFields(test.kind, nil)}
			var output bytes.Buffer
			tmpl, err := templates()
			if err != nil {
				t.Fatal(err)
			}
			if err := tmpl.ExecuteTemplate(&output, "contact-report", data); err != nil {
				t.Fatal(err)
			}
			html := output.String()
			if !strings.Contains(html, `<div class="page-contact-honeypot" aria-hidden="true">`) || strings.Contains(html, `<div hidden aria-hidden="true">`) || !strings.Contains(html, `name="website" type="text" tabindex="-1" autocomplete="off"`) {
				t.Fatal("contact honeypot must remain submittable, off-screen, and outside the keyboard sequence")
			}
			for _, name := range test.want {
				if !strings.Contains(html, `name="`+name+`"`) {
					t.Errorf("expected field %q", name)
				}
			}
			for _, name := range test.omit {
				if strings.Contains(html, `name="`+name+`"`) {
					t.Errorf("unexpected field %q", name)
				}
			}
			for _, field := range contactFieldSpecs(test.kind) {
				if field.Required && !strings.Contains(html, `name="`+field.Name+`"`) {
					t.Errorf("required field %q is missing", field.Name)
				}
				if field.Required {
					fieldStart := strings.Index(html, `name="`+field.Name+`"`)
					if fieldStart < 0 {
						t.Errorf("required field %q is missing", field.Name)
						continue
					}
					fieldEnd := strings.Index(html[fieldStart:], ">") + fieldStart
					if fieldEnd < fieldStart || !strings.Contains(html[fieldStart:fieldEnd], "required") {
						t.Errorf("field %q is not marked required", field.Name)
					}
				}
			}
		})
	}
}

func TestContactPageAndAPIExposeSameChooserTypes(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	page := httptest.NewRecorder()
	s.router.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("contact page response = %d headers=%v", page.Code, page.Header())
	}
	main := strings.SplitN(strings.SplitN(compactJSONBody(page.Body.Bytes()), "<main", 2)[1], "</main>", 2)[0]
	for _, input := range []string{"<input", "<textarea", "<select"} {
		if strings.Contains(main, input) {
			t.Fatalf("contact chooser unexpectedly contains %q", input)
		}
	}
	for _, kind := range []string{"abuse", "dmca", "privacy"} {
		if !strings.Contains(main, "/server/contact?type="+kind) {
			t.Errorf("contact chooser omits %q", kind)
		}
	}

	apiResponse := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)
	apiRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"types"`) || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"privacy"`) {
		t.Fatalf("contact API chooser = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
}

func TestContactChooserHasNoFormInputs(t *testing.T) {
	data := contactFormData{Title: "Contact and reports", Purpose: contactPurpose, Chooser: true, Types: contactTypes()}
	var output bytes.Buffer
	tmpl, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	if err := tmpl.ExecuteTemplate(&output, "contact-report", data); err != nil {
		t.Fatal(err)
	}
	main := strings.SplitN(strings.SplitN(output.String(), `<main`, 2)[1], `</main>`, 2)[0]
	if strings.Contains(main, "<input") || strings.Contains(main, "<textarea") || strings.Contains(main, "<select") {
		t.Fatal("chooser contains a form input")
	}
}

type contactCaptchaRoundTripper func(*http.Request) (*http.Response, error)

func (roundTripper contactCaptchaRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTripper(request)
}

func TestContactCaptchaProviderDescriptorAndCSP(t *testing.T) {
	server := &Server{cfg: &config.Config{}}
	server.cfg.Server.Pages.Contact.Captcha = "recaptcha"
	server.cfg.Server.Pages.Contact.CaptchaSiteKey = "public-site-key"
	server.cfg.Server.Pages.Contact.CaptchaSecretKey = "server-secret"
	request := httptest.NewRequest("GET", "https://mail.example.test/server/contact", nil)
	provider := server.contactCaptchaProvider(request)
	if provider != "recaptcha" {
		t.Fatalf("provider = %q, want recaptcha", provider)
	}
	csp := contactPageCSP(provider)
	if !strings.Contains(csp, "https://www.google.com/recaptcha/") || !strings.Contains(csp, "https://www.gstatic.com/recaptcha/") || strings.Contains(csp, "hcaptcha.com") {
		t.Fatalf("unexpected reCAPTCHA CSP: %s", csp)
	}
	request = httptest.NewRequest("GET", "http://mailservice.onion/server/contact", nil)
	if got := server.contactCaptchaProvider(request); got != "simple" {
		t.Fatalf("Tor provider = %q, want simple", got)
	}
	request = httptest.NewRequest("GET", "http://mailservice.b32.i2p/server/contact", nil)
	if got := server.contactCaptchaProvider(request); got != "simple" {
		t.Fatalf("I2P provider = %q, want simple", got)
	}
}

func TestContactProviderDescriptorIncludesSimpleFallback(t *testing.T) {
	server := &Server{cfg: &config.Config{}}
	server.cfg.Server.Pages.Contact.Captcha = "hcaptcha"
	server.cfg.Server.Pages.Contact.CaptchaSiteKey = "site-key"
	server.cfg.Server.Pages.Contact.CaptchaSecretKey = "secret-key"
	request := httptest.NewRequest("GET", "https://mail.example.test/server/contact", nil)
	descriptor := contactCaptchaDescriptor(server.contactCaptchaProvider(request), server.cfg.Server.Pages.Contact.CaptchaSiteKey, "challenge", "What is 1 + 1?")
	if descriptor["provider"] != "hcaptcha" || descriptor["site_key"] != "site-key" {
		t.Fatalf("unexpected provider descriptor: %#v", descriptor)
	}
	fallback, ok := descriptor["fallback"].(map[string]any)
	if !ok || fallback["provider"] != "simple" || fallback["captcha_id"] == "" || fallback["question"] == "" {
		t.Fatalf("missing simple fallback descriptor: %#v", descriptor)
	}
	csp := contactPageCSP("hcaptcha")
	if !strings.Contains(csp, "https://*.hcaptcha.com") || strings.Contains(csp, "google.com") {
		t.Fatalf("unexpected hCaptcha CSP: %s", csp)
	}
}

func TestContactExternalCaptchaVerificationFailsClosed(t *testing.T) {
	server := &Server{cfg: &config.Config{}}
	server.cfg.Server.Pages.Contact.CaptchaSecretKey = "test-secret"
	request := httptest.NewRequest("POST", "https://mail.example.test/server/contact", nil)
	for _, test := range []struct {
		name, body string
		status     int
		wantErr    bool
	}{
		{name: "success", body: `{"success":true}`, status: http.StatusOK},
		{name: "provider rejects", body: `{"success":false}`, status: http.StatusOK, wantErr: true},
		{name: "provider unavailable", body: `{}`, status: http.StatusBadGateway, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: contactCaptchaRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "api.hcaptcha.com" || req.URL.Path != "/siteverify" {
					t.Errorf("unexpected verification URL: %s", req.URL)
				}
				if err := req.ParseForm(); err != nil {
					t.Errorf("parse verification request: %v", err)
				}
				if req.Form.Get("secret") != "test-secret" || req.Form.Get("response") != "proof" {
					t.Errorf("verification request did not carry expected fields")
				}
				return &http.Response{StatusCode: test.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(test.body)), Request: req}, nil
			})}
			err := server.verifyExternalContactCaptchaWithClient(context.Background(), request, "hcaptcha", "proof", client)
			if (err != nil) != test.wantErr {
				t.Fatalf("verification error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestContactConditionalFieldDescriptorsAndValidation(t *testing.T) {
	fields := contactFieldDefinitions("abuse")
	var reportedURL map[string]any
	for _, field := range fields {
		if field["name"] == "reported_url" {
			reportedURL = field
		}
	}
	if reportedURL == nil || reportedURL["required"] != false {
		t.Fatalf("reported_url must publish as conditionally required: %#v", reportedURL)
	}
	condition, ok := reportedURL["required_when"].(map[string]any)
	if !ok || condition["field"] != "type" {
		t.Fatalf("reported_url required_when missing: %#v", reportedURL)
	}
	limits := reportedURL["max_length"]
	if limits != 2048 {
		t.Fatalf("reported_url max_length = %#v", limits)
	}
	if in, ok := condition["in"].([]string); !ok || strings.Join(in, ",") != "abuse,dmca" {
		t.Fatalf("reported_url required_when = %#v", condition)
	}
	var creditHandle map[string]any
	for _, field := range contactFieldDefinitions("security") {
		if field["name"] == "credit_handle" {
			creditHandle = field
		}
	}
	if creditHandle == nil || creditHandle["required"] != false {
		t.Fatalf("credit_handle descriptor = %#v", creditHandle)
	}
	creditCondition, ok := creditHandle["required_when"].(map[string]any)
	if !ok || creditCondition["field"] != "credit_preference" || creditCondition["equals"] != "handle" {
		t.Fatalf("credit_handle required_when = %#v", creditHandle)
	}
	researcherKey := map[string]any{}
	for _, field := range contactFieldDefinitions("security") {
		if field["name"] == "researcher_gpg" {
			researcherKey = field
		}
	}
	maxWhen, ok := researcherKey["max_length_when"].([]map[string]any)
	if !ok || len(maxWhen) != 1 || maxWhen[0]["prefix"] != "https://" || maxWhen[0]["max_length"] != 2048 {
		t.Fatalf("researcher_gpg max_length_when = %#v", researcherKey)
	}

	if field, err := contactShapeField("abuse", map[string]string{"type": "abuse", "name": "N", "email": "n@example.test", "reason": "terms_violation", "subject": "S", "message": "M"}); err == nil || field != "reported_url" {
		t.Fatalf("missing conditional URL field = %q, %v; want reported_url error", field, err)
	}
	if field, err := contactShapeField("security", map[string]string{"name": "N", "email": "n@example.test", "component": "API", "severity": "high", "summary": "s", "steps": "s", "impact": "i", "credit_preference": "handle", "coordinated_disclosure": "true"}); err == nil || field != "credit_handle" {
		t.Fatalf("missing conditional credit handle = %q, %v", field, err)
	}
	if field, err := contactShapeField("security", map[string]string{"name": "N", "email": "n@example.test", "researcher_gpg": "https://" + strings.Repeat("k", 2041), "component": "API", "severity": "high", "summary": "s", "steps": "s", "impact": "i", "credit_preference": "no", "coordinated_disclosure": "true"}); err == nil || field != "researcher_gpg" {
		t.Fatalf("overlong conditional GPG URL field = %q, %v; want researcher_gpg error", field, err)
	}
}

func TestContactProviderTemplateHasNoJavaScriptFallback(t *testing.T) {
	data := contactFormData{Title: "Contact", Purpose: contactPurpose, Type: "abuse", Action: "/server/contact", FormToken: "signed", CaptchaID: "fallback-id", CaptchaText: "What is 2 + 2?", CaptchaProvider: "recaptcha", CaptchaSiteKey: "public-key", Fields: renderContactFields("abuse", nil)}
	var output bytes.Buffer
	tmpl, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	if err := tmpl.ExecuteTemplate(&output, "contact-report", data); err != nil {
		t.Fatal(err)
	}
	page := output.String()
	for _, expected := range []string{`class="g-recaptcha" data-sitekey="public-key"`, `<noscript>`, `name="captcha_id" value="fallback-id"`, `name="captcha_answer"`} {
		if !strings.Contains(page, expected) {
			t.Errorf("provider form missing %q", expected)
		}
	}
	if strings.Contains(page, `<script async defer src="https://www.google.com/recaptcha/api.js"`) {
		t.Fatal("contact template rendered a second script element outside the page shell")
	}
	applicationScript, err := webFiles.ReadFile("static/js/components/contact-captcha.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(applicationScript), `"g-recaptcha": "https://www.google.com/recaptcha/api.js"`) {
		t.Fatal("page script does not load the configured reCAPTCHA provider")
	}
}

func TestContactFormTokenRejectsForgeryExpiryAndReplay(t *testing.T) {
	server, _ := newRecoveryTestServer(t)
	valid := signedContactFormToken(t, server, time.Now().UTC().Add(-5*time.Second).Unix(), "11111111111111111111111111111111")
	if ok, nonce := server.consumeContactFormToken(valid, 3, 60); !ok || nonce != "11111111111111111111111111111111" {
		t.Fatalf("valid token = (%t, %q), want valid token and nonce", ok, nonce)
	}
	if ok, _ := server.consumeContactFormToken(valid, 3, 60); ok {
		t.Fatal("replayed form token was accepted")
	}
	forged := valid[:len(valid)-1] + "0"
	if strings.HasSuffix(valid, ".0") || strings.HasSuffix(valid, "0") {
		forged = valid[:len(valid)-1] + "1"
	}

	for name, token := range map[string]string{
		"forged":  forged,
		"expired": signedContactFormToken(t, server, time.Now().UTC().Add(-2*time.Minute).Unix(), "22222222222222222222222222222222"),
	} {
		t.Run(name, func(t *testing.T) {
			if ok, _ := server.consumeContactFormToken(token, 3, 60); ok {
				t.Fatalf("%s form token was accepted", name)
			}
		})
	}
}

func TestContactContentRejectsMarkupAndExternalLinksButAllowsSecurityReferences(t *testing.T) {
	server, _ := newRecoveryTestServer(t)
	request := httptest.NewRequest(http.MethodPost, "http://mail.example.test/server/contact", nil)
	base := map[string]string{"name": "Reporter", "email": "reporter@example.test", "request_kind": "access", "subject": "Privacy request", "message": "Please review this request"}
	for name, message := range map[string]string{
		"markup":          "<script>alert(1)</script>",
		"external link":   "See https://outside.example.org/report",
		"link in subject": "https://outside.example.org/report",
	} {
		t.Run(name, func(t *testing.T) {
			fields := make(map[string]string, len(base))
			for key, value := range base {
				fields[key] = value
			}
			if name == "link in subject" {
				fields["subject"] = message
			} else {
				fields["message"] = message
			}
			if err := validateContactContent(server, request, "privacy", fields, server.cfg.Server.Pages.Contact.Antispam); err == nil {
				t.Fatalf("privacy content %q was accepted", name)
			}
		})
	}
	securityFields := map[string]string{"name": "Reporter", "summary": "See https://outside.example.org/advisory"}
	if err := validateContactContent(server, request, "security", securityFields, server.cfg.Server.Pages.Contact.Antispam); err != nil {
		t.Fatalf("security report with external reference rejected: %v", err)
	}
}

func TestContactSubmissionReviewsBeforeSendingAndConfirmSendsConfiguredFrom(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	port, messages := startRegistrationSMTP(t)
	server.cfg.Server.AppName = "Mail Admin"
	server.cfg.Server.FQDN = "mail.example.test"
	server.cfg.Server.Contact.DPO.Email = "privacy@example.test"
	server.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	server.cfg.Server.Notifications.Email.From.Name = "Mail Admin Reports"
	server.cfg.Server.Notifications.Email.From.Email = "reports@example.test"
	server.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	server.cfg.Server.Notifications.Email.SMTP.Port = port
	server.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	server.cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 3
	server.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 2

	fields := map[string]string{
		"type": "privacy", "name": "Reporter", "email": "reporter@example.test", "request_kind": "access",
		"subject": "Data access request", "message": "Please provide my account data.",
		"form_token": signedContactFormToken(t, server, time.Now().UTC().Add(-5*time.Second).Unix(), "33333333333333333333333333333333"),
		"captcha_id": "44444444444444444444444444444444", "captcha_answer": "4",
	}
	digest := sha256.Sum256([]byte("4"))
	if _, err := testServerStore(t, db).Exec(`INSERT INTO captcha_challenges (id,answer_hash,expires_at) VALUES (?,?,?)`, fields["captcha_id"], hex.EncodeToString(digest[:]), time.Now().UTC().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://mail.example.test/server/contact", nil)
	status, _, reviewToken := server.processContactSubmission(request.Context(), request, "privacy", fields, "submit", true)
	if status != http.StatusOK || reviewToken == "" {
		t.Fatalf("submit step = (%d, review token %q), want review response", status, reviewToken)
	}
	select {
	case message := <-messages:
		t.Fatalf("email sent before confirmation: %s", message)
	default:
	}

	fields["step"] = "confirm"
	fields["confirmed"] = "true"
	fields["review_token"] = signedContactReviewToken(t, server, "privacy", fields, time.Now().UTC().Add(-5*time.Second).Unix(), "55555555555555555555555555555555", false)
	status, _, _ = server.processContactSubmission(request.Context(), request, "privacy", fields, "confirm", true)
	if status != http.StatusOK {
		t.Fatalf("confirm step status = %d, want %d", status, http.StatusOK)
	}
	message := receiveSMTPMessage(t, messages)
	if !strings.Contains(message, `From: "Mail Admin Reports" <reports@example.test>`) || !strings.Contains(message, "To: <privacy@example.test>") {
		t.Fatalf("delivered contact message has unexpected sender or recipient:\n%s", message)
	}
	select {
	case extra := <-messages:
		t.Fatalf("duplicate email sent for one confirmed report: %s", extra)
	default:
	}
}

func signedContactFormToken(t *testing.T, server *Server, issued int64, nonce string) string {
	t.Helper()
	secret, err := server.contactSecret()
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, secret)
	if _, err := fmt.Fprintf(mac, "contact-form|%d|%s", issued, nonce); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d.%s.%s", issued, nonce, hex.EncodeToString(mac.Sum(nil)))
}

func signedContactReviewToken(t *testing.T, server *Server, kind string, fields map[string]string, issued int64, nonce string, dropped bool) string {
	t.Helper()
	secret, err := server.contactSecret()
	if err != nil {
		t.Fatal(err)
	}
	flags := "-"
	if dropped {
		flags = "d"
	}
	copyFields := contactReviewFields(fields)
	copyFields["type"] = kind
	mac := hmac.New(sha256.New, secret)
	fieldsHash, err := contactFieldsHash(copyFields)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(mac, "contact-review|%d|%s|%s|%s", issued, nonce, flags, fieldsHash); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d.%s.%s.%s", issued, nonce, flags, hex.EncodeToString(mac.Sum(nil)))
}
