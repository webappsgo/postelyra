package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
)

type setupTOTPPageWorkflowTest struct {
	panelTestAuth
	beginErr  error
	enableErr error
	ackErr    error
	beginCall int
}

func (w *setupTOTPPageWorkflowTest) VerifySetupToken(token string) error {
	if token != "0123456789abcdef0123456789abcdef" {
		return errors.New("invalid setup token")
	}
	return nil
}

func (w *setupTOTPPageWorkflowTest) BeginSetupTOTPSetup(context.Context, string) (string, string, error) {
	w.beginCall++
	if w.beginErr != nil {
		return "", "", w.beginErr
	}
	return "JBSWY3DPEHPK3PXP", "otpauth://totp/postelyra:setup?secret=JBSWY3DPEHPK3PXP", nil
}

func (w *setupTOTPPageWorkflowTest) EnableSetupTOTP(context.Context, string, string) (auth.RecoveryKeyIssuance, error) {
	if w.enableErr != nil {
		return auth.RecoveryKeyIssuance{}, w.enableErr
	}
	return auth.RecoveryKeyIssuance{Codes: []string{"recovery-one", "recovery-two"}, AcknowledgmentID: "acknowledgment-once", PendingAcknowledgment: true}, nil
}

func (w *setupTOTPPageWorkflowTest) AcknowledgeSetupTOTP(context.Context, string, string, bool) error {
	return w.ackErr
}

func setupTOTPPagePost(path string, fields url.Values) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "https://mail.example.test"+path, strings.NewReader(fields.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	return request
}

func setupTOTPFields() url.Values {
	return url.Values{
		"csrf_token":  {"csrf"},
		"setup_token": {"0123456789abcdef0123456789abcdef"},
	}
}

func TestSetupTOTPInvalidCodeReacquiresEnrollmentForNoJavaScriptRetry(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	workflow := &setupTOTPPageWorkflowTest{enableErr: errors.New("invalid code")}
	s.auth = workflow
	fields := setupTOTPFields()
	fields.Set("totp_code", "123456")
	request := setupTOTPPagePost("/server/administration/setup/totp/verify", fields)
	response := httptest.NewRecorder()
	s.handleSetupTOTP(response, request)

	body := response.Body.String()
	if response.Code != http.StatusBadRequest || workflow.beginCall != 1 {
		t.Fatalf("invalid TOTP response = %d, begin calls=%d", response.Code, workflow.beginCall)
	}
	for _, want := range []string{
		"JBSWY3DPEHPK3PXP",
		"otpauth://totp/postelyra:setup?secret=JBSWY3DPEHPK3PXP",
		`action="/server/administration/setup/totp/verify"`,
		`name="setup_token" value="0123456789abcdef0123456789abcdef"`,
		`name="totp_code"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("invalid TOTP response omitted %q", want)
		}
	}
	if request.URL.RawQuery != "" || strings.Contains(body, "?setup_token=") || strings.Contains(body, `name="step" value="services"`) {
		t.Fatal("invalid TOTP retry exposed the setup token in a URL or allowed setup to continue")
	}
}

func TestSetupTOTPExpiredEnrollmentOffersRestartWithoutSkippingAcknowledgment(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	workflow := &setupTOTPPageWorkflowTest{
		enableErr: errors.New("pending enrollment expired"),
		beginErr:  errors.New("pending enrollment unavailable"),
	}
	s.auth = workflow
	fields := setupTOTPFields()
	fields.Set("totp_code", "123456")
	response := httptest.NewRecorder()
	s.handleSetupTOTP(response, setupTOTPPagePost("/server/administration/setup/totp/verify", fields))

	body := response.Body.String()
	if response.Code != http.StatusBadRequest || !strings.Contains(body, `action="/server/administration/setup/totp/setup"`) {
		t.Fatalf("expired TOTP response = %d %s", response.Code, body)
	}
	if strings.Contains(body, `action="/server/administration/setup/totp/verify"`) || strings.Contains(body, `name="step" value="services"`) {
		t.Fatal("expired TOTP response exposed a stale verification form or allowed setup to continue")
	}
	if !strings.Contains(body, `name="setup_token" value="0123456789abcdef0123456789abcdef"`) {
		t.Fatal("TOTP restart form omitted the setup-token credential")
	}
}

func TestSetupTOTPVerificationDisclosesRecoveryKeysUntilAcknowledged(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	workflow := &setupTOTPPageWorkflowTest{}
	s.auth = workflow
	fields := setupTOTPFields()
	fields.Set("totp_code", "123456")
	response := httptest.NewRecorder()
	s.handleSetupTOTP(response, setupTOTPPagePost("/server/administration/setup/totp/verify", fields))

	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("TOTP verification response = %d %s", response.Code, body)
	}
	for _, want := range []string{
		"recovery-one",
		"recovery-two",
		`action="/server/administration/setup/totp/recovery-keys/ack"`,
		`name="acknowledgement_id" value="acknowledgment-once"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("pending acknowledgment response omitted %q", want)
		}
	}
	if strings.Contains(body, `name="step" value="services"`) {
		t.Fatal("setup continued before recovery keys were acknowledged")
	}
}

func TestSetupTOTPOnlyContinuesAfterRecoveryKeyAcknowledgment(t *testing.T) {
	t.Run("acknowledgment rejected", func(t *testing.T) {
		s, _ := newRecoveryTestServer(t)
		s.auth = &setupTOTPPageWorkflowTest{ackErr: errors.New("acknowledgment rejected")}
		fields := setupTOTPFields()
		fields.Set("acknowledgement_id", "acknowledgment-once")
		fields.Set("acknowledged", "true")
		response := httptest.NewRecorder()
		s.handleSetupTOTP(response, setupTOTPPagePost("/server/administration/setup/totp/recovery-keys/ack", fields))
		if response.Code != http.StatusConflict || strings.Contains(response.Body.String(), `name="step" value="services"`) {
			t.Fatalf("rejected acknowledgment response = %d %s", response.Code, response.Body.String())
		}
	})

	t.Run("acknowledgment accepted", func(t *testing.T) {
		s, _ := newRecoveryTestServer(t)
		s.auth = &setupTOTPPageWorkflowTest{}
		fields := setupTOTPFields()
		fields.Set("acknowledgement_id", "acknowledgment-once")
		fields.Set("acknowledged", "true")
		response := httptest.NewRecorder()
		s.handleSetupTOTP(response, setupTOTPPagePost("/server/administration/setup/totp/recovery-keys/ack", fields))
		body := response.Body.String()
		if response.Code != http.StatusOK || !strings.Contains(body, `name="step" value="services"`) {
			t.Fatalf("accepted acknowledgment response = %d %s", response.Code, body)
		}
	})
}
