package server

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"strings"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type setupTOTPWorkflow interface {
	VerifySetupToken(string) error
	BeginSetupTOTPSetup(context.Context, string) (string, string, error)
	EnableSetupTOTP(context.Context, string, string) (auth.RecoveryKeyIssuance, error)
	AcknowledgeSetupTOTP(context.Context, string, string, bool) error
}

func (s *Server) handleSetupTOTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, setupMessage(r, "form_expired"))
		return
	}
	token := strings.TrimSpace(r.FormValue("setup_token"))
	workflow, ok := s.auth.(setupTOTPWorkflow)
	if !ok || token == "" || workflow.VerifySetupToken(token) != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, setupMessage(r, "token_invalid"))
		return
	}
	basePath := r.URL.Path[:strings.LastIndex(r.URL.Path, "/totp/")+len("/totp/")]
	brandTitle := s.cfg.Server.Branding.Title
	if brandTitle == "" {
		brandTitle = "postelyra"
	}
	favicon := s.brandingImageURL(s.cfg.Server.Branding.Favicon)
	if favicon == "" {
		favicon = "/favicon.ico"
	}
	lang := i18n.LangFromRequest(r)
	continueURL := strings.TrimSuffix(strings.TrimSuffix(basePath, "totp/"), "/")
	data := setupTOTPPageData{Lang: lang, Direction: i18n.Direction(lang), SetupToken: token, CSRF: s.csrfToken(w, r), SetupURL: basePath + "setup", VerifyURL: basePath + "verify", AckURL: basePath + "recovery-keys/ack", ContinueURL: continueURL, Theme: themeFromRequest(r, s.cfg.Web.UI.Theme), Accent: s.cfg.Web.UI.Accent, RuntimeCSSURL: s.runtimeCSSURL(), AccentCSSURL: s.accentCSSURL(), BuildStamp: assetStamp(), BrandTitle: brandTitle, Favicon: favicon}
	switch {
	case strings.HasSuffix(r.URL.Path, "/totp/setup"):
		secret, payload, err := workflow.BeginSetupTOTPSetup(r.Context(), token)
		if err != nil {
			data.Message = i18n.Translate(lang, "common.error")
			s.renderSetupTOTPPage(w, r, http.StatusConflict, data)
			return
		}
		data.Secret, data.OTPAuthURL, err = secret, payload, nil
		data.QRCode, err = qrCodeDataURI(payload)
		if err != nil {
			data.Message = i18n.Translate(lang, "common.error")
			s.renderSetupTOTPPage(w, r, http.StatusInternalServerError, data)
			return
		}
	case strings.HasSuffix(r.URL.Path, "/totp/verify"):
		issuance, err := workflow.EnableSetupTOTP(r.Context(), token, strings.TrimSpace(r.FormValue("totp_code")))
		if err != nil {
			data.Message = i18n.Translate(lang, "user_security.totp_code_invalid")
			secret, payload, beginErr := workflow.BeginSetupTOTPSetup(r.Context(), token)
			if beginErr == nil {
				qrCode, qrErr := qrCodeDataURI(payload)
				if qrErr == nil {
					data.Secret, data.OTPAuthURL, data.QRCode = secret, payload, qrCode
				} else {
					data.Message = i18n.Translate(lang, "common.error")
				}
			}
			s.renderSetupTOTPPage(w, r, http.StatusBadRequest, data)
			return
		}
		data.RecoveryCodes, data.AcknowledgmentID = issuance.Codes, issuance.AcknowledgmentID
	case strings.HasSuffix(r.URL.Path, "/totp/recovery-keys/ack"):
		acknowledged, err := config.ParseBool(r.FormValue("acknowledged"), false)
		if err != nil || !acknowledged || workflow.AcknowledgeSetupTOTP(r.Context(), token, r.FormValue("acknowledgement_id"), acknowledged) != nil {
			data.Message = i18n.Translate(lang, "user_security.recovery_ack_failed")
			s.renderSetupTOTPPage(w, r, http.StatusConflict, data)
			return
		}
		data.Message = i18n.Translate(lang, "common.success")
	default:
		s.writeFailure(w, r, http.StatusBadRequest, setupMessage(r, "invalid_step"))
		return
	}
	s.renderSetupTOTPPage(w, r, http.StatusOK, data)
}

func (s *Server) renderSetupTOTPPage(w http.ResponseWriter, r *http.Request, status int, data setupTOTPPageData) {
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, setupMessage(r, "page_render_failed"))
		return
	}
	data.SharedShellData = s.sharedShellData(w, r, data.CSRF)
	var out bytes.Buffer
	if err := tmpl.ExecuteTemplate(&out, "setup-totp", data); err != nil {
		log.Printf("setup TOTP page template execution failed: %v", err)
		s.writeFailure(w, r, http.StatusInternalServerError, setupMessage(r, "page_render_failed"))
		return
	}
	out.WriteByte('\n')
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, out.Bytes())
}
