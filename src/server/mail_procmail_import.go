package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleAdminProcmailImport(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "server_admin.mail_procmail."+key) }
	var result procmailImportResult
	var source string
	hasPreview := false
	message := translate("intro")
	status := http.StatusOK
	if r.Method == http.MethodPost {
		mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaErr != nil || mediaType != "application/x-www-form-urlencoded" {
			s.writeFailure(w, r, http.StatusUnsupportedMediaType, translate("invalid_input"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxProcmailImportBytes*3+4096)
		if err := r.ParseForm(); err != nil {
			status := http.StatusBadRequest
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				status = http.StatusRequestEntityTooLarge
			}
			s.writeFailure(w, r, status, translate("invalid_input"))
			return
		}
		if !s.validCSRF(r, r.PostFormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		source = r.PostFormValue("recipes")
		var err error
		result, err = translateProcmailRecipes([]byte(source))
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		hasPreview = true
		message = translate("preview_only")
		if !result.CanApply {
			message += " " + translate("unsupported_notice")
		}
		if result.Converted == 0 {
			message += " " + translate("no_conversions")
		}
		if len(result.Unsupported) > 0 {
			status = http.StatusUnprocessableEntity
		}
	}
	page := adminPageData{
		Title:      translate("page_title"),
		Lead:       translate("page_lead"),
		Message:    message,
		StatusCode: status,
		Form:       &adminForm{Action: r.URL.Path, Heading: translate("form_heading"), Submit: translate("submit"), Fields: []adminFormField{{Name: "recipes", Label: translate("form_label"), Type: "textarea", Required: true, Value: source, Help: translate("form_help")}}},
	}
	if hasPreview {
		page.SectionTitle = translate("section_title")
		page.Fields = []pageField{{Label: translate("converted"), Value: strconv.Itoa(result.Converted)}, {Label: translate("safe_to_apply"), Value: strconv.FormatBool(result.CanApply)}}
		if result.CanApply {
			page.Fields = append(page.Fields, pageField{Label: translate("sieve_output"), Value: result.Sieve})
		}
		page.Headers = []string{translate("line"), translate("finding")}
		page.Rows = make([][]string, 0, len(result.Unsupported)+len(result.Warnings))
		for _, finding := range result.Unsupported {
			page.Rows = append(page.Rows, []string{strconv.Itoa(finding.Line), i18n.Translate(lang, "server_admin.mail_procmail.reason_"+finding.Code)})
		}
		for _, warning := range result.Warnings {
			detail := i18n.Translate(lang, "server_admin.mail_procmail.reason_"+warning.Code)
			page.Rows = append(page.Rows, []string{strconv.Itoa(warning.Line), translate("not_imported") + ": " + detail})
		}
		page.ListEmpty = translate("no_findings")
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleProcmailImportAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to preview Procmail recipes.", "")
		return
	}
	mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" {
		writeBearerError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Send the source in a JSON object.", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxProcmailImportBytes*6+4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input procmailImportRequest
	if err := decoder.Decode(&input); err != nil {
		status, code := http.StatusBadRequest, "INVALID_REQUEST"
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			status, code = http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE"
		}
		writeBearerError(w, status, code, "The Procmail JSON request is invalid or exceeds one mebibyte of source.", "")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The Procmail request contains trailing JSON.", "")
		return
	} else if !errors.Is(err, io.EOF) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The Procmail request contains trailing data.", "")
		return
	}
	result, err := translateProcmailRecipes([]byte(input.Source))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error(), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}
