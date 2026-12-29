package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestComplianceInventoryAndControlEvaluation(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	s.cfg.Server.Compliance = map[string]bool{"gdpr": true}
	assessments := s.complianceAssessments()
	if len(assessments) != len(complianceStandards) {
		t.Fatalf("assessments = %d, want %d", len(assessments), len(complianceStandards))
	}
	var gdpr *complianceStandardAssessment
	for i := range assessments {
		if assessments[i].Standard == "gdpr" {
			gdpr = &assessments[i]
			break
		}
	}
	if gdpr == nil || !gdpr.Enabled || len(gdpr.Controls) == 0 || gdpr.Score == nil {
		t.Fatalf("GDPR assessment is incomplete: %#v", gdpr)
	}
	if !isComplianceStandard("gdpr") || isComplianceStandard("unknown") {
		t.Fatal("compliance standard membership check is incorrect")
	}
	if got := controlIDPart("Data Subject's Rights & Access"); got != "data-subject-s-rights-access" {
		t.Fatalf("controlIDPart() = %q", got)
	}
	if got := assessmentScore(assessments, "gdpr"); got != "100%" && !strings.HasSuffix(got, "%") {
		t.Fatalf("assessmentScore() = %q", got)
	}
	if got := assessmentScore(assessments, "missing"); got != "—" {
		t.Fatalf("missing score = %q", got)
	}

	control := complianceControlDef{Standard: "gdpr", Label: "Privacy policy", Requirement: "Keep it current."}
	status, evidence, _, assessed := s.evaluateComplianceControl(control)
	if !assessed || status != "pass" || evidence != "route:/server/privacy" {
		t.Fatalf("privacy policy control = %q, %q, %v", status, evidence, assessed)
	}
	status, _, _, assessed = s.evaluateComplianceControl(complianceControlDef{Label: "Data export", Requirement: "Provide data export."})
	if assessed || status != "not_assessed" {
		t.Fatalf("data export control = %q, assessed %v", status, assessed)
	}
}

func TestMissingComplianceBreachUsesSharedErrorPage(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	s.auth = panelTestAuth{}
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/compliance/breaches/0", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusNotFound || !strings.Contains(body, `lang="en"`) || !strings.Contains(body, `class="site-brand"`) || !strings.Contains(body, `class="page-title"`) || !strings.Contains(body, "compliance breach was not found") {
		t.Fatalf("missing compliance breach response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestComplianceSettingsPagePersistsStandardWithCSRF(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	form := url.Values{"csrf_token": {"csrf"}, "standard": {"gdpr"}, "enabled": {"true"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/compliance/standards", strings.NewReader(form.Encode()))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "/compliance?saved=1") {
		t.Fatalf("save compliance standard = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	if !s.cfg.Server.Compliance["gdpr"] {
		t.Fatal("saved GDPR setting was not applied to the running configuration")
	}
	contents, err := os.ReadFile(filepath.Join(filepath.Dir(config.GetConfigPath()), "server.d", "privacy.yml"))
	if err != nil || !strings.Contains(string(contents), "gdpr: true") {
		t.Fatalf("persisted compliance configuration = %q, %v", contents, err)
	}
}

func TestComplianceSettingsRejectInvalidFormAndServeBearerAPI(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	postForm := func(fields url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/compliance/standards", strings.NewReader(fields.Encode()))
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := postForm(url.Values{"csrf_token": {"invalid"}, "standard": {"gdpr"}, "enabled": {"true"}}); response.Code != http.StatusForbidden {
		t.Fatalf("compliance form with invalid CSRF = %d", response.Code)
	}
	if response := postForm(url.Values{"csrf_token": {"csrf"}, "standard": {"unknown"}, "enabled": {"true"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("compliance form with unknown standard = %d", response.Code)
	}

	api := "/api/v1/server/administration/compliance/standards"
	get := httptest.NewRequest(http.MethodGet, api, nil)
	get.Header.Set("Authorization", "Bearer adm_test-token")
	get.Header.Set("Accept", "application/json")
	getResponse := httptest.NewRecorder()
	s.router.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"standard":"gdpr"`) {
		t.Fatalf("get compliance standards API = %d %s", getResponse.Code, compactJSONBody(getResponse.Body.Bytes()))
	}
	patch := httptest.NewRequest(http.MethodPatch, api, strings.NewReader(`{"standard":"soc2","enabled":true}`))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Accept", "application/json")
	patch.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	s.router.ServeHTTP(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || !s.cfg.Server.Compliance["soc2"] {
		t.Fatalf("update compliance standards API = %d state=%t body=%s", patchResponse.Code, s.cfg.Server.Compliance["soc2"], compactJSONBody(patchResponse.Body.Bytes()))
	}
}

func TestComplianceRedactionAndStatuses(t *testing.T) {
	if !validBreachStatus("contained") || validBreachStatus("closed") {
		t.Fatal("breach status validation is incorrect")
	}
	redacted := redactComplianceEvent(map[string]any{
		"time": "now", "event": "compliance.test", "actor": "admin", "source_ip": "192.0.2.1",
		"email": "private@example.test", "description": "private", "severity": "high", "count": 3,
	})
	if len(redacted) != 2 || redacted["severity"] != "high" || redacted["count"] != 3 {
		t.Fatalf("unexpected redacted event: %#v", redacted)
	}
	if _, err := randomOpaqueID(16); err != nil {
		t.Fatalf("randomOpaqueID(16): %v", err)
	}
	if _, err := randomOpaqueID(33); err == nil {
		t.Fatal("randomOpaqueID accepted an oversized ID")
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("User-Agent", strings.Repeat("a", 513))
	if got := complianceUserAgent(r); len(got) != 512 {
		t.Fatalf("complianceUserAgent length = %d", len(got))
	}
}

func TestComplianceAPIRejectsUnauthorizedAndInvalidRequests(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	base := "/api/v1/server/administration/compliance"
	for _, test := range []struct {
		path string
		body string
		want int
	}{
		{path: base, want: http.StatusUnauthorized},
		{path: base + "/report", body: `{"standard":"unknown"}`, want: http.StatusUnprocessableEntity},
		{path: base + "/report/abc", want: http.StatusInternalServerError},
		{path: base + "/breaches", body: `{"occurred_at":"invalid"}`, want: http.StatusUnprocessableEntity},
		{path: base + "/breaches/abc", body: `{"status":"closed"}`, want: http.StatusInternalServerError},
		{path: base + "/breach", body: `{"occurred_at":"invalid"}`, want: http.StatusNotFound},
	} {
		method := http.MethodGet
		if test.body != "" || strings.HasSuffix(test.path, "/report") || strings.HasSuffix(test.path, "/breaches") || strings.HasSuffix(test.path, "/breach") {
			method = http.MethodPost
		}
		if strings.Contains(test.path, "/report/") {
			method = http.MethodGet
		}
		if strings.Contains(test.path, "/breaches/abc") || strings.Contains(test.path, "/breach/abc") {
			method = http.MethodPatch
		}
		req := httptest.NewRequest(method, test.path, strings.NewReader(test.body))
		req.Header.Set("Authorization", "Bearer adm_test-token")
		if test.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if test.path == base {
			req.Header.Del("Authorization")
		}
		res := httptest.NewRecorder()
		s.router.ServeHTTP(res, req)
		if res.Code != test.want {
			t.Errorf("%s %s = %d, want %d: %s", method, test.path, res.Code, test.want, compactJSONBody(res.Body.Bytes()))
		}
		if strings.HasPrefix(res.Header().Get("Content-Type"), "application/json") {
			var payload map[string]any
			if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
				t.Errorf("%s %s returned invalid JSON: %v", method, test.path, err)
			}
		}
	}
}

func TestComplianceBreachAPIAndServerPages(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	base := "/api/v1/server/administration/compliance"
	body := `{"occurred_at":"2026-11-01T12:00:00Z","discovered_at":"2026-11-02T12:00:00Z","categories":["mail metadata"],"affected_count":4,"description":"Unauthorized mailbox access","containment":"Revoked affected sessions"}`
	createdRequest := httptest.NewRequest(http.MethodPost, base+"/breaches", strings.NewReader(body))
	createdRequest.Header.Set("Content-Type", "application/json")
	createdRecorder := httptest.NewRecorder()
	s.createComplianceBreach(createdRecorder, createdRequest, "admin")
	created := createdRecorder
	if created.Code != http.StatusCreated {
		t.Fatalf("create breach = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var createdPayload struct {
		Data struct {
			ID     string `json:"breach_id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdPayload); err != nil || createdPayload.Data.ID == "" || createdPayload.Data.Status != "detected" {
		t.Fatalf("create breach payload = %#v, err=%v, response=%s", createdPayload, err, compactJSONBody(created.Body.Bytes()))
	}
	updateRequest := httptest.NewRequest(http.MethodPatch, base+"/breaches/"+createdPayload.Data.ID, strings.NewReader(`{"status":"contained","containment":"Access revoked"}`))
	updateRequest.Header.Set("Content-Type", "application/json")
	updateRecorder := httptest.NewRecorder()
	s.updateComplianceBreach(updateRecorder, updateRequest, createdPayload.Data.ID, "admin")
	updated := updateRecorder
	if updated.Code != http.StatusOK {
		t.Fatalf("update breach = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	var status string
	if err := testServerStore(t, db).QueryRow(`SELECT status FROM compliance_breaches WHERE id=?`, createdPayload.Data.ID).Scan(&status); err != nil || status != "contained" {
		t.Fatalf("stored breach status = %q, err=%v", status, err)
	}
	updateForm := "csrf_token=csrf&status=remediated&containment=Corrective+actions+verified"
	updateFormRequest := httptest.NewRequest(http.MethodPost, "/server/administration/compliance/breaches/"+createdPayload.Data.ID, strings.NewReader(updateForm))
	updateFormRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	updateFormRequest.Header.Set("X-Test-Identity", "admin")
	updateFormResponse := httptest.NewRecorder()
	s.router.ServeHTTP(updateFormResponse, updateFormRequest)
	if updateFormResponse.Code != http.StatusSeeOther {
		t.Fatalf("HTML breach update form = %d %s", updateFormResponse.Code, compactJSONBody(updateFormResponse.Body.Bytes()))
	}
	reportRequest := httptest.NewRequest(http.MethodPost, "/server/administration/compliance/report", strings.NewReader("csrf_token=csrf&standard=gdpr"))
	reportRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reportRequest.Header.Set("X-Test-Identity", "admin")
	reportResponse := httptest.NewRecorder()
	s.router.ServeHTTP(reportResponse, reportRequest)
	if reportResponse.Code != http.StatusSeeOther || !strings.Contains(reportResponse.Header().Get("Location"), "/compliance/report/") {
		t.Fatalf("HTML compliance report form = %d %s", reportResponse.Code, compactJSONBody(reportResponse.Body.Bytes()))
	}
	reportPageRequest := httptest.NewRequest(http.MethodGet, reportResponse.Header().Get("Location"), nil)
	reportPageRequest.Header.Set("X-Test-Identity", "admin")
	reportPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(reportPageResponse, reportPageRequest)
	if reportPageResponse.Code != http.StatusOK {
		t.Fatalf("compliance report page = %d %s", reportPageResponse.Code, compactJSONBody(reportPageResponse.Body.Bytes()))
	}
	for _, route := range []string{
		"/server/administration/compliance/breaches",
		"/server/administration/compliance/breaches/" + createdPayload.Data.ID,
	} {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		req.Header.Set("X-Test-Identity", "admin")
		req.Header.Set("Accept", "text/html")
		res := httptest.NewRecorder()
		s.router.ServeHTTP(res, req)
		if res.Code != http.StatusOK || !strings.Contains(res.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s = %d %s", route, res.Code, compactJSONBody(res.Body.Bytes()))
		}
	}
	form := "csrf_token=csrf&occurred_at=2026-11-03T12%3A00%3A00Z&discovered_at=2026-11-04T12%3A00%3A00Z&categories=message+content&affected_count=2&description=Confirmed+data+exposure&containment=Disabled+access"
	formRequest := httptest.NewRequest(http.MethodPost, "/server/administration/compliance/breaches", strings.NewReader(form))
	formRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formRequest.Header.Set("X-Test-Identity", "admin")
	formResponse := httptest.NewRecorder()
	s.router.ServeHTTP(formResponse, formRequest)
	if formResponse.Code != http.StatusSeeOther {
		t.Fatalf("HTML breach form = %d %s", formResponse.Code, compactJSONBody(formResponse.Body.Bytes()))
	}
}

func TestComplianceAuditAPIValidatesPaginationAndBounds(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	s.logDirectory = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.logDirectory, "audit.log"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		"?limit=101",
		"?cursor=-1",
		"?after=invalid",
		"?before=invalid",
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/audit"+query, nil)
		w := httptest.NewRecorder()
		s.complianceAuditAPI(w, r)
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("audit query %s = %d", query, w.Code)
		}
	}
	valid := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/audit?limit=10&after="+time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), nil)
	validRecorder := httptest.NewRecorder()
	s.complianceAuditAPI(validRecorder, valid)
	if validRecorder.Code != http.StatusOK {
		t.Fatalf("valid audit query = %d %s", validRecorder.Code, compactJSONBody(validRecorder.Body.Bytes()))
	}
}

func TestComplianceReportCompletionStoresImmutableSnapshot(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if _, err := testServerStore(t, db).Exec(`INSERT INTO compliance_reports(id,status,standard,created_at,snapshot) VALUES(?,?,?,?,?)`, "report-test", "queued", "gdpr", "2026-12-02T00:00:00Z", ""); err != nil {
		t.Fatal(err)
	}
	s.cfg.Server.Compliance = map[string]bool{"gdpr": true}
	s.completeComplianceReport(context.Background(), nil, "report-test", "gdpr", "admin")
	var status, snapshot string
	if err := testServerStore(t, db).QueryRow(`SELECT status,snapshot FROM compliance_reports WHERE id=?`, "report-test").Scan(&status, &snapshot); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if status != "ready" || json.Unmarshal([]byte(snapshot), &result) != nil || result["id"] != "report-test" {
		t.Fatalf("report state=%q snapshot=%q", status, snapshot)
	}
}
