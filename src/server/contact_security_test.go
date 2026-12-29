package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

func TestSecurityTxtPagePublishesSafeDisclosureContacts(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	s.cfg.Web.Security.ReportURL = "https://github.com/webappsgo/postelyra/security/advisories/new"
	r := httptest.NewRequest(http.MethodGet, "https://mail.example.test/.well-known/security.txt", nil)
	w := httptest.NewRecorder()
	s.handleSecurityTxt(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("security.txt status = %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{
		"Contact: https://github.com/webappsgo/postelyra/security/advisories/new",
		"Contact: https://mail.example.test/server/contact?security_id=",
		"Policy: https://mail.example.test/server/security/policy",
		"Expires: ",
		"Preferred-Languages: en, es, fr, ar, de, it",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("security.txt body missing %q: %s", want, body)
		}
	}
	if got := w.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Errorf("security.txt content type = %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "public, max-age=3600" {
		t.Errorf("security.txt cache policy = %q", got)
	}
}

func TestSecurityReportPreviousEncryptionKeyFallbackMigratesBodyAndContact(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	currentKey := []byte(strings.Repeat("k", 32))
	previousKey := []byte(strings.Repeat("p", 32))
	s.cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(currentKey)
	previousKeyEncoded := base64.StdEncoding.EncodeToString(previousKey)
	wrappedPreviousKey, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, previousKeyEncoded)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrappedPreviousKey,
		"encryption_key_previous_until": now.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(t.Context(), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	const trackingID = "sec_previouskey000001"
	bodyPlain := []byte(`{"summary":"encrypted report body"}`)
	contactPlain := []byte(`{"email":"researcher@example.test"}`)
	bodyEncrypted, err := encryptSecurityValue(previousKey, bodyPlain)
	if err != nil {
		t.Fatal(err)
	}
	contactEncrypted, err := encryptSecurityValue(previousKey, contactPlain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO security_reports (tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,token_hash) VALUES (?,1,'high','mail','received',?,'aes-256-gcm',?,'token-hash')`, trackingID, bodyEncrypted, contactEncrypted); err != nil {
		t.Fatal(err)
	}
	gotBody, err := s.decryptSecurityReport(t.Context(), trackingID, "aes-256-gcm", bodyEncrypted)
	if err != nil || string(gotBody) != string(bodyPlain) {
		t.Fatalf("decrypt previous-key report body = %q, error=%v", gotBody, err)
	}
	gotContact, err := s.decryptStoredSecurityValue(t.Context(), trackingID, "contact_enc", contactEncrypted)
	if err != nil || string(gotContact) != string(contactPlain) {
		t.Fatalf("decrypt previous-key report contact = %q, error=%v", gotContact, err)
	}
	var migratedBody, migratedContact []byte
	if err := testServerStore(t, db).QueryRow(`SELECT body_enc,contact_enc FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&migratedBody, &migratedContact); err != nil {
		t.Fatal(err)
	}
	for field, ciphertext := range map[string][]byte{"body_enc": migratedBody, "contact_enc": migratedContact} {
		plaintext, err := decryptSecurityValue(currentKey, ciphertext)
		if err != nil {
			t.Fatalf("migrated %s does not use the current key: %v", field, err)
		}
		wipeBytes(plaintext)
	}
	wipeBytes(gotBody)
	wipeBytes(gotContact)
}

func TestSecurityTxtLanguagePreferenceOmitsSingleLanguageAndAnonymityNetworks(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	s.cfg.Server.I18n.Supported = []string{"fr"}
	s.cfg.Server.I18n.DefaultLanguage = "fr"
	request := httptest.NewRequest(http.MethodGet, "https://mail.example.test/.well-known/security.txt", nil)
	response := httptest.NewRecorder()
	s.handleSecurityTxt(response, request)
	if strings.Contains(response.Body.String(), "Preferred-Languages:") {
		t.Fatalf("single configured language was published: %s", response.Body.String())
	}
	s.cfg.Server.I18n.Supported = []string{"en", "fr"}
	request = httptest.NewRequest(http.MethodGet, "https://mail.example.test/.well-known/security.txt", nil)
	request.Host = "postelyraexample.onion"
	response = httptest.NewRecorder()
	s.handleSecurityTxt(response, request)
	if strings.Contains(response.Body.String(), "Preferred-Languages:") {
		t.Fatalf("Tor request published language preferences: %s", response.Body.String())
	}
}

func TestSecurityResearcherLanguagePrecedence(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	s.cfg.Server.I18n.DefaultLanguage = "de"
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	if got := securityResearcherLanguage(s.cfg, request); got != "de" {
		t.Fatalf("default researcher language = %q, want de", got)
	}
	request.Header.Set("Accept-Language", "es-MX,fr;q=0.8")
	if got := securityResearcherLanguage(s.cfg, request); got != "es" {
		t.Fatalf("Accept-Language researcher language = %q, want es", got)
	}
	request.AddCookie(&http.Cookie{Name: "lang", Value: "it"})
	if got := securityResearcherLanguage(s.cfg, request); got != "it" {
		t.Fatalf("cookie researcher language = %q, want it", got)
	}
}

func TestSecurityReportEncryptionReviewStatusAndDisclosureAcknowledgment(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	securityID, err := s.securityIDAt(time.Now().UTC().Unix() / securityIDWindowSeconds)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{
		"security_id": securityID, "name": "Researcher <script>", "email": "researcher@example.test",
		"component": "web panel", "endpoint": "/server/login", "severity": "high",
		"summary": "Stored XSS in profile label", "steps": "Submit a crafted label.",
		"impact": "An admin may run attacker-controlled markup.", "suggested_fix": "Escape output.",
		"credit_preference": "name", "cve_requested": "false",
	}
	reportRequest := httptest.NewRequest(http.MethodPost, "https://mail.example.test/server/contact", nil)
	reportRequest.Header.Set("Accept-Language", "fr-CA")
	trackingID, notified, err := s.storeSecurityReport(t.Context(), reportRequest, fields)
	if err != nil {
		t.Fatalf("storeSecurityReport: %v", err)
	}
	apiList := httptest.NewRecorder()
	apiListRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports", nil)
	s.router.ServeHTTP(apiList, apiListRequest)
	if apiList.Code != http.StatusUnauthorized {
		t.Fatalf("security report API route/auth status = %d %s", apiList.Code, compactJSONBody(apiList.Body.Bytes()))
	}
	metadataList := httptest.NewRecorder()
	s.handleSecurityReportsAPI(metadataList, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports?limit=1", nil))
	if metadataList.Code != http.StatusOK || strings.Contains(metadataList.Body.String(), fields["summary"]) || strings.Contains(metadataList.Body.String(), fields["email"]) || strings.Contains(metadataList.Body.String(), "body_enc") {
		t.Fatalf("security report API list exposed content or failed: %d %s", metadataList.Code, compactJSONBody(metadataList.Body.Bytes()))
	}
	outOfRange := httptest.NewRecorder()
	s.handleSecurityReportsAPI(outOfRange, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports?page=2&limit=1", nil))
	if outOfRange.Code != http.StatusUnprocessableEntity {
		t.Fatalf("security report API out-of-range page = %d %s", outOfRange.Code, compactJSONBody(outOfRange.Body.Bytes()))
	}
	if notified {
		t.Fatal("report notification was marked delivered without configured administrators")
	}
	var researcherLanguage string
	if err := testServerStore(t, db).QueryRow(`SELECT researcher_language FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&researcherLanguage); err != nil || researcherLanguage != "fr" {
		t.Fatalf("stored researcher language = %q, err=%v", researcherLanguage, err)
	}
	var encrypted []byte
	var algorithm string
	if err := testServerStore(t, db).QueryRow(`SELECT body_enc,body_alg FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&encrypted, &algorithm); err != nil {
		t.Fatal(err)
	}
	if algorithm != "aes-256-gcm" || strings.Contains(string(encrypted), fields["summary"]) || strings.Contains(string(encrypted), fields["email"]) {
		t.Fatalf("report was not encrypted at rest: algorithm=%q", algorithm)
	}
	plain, err := s.decryptSecurityReport(t.Context(), trackingID, algorithm, encrypted)
	if err != nil {
		t.Fatalf("decrypt stored report: %v", err)
	}
	if !strings.Contains(string(plain), fields["summary"]) || !strings.Contains(string(plain), `\u003cscript\u003e`) {
		t.Fatalf("decrypted report content is missing: %s", plain)
	}

	const statusToken = "one-time-status-token"
	tokenHash := sha256.Sum256([]byte(statusToken))
	if _, err := testServerStore(t, db).Exec(`UPDATE security_reports SET token_hash=? WHERE tracking_id=?`, hex.EncodeToString(tokenHash[:]), trackingID); err != nil {
		t.Fatal(err)
	}
	statusURL := "/server/security/report/" + trackingID + "?token=" + url.QueryEscape(statusToken)
	status := httptest.NewRecorder()
	statusRequest := httptest.NewRequest(http.MethodGet, statusURL, nil)
	statusRequest.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(status, statusRequest)
	if status.Code != http.StatusOK || !strings.Contains(compactJSONBody(status.Body.Bytes()), "Received") {
		t.Fatalf("public status response = %d %s", status.Code, compactJSONBody(status.Body.Bytes()))
	}
	replay := httptest.NewRecorder()
	s.router.ServeHTTP(replay, httptest.NewRequest(http.MethodGet, statusURL, nil))
	if replay.Code != http.StatusNotFound {
		t.Fatalf("same-day status replay = %d, want 404", replay.Code)
	}
	if _, err := testServerStore(t, db).Exec(`UPDATE security_reports SET status=?,severity=?,researcher_comment=?,disclosure_date=?,cve_id=? WHERE tracking_id=?`, "received", "high", "Reviewed by triage.", "2026-12-31", "CVE-2026-1234", trackingID); err != nil {
		t.Fatal(err)
	}

	adminRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/reports/"+trackingID, nil)
	adminRequest.Header.Set("X-Test-Identity", "admin")
	adminRequest.Header.Set("Accept-Language", "es")
	adminRequest.Header.Set("Accept", "text/html")
	adminRequest.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	admin := httptest.NewRecorder()
	s.router.ServeHTTP(admin, adminRequest)
	if admin.Code != http.StatusOK || !strings.Contains(compactJSONBody(admin.Body.Bytes()), "researcher@example.test") || !strings.Contains(compactJSONBody(admin.Body.Bytes()), "Stored XSS") || !strings.Contains(compactJSONBody(admin.Body.Bytes()), "Reviewed by triage.") || !strings.Contains(compactJSONBody(admin.Body.Bytes()), "2026-12-31") || !strings.Contains(compactJSONBody(admin.Body.Bytes()), "CVE-2026-1234") || strings.Contains(compactJSONBody(admin.Body.Bytes()), "<script>") {
		t.Fatalf("admin report detail = %d %s", admin.Code, compactJSONBody(admin.Body.Bytes()))
	}
	missing := httptest.NewRecorder()
	missingRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/reports/missing-test-report", nil)
	missingRequest.Header.Set("X-Test-Identity", "admin")
	missingRequest.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(missing, missingRequest)
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "<!doctype html>") || !strings.Contains(missing.Body.String(), `lang="en"`) {
		t.Fatalf("missing report response = %d %s", missing.Code, compactJSONBody(missing.Body.Bytes()))
	}
	adminHTML := admin.Body.String()
	for _, want := range []string{`<!doctype html>`, `lang="es"`, `data-theme="dark"`, `id="navigation"`, `name="csrf_token"`, "Researcher"} {
		if !strings.Contains(adminHTML, want) {
			t.Errorf("admin report page missing %q", want)
		}
	}
	var storedReports int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&storedReports); err != nil || storedReports != 1 {
		t.Fatalf("security report before status update = %d, err=%v", storedReports, err)
	}

	update := func(statusValue string) *httptest.ResponseRecorder {
		form := url.Values{
			"csrf_token": {"csrf"}, "status": {statusValue}, "severity": {"high"},
			"researcher_comment": {"The issue is being addressed."}, "disclosure_date": {"2026-12-31"},
		}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/reports/"+trackingID, strings.NewReader(form.Encode()))
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		route := chi.NewRouteContext()
		if !s.router.Match(route, http.MethodPost, request.URL.Path) || route.URLParam("tracking_id") != trackingID {
			t.Fatalf("security report update route params = %q", route.URLParam("tracking_id"))
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := update("triaged"); response.Code != http.StatusSeeOther {
		t.Fatalf("triage update = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := update("disclosed"); response.Code != http.StatusSeeOther {
		t.Fatalf("disclosure update = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	thanks := httptest.NewRecorder()
	thanksRequest := httptest.NewRequest(http.MethodGet, "/server/security/thanks", nil)
	thanksRequest.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(thanks, thanksRequest)
	if thanks.Code != http.StatusOK || !strings.Contains(compactJSONBody(thanks.Body.Bytes()), "Researcher &lt;script&gt;") || strings.Contains(compactJSONBody(thanks.Body.Bytes()), "<script>") {
		t.Fatalf("public acknowledgment page = %d %s", thanks.Code, compactJSONBody(thanks.Body.Bytes()))
	}
	thanksAPI := httptest.NewRecorder()
	s.router.ServeHTTP(thanksAPI, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/thanks", nil))
	var thanksResponse struct {
		Data struct {
			Entries []struct {
				Credit string `json:"credit"`
				Year   string `json:"year"`
			} `json:"entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(thanksAPI.Body.Bytes(), &thanksResponse); err != nil {
		t.Fatalf("decode public acknowledgment API: %v", err)
	}
	if thanksAPI.Code != http.StatusOK || len(thanksResponse.Data.Entries) != 1 || thanksResponse.Data.Entries[0].Credit != "Researcher <script>" || thanksResponse.Data.Entries[0].Year != time.Now().UTC().Format("2006") {
		t.Fatalf("public acknowledgment API = %d %s", thanksAPI.Code, compactJSONBody(thanksAPI.Body.Bytes()))
	}
}
