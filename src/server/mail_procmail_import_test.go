package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestTranslateProcmailRecipesConvertsSafeLiteralRedirect(t *testing.T) {
	input := []byte(`:0
* ^From: *alerts@example\.test$
! ops@example.test
`)
	result, err := translateProcmailRecipes(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 1 || len(result.Unsupported) != 0 || !result.CanApply {
		t.Fatalf("import result = %+v", result)
	}
	for _, expected := range []string{`header :comparator "i;ascii-casemap" :is "From" "alerts@example.test"`, `redirect "ops@example.test";`, "stop;"} {
		if !strings.Contains(result.Sieve, expected) {
			t.Errorf("Sieve output %q does not contain %q", result.Sieve, expected)
		}
	}
}

func TestTranslateProcmailConvertsTildeToLiteralSieveMailbox(t *testing.T) {
	result, err := translateProcmailRecipes([]byte(":0\n* ^Subject: *malware$\n~\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 1 || len(result.Unsupported) != 0 || !result.CanApply {
		t.Fatalf("tilde mailbox conversion = %+v", result)
	}
	for _, expected := range []string{`header :comparator "i;ascii-casemap" :is "Subject" "malware"`, `fileinto "~";`, "stop;"} {
		if !strings.Contains(result.Sieve, expected) {
			t.Errorf("Sieve output %q does not contain %q", result.Sieve, expected)
		}
	}
}

func TestTranslateProcmailHonorsCaseSensitiveDFlag(t *testing.T) {
	result, err := translateProcmailRecipes([]byte(":0D\n* ^From: *alerts@example\\.test$\n! ops@example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 1 || len(result.Unsupported) != 0 || !result.CanApply {
		t.Fatalf("case-sensitive import result = %+v", result)
	}
	if !strings.Contains(result.Sieve, `header :comparator "i;octet" :is "From" "alerts@example.test"`) {
		t.Fatalf("case-sensitive Sieve output = %q", result.Sieve)
	}
}

func TestTranslateProcmailRejectsUnsupportedFlagsWithDFlag(t *testing.T) {
	result, err := translateProcmailRecipes([]byte(":0Dc:\n* ^From: *alerts@example\\.test$\n! ops@example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 0 || result.CanApply || result.Sieve != "" || len(result.Unsupported) != 1 || result.Unsupported[0].Code != "flags_lock" {
		t.Fatalf("unsupported flag import result = %+v", result)
	}
}

func TestTranslateProcmailRejectsImplicitLockFile(t *testing.T) {
	result, err := translateProcmailRecipes([]byte(":0:\n* ^From: *alerts@example\\.test$\n! ops@example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 0 || result.CanApply || result.Sieve != "" || len(result.Unsupported) != 1 || result.Unsupported[0].Code != "flags_lock" {
		t.Fatalf("implicit lock import result = %+v", result)
	}
}

func TestTranslateProcmailReportsCommandsWithoutExecutingThem(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	input := []byte(fmt.Sprintf(":0\n* ^Subject: *run$\n| touch %s\n", marker))
	result, err := translateProcmailRecipes(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 0 || len(result.Unsupported) != 1 || result.CanApply || result.Sieve != "" {
		t.Fatalf("import result = %+v", result)
	}
	if !strings.Contains(result.Unsupported[0].Reason, "other actions") || result.Unsupported[0].Line != 1 {
		t.Fatalf("unsupported recipe finding = %+v", result.Unsupported[0])
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("imported command created its marker: stat error = %v", err)
	}
}

func TestTranslateProcmailConvertsSafeHeaderSubstringRedirects(t *testing.T) {
	tests := []struct {
		name     string
		pattern  string
		wantTest string
	}{
		{
			name:     "spam status",
			pattern:  `* ^X-Spam-Status:.*YES`,
			wantTest: `header :comparator "i;ascii-casemap" :contains "X-Spam-Status" "YES"`,
		},
		{
			name:     "escaped star run",
			pattern:  `* ^X-Spam-Level:.*\*\*\*\*\*`,
			wantTest: `header :comparator "i;ascii-casemap" :contains "X-Spam-Level" "*****"`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := []byte(":0\n" + test.pattern + "\n! ops@example.test\n")
			result, err := translateProcmailRecipes(input)
			if err != nil {
				t.Fatal(err)
			}
			if result.Converted != 1 || len(result.Unsupported) != 0 || !result.CanApply {
				t.Fatalf("import result = %+v", result)
			}
			if !strings.Contains(result.Sieve, test.wantTest) {
				t.Fatalf("Sieve output %q does not contain %q", result.Sieve, test.wantTest)
			}
		})
	}
}

func TestTranslateProcmailConvertsSimpleWildcardSequences(t *testing.T) {
	tests := []struct {
		name     string
		pattern  string
		wantTest string
	}{
		{
			name:     "ordered substrings with an end anchor",
			pattern:  `* ^Subject:.*urgent.*billing$`,
			wantTest: `header :comparator "i;ascii-casemap" :matches "Subject" "*urgent*billing"`,
		},
		{
			name:     "ordered substrings without an end anchor",
			pattern:  `* ^Subject:.*token.*expired`,
			wantTest: `header :comparator "i;ascii-casemap" :matches "Subject" "*token*expired*"`,
		},
		{
			name:     "escaped glob character remains literal",
			pattern:  `* ^Subject:.*billing\*urgent$`,
			wantTest: `header :comparator "i;ascii-casemap" :matches "Subject" "*billing\\*urgent"`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := translateProcmailRecipes([]byte(":0\n" + test.pattern + "\n! ops@example.test\n"))
			if err != nil {
				t.Fatal(err)
			}
			if result.Converted != 1 || len(result.Unsupported) != 0 || !result.CanApply {
				t.Fatalf("wildcard sequence import = %+v", result)
			}
			if !strings.Contains(result.Sieve, test.wantTest) {
				t.Fatalf("Sieve output %q does not contain %q", result.Sieve, test.wantTest)
			}
		})
	}
}

func TestTranslateProcmailConvertsSimpleCharacterClassesWithOperatorWarning(t *testing.T) {
	result, err := translateProcmailRecipes([]byte(":0\n* ^Subject:.*[SPAM]\n! ops@example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 1 || !result.CanApply || len(result.Unsupported) != 0 || len(result.Warnings) != 1 || result.Warnings[0].Code != "broad_character_class" {
		t.Fatalf("character-class import result = %+v", result)
	}
	if !strings.Contains(result.Sieve, "header :comparator \"i;ascii-casemap\" :contains \"Subject\" [\"S\", \"P\", \"A\", \"M\"]") {
		t.Fatalf("character-class Sieve output = %q", result.Sieve)
	}
}

func TestTranslateProcmailPreservesNegatedAndCombinedConditionFlow(t *testing.T) {
	input := []byte("MAILDIR=$HOME/Maildir\nDEFAULT=$HOME/Maildir/new\n:0\n* ^X-Spam-Status:.*YES\n* !^Subject:.*urgent$\n! quarantine@example.test\n:0\n$DEFAULT\n")
	result, err := translateProcmailRecipes(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 2 || !result.CanApply || len(result.Unsupported) != 0 {
		t.Fatalf("combined-condition import result = %+v", result)
	}
	if !strings.Contains(result.Sieve, "if allof (\n  header :comparator \"i;ascii-casemap\" :contains \"X-Spam-Status\" \"YES\",\n  not header :comparator \"i;ascii-casemap\" :matches \"Subject\" \"*urgent\"\n)") {
		t.Fatalf("combined and negated conditions were not preserved: %q", result.Sieve)
	}
	if strings.Count(result.Sieve, "stop;") != 2 || !strings.Contains(result.Sieve, "redirect \"quarantine@example.test\";\nstop;\n}\n\nkeep;\nstop;") {
		t.Fatalf("unmatched first recipe must continue to the default keep rule: %q", result.Sieve)
	}
}

func TestTranslateProcmailEscapesSieveStringsAndDeduplicatesCharacterClasses(t *testing.T) {
	result, err := translateProcmailRecipes([]byte(":0\n* ^Subject: *say \"hello\"$\n! ops@example.test\n:0\n* ^Subject:.*[SPS]\n! spam@example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 2 || !result.CanApply || len(result.Unsupported) != 0 || len(result.Warnings) != 1 {
		t.Fatalf("escaped-string and character-class result = %+v", result)
	}
	for _, expected := range []string{`header :comparator "i;ascii-casemap" :is "Subject" "say \"hello\""`, `header :comparator "i;ascii-casemap" :contains "Subject" ["S", "P"]`} {
		if !strings.Contains(result.Sieve, expected) {
			t.Errorf("Sieve output %q does not contain %q", result.Sieve, expected)
		}
	}
}

func TestTranslateProcmailRejectsEmptyClassesAndContinuedConditions(t *testing.T) {
	for _, input := range []string{
		":0\n* ^Subject:.*[]\n! ops@example.test\n",
		":0\n* ^Subject:.*urgent\\\n billing$\n! ops@example.test\n",
	} {
		result, err := translateProcmailRecipes([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		if result.Converted != 0 || result.CanApply || result.Sieve != "" || len(result.Unsupported) == 0 {
			t.Errorf("unsupported class or continued condition was accepted: %+v", result)
		}
	}
}

func TestTranslateProcmailRejectsCharacterClassRangesAndNegation(t *testing.T) {
	for _, class := range []string{"[A-Z]", "[^SPAM]", "[SP-AM]"} {
		result, err := translateProcmailRecipes([]byte(":0\n* ^Subject:.*" + class + "\n! ops@example.test\n"))
		if err != nil {
			t.Fatal(err)
		}
		if result.Converted != 0 || result.CanApply || result.Sieve != "" || len(result.Unsupported) != 1 || result.Unsupported[0].Code != "condition" {
			t.Errorf("unsupported character-class import for %q = %+v", class, result)
		}
	}
}

func TestTranslateProcmailConvertsMaildirRulesFromProductionStyleConfig(t *testing.T) {
	input := []byte(`DROPPRIVS=yes
SHELL=/bin/bash
ORGMAIL=$HOME/Maildir
MAILDIR=$HOME/Maildir
DEFAULT=$HOME/Maildir/new
JUNKDIR=$MAILDIR/.Junk/new
VIRUSDIR=$MAILDIR/.Junk/new
LOGFILE=/var/log/procmail.log

:0
* ^X-Amavis-Alert:.*INFECTED
$VIRUSDIR

:0
* ^X-Spam-Status:.*YES
$JUNKDIR

:0
* ^X-Spam-Flag:.*YES
$JUNKDIR

:0
* ^X-Spam-Level:.*\*\*\*\*\*
$JUNKDIR

:0
* ^Subject:.*[SPAM]
$JUNKDIR

:0
$DEFAULT
`)
	result, err := translateProcmailRecipes(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 6 || len(result.Unsupported) != 0 || len(result.Warnings) != 9 || !result.CanApply {
		t.Fatalf("production-style Procmail import result = %+v", result)
	}
	for _, expected := range []string{
		`require ["fileinto"];`,
		`header :comparator "i;ascii-casemap" :contains "X-Amavis-Alert" "INFECTED"`,
		`header :comparator "i;ascii-casemap" :contains "X-Spam-Status" "YES"`,
		`header :comparator "i;ascii-casemap" :contains "X-Spam-Flag" "YES"`,
		`header :comparator "i;ascii-casemap" :contains "X-Spam-Level" "*****"`,
		`fileinto "Spam";`,
		"keep;",
	} {
		if !strings.Contains(result.Sieve, expected) {
			t.Errorf("Sieve output %q does not contain %q", result.Sieve, expected)
		}
	}
}

func TestTranslateProcmailRejectsUnsafeFolderVariableExpansion(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	input := []byte(fmt.Sprintf("MAILDIR=$HOME/Maildir\nJUNKDIR=$(touch %q)\n:0\n* ^X-Spam-Status:.*YES\n$JUNKDIR\n", marker))
	result, err := translateProcmailRecipes(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.CanApply || result.Sieve != "" || len(result.Unsupported) != 2 || result.Unsupported[0].Code != "unsafe_setting" {
		t.Fatalf("unsafe folder expansion result = %+v", result)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("imported setting executed a command: stat error = %v", err)
	}
}

func TestTranslateProcmailRejectsUnsupportedSemanticsAndGlobalSyntax(t *testing.T) {
	input := []byte(`UNKNOWN_SETTING=value
:0 c:
* ^From: *alerts@example\.test$
! ops@example.test
:0
* ^Subject: *urgent$
! admin@example.test
`)
	result, err := translateProcmailRecipes(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 1 || len(result.Unsupported) != 2 || result.CanApply || result.Sieve != "" {
		t.Fatalf("import result = %+v", result)
	}
	if result.Unsupported[0].Line != 1 || result.Unsupported[1].Line != 2 {
		t.Fatalf("unsupported findings = %+v", result.Unsupported)
	}
}

func TestTranslateProcmailRejectsTrailingWhitespaceThatCanChangeMatching(t *testing.T) {
	input := []byte(":0\n* ^From: *alerts@example\\.test$ \n! ops@example.test\n")
	result, err := translateProcmailRecipes(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Converted != 0 || result.CanApply || result.Sieve != "" || len(result.Unsupported) != 1 || result.Unsupported[0].Code != "trailing_whitespace" {
		t.Fatalf("whitespace-sensitive recipe result = %+v", result)
	}
}

func TestTranslateProcmailEnforcesInputAndRecipeLimits(t *testing.T) {
	if _, err := translateProcmailRecipes([]byte(strings.Repeat("x", maxProcmailImportBytes+1))); err == nil {
		t.Fatal("oversized import was accepted")
	}
	var many strings.Builder
	for range maxProcmailRecipes + 1 {
		many.WriteString(":0\n! ops@example.test\n")
	}
	if _, err := translateProcmailRecipes([]byte(many.String())); err == nil {
		t.Fatal("import with too many recipes was accepted")
	}
}

func TestProcmailImportPagePreviewAndCSRF(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	get := httptest.NewRequest(http.MethodGet, "/server/administration/mail/migrations/procmail", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="recipes"`) || strings.Contains(response.Body.String(), "Recipes converted") {
		t.Fatalf("Procmail import page = %d %s", response.Code, response.Body.String())
	}

	source := ":0\n* ^From: *alerts@example\\.test$\n! ops@example.test\n"
	form := url.Values{"csrf_token": {"csrf"}, "recipes": {source}}
	post := httptest.NewRequest(http.MethodPost, get.URL.Path, strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	page := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(page, "Safe to apply") || !strings.Contains(page, "true</dd>") || !strings.Contains(page, "redirect") || !strings.Contains(page, "ops@example.test") {
		t.Fatalf("Procmail preview = %d %s", response.Code, response.Body.String())
	}

	post = httptest.NewRequest(http.MethodPost, get.URL.Path, strings.NewReader(url.Values{"recipes": {source}}.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	if response.Code != http.StatusForbidden {
		t.Fatalf("Procmail preview without CSRF = %d, want 403", response.Code)
	}
	queryPost := httptest.NewRequest(http.MethodPost, get.URL.Path+"?csrf_token=csrf&recipes="+url.QueryEscape(source), strings.NewReader(""))
	queryPost.Header.Set("X-Test-Identity", "admin")
	queryPost.Header.Set("Accept", "text/html")
	queryPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, queryPost)
	if response.Code != http.StatusForbidden {
		t.Fatalf("Procmail preview accepted CSRF values from query parameters: %d", response.Code)
	}
}

func TestProcmailImportPageDisclosesIgnoredSettings(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	input := "MAILDIR=$HOME/Maildir\nDEFAULT=$HOME/Maildir/new\n:0\n$DEFAULT\n"
	form := url.Values{"csrf_token": {"csrf"}, "recipes": {input}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/mail/migrations/procmail", strings.NewReader(form.Encode()))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Not imported") || !strings.Contains(body, "Procmail runtime and delivery settings are not copied into Sieve") {
		t.Fatalf("Procmail page hid ignored settings: status=%d body=%s", response.Code, body)
	}
}

func TestProcmailImportAPIIsAdminOnlyAndNeverAppliesInput(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	path := "/api/v1/server/administration/mail/migrations/procmail/preview"
	input, err := json.Marshal(procmailImportRequest{Source: ":0\n| id\n"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(input)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated Procmail API = %d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(input)))
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"can_apply": false`) || !strings.Contains(response.Body.String(), "file delivery, commands") {
		t.Fatalf("Procmail API preview = %d %s", response.Code, response.Body.String())
	}
}
