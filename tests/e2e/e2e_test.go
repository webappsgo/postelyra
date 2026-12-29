//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

const rawPlaceholderPattern = `\b[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+\b|\b(undefined|null|NaN|TODO)\b|\[object Object\]|\{\{|\}\}`

var rawPlaceholderPatternRE = regexp.MustCompile(`(?i)` + rawPlaceholderPattern)

func submitFormAndWaitForLoad(selector string) chromedp.Action {
	return chromedp.ActionFunc(func(ctx context.Context) error {
		loaded := make(chan struct{}, 1)
		chromedp.ListenTarget(ctx, func(event any) {
			if _, ok := event.(*page.EventLoadEventFired); ok {
				select {
				case loaded <- struct{}{}:
				default:
				}
			}
		})
		if err := chromedp.Click(selector).Do(ctx); err != nil {
			return err
		}
		select {
		case <-loaded:
			return nil
		case <-time.After(15 * time.Second):
			return fmt.Errorf("form submission did not load a response page")
		case <-ctx.Done():
			return ctx.Err()
		}
	})
}

func TestRawPlaceholderPattern(t *testing.T) {
	for _, test := range []struct {
		text string
		want bool
	}{
		{text: "financial settings", want: false},
		{text: "banana delivery", want: false},
		{text: "NaN", want: true},
		{text: "undefined", want: true},
		{text: "null", want: true},
		{text: "server.scheduler.title", want: true},
		{text: "TODO", want: true},
		{text: "{{ broken template }}", want: true},
		{text: "[object Object]", want: true},
	} {
		if got := rawPlaceholderPatternRE.MatchString(test.text); got != test.want {
			t.Errorf("rawPlaceholderPatternRE.MatchString(%q) = %t, want %t", test.text, got, test.want)
		}
	}
}

func TestPostelyraUserFlows(t *testing.T) {
	baseURL := strings.TrimRight(os.Getenv("BASE_URL"), "/")
	endpoint := os.Getenv("CHROME_ENDPOINT")
	setupToken := os.Getenv("SETUP_TOKEN")
	operatorToken := os.Getenv("OPERATOR_TOKEN")
	if baseURL == "" || endpoint == "" {
		t.Fatal("BASE_URL and CHROME_ENDPOINT are required")
	}
	if !regexp.MustCompile(`^adm_[A-Za-z0-9]{32}$`).MatchString(operatorToken) {
		t.Fatal("OPERATOR_TOKEN must contain a valid operator credential")
	}

	t.Run("tier1_ssr_pages_and_errors", func(t *testing.T) {
		for _, route := range []struct {
			path, title, content string
		}{
			{"/server/administration/setup", "Initial server setup", "Setup token"},
			{"/server/healthz", "postelyra", "Database"},
		} {
			request, err := http.NewRequest(http.MethodGet, baseURL+route.path, nil)
			if err != nil {
				t.Fatalf("GET %s: %v", route.path, err)
			}
			request.Header.Set("Accept", "text/html")
			request.Header.Set("User-Agent", "Mozilla/5.0")
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatalf("GET %s: %v", route.path, err)
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			_ = response.Body.Close()
			if readErr != nil {
				t.Fatalf("read %s: %v", route.path, readErr)
			}
			if response.StatusCode != http.StatusOK || !strings.Contains(string(body), route.title) || !strings.Contains(string(body), route.content) || !strings.Contains(string(body), "<title>") || !strings.Contains(string(body), `name="viewport"`) {
				t.Errorf("SSR route %s status=%d missing expected document content", route.path, response.StatusCode)
			}
		}
		request, err := http.NewRequest(http.MethodGet, baseURL+"/no-such-postelyra-page", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		request.Header.Set("User-Agent", "Mozilla/5.0")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Errorf("unknown page status = %d, want 404", response.StatusCode)
		}
		for _, language := range []struct{ code, expected string }{{"en", `lang="en"`}, {"es", `lang="es"`}} {
			request, err := http.NewRequest(http.MethodGet, baseURL+"/server/about?lang="+language.code, nil)
			if err != nil {
				t.Fatalf("GET localized about page: %v", err)
			}
			request.Header.Set("Accept", "text/html")
			request.Header.Set("User-Agent", "Mozilla/5.0")
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatalf("GET localized about page (%s): %v", language.code, err)
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			_ = response.Body.Close()
			if readErr != nil {
				t.Fatalf("read localized about page (%s): %v", language.code, readErr)
			}
			if response.StatusCode != http.StatusOK || !strings.Contains(string(body), language.expected) {
				t.Errorf("localized about page (%s) status=%d missing %q", language.code, response.StatusCode, language.expected)
			}
		}
	})

	ctx, cancel := chromedp.NewRemoteAllocator(context.Background(), endpoint)
	defer cancel()
	ctx, cancel = context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()

	setupComplete := false
	t.Run("tier2_no_javascript_setup_registration_org_domain_mailbox", func(t *testing.T) {
		browser, stop := chromedp.NewContext(ctx)
		defer stop()
		var page, title string
		if err := chromedp.Run(browser,
			emulation.SetScriptExecutionDisabled(true),
			chromedp.Navigate(baseURL+"/server/administration/setup"),
			chromedp.Title(&title),
			chromedp.OuterHTML("html", &page),
		); err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{`id="setup_token"`, "Verify token"} {
			if !strings.Contains(page, expected) {
				t.Errorf("no-JS setup page lacks %q", expected)
			}
		}
		if title == "" {
			t.Error("no-JS setup page has no title")
		}
		// Native browser validation prevents an empty setup-token POST.
		var valid bool
		if err := chromedp.Run(browser, chromedp.Evaluate(`document.querySelector('form[action="/server/administration/setup"]') !== null && !document.querySelector('input[name="setup_token"]').checkValidity() && !document.querySelector('input[name="csrf_token"]')`, &valid)); err != nil {
			t.Fatal(err)
		}
		if !valid {
			t.Error("setup form does not require its token without JavaScript")
		}
		if err := chromedp.Run(browser,
			chromedp.Navigate(baseURL+"/server/about?lang=es"),
			chromedp.Evaluate(`document.documentElement.lang`, &title),
			chromedp.OuterHTML("html", &page),
		); err != nil {
			t.Fatal(err)
		}
		if title != "es" || !strings.Contains(page, "Acerca de") {
			t.Errorf("no-JavaScript language selection did not render Spanish (lang=%q)", title)
		}
		if err := chromedp.Run(browser, chromedp.Navigate(baseURL+"/server/administration/setup")); err != nil {
			t.Fatal(err)
		}
		if setupToken == "" {
			t.Skip("setup flow requires a pending first-run setup token")
		}
		// Verify the setup token through the browser with JavaScript disabled.
		if err := chromedp.Run(browser,
			chromedp.SendKeys(`input[name="setup_token"]`, setupToken),
			chromedp.Click(`form[action="/server/administration/setup"] button[type="submit"]`),
			chromedp.WaitVisible(`input[name="password"]`),
		); err != nil {
			t.Fatal(err)
		}
		if err := chromedp.Run(browser,
			chromedp.SetValue(`input[name="username"]`, "steward"),
			chromedp.SetValue(`input[name="email"]`, "admin@example.test"),
			chromedp.SetValue(`input[name="password"]`, "Postelyra-E2E-Password-2026"),
			chromedp.SetValue(`input[name="confirm_password"]`, "Postelyra-E2E-Password-2026"),
			chromedp.Click(`form[action="/server/administration/setup/account"] button[type="submit"]`),
			chromedp.WaitVisible(`form[action="/server/administration/setup/token"]`),
		); err != nil {
			t.Fatal(err)
		}
		if err := chromedp.Run(browser,
			chromedp.Click(`form[action="/server/administration/setup/token"] button[type="submit"]`),
			chromedp.WaitVisible(`#api-token-value`),
			chromedp.Click(`#setup-token-ack`),
			chromedp.Click(`form[action="/server/administration/setup/config"] button[type="submit"]`),
			chromedp.WaitVisible(`input[name="app_name"]`),
			chromedp.Click(`form[action="/server/administration/setup/config"] button[type="submit"]`),
			chromedp.WaitVisible(`input[name="backup_encryption_password"]`),
			chromedp.Click(`form[action="/server/administration/setup/security"] button[type="submit"]`),
			chromedp.WaitVisible(`select[name="https_mode"]`),
			chromedp.ActionFunc(func(ctx context.Context) error {
				var enabled bool
				if err := chromedp.Evaluate(`document.querySelector('input[type="checkbox"][name="enable_multi_user"]')?.checked || false`, &enabled).Do(ctx); err != nil {
					return err
				}
				if !enabled {
					return chromedp.Click(`input[type="checkbox"][name="enable_multi_user"]`).Do(ctx)
				}
				return nil
			}),
			chromedp.Click(`form[action="/server/administration/setup/services"] button[type="submit"]`),
			chromedp.WaitVisible(`#setup-review-heading`),
			chromedp.Click(`form[action="/server/administration/setup/complete"] button[type="submit"]`),
			chromedp.Sleep(500*time.Millisecond),
			chromedp.Location(&page),
		); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(page, "/server/auth/login") {
			t.Fatalf("no-JS setup did not finish at the login page: %s", page)
		}
		if err := chromedp.Run(browser,
			chromedp.SetValue(`input[name="username"]`, "steward"),
			chromedp.SetValue(`input[name="password"]`, "Postelyra-E2E-Password-2026"),
			chromedp.Click(`form[action="/server/auth/login"] button[type="submit"]`),
			chromedp.Sleep(500*time.Millisecond),
			chromedp.Location(&page),
		); err != nil {
			t.Fatalf("no-JavaScript administrator login failed: %v", err)
		}
		if !strings.Contains(page, "/server/administration") {
			t.Fatalf("no-JavaScript administrator login did not open administration: %s", page)
		}
		checkBrowserPageInventory(t, browser, baseURL, pageInventoryPathsForIdentity(pageInventoryPaths(t), "admin"), false, operatorToken)
		userBrowser, stopUserBrowser := chromedp.NewContext(ctx, chromedp.WithNewBrowserContext())
		defer stopUserBrowser()
		if err := chromedp.Run(userBrowser,
			emulation.SetScriptExecutionDisabled(true),
			network.Enable(),
			chromedp.Navigate(baseURL+"/server/auth/register"),
			chromedp.Click(`form[action="/server/consent"] button[name="choice"][value="decline"]`),
			chromedp.Sleep(500*time.Millisecond),
			chromedp.SetValue(`input[name="username"]`, "e2e-mail-user"),
			chromedp.SetValue(`input[name="email"]`, "e2e-mail-user@example.test"),
			chromedp.SetValue(`input[name="password"]`, "Postelyra-E2E-User-Password-2026"),
		); err != nil {
			t.Fatalf("prepare no-JavaScript registration: %v", err)
		}
		registrationCtx, cancelRegistration := context.WithTimeout(userBrowser, 30*time.Second)
		err := chromedp.Run(registrationCtx,
			chromedp.Click(`form[action="/server/auth/register"] button[type="submit"]`),
			chromedp.WaitVisible(`main .section-card > .alert[role="status"]`),
		)
		cancelRegistration()
		if err != nil {
			t.Fatalf("no-JavaScript user registration failed: %v", err)
		}
		var registrationBody string
		if err := chromedp.Run(userBrowser, chromedp.Evaluate(`document.body?.innerText || ''`, &registrationBody)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(registrationBody, "Registration accepted") {
			var registrationURL, registrationTitle string
			_ = chromedp.Run(userBrowser, chromedp.Location(&registrationURL), chromedp.Title(&registrationTitle))
			t.Fatalf("no-JavaScript registration did not succeed (URL=%q title=%q): %s", registrationURL, registrationTitle, strings.TrimSpace(registrationBody))
		}
		if err := chromedp.Run(userBrowser,
			chromedp.Navigate(baseURL+"/server/auth/login"),
			chromedp.SetValue(`input[name="username"]`, "e2e-mail-user"),
			chromedp.SetValue(`input[name="password"]`, "Postelyra-E2E-User-Password-2026"),
			chromedp.Click(`form[action="/server/auth/login"] button[type="submit"]`),
			chromedp.Sleep(500*time.Millisecond),
		); err != nil {
			t.Fatalf("no-JavaScript user login failed: %v", err)
		}
		var userLocation, userBody string
		if err := chromedp.Run(userBrowser,
			chromedp.Location(&userLocation),
			chromedp.Evaluate(`document.body?.innerText || ''`, &userBody),
		); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(userLocation, "/users") {
			t.Fatalf("no-JavaScript login did not open the user account (URL=%q): %s", userLocation, strings.TrimSpace(userBody))
		}
		if err := chromedp.Run(userBrowser, chromedp.Navigate(baseURL+"/orgs/new")); err != nil {
			t.Fatalf("open no-JavaScript organization form: %v", err)
		}
		var organizationForm bool
		if err := chromedp.Run(userBrowser, chromedp.Evaluate(`Boolean(document.querySelector('form[action="/orgs/new"]'))`, &organizationForm)); err != nil {
			t.Fatal(err)
		}
		if !organizationForm {
			var organizationLocation, body string
			_ = chromedp.Run(userBrowser, chromedp.Location(&organizationLocation), chromedp.Evaluate(`document.body?.innerText || ''`, &body))
			t.Fatalf("no-JavaScript organization form is unavailable at %q: %s", organizationLocation, strings.TrimSpace(body))
		}
		if err := chromedp.Run(userBrowser,
			chromedp.SetValue(`input[name="name"]`, "E2E Mail Organization"),
			chromedp.SetValue(`input[name="slug"]`, "e2e-mail-org"),
			chromedp.Click(`form[action="/orgs/new"] button[type="submit"]`),
			chromedp.Sleep(500*time.Millisecond),
		); err != nil {
			t.Fatalf("no-JavaScript organization creation failed: %v", err)
		}
		var organizationURL, organizationBody string
		if err := chromedp.Run(userBrowser,
			chromedp.Location(&organizationURL),
			chromedp.Evaluate(`document.body?.innerText || ''`, &organizationBody),
		); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(organizationURL, "/orgs/e2e-mail-org") {
			t.Fatalf("no-JavaScript organization creation did not succeed (URL=%q): %s", organizationURL, strings.TrimSpace(organizationBody))
		}
		if err := chromedp.Run(userBrowser, chromedp.Navigate(baseURL+"/orgs/e2e-mail-org/mail/domains")); err != nil {
			t.Fatalf("open no-JavaScript organization domain form: %v", err)
		}
		var domainForm bool
		if err := chromedp.Run(userBrowser, chromedp.Evaluate(`Boolean(document.querySelector('form[action="/orgs/e2e-mail-org/mail/domains"]'))`, &domainForm)); err != nil {
			t.Fatal(err)
		}
		if !domainForm {
			var body string
			_ = chromedp.Run(userBrowser, chromedp.Evaluate(`document.body?.innerText || ''`, &body))
			t.Fatalf("no-JavaScript organization domain form is unavailable: %s", strings.TrimSpace(body))
		}
		if err := chromedp.Run(userBrowser,
			chromedp.SetValue(`select[name="operation"]`, "create"),
			chromedp.SetValue(`input[name="domain"]`, "e2e-mail.example.test"),
			chromedp.SetValue(`input[name="description"]`, "E2E test domain"),
			submitFormAndWaitForLoad(`form[action="/orgs/e2e-mail-org/mail/domains"] button[type="submit"]`),
		); err != nil {
			t.Fatalf("no-JavaScript organization domain creation failed: %v", err)
		}
		var domainURL, domainPage string
		if err := chromedp.Run(userBrowser, chromedp.Location(&domainURL), chromedp.Evaluate(`document.body?.innerText || ''`, &domainPage)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(domainPage, "e2e-mail.example.test") {
			t.Fatalf("no-JavaScript organization domain creation did not render its result (URL=%q): %s", domainURL, strings.TrimSpace(domainPage))
		}
		if err := chromedp.Run(userBrowser, chromedp.Navigate(baseURL+"/orgs/e2e-mail-org/mailboxes")); err != nil {
			t.Fatalf("open organization mailbox form after domain creation: %v", err)
		}
		var domainID string
		if err := chromedp.Run(userBrowser, chromedp.Evaluate(`document.querySelector('select[name="domain_id"] option[value]:not([value=""])')?.value || ''`, &domainID)); err != nil {
			t.Fatal(err)
		}
		if domainID == "" {
			var pageURL, pageBody string
			_ = chromedp.Run(userBrowser, chromedp.Location(&pageURL), chromedp.Evaluate(`document.body?.innerText || ''`, &pageBody))
			t.Fatalf("created organization mail domain is missing from the mailbox form (URL=%q): %s", pageURL, strings.TrimSpace(pageBody))
		}
		if err := chromedp.Run(userBrowser,
			chromedp.SetValue(`select[name="operation"]`, "create"),
			chromedp.SetValue(`select[name="domain_id"]`, domainID),
			chromedp.SetValue(`input[name="email"]`, "mailbox@e2e-mail.example.test"),
			chromedp.SetValue(`input[name="password"]`, "Mail-E2E-Password-2026"),
			chromedp.SetValue(`input[name="name"]`, "E2E Mailbox"),
			chromedp.SetValue(`input[name="quota_mb"]`, "100"),
			chromedp.SetValue(`select[name="enabled"]`, "true"),
			submitFormAndWaitForLoad(`form[action="/orgs/e2e-mail-org/mailboxes"] button[type="submit"]`),
		); err != nil {
			t.Fatalf("no-JavaScript mailbox creation failed: %v", err)
		}
		var mailboxBody, mailboxURL string
		if err := chromedp.Run(userBrowser, chromedp.Location(&mailboxURL), chromedp.Evaluate(`document.body?.innerText || ''`, &mailboxBody)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(mailboxBody, "mailbox@e2e-mail.example.test") {
			t.Fatalf("no-JavaScript mailbox creation did not render the saved mailbox (URL=%q): %s", mailboxURL, strings.TrimSpace(mailboxBody))
		}
		if err := chromedp.Run(userBrowser,
			chromedp.Navigate(baseURL+"/orgs/e2e-mail-org/aliases"),
			chromedp.SetValue(`select[name="domain_id"]`, domainID),
			chromedp.SetValue(`input[name="source"]`, "alias@e2e-mail.example.test"),
			chromedp.SetValue(`input[name="destination"]`, "mailbox@e2e-mail.example.test"),
			submitFormAndWaitForLoad(`form[action="/orgs/e2e-mail-org/aliases"] button[type="submit"]`),
		); err != nil {
			t.Fatalf("no-JavaScript alias creation failed: %v", err)
		}
		var aliasBody string
		if err := chromedp.Run(userBrowser, chromedp.Evaluate(`document.body?.innerText || ''`, &aliasBody)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(aliasBody, "alias@e2e-mail.example.test") || !strings.Contains(aliasBody, "mailbox@e2e-mail.example.test") {
			t.Fatalf("no-JavaScript alias creation was not rendered: %s", strings.TrimSpace(aliasBody))
		}
		if err := chromedp.Run(userBrowser,
			chromedp.Navigate(baseURL+"/orgs/e2e-mail-org/forwards"),
			chromedp.SetValue(`select[name="operation"]`, "create"),
			chromedp.SetValue(`select[name="mailbox_id"]`, "1"),
			chromedp.SetValue(`textarea[name="destinations"]`, "archive@example.test\nbackup@example.test"),
			chromedp.SetValue(`select[name="keep_local"]`, "true"),
			chromedp.SetValue(`select[name="enabled"]`, "true"),
			submitFormAndWaitForLoad(`form[action="/orgs/e2e-mail-org/forwards"] button[type="submit"]`),
		); err != nil {
			t.Fatalf("no-JavaScript forwarding creation failed: %v", err)
		}
		var forwardBody string
		if err := chromedp.Run(userBrowser, chromedp.Evaluate(`document.body?.innerText || ''`, &forwardBody)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(forwardBody, "archive@example.test") {
			t.Fatalf("no-JavaScript forwarding rule was not rendered: %s", strings.TrimSpace(forwardBody))
		}
		t.Run("tier1_ssr_saved_mailbox", func(t *testing.T) {
			var cookies []*network.Cookie
			err := chromedp.Run(userBrowser, chromedp.ActionFunc(func(ctx context.Context) error {
				var err error
				cookies, err = network.GetCookies().WithURLs([]string{baseURL}).Do(ctx)
				return err
			}))
			if err != nil {
				t.Fatalf("read browser session cookies: %v", err)
			}
			cookieValues := make([]string, 0, len(cookies))
			for _, cookie := range cookies {
				if cookie.Name != "" && cookie.Value != "" {
					cookieValues = append(cookieValues, cookie.Name+"="+cookie.Value)
				}
			}
			request, err := http.NewRequest(http.MethodGet, baseURL+"/orgs/e2e-mail-org/mailboxes", nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Accept", "text/html")
			request.Header.Set("User-Agent", "Mozilla/5.0")
			request.Header.Set("Cookie", strings.Join(cookieValues, "; "))
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatalf("GET saved mailbox SSR page: %v", err)
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			_ = response.Body.Close()
			if readErr != nil {
				t.Fatalf("read saved mailbox SSR page: %v", readErr)
			}
			if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "mailbox@e2e-mail.example.test") || !strings.Contains(string(body), "<title>") || !strings.Contains(string(body), `name="viewport"`) {
				t.Errorf("saved mailbox SSR status=%d missing the rendered mailbox or document metadata", response.StatusCode)
			}
		})
		setupComplete = true
	})

	t.Run("tier3_javascript_login_theme_and_responsive", func(t *testing.T) {
		if !setupComplete {
			t.Skip("setup must pass in the no-JavaScript tier before testing authenticated pages")
		}
		browser, stop := chromedp.NewContext(ctx)
		defer stop()
		var page, theme string
		var consoleErrors []string
		var failedRequests []string
		requestURLs := make(map[network.RequestID]string)
		listenCtx, stopListen := chromedp.NewContext(browser)
		defer stopListen()
		chromedp.ListenTarget(listenCtx, func(event interface{}) {
			switch event := event.(type) {
			case *runtime.EventExceptionThrown:
				consoleErrors = append(consoleErrors, fmt.Sprintf("%s at %s:%d:%d", event.ExceptionDetails.Error(), event.ExceptionDetails.URL, event.ExceptionDetails.LineNumber+1, event.ExceptionDetails.ColumnNumber+1))
			case *runtime.EventConsoleAPICalled:
				if event.Type == "error" || event.Type == "warning" {
					consoleErrors = append(consoleErrors, "console."+string(event.Type))
				}
			case *network.EventLoadingFailed:
				if !event.Canceled {
					failedRequests = append(failedRequests, fmt.Sprintf("request %s %s (%s): error=%q blocked=%q", event.RequestID, requestURLs[event.RequestID], event.Type, event.ErrorText, event.BlockedReason))
				}
			case *network.EventRequestWillBeSent:
				requestURLs[event.RequestID] = event.Request.URL
			case *network.EventResponseReceived:
				if event.Response != nil && event.Response.Status >= http.StatusBadRequest {
					switch event.Type {
					case network.ResourceTypeStylesheet, network.ResourceTypeImage, network.ResourceTypeFont,
						network.ResourceTypeScript, network.ResourceTypeXHR, network.ResourceTypeFetch:
						failedRequests = append(failedRequests, fmt.Sprintf("%s returned HTTP %d", event.Response.URL, event.Response.Status))
					}
				}
			}
		})
		if err := chromedp.Run(listenCtx,
			network.Enable(),
			chromedp.EmulateViewport(375, 812),
			chromedp.Navigate(baseURL+"/server/auth/login"),
			chromedp.SetValue(`input[name="username"]`, "steward"),
			chromedp.SetValue(`input[name="password"]`, "Postelyra-E2E-Password-2026"),
			chromedp.Click(`form[action="/server/auth/login"] button[type="submit"]`),
			chromedp.Sleep(500*time.Millisecond),
			chromedp.Location(&page),
			chromedp.Evaluate(`getComputedStyle(document.documentElement).getPropertyValue('--color-bg')`, &theme),
		); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(page, "/server/administration") {
			t.Errorf("successful login did not navigate to the administration page: %s", page)
		}
		if strings.TrimSpace(theme) == "" {
			t.Error("theme stylesheet did not apply at the mobile viewport")
		}
		checkHelpInstallAction(t, listenCtx, baseURL)
		if strings.Contains(page, "/server/administration") {
			var localizedLanguage, localizedBody string
			if err := chromedp.Run(listenCtx,
				chromedp.Navigate(baseURL+"/server/about?lang=es"),
				chromedp.Evaluate(`document.documentElement.lang`, &localizedLanguage),
				chromedp.Evaluate(`document.body?.innerText || ''`, &localizedBody),
			); err != nil {
				t.Errorf("full-browser Spanish language selection failed: %v", err)
			} else if localizedLanguage != "es" || !strings.Contains(localizedBody, "Acerca de") {
				t.Errorf("full-browser language selection did not render Spanish (lang=%q)", localizedLanguage)
			}
			if err := chromedp.Run(listenCtx, chromedp.Navigate(baseURL+"/server/administration")); err != nil {
				t.Errorf("return to admin after language check: %v", err)
			}
			allPages := pageInventoryPaths(t)
			checkBrowserPageInventory(t, listenCtx, baseURL, pageInventoryPathsForIdentity(allPages, "admin"), true, operatorToken)
			checkDebugErrorPage(t, listenCtx, baseURL, operatorToken)
			failures, visited, err := crawlInternalLinks(listenCtx, baseURL, []string{"/", "/server/administration"})
			if err != nil {
				t.Fatalf("internal-link crawl failed: %v", err)
			}
			t.Logf("internal-link crawl visited %d routes", visited)
			if len(failures) != 0 {
				t.Errorf("internal-link crawl found broken routes: %v", failures)
			}
			runBrowserStep := func(name string, actions ...chromedp.Action) error {
				stepCtx, cancel := context.WithTimeout(listenCtx, 20*time.Second)
				defer cancel()
				if err := chromedp.Run(stepCtx, actions...); err != nil {
					diagnosticCtx, diagnosticCancel := context.WithTimeout(listenCtx, 3*time.Second)
					defer diagnosticCancel()
					var location, title string
					_ = chromedp.Run(diagnosticCtx, chromedp.Location(&location), chromedp.Title(&title))
					return fmt.Errorf("%s (URL=%q title=%q): %w", name, location, title, err)
				}
				t.Logf("completed browser step: %s", name)
				return nil
			}
			for _, step := range []struct {
				name    string
				actions []chromedp.Action
			}{
				{name: "navigate to admin before logout", actions: []chromedp.Action{chromedp.Navigate(baseURL + "/server/administration")}},
				{name: "submit admin logout", actions: []chromedp.Action{chromedp.Click(`form[action="/server/auth/logout"] button[type="submit"]`), chromedp.Sleep(500 * time.Millisecond)}},
				{name: "open login page after logout", actions: []chromedp.Action{chromedp.Navigate(baseURL + "/server/auth/login")}},
				{name: "wait for login form after logout", actions: []chromedp.Action{chromedp.WaitVisible(`form[action="/server/auth/login"]`)}},
				{name: "fill regular-user login form", actions: []chromedp.Action{chromedp.SetValue(`input[name="username"]`, "e2e-mail-user"), chromedp.SetValue(`input[name="password"]`, "Postelyra-E2E-User-Password-2026")}},
				{name: "submit regular-user login", actions: []chromedp.Action{chromedp.Click(`form[action="/server/auth/login"] button[type="submit"]`), chromedp.WaitVisible(`.profile-menu > summary`), chromedp.Location(&page)}},
				{name: "open organization mailbox page", actions: []chromedp.Action{chromedp.Navigate(baseURL + "/orgs/e2e-mail-org/mailboxes")}},
			} {
				if err := runBrowserStep(step.name, step.actions...); err != nil {
					t.Fatalf("full-browser user login and mailbox navigation failed: %v", err)
				}
				if step.name == "submit regular-user login" && !strings.HasSuffix(page, "/users") {
					t.Fatalf("regular-user login redirected to %q; want the /users page", page)
				}
			}
			{
				checkBrowserPageInventory(t, listenCtx, baseURL, pageInventoryPathsForIdentity(allPages, "user"), true, operatorToken)
				var mailboxID string
				if err := chromedp.Run(listenCtx, chromedp.Evaluate(`document.querySelector('input[name="mailbox_id"]')?.value || '1'`, &mailboxID)); err != nil {
					t.Errorf("read mailbox form state: %v", err)
				} else if err := runBrowserStep("update organization mailbox",
					chromedp.SetValue(`select[name="operation"]`, "update"),
					chromedp.SetValue(`input[name="mailbox_id"]`, mailboxID),
					chromedp.SetValue(`select[name="domain_id"]`, `1`),
					chromedp.SetValue(`input[name="email"]`, "mailbox@e2e-mail.example.test"),
					chromedp.SetValue(`input[name="name"]`, "E2E Mailbox Updated"),
					chromedp.SetValue(`input[name="quota_mb"]`, "100"),
					chromedp.SetValue(`select[name="enabled"]`, "true"),
					submitFormAndWaitForLoad(`form[action="/orgs/e2e-mail-org/mailboxes"] button[type="submit"]`),
				); err != nil {
					t.Errorf("full-browser mailbox update failed: %v", err)
				} else {
					var updatedBody string
					if err := chromedp.Run(listenCtx, chromedp.Evaluate(`document.body?.innerText || ''`, &updatedBody)); err != nil {
						t.Errorf("read updated mailbox page: %v", err)
					} else if !strings.Contains(updatedBody, "E2E Mailbox Updated") {
						t.Errorf("full-browser mailbox update was not rendered: %s", strings.TrimSpace(updatedBody))
					}
				}
				var loggedOutURL string
				if err := runBrowserStep("log out user",
					chromedp.Click(`.profile-menu > summary`),
					chromedp.Click(`form[action="/server/auth/logout"] button[type="submit"]`),
					chromedp.Sleep(500*time.Millisecond),
					chromedp.Navigate(baseURL+"/users"),
					chromedp.Location(&loggedOutURL),
				); err != nil {
					t.Errorf("user logout flow failed: %v", err)
				} else if !strings.Contains(loggedOutURL, "/server/auth/login") {
					t.Errorf("logged-out user could still reach /users: final URL %s", loggedOutURL)
				}
			}
		}
		if len(consoleErrors) != 0 {
			t.Errorf("browser console errors: %v", consoleErrors)
		}
		if len(failedRequests) != 0 {
			t.Errorf("failed browser requests: %v", failedRequests)
		}
	})
}

func checkHelpInstallAction(t *testing.T, ctx context.Context, baseURL string) {
	t.Helper()
	var installControls int
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/about"),
		chromedp.Evaluate(`document.querySelectorAll("[data-install-action], .install-card").length`, &installControls),
	); err != nil {
		t.Errorf("inspect About for install UI: %v", err)
	} else if installControls != 0 {
		t.Errorf("About exposed install UI (controls=%d)", installControls)
	}

	var buttonCount int
	var initiallyHidden bool
	var installOutsideCard bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/server/help"),
		chromedp.Evaluate(`document.querySelectorAll("[data-install-action]").length`, &buttonCount),
		chromedp.Evaluate(`document.querySelector("[data-install-action]")?.hidden === true`, &initiallyHidden),
		chromedp.Evaluate(`Array.from(document.querySelectorAll("[data-install-action], .install-card")).some(node => !node.closest(".install-card"))`, &installOutsideCard),
	); err != nil {
		t.Errorf("inspect Help install action: %v", err)
		return
	}
	if buttonCount != 1 || !initiallyHidden {
		t.Errorf("Help install action count=%d hidden=%t, want one hidden button", buttonCount, initiallyHidden)
		return
	}
	if installOutsideCard {
		t.Errorf("Help has install UI outside its install card")
	}
	var installEventState struct {
		Canceled bool `json:"canceled"`
		Revealed bool `json:"revealed"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
  const event = new Event("beforeinstallprompt", { cancelable: true });
  event.prompt = () => { window.__postelyraInstallPrompted = true; return Promise.resolve(); };
  event.userChoice = Promise.resolve({ outcome: "dismissed" });
  window.dispatchEvent(event);
  return { canceled: event.defaultPrevented, revealed: !document.querySelector("[data-install-action]").hidden };
	})()`, &installEventState)); err != nil {
		t.Errorf("dispatch beforeinstallprompt in Help: %v", err)
		return
	}
	if !installEventState.Canceled || !installEventState.Revealed {
		t.Errorf("beforeinstallprompt canceled=%t revealed=%t, want true and true", installEventState.Canceled, installEventState.Revealed)
	}
	var prompted bool
	if err := chromedp.Run(ctx,
		chromedp.Click(`[data-install-action]`),
		chromedp.Evaluate(`Boolean(window.__postelyraInstallPrompted)`, &prompted),
		chromedp.Evaluate(`window.dispatchEvent(new Event("appinstalled")); document.querySelector("[data-install-action]").hidden`, &initiallyHidden),
	); err != nil {
		t.Errorf("click Help install action or dispatch appinstalled: %v", err)
	} else if !prompted || !initiallyHidden {
		t.Errorf("install prompted=%t hidden after appinstalled=%t, want true and true", prompted, initiallyHidden)
	}
}

func pageInventoryPaths(t *testing.T) []string {
	t.Helper()
	idea, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatalf("read IDEA.md page inventory: %v", err)
	}
	ai, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatalf("read AI.md admin page inventory: %v", err)
	}
	routes := markdownInventoryRoutes(string(idea), "### Page routes", "### API routes", 1)
	routes = append(routes, markdownInventoryRoutes(string(ai), "### Required Admin Pages", "#### Admin downloads", 0)...)
	routes = append(routes, "/debug/components", "/debug/error500")

	expansions := []struct {
		placeholder string
		values      []string
	}{
		{placeholder: "{kind}", values: []string{"oidc", "ldap", "saml"}},
		{placeholder: "{page}", values: []string{"about", "privacy", "contact", "help", "terms"}},
	}
	var expanded []string
	for _, route := range routes {
		values := []string{route}
		for _, expansion := range expansions {
			var next []string
			for _, candidate := range values {
				if !strings.Contains(candidate, expansion.placeholder) {
					next = append(next, candidate)
					continue
				}
				for _, value := range expansion.values {
					next = append(next, strings.ReplaceAll(candidate, expansion.placeholder, value))
				}
			}
			values = next
		}
		for _, candidate := range values {
			expanded = append(expanded, expandInventoryParameters(candidate))
		}
	}
	seen := make(map[string]struct{}, len(expanded))
	unique := make([]string, 0, len(expanded))
	for _, route := range expanded {
		if _, ok := seen[route]; ok {
			continue
		}
		seen[route] = struct{}{}
		unique = append(unique, route)
	}
	sort.Strings(unique)
	if len(unique) == 0 {
		t.Fatal("IDEA.md and AI.md do not contain any page routes")
	}
	return unique
}

func markdownInventoryRoutes(markdown, start, stop string, routeCell int) []string {
	scanner := bufio.NewScanner(strings.NewReader(markdown))
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	inventory := false
	var routes []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == start {
			inventory = true
			continue
		}
		if inventory && line == stop {
			break
		}
		if !inventory || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if routeCell >= len(cells) {
			continue
		}
		cell := strings.TrimSpace(cells[routeCell])
		startTick := strings.IndexByte(cell, '`')
		if startTick < 0 {
			continue
		}
		endTick := strings.IndexByte(cell[startTick+1:], '`')
		if endTick < 0 {
			continue
		}
		route := cell[startTick+1 : startTick+1+endTick]
		if strings.HasPrefix(route, "/") {
			routes = append(routes, route)
		}
	}
	return routes
}

func expandInventoryParameters(route string) string {
	values := map[string]string{
		"api_version": "v1", "admin_path": "administration", "admin_username": "steward",
		"domain": "missing.example.test", "slug": "missing-test-org", "token": "missing-test-token",
		"id": "0", "user_id": "0", "provider": "missing-test-provider", "type": "access",
		"tracking_id": "missing-test-report", "node": "missing-test-node", "node_id": "missing-test-node",
		"ip": "192.0.2.1", "breach_id": "0", "report_id": "missing-test-report",
		"task_id": "missing-test-task", "name": "welcome", "export_id": "missing-test-export",
		"passkey_id": "0", "member_id": "0", "invite_id": "missing-test-invite", "session_id": "missing-test-session",
	}
	placeholder := regexp.MustCompile(`\{([^}]+)\}`)
	return placeholder.ReplaceAllStringFunc(route, func(match string) string {
		key := strings.TrimSuffix(strings.TrimPrefix(match, "{"), "}")
		if value, ok := values[key]; ok {
			return value
		}
		return "missing-test-value"
	})
}

func checkBrowserPageInventory(t *testing.T, ctx context.Context, baseURL string, routes []string, fullLayout bool, operatorToken string) {
	t.Helper()
	if err := chromedp.Run(ctx, network.Enable()); err != nil {
		t.Fatalf("enable browser networking for page inventory: %v", err)
	}
	if fullLayout {
		axeScript, err := os.ReadFile("vendor/axe.min.js")
		if err != nil {
			t.Fatalf("read vendored axe-core script: %v", err)
		}
		axeDigest := sha256.Sum256(axeScript)
		if actual := hex.EncodeToString(axeDigest[:]); actual != "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c" {
			t.Fatalf("vendored axe-core SHA-256 = %s, expected pinned v4.14.1 asset", actual)
		}
		if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
			_, err := page.AddScriptToEvaluateOnNewDocument(string(axeScript)).Do(ctx)
			return err
		})); err != nil {
			t.Fatalf("install vendored axe-core script: %v", err)
		}
		const layoutShiftScript = `(() => {
  window.__postelyraCLS = 0;
  window.__postelyraCLSObserved = Boolean(window.PerformanceObserver && PerformanceObserver.supportedEntryTypes.includes('layout-shift'));
  if (!window.__postelyraCLSObserved) return;
  new PerformanceObserver(entries => {
    for (const entry of entries.getEntries()) {
      if (!entry.hadRecentInput) window.__postelyraCLS += entry.value;
    }
  }).observe({type: 'layout-shift', buffered: true});
})()`
		if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
			_, err := page.AddScriptToEvaluateOnNewDocument(layoutShiftScript).Do(ctx)
			return err
		})); err != nil {
			t.Fatalf("install layout-shift observer: %v", err)
		}
	}
	viewports := []struct{ width, height int }{{375, 812}}
	themes := []string{"dark"}
	if fullLayout {
		viewports = []struct{ width, height int }{
			{320, 640}, {767, 900}, {768, 1024}, {1920, 1080},
		}
		themes = []string{"dark", "light", "auto"}
	}
	for _, route := range routes {
		for _, theme := range themes {
			if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
				return network.SetCookie("theme", theme).WithURL(baseURL).Do(ctx)
			})); err != nil {
				t.Errorf("set %s theme before GET %s: %v", theme, route, err)
				continue
			}
			if err := setBrowserColorScheme(ctx, "dark"); err != nil {
				t.Errorf("set dark system color scheme for GET %s: %v", route, err)
				continue
			}
			var status int
			var title, lang, body, renderedTheme, background string
			var layoutShift float64
			var layoutShiftObserved bool
			headers := network.Headers{}
			if strings.HasPrefix(route, "/debug/") {
				headers["Authorization"] = "Bearer " + operatorToken
			}
			err := chromedp.Run(ctx,
				network.SetExtraHTTPHeaders(headers),
				chromedp.Navigate(baseURL+route),
				chromedp.Sleep(100*time.Millisecond),
				chromedp.Evaluate(`performance.getEntriesByType('navigation')[0]?.responseStatus || 0`, &status),
				chromedp.Title(&title),
				chromedp.Evaluate(`document.documentElement.lang || ''`, &lang),
				chromedp.Evaluate(`document.body?.innerText.trim() || ''`, &body),
				chromedp.Evaluate(`document.documentElement.className`, &renderedTheme),
				chromedp.Evaluate(`getComputedStyle(document.documentElement).getPropertyValue('--color-bg').trim()`, &background),
				chromedp.Evaluate(`window.__postelyraCLS || 0`, &layoutShift),
				chromedp.Evaluate(`window.__postelyraCLSObserved || false`, &layoutShiftObserved),
			)
			if err != nil {
				t.Errorf("GET %s failed in the browser (%s theme): %v", route, theme, err)
				continue
			}
			expectedStatus := inventoryExpectedStatus(route)
			if status == 0 || status >= http.StatusInternalServerError && status != expectedStatus {
				t.Errorf("GET %s returned HTTP %d (%s theme)", route, status, theme)
				continue
			}
			if status != expectedStatus {
				t.Errorf("GET %s returned HTTP %d, want %d (%s theme)", route, status, expectedStatus, theme)
				continue
			}
			if strings.TrimSpace(title) == "" || strings.TrimSpace(lang) == "" || strings.TrimSpace(body) == "" {
				t.Errorf("GET %s returned incomplete SSR HTML (%s theme; title=%q lang=%q)", route, theme, title, lang)
			}
			if route == "/server/docs/graphql" {
				var editorMounted, fallbackHidden bool
				if err := chromedp.Run(ctx,
					chromedp.Evaluate(`Boolean(document.querySelector("#graphiql-editor"))`, &editorMounted),
					chromedp.Evaluate(`document.querySelector("#graphql-query-form")?.hidden || false`, &fallbackHidden),
				); err != nil {
					t.Errorf("inspect GraphiQL mount: %v", err)
				} else if !editorMounted || !fallbackHidden {
					t.Errorf("GraphiQL interactive editor mounted=%t fallback hidden=%t", editorMounted, fallbackHidden)
				}
			}
			if fullLayout && (!layoutShiftObserved || layoutShift >= 0.1) {
				var layoutShiftDetails string
				_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify(performance.getEntriesByType('layout-shift').filter(entry => !entry.hadRecentInput).map(entry => ({value: entry.value, sources: (entry.sources || []).map(source => { const node = source.node; return {node: node ? node.tagName.toLowerCase() + (node.id ? '#' + node.id : '') + ([...node.classList].length ? '.' + [...node.classList].join('.') : ''), previous: source.previousRect, current: source.currentRect}; })})))`, &layoutShiftDetails))
				t.Errorf("GET %s layout shift score = %.3f (observer supported=%t), want < 0.1; shifts=%s", route, layoutShift, layoutShiftObserved, layoutShiftDetails)
			}
			assertPageMarkupConformance(t, ctx, route)
			if fullLayout && theme != "auto" {
				assertAxeNoViolations(t, ctx, route)
			}
			if !strings.Contains(renderedTheme, "theme-"+theme) {
				t.Errorf("GET %s did not render the %s theme class: %q", route, theme, renderedTheme)
			}
			wantBackground := "#282a36"
			if theme == "light" {
				wantBackground = "#ffffff"
			}
			if theme != "auto" && !strings.EqualFold(background, wantBackground) {
				t.Errorf("GET %s has %s background %q, want %s", route, theme, background, wantBackground)
			}
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.style.setProperty('overflow-x', 'visible', 'important'); document.body.style.setProperty('overflow-x', 'visible', 'important')`, nil)); err != nil {
				t.Errorf("disable overflow backstop for GET %s: %v", route, err)
			}
			for _, viewport := range viewports {
				if err := chromedp.Run(ctx,
					chromedp.EmulateViewport(int64(viewport.width), int64(viewport.height)),
				); err != nil {
					t.Errorf("set %dpx viewport for GET %s: %v", viewport.width, route, err)
					continue
				}
				var pageWidth, viewportWidth int
				if err := chromedp.Run(ctx,
					chromedp.Evaluate(`document.documentElement.scrollWidth`, &pageWidth),
					chromedp.Evaluate(`window.innerWidth`, &viewportWidth),
				); err != nil {
					t.Errorf("measure %dpx layout for GET %s: %v", viewport.width, route, err)
					continue
				}
				if viewportWidth > 0 && pageWidth > viewportWidth {
					t.Errorf("GET %s overflows %dpx viewport (%dpx document; %s theme)", route, viewport.width, pageWidth, theme)
				}
				var overflowing, smallTargets []string
				const layoutExpression = `(() => {
  document.documentElement.style.setProperty('overflow-x', 'visible', 'important');
  document.body.style.setProperty('overflow-x', 'visible', 'important');
  const visible = element => {
    const style = getComputedStyle(element);
    const rect = element.getBoundingClientRect();
    return style.display !== 'none' && style.visibility !== 'hidden' && Number(style.opacity) !== 0 && rect.width > 0 && rect.height > 0;
  };
  const overflow = [...document.querySelectorAll('body *')].filter(visible).filter(element => {
    const scroller = element.closest('.table-wrapper,.code-block');
    if (scroller && scroller !== element) return false;
    const rect = element.getBoundingClientRect();
    return rect.left < -1 || rect.right > window.innerWidth + 1;
  }).slice(0, 20).map(element => element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + '.' + [...element.classList].join('.'));
  const targets = window.innerWidth < 768 ? [...document.querySelectorAll('a,button,input:not([type="hidden"]),select,textarea,[role="button"],[role="switch"],[role="tab"],[role="radio"]')].filter(visible).filter(element => {
    const rect = element.getBoundingClientRect();
    return rect.width < 44 || rect.height < 44;
  }).slice(0, 20).map(element => element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + '.' + [...element.classList].join('.')) : [];
  return {overflow, targets};
})()`
				var layout struct {
					Overflow []string `json:"overflow"`
					Targets  []string `json:"targets"`
				}
				if err := chromedp.Run(ctx, chromedp.Evaluate(layoutExpression, &layout)); err != nil {
					t.Errorf("inspect %dpx layout for GET %s: %v", viewport.width, route, err)
				} else {
					overflowing, smallTargets = layout.Overflow, layout.Targets
					if len(overflowing) != 0 {
						t.Errorf("GET %s has elements outside the %dpx viewport: %v", route, viewport.width, overflowing)
					}
					if len(smallTargets) != 0 {
						t.Errorf("GET %s has touch targets below 44x44px at %dpx: %v", route, viewport.width, smallTargets)
					}
				}
				if route == "/debug/components" {
					assertComponentGallerySizeTokens(t, ctx, viewport.width)
				}
			}
			if fullLayout {
				if route == "/debug/components" {
					assertComponentGalleryStateCoverage(t, ctx)
				}
				assertNavigationDrawer(t, ctx, route)
			}
			if theme == "light" {
				if err := chromedp.Run(ctx,
					chromedp.EmulateViewport(320, 640),
					chromedp.Evaluate(`document.documentElement.style.setProperty('font-size', '200%', 'important')`, nil),
				); err != nil {
					t.Errorf("apply 200%% text zoom for GET %s: %v", route, err)
				} else {
					var zoomedWidth, zoomedViewport int
					if err := chromedp.Run(ctx,
						chromedp.Evaluate(`document.documentElement.scrollWidth`, &zoomedWidth),
						chromedp.Evaluate(`window.innerWidth`, &zoomedViewport),
					); err != nil {
						t.Errorf("measure 200%% text zoom for GET %s: %v", route, err)
					} else if zoomedWidth > zoomedViewport {
						var overflowing []string
						var ancestorWidths []string
						_ = chromedp.Run(ctx, chromedp.Evaluate(`Array.from(document.querySelectorAll('body *')).filter(element => { const rect = element.getBoundingClientRect(); return rect.left < -1 || rect.right > window.innerWidth + 1; }).slice(0, 12).map(element => { const rect = element.getBoundingClientRect(); return element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + '.' + [...element.classList].join('.') + ' [' + Math.round(rect.left) + '-' + Math.round(rect.right) + ' w' + Math.round(rect.width) + ' sw' + element.scrollWidth + ' cw' + element.clientWidth + ']'; })`, &overflowing))
						_ = chromedp.Run(ctx, chromedp.Evaluate(`(() => { let element = document.querySelector('.section-card--flush'); const ancestors = []; while (element && ancestors.length < 8) { const rect = element.getBoundingClientRect(); ancestors.push(element.tagName.toLowerCase() + '.' + [...element.classList].join('.') + ' [' + Math.round(rect.left) + '-' + Math.round(rect.right) + ' w' + Math.round(rect.width) + ']'); element = element.parentElement; } return ancestors; })()`, &ancestorWidths))
						t.Errorf("GET %s overflows %dpx viewport at 200%% text zoom (%dpx document): elements=%v ancestors=%v", route, zoomedViewport, zoomedWidth, overflowing, ancestorWidths)
					}
					if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.style.removeProperty('font-size')`, nil)); err != nil {
						t.Errorf("restore text size for GET %s: %v", route, err)
					}
				}
			}
			if theme == "auto" {
				for _, scheme := range []struct{ name, background string }{{"dark", "#282a36"}, {"light", "#ffffff"}} {
					if err := setBrowserColorScheme(ctx, scheme.name); err != nil {
						t.Errorf("change OS preference to %s on GET %s: %v", scheme.name, route, err)
						continue
					}
					var autoBackground string
					if err := chromedp.Run(ctx, chromedp.Evaluate(`getComputedStyle(document.documentElement).getPropertyValue('--color-bg').trim()`, &autoBackground)); err != nil {
						t.Errorf("read auto theme on GET %s: %v", route, err)
					} else if !strings.EqualFold(autoBackground, scheme.background) {
						t.Errorf("GET %s auto theme stayed %q after OS switched to %s; want %s", route, autoBackground, scheme.name, scheme.background)
					}
				}
			}
		}
		if fullLayout {
			localizedRoute := route
			separator := "?"
			if strings.Contains(localizedRoute, "?") {
				separator = "&"
			}
			localizedRoute += separator + "lang=ar"
			if err := chromedp.Run(ctx,
				chromedp.Navigate(baseURL+localizedRoute),
			); err != nil {
				t.Errorf("GET %s in Arabic failed: %v", route, err)
			} else {
				var language, direction string
				if err := chromedp.Run(ctx,
					chromedp.Evaluate(`document.documentElement.lang || ''`, &language),
					chromedp.Evaluate(`document.documentElement.dir || ''`, &direction),
				); err != nil {
					t.Errorf("read Arabic document direction for GET %s: %v", route, err)
				} else if language != "ar" || direction != "rtl" {
					t.Errorf("GET %s did not render Arabic RTL markup (lang=%q dir=%q)", route, language, direction)
				}
				assertPageMarkupConformance(t, ctx, route+"?lang=ar")
				assertAxeNoViolations(t, ctx, route+"?lang=ar")
				if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.style.setProperty('overflow-x', 'visible', 'important'); document.body.style.setProperty('overflow-x', 'visible', 'important')`, nil)); err != nil {
					t.Errorf("disable overflow backstop for Arabic GET %s: %v", route, err)
				}
				for _, viewport := range []struct{ width, height int }{{320, 640}, {375, 812}} {
					if err := chromedp.Run(ctx, chromedp.EmulateViewport(int64(viewport.width), int64(viewport.height))); err != nil {
						t.Errorf("set Arabic %dpx viewport for GET %s: %v", viewport.width, route, err)
						continue
					}
					var pageWidth, viewportWidth int
					if err := chromedp.Run(ctx,
						chromedp.Evaluate(`document.documentElement.scrollWidth`, &pageWidth),
						chromedp.Evaluate(`window.innerWidth`, &viewportWidth),
					); err != nil {
						t.Errorf("measure Arabic %dpx layout for GET %s: %v", viewport.width, route, err)
					} else if pageWidth > viewportWidth {
						t.Errorf("Arabic GET %s overflows %dpx viewport (%dpx document)", route, viewport.width, pageWidth)
					}
				}
			}
		}
	}
	t.Logf("checked %d inventoried SSR pages across %d theme modes and %d viewport widths", len(routes), len(themes), len(viewports))
}

func assertPageMarkupConformance(t *testing.T, ctx context.Context, route string) {
	t.Helper()
	var report struct {
		H1Count                 int            `json:"h1Count"`
		MainCount               int            `json:"mainCount"`
		SkipLinks               []string       `json:"skipLinks"`
		InlineStyles            []string       `json:"inlineStyles"`
		StyleElements           int            `json:"styleElements"`
		ExecutableScripts       []string       `json:"executableScripts"`
		EventAttributes         []string       `json:"eventAttributes"`
		PostFormsWithoutCSRF    []string       `json:"postFormsWithoutCSRF"`
		TablesWithoutHeader     []string       `json:"tablesWithoutHeader"`
		TablesWithoutWrapper    []string       `json:"tablesWithoutWrapper"`
		SkipTargetCounts        map[string]int `json:"skipTargetCounts"`
		BodyAttributes          []string       `json:"bodyAttributes"`
		InstallLeak             string         `json:"installLeak"`
		InstallControlsOutside  []string       `json:"installControlsOutside"`
		HeaderClassesMissingCSS []string       `json:"headerClassesMissingCSS"`
		BareChromeSelectors     []string       `json:"bareChromeSelectors"`
		FooterLinks             []string       `json:"footerLinks"`
		FooterDocsHref          string         `json:"footerDocsHref"`
		AdminFooterCount        int            `json:"adminFooterCount"`
		AdminFooterParts        []string       `json:"adminFooterParts"`
		AdminShell              bool           `json:"adminShell"`
		Language                string         `json:"language"`
		UnlabeledControls       []string       `json:"unlabeledControls"`
		EmptySelects            []string       `json:"emptySelects"`
		UnlabeledButtons        []string       `json:"unlabeledButtons"`
		ImagesWithoutAlt        []string       `json:"imagesWithoutAlt"`
		UntranslatedContent     []string       `json:"untranslatedContent"`
	}
	patternJSON, err := json.Marshal(rawPlaceholderPattern)
	if err != nil {
		t.Errorf("encode raw-placeholder pattern: %v", err)
		return
	}
	const expressionTemplate = `(() => {
  const controls = [...document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="reset"]):not([type="button"]):not([type="image"]), select, textarea')];
  const visible = element => {
    const style = getComputedStyle(element);
    const rect = element.getBoundingClientRect();
    return style.display !== 'none' && style.visibility !== 'hidden' && Number(style.opacity) !== 0 && rect.width > 0 && rect.height > 0;
  };
  const label = element => element.labels?.length || element.getAttribute('aria-label') || element.getAttribute('aria-labelledby');
  const text = document.body?.innerText || '';
  const raw = text.match(new RegExp(__RAW_PLACEHOLDER_PATTERN__, 'gi')) || [];
  const firstLinks = [...document.body.children].filter(element => element.matches('a[href]')).slice(0, 2).map(element => element.getAttribute('href'));
  const tableSelector = table => table.outerHTML.slice(0, 120);
  const headerNames = ['nav-checkbox', 'site-header', 'site-brand', 'nav-links', 'nav-toggle', 'site-header-actions', 'site-header-link', 'theme-toggle-form', 'theme-button', 'nav-panel', 'nav-close', 'nav-overlay'];
  const collectSelectors = rules => [...rules].flatMap(rule => {
    let nested = [];
    try { if (rule.cssRules) nested = collectSelectors(rule.cssRules); } catch {}
    return [...(rule.selectorText ? rule.selectorText.split(',').map(selector => selector.trim()) : []), ...nested];
  });
  const localSelectors = [...document.styleSheets].filter(sheet => !sheet.href || new URL(sheet.href).origin === location.origin).flatMap(sheet => {
    try { return collectSelectors(sheet.cssRules); }
    catch { return []; }
  });
  const usedHeaderNames = headerNames.filter(name => document.querySelector('.' + name));
  const installCard = document.querySelector('#install');
  const outsideInstall = installCard ? text.replace(installCard.innerText, '') : text;
  const installPattern = /\b(?:install(?:ed|ing|ation)?\s+(?:the\s+)?(?:app|web app|button|prompt)|how to install|add to (?:the )?home screen)\b/i;
  const installLeak = installPattern.test(outsideInstall) ? outsideInstall.match(/.{0,35}\b(?:install(?:ed|ing|ation)?\s+(?:the\s+)?(?:app|web app|button|prompt)|how to install|add to (?:the )?home screen)\b.{0,35}/i)?.[0] || 'app installation wording' : '';
  const installControlsOutside = [...document.querySelectorAll('[data-install-action]')].filter(control => !installCard?.contains(control)).map(control => control.outerHTML.slice(0, 120));
  const footerLinks = [...document.querySelectorAll('footer.site-footer a')].map(link => (link.innerText || link.getAttribute('aria-label') || '').trim()).filter(Boolean);
  const footerDocsHref = document.querySelector('footer.site-footer a[href="https://github.com/webappsgo/postelyra/tree/main/docs"]')?.getAttribute('href') || '';
  const adminFooter = document.querySelector('footer.admin-footer');
  return {
    h1Count: document.querySelectorAll('h1').length,
    mainCount: document.querySelectorAll('main').length,
    skipLinks: firstLinks,
    inlineStyles: [...document.querySelectorAll('[style]')].map(element => element.outerHTML.slice(0, 120)),
    styleElements: document.querySelectorAll('style').length,
    executableScripts: [...document.querySelectorAll('script:not([type="application/ld+json"])')].filter(script => (script.textContent || '').trim()).map(script => script.outerHTML.slice(0, 120)),
    eventAttributes: [...document.querySelectorAll('*')].flatMap(element => [...element.attributes].filter(attribute => /^on/i.test(attribute.name)).map(attribute => element.tagName.toLowerCase() + '[' + attribute.name + ']')),
    postFormsWithoutCSRF: [...document.querySelectorAll('form[method="post" i]')].filter(form => !form.querySelector('[name="csrf_token"]') && !(location.pathname.endsWith('/setup') && form.action.endsWith('/setup'))).map(form => form.outerHTML.slice(0, 160)),
    tablesWithoutHeader: [...document.querySelectorAll('table')].filter(table => !table.querySelector('thead')).map(tableSelector),
    tablesWithoutWrapper: [...document.querySelectorAll('table')].filter(table => !table.parentElement?.matches('.table-wrapper')).map(tableSelector),
    skipTargetCounts: {'#main-content': document.querySelectorAll('#main-content').length, '#navigation': document.querySelectorAll('#navigation').length},
    bodyAttributes: [...document.body.attributes].map(attribute => attribute.name),
    installLeak,
    installControlsOutside,
    headerClassesMissingCSS: usedHeaderNames.filter(name => !localSelectors.some(selector => selector.includes('.' + name))),
    bareChromeSelectors: localSelectors.filter(selector => /(^|[\s>+~,(])(?:header|footer|nav|main)(?=$|[\s>+~.#:[\]])/i.test(selector)),
    footerLinks,
    footerDocsHref,
    adminFooterCount: document.querySelectorAll('footer.admin-footer').length,
    adminFooterParts: adminFooter ? ['.admin-footer-content', '.admin-footer-version a', '.admin-footer-docs a', '.admin-footer-status'].filter(selector => adminFooter.querySelector(selector)) : [],
    adminShell: Boolean(document.querySelector('.page-admin-shell')),
    language: document.documentElement.lang || '',
    unlabeledControls: controls.filter(visible).filter(element => !label(element)).map(element => element.outerHTML.slice(0, 120)),
    emptySelects: [...document.querySelectorAll('select')].filter(select => visible(select) && (select.options.length === 0 || select.selectedIndex < 0)).map(select => select.outerHTML.slice(0, 120)),
    unlabeledButtons: [...document.querySelectorAll('button,[role="button"]')].filter(visible).filter(button => !(button.innerText || '').trim() && !button.getAttribute('aria-label') && !button.getAttribute('title')).map(button => button.outerHTML.slice(0, 120)),
    imagesWithoutAlt: [...document.querySelectorAll('img')].filter(image => !image.hasAttribute('alt')).map(image => image.outerHTML.slice(0, 120)),
    untranslatedContent: [...new Set(raw)].slice(0, 20)
  };
})()`
	expression := strings.Replace(expressionTemplate, "__RAW_PLACEHOLDER_PATTERN__", string(patternJSON), 1)
	if err := chromedp.Run(ctx, chromedp.Evaluate(expression, &report)); err != nil {
		t.Errorf("inspect rendered markup for %s: %v", route, err)
		return
	}
	if report.H1Count != 1 {
		t.Errorf("%s has %d h1 headings; want exactly one", route, report.H1Count)
	}
	if report.MainCount != 1 {
		t.Errorf("%s has %d main landmarks; want exactly one", route, report.MainCount)
	}
	if len(report.SkipLinks) < 2 || report.SkipLinks[0] != "#main-content" || report.SkipLinks[1] != "#navigation" {
		t.Errorf("%s starts with skip links %v; want main then navigation", route, report.SkipLinks)
	}
	if len(report.InlineStyles) != 0 || report.StyleElements != 0 || len(report.ExecutableScripts) != 0 || len(report.EventAttributes) != 0 {
		t.Errorf("%s violates no-inline-code policy: styles=%v style-elements=%d scripts=%v event-attributes=%v", route, report.InlineStyles, report.StyleElements, report.ExecutableScripts, report.EventAttributes)
	}
	if len(report.PostFormsWithoutCSRF) != 0 {
		t.Errorf("%s has POST forms without csrf_token: %v", route, report.PostFormsWithoutCSRF)
	}
	if len(report.TablesWithoutHeader) != 0 || len(report.TablesWithoutWrapper) != 0 {
		t.Errorf("%s has nonconforming tables: missing thead=%v missing table-wrapper=%v", route, report.TablesWithoutHeader, report.TablesWithoutWrapper)
	}
	if report.SkipTargetCounts["#main-content"] != 1 || report.SkipTargetCounts["#navigation"] != 1 {
		t.Errorf("%s has skip-link targets %v; want one main-content and navigation target", route, report.SkipTargetCounts)
	}
	if len(report.BodyAttributes) > 1 || len(report.BodyAttributes) == 1 && report.BodyAttributes[0] != "class" {
		t.Errorf("%s has forbidden body attributes %v", route, report.BodyAttributes)
	}
	if report.InstallLeak != "" || len(report.InstallControlsOutside) != 0 {
		t.Errorf("%s has app installation wording or controls outside the help install card: wording=%q controls=%v", route, report.InstallLeak, report.InstallControlsOutside)
	}
	adminRoute := report.AdminShell
	if adminRoute {
		if len(report.BareChromeSelectors) != 0 {
			t.Errorf("%s has bare chrome selectors: %v", route, report.BareChromeSelectors)
		}
	} else if len(report.HeaderClassesMissingCSS) != 0 || len(report.BareChromeSelectors) != 0 {
		t.Errorf("%s has invalid chrome CSS: header classes without rules=%v bare selectors=%v", route, report.HeaderClassesMissingCSS, report.BareChromeSelectors)
	}
	if adminRoute {
		if report.AdminFooterCount != 1 || !slices.Contains(report.AdminFooterParts, ".admin-footer-content") || !slices.Contains(report.AdminFooterParts, ".admin-footer-version a") || !slices.Contains(report.AdminFooterParts, ".admin-footer-docs a") || !slices.Contains(report.AdminFooterParts, ".admin-footer-status") {
			t.Errorf("%s has a nonconforming admin footer: count=%d parts=%v", route, report.AdminFooterCount, report.AdminFooterParts)
		}
	} else {
		for _, key := range []string{"about", "privacy", "terms", "help", "api", "preferences"} {
			label := i18n.Translate(report.Language, "site.footer."+key)
			if !slices.Contains(report.FooterLinks, label) {
				t.Errorf("%s footer has no translated %q link; rendered links=%v", route, label, report.FooterLinks)
			}
		}
		if !slices.Contains(report.FooterLinks, "Docs") || report.FooterDocsHref == "" {
			t.Errorf("%s footer has no canonical Docs link; rendered links=%v", route, report.FooterLinks)
		}
	}
	if report.Language == "" {
		t.Errorf("%s has no document language", route)
	}
	if len(report.UnlabeledControls) != 0 {
		t.Errorf("%s has visible form controls without labels: %v", route, report.UnlabeledControls)
	}
	if len(report.EmptySelects) != 0 {
		t.Errorf("%s has empty or unselected selects: %v", route, report.EmptySelects)
	}
	if len(report.UnlabeledButtons) != 0 {
		t.Errorf("%s has unlabeled buttons: %v", route, report.UnlabeledButtons)
	}
	if len(report.ImagesWithoutAlt) != 0 {
		t.Errorf("%s has images without alt text: %v", route, report.ImagesWithoutAlt)
	}
	var untranslated []string
	for _, candidate := range report.UntranslatedContent {
		if isMissingTranslation(candidate, report.Language) {
			untranslated = append(untranslated, candidate)
		}
	}
	if len(untranslated) != 0 {
		t.Errorf("%s has raw translation keys or placeholders: %v", route, untranslated)
	}
}

func inventoryExpectedStatus(route string) int {
	switch route {
	case "/debug/error500":
		return http.StatusInternalServerError
	case "/server/administration/logs/security/fail2ban":
		return http.StatusConflict
	case "/server/administration/mail/domains/0/dkim":
		return http.StatusBadRequest
	case "/server/administration/billing", "/server/administration/moderation/orgs/invites":
		return http.StatusNotFound
	case "/orgs/new":
		return http.StatusForbidden
	case "/server/announcements/dismiss",
		"/server/administration/pages/about/delete", "/server/administration/pages/about/preview",
		"/server/administration/pages/contact/delete", "/server/administration/pages/contact/preview",
		"/server/administration/pages/help/delete", "/server/administration/pages/help/preview",
		"/server/administration/pages/privacy/delete", "/server/administration/pages/privacy/preview",
		"/server/administration/pages/terms/delete", "/server/administration/pages/terms/preview",
		"/server/administration/users/roles/0/delete":
		return http.StatusMethodNotAllowed
	}
	if strings.Contains(route, "missing-test-") || strings.Contains(route, "missing.example.test") || strings.Contains(route, "/0/") || strings.HasSuffix(route, "/0") || strings.HasSuffix(route, "/192.0.2.1") {
		return http.StatusNotFound
	}
	return http.StatusOK
}

func pageInventoryPathsForIdentity(routes []string, identity string) []string {
	filtered := make([]string, 0, len(routes))
	for _, route := range routes {
		if identity == "admin" && route == "/server/administration/setup" {
			// Setup is covered before completion and becomes unavailable afterward.
			continue
		}
		userRoute := strings.HasPrefix(route, "/users") || strings.HasPrefix(route, "/orgs")
		if identity == "user" && userRoute || identity == "admin" && !userRoute {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func isMissingTranslation(value, lang string) bool {
	switch strings.ToLower(value) {
	case "undefined", "null", "nan", "[object object]", "{{", "}}", "todo":
		return true
	}
	if strings.Count(value, ".") < 2 {
		return false
	}
	namespace, _, ok := strings.Cut(value, ".")
	if !ok {
		return false
	}
	switch namespace {
	case "common", "site", "auth", "errors", "format", "plurals", "admin", "setup", "server_admin", "health", "admin_nav", "admin_tokens", "admin_scheduler", "a11y", "user_notifications", "email_settings", "passkeys", "user_tokens", "user_security", "pwa", "security_admin", "organization_management", "custom_domain_pages", "custom_domain_ssl", "contact", "custom_domain_admin", "cli", "user_privacy":
		return i18n.Translate(lang, value) == value
	default:
		return false
	}
}

func assertAxeNoViolations(t *testing.T, ctx context.Context, route string) {
	t.Helper()
	var axeAvailable bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`typeof window.axe !== 'undefined'`, &axeAvailable)); err != nil {
		t.Errorf("check axe-core availability on %s: %v", route, err)
		return
	}
	if !axeAvailable {
		axeScript, err := os.ReadFile("vendor/axe.min.js")
		if err != nil {
			t.Errorf("read vendored axe-core script for %s: %v", route, err)
			return
		}
		if err := chromedp.Run(ctx, chromedp.Evaluate(string(axeScript), nil)); err != nil {
			t.Errorf("load axe-core on %s: %v", route, err)
			return
		}
	}
	var raw string
	const expression = `axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']}}).then(result => JSON.stringify(result.violations.map(violation => ({id: violation.id, impact: violation.impact, help: violation.help, targets: violation.nodes.map(node => node.target)}))))`
	awaitPromise := func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(expression, &raw, awaitPromise)); err != nil {
		t.Errorf("run axe-core on %s: %v", route, err)
		return
	}
	var violations []struct {
		ID      string     `json:"id"`
		Impact  string     `json:"impact"`
		Help    string     `json:"help"`
		Targets [][]string `json:"targets"`
	}
	if err := json.Unmarshal([]byte(raw), &violations); err != nil {
		t.Errorf("decode axe-core results for %s: %v", route, err)
		return
	}
	for _, violation := range violations {
		t.Errorf("axe-core %s violation on %s (impact=%s): %s; targets=%v", violation.ID, route, violation.Impact, violation.Help, violation.Targets)
	}
}

func assertNavigationDrawer(t *testing.T, ctx context.Context, route string) {
	t.Helper()
	const inspect = `(() => {
  const checkbox = document.querySelector('.page-admin-nav-checkbox, .nav-checkbox');
  const panel = document.querySelector('.page-admin-sidebar, .nav-panel');
  const siteNavigation = document.querySelector('#navigation');
  const siteLinkCount = siteNavigation ? siteNavigation.querySelectorAll('a[href]').length : 0;
  if (!checkbox || !panel) {
    return {
      available: false,
      siteLinkCount,
      strayPublicDrawer: Boolean(document.querySelector('.nav-checkbox, .nav-panel, .nav-overlay'))
    };
  }
  panel.querySelectorAll('details').forEach(group => { group.open = true; });
  const links = [...panel.querySelectorAll('a[href]')];
  const visibleLinks = links.filter(link => link.getClientRects().length > 0);
  const rect = panel.getBoundingClientRect();
  return {
    available: true,
    siteLinkCount,
    open: checkbox.checked,
    height: rect.height,
    viewportHeight: window.innerHeight,
    linkCount: links.length,
    visibleLinkCount: visibleLinks.length,
    focusContained: panel.contains(document.activeElement),
    backgroundLocked: getComputedStyle(document.body).overflow === 'hidden' || getComputedStyle(document.documentElement).overflow === 'hidden'
  };
})()`
	if err := chromedp.Run(ctx,
		chromedp.EmulateViewport(375, 812),
		chromedp.Evaluate(`(() => {
  const checkbox = document.querySelector('.page-admin-nav-checkbox, .nav-checkbox');
  checkbox?.focus();
})()`, nil),
		chromedp.KeyEvent(" "),
		chromedp.Sleep(100*time.Millisecond),
	); err != nil {
		t.Errorf("open mobile navigation on %s: %v", route, err)
		return
	}
	var report struct {
		Available         bool    `json:"available"`
		SiteLinkCount     int     `json:"siteLinkCount"`
		StrayPublicDrawer bool    `json:"strayPublicDrawer"`
		Open              bool    `json:"open"`
		Height            float64 `json:"height"`
		ViewportHeight    float64 `json:"viewportHeight"`
		LinkCount         int     `json:"linkCount"`
		VisibleLinkCount  int     `json:"visibleLinkCount"`
		FocusContained    bool    `json:"focusContained"`
		BackgroundLocked  bool    `json:"backgroundLocked"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(inspect, &report)); err != nil {
		t.Errorf("inspect mobile navigation on %s: %v", route, err)
		return
	}
	if !report.Available {
		if report.StrayPublicDrawer || report.SiteLinkCount > 1 {
			t.Errorf("%s has %d navigation links without the required drawer (stray public drawer=%t)", route, report.SiteLinkCount, report.StrayPublicDrawer)
		}
		return
	}
	if !report.Open || report.Height < report.ViewportHeight-1 {
		t.Errorf("%s navigation drawer does not cover the viewport (open=%t height=%.1f viewport=%.1f)", route, report.Open, report.Height, report.ViewportHeight)
	}
	if report.LinkCount == 0 || report.VisibleLinkCount != report.LinkCount {
		t.Errorf("%s navigation drawer shows %d of %d links", route, report.VisibleLinkCount, report.LinkCount)
	}
	if !report.FocusContained || !report.BackgroundLocked {
		t.Errorf("%s navigation drawer did not contain focus and lock background scrolling (focus=%t background=%t)", route, report.FocusContained, report.BackgroundLocked)
	}
	if err := chromedp.Run(ctx,
		chromedp.KeyEvent(kb.Escape),
		chromedp.Sleep(100*time.Millisecond),
	); err != nil {
		t.Errorf("close mobile navigation on %s with Escape: %v", route, err)
		return
	}
	var focusState struct {
		Closed        bool `json:"closed"`
		RestoredFocus bool `json:"restoredFocus"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
  const checkbox = document.querySelector('.page-admin-nav-checkbox, .nav-checkbox');
  return {closed: !checkbox.checked, restoredFocus: document.activeElement === checkbox};
})()`, &focusState)); err != nil {
		t.Errorf("inspect closed mobile navigation on %s: %v", route, err)
	} else {
		closed, restoredFocus := focusState.Closed, focusState.RestoredFocus
		if !closed || !restoredFocus {
			t.Errorf("%s navigation Escape close did not restore focus (closed=%t focus=%t)", route, closed, restoredFocus)
		}
	}
}

func assertComponentGalleryStateCoverage(t *testing.T, ctx context.Context) {
	t.Helper()
	var report struct {
		Found        bool                `json:"found"`
		States       map[string][]string `json:"states"`
		Sizes        map[string][]string `json:"sizes"`
		ZeroSize     []string            `json:"zeroSize"`
		DialogStates []string            `json:"dialogStates"`
		OpenModal    bool                `json:"openModal"`
		OpenIsModal  bool                `json:"openIsModal"`
		ClosingOpen  bool                `json:"closingOpen"`
	}
	const expression = `(() => {
  const gallery = document.querySelector('[data-component-gallery]');
  if (!gallery) return {found: false};
  const states = {};
  const sizes = {};
  const zeroSize = [];
  for (const element of gallery.querySelectorAll('[data-component]')) {
    const component = element.dataset.component;
    const state = element.dataset.state;
    const size = element.dataset.size;
    states[component] ||= [];
    if (state && !states[component].includes(state)) states[component].push(state);
    if (size) {
      sizes[component] ||= [];
      if (!sizes[component].includes(size)) sizes[component].push(size);
      const rect = element.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) zeroSize.push(component + ':' + size);
    }
  }
  const openDialog = gallery.querySelector('[data-gallery-modal-open]');
  const closingDialog = gallery.querySelector('[data-gallery-modal-closing]');
  const dialogStates = [...gallery.querySelectorAll('dialog[data-component="modal"]')].map(dialog => dialog.dataset.state);
  return {
    found: true, states, sizes, zeroSize, dialogStates,
    openModal: Boolean(openDialog?.open),
    openIsModal: Boolean(openDialog?.matches(':modal')),
    closingOpen: Boolean(closingDialog?.open)
  };
})()`
	if err := chromedp.Run(ctx, chromedp.Evaluate(expression, &report)); err != nil {
		t.Errorf("inspect component gallery state coverage: %v", err)
		return
	}
	if !report.Found {
		t.Error("component gallery is missing its shared-shell marker")
		return
	}
	expectedStates := map[string][]string{
		"button":     {"default", "hover", "active", "focus", "disabled", "loading"},
		"link":       {"default", "hover", "focus", "current"},
		"input":      {"default", "hover", "focus", "invalid", "disabled", "readonly"},
		"form-group": {"default", "error", "success"},
		"toggle":     {"off", "on", "focus", "off-disabled", "on-disabled"},
		"checkbox":   {"off", "on", "focus", "off-disabled", "on-disabled", "indeterminate"},
		"radio":      {"off", "on", "focus", "off-disabled", "on-disabled"},
		"tile":       {"default", "hover", "selected", "focus", "disabled"},
		"alert":      {"info", "success", "warning", "error"},
		"toast":      {"info", "success", "warning", "error", "closing"},
		"modal":      {"open", "closing"},
		"table":      {"empty", "one-row", "many-rows", "sorted"},
		"navigation": {"default", "current", "expanded", "collapsed"},
		"hub-link":   {"default", "hover", "focus"},
	}
	expectedSizes := map[string][]string{
		"button":      {"sm", "md", "lg", "xl"},
		"input":       {"sm", "md", "lg"},
		"toggle":      {"sm", "md", "lg"},
		"tile":        {"sm", "md", "lg", "xl"},
		"badge":       {"sm", "md", "lg"},
		"empty-state": {"md", "lg", "xl"},
		"icon":        {"sm", "md", "lg", "xl"},
	}
	for component, expected := range expectedStates {
		for _, state := range expected {
			if !containsString(report.States[component], state) {
				t.Errorf("component gallery is missing %s state %q", component, state)
			}
		}
	}
	for component, expected := range expectedSizes {
		for _, size := range expected {
			if !containsString(report.Sizes[component], size) {
				t.Errorf("component gallery is missing %s size %q", component, size)
			}
		}
	}
	if len(report.ZeroSize) != 0 {
		t.Errorf("component gallery has collapsed size examples: %v", report.ZeroSize)
	}
	if !containsString(report.DialogStates, "open") || !containsString(report.DialogStates, "closing") {
		t.Errorf("component gallery is missing modal open/closing states: %v", report.DialogStates)
	}
	if !report.OpenModal || !report.OpenIsModal || !report.ClosingOpen {
		t.Errorf("component gallery dialogs did not render native open/closing states (open=%t modal=%t closing=%t)", report.OpenModal, report.OpenIsModal, report.ClosingOpen)
	}
	if err := chromedp.Run(ctx,
		chromedp.Click(`[data-gallery-modal-open] [data-gallery-modal-close]`),
		chromedp.Click(`[data-gallery-modal-closing] [data-gallery-modal-close]`),
	); err != nil {
		t.Errorf("exercise component gallery modal close controls: %v", err)
	}
	var closeReport struct {
		OpenClosed    bool `json:"openClosed"`
		ClosingClosed bool `json:"closingClosed"`
		ClosingState  bool `json:"closingState"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
  const openDialog = document.querySelector('[data-gallery-modal-open]');
  const closingDialog = document.querySelector('[data-gallery-modal-closing]');
  return {openClosed: !openDialog.open, closingClosed: !closingDialog.open, closingState: closingDialog.dataset.state === 'closing'};
})()`, &closeReport)); err != nil {
		t.Errorf("inspect component gallery close controls: %v", err)
	} else if !closeReport.OpenClosed || !closeReport.ClosingClosed || !closeReport.ClosingState {
		t.Errorf("component gallery modal close controls failed (openClosed=%t closingClosed=%t closingState=%t)", closeReport.OpenClosed, closeReport.ClosingClosed, closeReport.ClosingState)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelectorAll('[data-component-gallery] dialog[open]').forEach(dialog => dialog.close())`, nil)); err != nil {
		t.Errorf("close component gallery dialogs before navigation checks: %v", err)
	}
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func assertComponentGallerySizeTokens(t *testing.T, ctx context.Context, viewportWidth int) {
	t.Helper()
	var mismatches []string
	const expression = `(() => {
  const gallery = document.querySelector('[data-component-gallery]');
  if (!gallery) return ['gallery marker missing'];
  const tokenPixels = name => {
    const probe = document.createElement('span');
    probe.style.cssText = 'position:absolute;visibility:hidden;inline-size:var(--' + name + ');block-size:var(--' + name + ')';
    document.body.append(probe);
    const size = probe.getBoundingClientRect().height;
    probe.remove();
    return size;
  };
  const actualPixels = (element, property) => Number.parseFloat(getComputedStyle(element).getPropertyValue(property)) || 0;
  const mismatches = [];
  for (const example of gallery.querySelectorAll('[data-component][data-size]')) {
    const component = example.dataset.component;
    const size = example.dataset.size;
    let target = example;
    let property = '';
    let token = '';
    if (component === 'button') { target = example.querySelector('.btn'); property = 'min-block-size'; token = size === 'sm' && window.innerWidth >= 768 ? 'size-sm' : size === 'lg' ? 'size-lg' : size === 'xl' ? 'size-xl' : 'tap-target'; }
    else if (component === 'input') { target = example.querySelector('.input'); property = 'min-block-size'; token = size === 'lg' ? 'size-lg' : 'tap-target'; }
    else if (component === 'toggle') { target = example.querySelector('.toggle-track'); property = 'block-size'; token = size === 'sm' ? 'size-sm' : size === 'lg' ? 'size-lg' : 'size-md'; }
    else if (component === 'tile') { property = 'padding-block-start'; token = size === 'sm' ? 'space-2' : size === 'lg' ? 'space-6' : size === 'xl' ? 'space-8' : 'space-4'; }
    else if (component === 'badge') { property = 'padding-block-start'; token = size === 'sm' ? 'space-px' : size === 'lg' ? 'space-2' : 'space-1'; }
    else if (component === 'table') { target = example.querySelector('th,td'); property = 'padding-block-start'; token = 'space-1'; }
    else if (component === 'empty-state') { property = 'padding-block-start'; token = size === 'lg' ? 'space-8' : size === 'xl' ? 'space-12' : 'space-6'; }
    else if (component === 'icon') { property = 'inline-size'; token = size === 'sm' ? 'icon-sm' : size === 'lg' ? 'icon-lg' : size === 'xl' ? 'icon-xl' : size === 'hero' ? 'icon-hero' : 'icon-md'; }
    else continue;
    if (!target) { mismatches.push(component + ':' + size + ' target missing'); continue; }
    const actual = actualPixels(target, property);
    const expected = tokenPixels(token);
    if (expected <= 0 || Math.abs(actual - expected) > 1) {
      mismatches.push(component + ':' + size + ' ' + property + '=' + actual.toFixed(1) + 'px, expected ' + token + '=' + expected.toFixed(1) + 'px');
    }
  }
  return mismatches;
})()`
	if err := chromedp.Run(ctx, chromedp.Evaluate(expression, &mismatches)); err != nil {
		t.Errorf("measure component gallery sizes at %dpx: %v", viewportWidth, err)
		return
	}
	if len(mismatches) != 0 {
		t.Errorf("component gallery sizes are incorrect at %dpx: %v", viewportWidth, mismatches)
	}
}

func checkDebugErrorPage(t *testing.T, ctx context.Context, baseURL, operatorToken string) {
	t.Helper()
	for _, credentials := range []struct {
		name       string
		header     string
		query      string
		wantStatus int
	}{
		{name: "missing", wantStatus: http.StatusUnauthorized},
		{name: "wrong", header: "Bearer adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", wantStatus: http.StatusUnauthorized},
		{name: "query-string", query: "?token=" + url.QueryEscape(operatorToken), wantStatus: http.StatusUnauthorized},
	} {
		request, err := http.NewRequest(http.MethodGet, baseURL+"/debug/error500"+credentials.query, nil)
		if err != nil {
			t.Fatalf("build %s operator-token request: %v", credentials.name, err)
		}
		request.Header.Set("Accept", "text/html")
		request.Header.Set("User-Agent", "Mozilla/5.0")
		if credentials.header != "" {
			request.Header.Set("Authorization", credentials.header)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("GET debug error page with %s credentials: %v", credentials.name, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != credentials.wantStatus {
			t.Errorf("debug error page with %s credentials returned HTTP %d, want %d", credentials.name, response.StatusCode, credentials.wantStatus)
		}
	}
	var htmlStatus int
	var title, language, body string
	headers := network.Headers{"Authorization": "Bearer " + operatorToken}
	if err := chromedp.Run(ctx,
		network.SetExtraHTTPHeaders(headers),
		chromedp.Navigate(baseURL+"/debug/error500"),
		chromedp.Evaluate(`performance.getEntriesByType('navigation')[0]?.responseStatus || 0`, &htmlStatus),
		chromedp.Title(&title),
		chromedp.Evaluate(`document.documentElement.lang || ''`, &language),
		chromedp.Evaluate(`document.body?.innerText || ''`, &body),
		network.SetExtraHTTPHeaders(network.Headers{}),
	); err != nil {
		t.Fatalf("GET authenticated debug error page in browser: %v", err)
	}
	if htmlStatus != http.StatusInternalServerError || strings.TrimSpace(title) == "" || strings.TrimSpace(language) == "" || !strings.Contains(body, "Internal Server Error") {
		t.Errorf("authenticated debug error page status=%d title=%q lang=%q did not render the themed 500 page", htmlStatus, title, language)
	}
	for _, forbidden := range []struct{ label, value string }{
		{label: "operator credential", value: operatorToken},
		{label: "stack implementation", value: "runtime.Stack"},
		{label: "goroutine detail", value: "goroutine "},
		{label: "host project path", value: "/root/Projects/"},
	} {
		if strings.Contains(body, forbidden.value) {
			t.Errorf("authenticated debug error page exposed %s", forbidden.label)
		}
	}
}

func setBrowserColorScheme(ctx context.Context, scheme string) error {
	return chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: scheme}}).Do(ctx)
	}))
}

func crawlInternalLinks(ctx context.Context, baseURL string, starts []string) ([]string, int, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, 0, err
	}
	seen := map[string]bool{}
	queue := append([]string(nil), starts...)
	var failures []string
	for len(queue) > 0 && len(seen) < 300 {
		path := queue[0]
		queue = queue[1:]
		if seen[path] {
			continue
		}
		seen[path] = true
		var status int
		var links []string
		var bodyText string
		target, err := url.Parse(path)
		if err != nil {
			failures = append(failures, routePath(path)+": invalid queued URL")
			continue
		}
		if err := chromedp.Run(ctx,
			chromedp.Navigate(base.ResolveReference(target).String()),
			chromedp.Evaluate(`performance.getEntriesByType('navigation')[0]?.responseStatus || 0`, &status),
			chromedp.Evaluate(`document.body?.innerText.slice(0, 160) || ''`, &bodyText),
			chromedp.Evaluate(`Array.from(document.querySelectorAll('a[href]')).map((link) => link.href)`, &links),
		); err != nil {
			failures = append(failures, routePath(path)+": navigation failed")
			continue
		}
		if status >= http.StatusInternalServerError || status == http.StatusNotFound {
			failures = append(failures, routePath(path)+": unexpected HTTP response "+fmt.Sprint(status)+" ("+strings.Join(strings.Fields(bodyText), " ")+")")
		}
		for _, href := range links {
			parsed, err := url.Parse(href)
			if err != nil || parsed.Host != base.Host || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				continue
			}
			next := parsed.EscapedPath()
			if strings.Contains(strings.ToLower(next), "%3f") {
				failures = append(failures, routePath(next)+": query delimiter is encoded as path data")
				continue
			}
			if parsed.RawQuery != "" {
				next += "?" + parsed.RawQuery
			}
			if parsed.Query().Get("format") == "json" || parsed.Query().Get("format") == "csv" || strings.HasSuffix(strings.TrimSuffix(next, "/"), "/download") {
				encodedURL, err := json.Marshal(href)
				if err != nil {
					failures = append(failures, routePath(next)+": could not encode download URL")
					continue
				}
				var downloadStatus int
				err = chromedp.Run(ctx, chromedp.Evaluate("(async () => (await fetch("+string(encodedURL)+", {credentials: 'same-origin'})).status)()", &downloadStatus, func(params *runtime.EvaluateParams) *runtime.EvaluateParams { return params.WithAwaitPromise(true) }))
				if err != nil || downloadStatus < http.StatusOK || downloadStatus >= http.StatusMultipleChoices {
					failures = append(failures, routePath(next)+": download link returned "+fmt.Sprint(downloadStatus)+" ("+fmt.Sprint(err)+")")
				}
				continue
			}
			if next == "" || strings.HasPrefix(next, "/server/preferences/sync/import") || strings.Contains(next, "/export/") {
				continue
			}
			if !seen[next] {
				queue = append(queue, next)
			}
		}
	}
	if len(queue) > 0 {
		failures = append(failures, "route crawl exceeded the 300-route safety limit")
	}
	return failures, len(seen), nil
}

func routePath(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return "/<invalid>"
	}
	return parsed.EscapedPath()
}

func TestSSRContentNegotiation(t *testing.T) {
	baseURL := strings.TrimRight(os.Getenv("BASE_URL"), "/")
	if baseURL == "" {
		t.Fatal("BASE_URL is required")
	}
	request, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/server/about", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/plain")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Type"), "text/plain") || !strings.Contains(string(body), "postelyra") || !strings.Contains(string(body), "administration panel") {
		t.Fatalf("text API response invalid: status=%d content-type=%q body=%q", response.StatusCode, response.Header.Get("Content-Type"), fmt.Sprintf("%.100s", body))
	}
}
