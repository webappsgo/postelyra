package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestFailedLoginKeyStoresRealClientIP(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/login", nil)
	request.RemoteAddr = "198.51.100.12:4242"
	if got, want := failedLoginKey(request), "auth:failures:198.51.100.12"; got != want {
		t.Fatalf("failed login key = %q, want %q", got, want)
	}
}

func TestLoginRequestsAreLimitedPerIdentityAndIP(t *testing.T) {
	service, db := newRateLimitService(t)
	request := httptest.NewRequest("POST", "/server/auth/login", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	for attempt := 1; attempt <= loginRequestsPerWindow; attempt++ {
		allowed, err := service.allowLoginAttempt(request, "owner")
		if err != nil || !allowed {
			t.Fatalf("login attempt %d allowed=%v err=%v", attempt, allowed, err)
		}
	}
	if allowed, err := service.allowLoginAttempt(request, "owner"); allowed || !errors.Is(err, ErrRateLimited) || RetryAfterSeconds(err) < 1 || RetryAfterSeconds(err) > int64(authWindow.Seconds()) {
		t.Fatalf("sixth login request allowed=%v err=%v, want a bounded rate limit error", allowed, err)
	}
	if allowed, err := service.allowLoginAttempt(request, "another-user"); err != nil || !allowed {
		t.Fatalf("different identity allowed=%v err=%v", allowed, err)
	}
	otherIP := httptest.NewRequest("POST", "/server/auth/login", nil)
	otherIP.RemoteAddr = "192.0.2.11:1234"
	if allowed, err := service.allowLoginAttempt(otherIP, "owner"); err != nil || !allowed {
		t.Fatalf("different IP allowed=%v err=%v", allowed, err)
	}
	if _, err := execServerForTest(db, `UPDATE rate_limits SET window_start=? WHERE key LIKE 'auth:login:%'`, time.Now().UTC().Unix()-int64(authWindow.Seconds())-1); err != nil {
		t.Fatal(err)
	}
	if allowed, err := service.allowLoginAttempt(request, "owner"); err != nil || !allowed {
		t.Fatalf("request after window allowed=%v err=%v", allowed, err)
	}
}

func TestFailedAuthenticationLocksIPUntilWindowExpires(t *testing.T) {
	service, db := newRateLimitService(t)
	request := httptest.NewRequest("POST", "/server/auth/login", nil)
	request.RemoteAddr = "198.51.100.20:1234"
	for failure := 1; failure < authFailuresPerWindow; failure++ {
		locked, err := service.recordFailedLogin(request)
		if err != nil || locked {
			t.Fatalf("failure %d locked=%v err=%v", failure, locked, err)
		}
	}
	locked, err := service.recordFailedLogin(request)
	if !locked || !errors.Is(err, ErrRateLimited) || RetryAfterSeconds(err) < 1 || RetryAfterSeconds(err) > int64(authWindow.Seconds()) {
		t.Fatalf("threshold failure locked=%v err=%v, want a bounded rate limit error", locked, err)
	}
	if locked, err := service.loginFailuresLocked(request); !locked || !errors.Is(err, ErrRateLimited) {
		t.Fatalf("loginFailuresLocked = (%v, %v), want true", locked, err)
	}
	if _, err := execServerForTest(db, `UPDATE rate_limits SET window_start=? WHERE key=?`, time.Now().UTC().Unix()-int64(authWindow.Seconds())-1, failedLoginKey(request)); err != nil {
		t.Fatal(err)
	}
	if locked, err := service.loginFailuresLocked(request); err != nil || locked {
		t.Fatalf("expired login lock = (%v, %v), want false", locked, err)
	}
}

func TestWeightedRateCountUsesSlidingWindowBuckets(t *testing.T) {
	window := int64(authWindow.Seconds())
	tests := []struct {
		name            string
		count, previous int64
		elapsed         int64
		want            float64
	}{
		{name: "current and decaying previous", count: 4, previous: 2, elapsed: window / 2, want: 5},
		{name: "decaying former current bucket", count: 4, elapsed: window + window/2, want: 2},
		{name: "expired two windows", count: 4, previous: 3, elapsed: 2 * window, want: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := weightedRateCount(test.count, test.previous, test.elapsed, window)
			if got != test.want {
				t.Fatalf("weightedRateCount() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestGeneralRateLimitUsesPersistentAndMemoryCounters(t *testing.T) {
	service, db := newRateLimitService(t)
	request := httptest.NewRequest("GET", "/server/about", nil)
	request.RemoteAddr = "203.0.113.8:443"
	if allowed, retry, err := service.AllowRateRequest(request, "request:read:test", 1, time.Minute); err != nil || !allowed || retry != 0 {
		t.Fatalf("first persistent request allowed=%v retry=%d err=%v", allowed, retry, err)
	}
	if allowed, retry, err := service.AllowRateRequest(request, "request:read:test", 1, time.Minute); err != nil || allowed || retry < 1 {
		t.Fatalf("second persistent request allowed=%v retry=%d err=%v", allowed, retry, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if allowed, _, err := service.AllowRateRequest(request, "request:read:fallback", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("first fallback request allowed=%v err=%v", allowed, err)
	}
	if allowed, retry, err := service.AllowRateRequest(request, "request:read:fallback", 1, time.Minute); err != nil || allowed || retry < 1 {
		t.Fatalf("second fallback request allowed=%v retry=%d err=%v", allowed, retry, err)
	}
}

func TestAPIAuthenticationFailuresLockOutEveryRouteForTheIP(t *testing.T) {
	service, db := newRateLimitService(t)
	request := httptest.NewRequest("GET", "/api/v1/mail/users", nil)
	request.RemoteAddr = "203.0.113.19:443"
	for failure := 1; failure < authFailuresPerWindow; failure++ {
		locked, _, err := service.RecordAPIAuthFailure(request)
		if err != nil || locked {
			t.Fatalf("API failure %d locked=%v err=%v", failure, locked, err)
		}
	}
	locked, retry, err := service.RecordAPIAuthFailure(request)
	if err != nil || !locked || retry < 1 {
		t.Fatalf("threshold API failure locked=%v retry=%d err=%v", locked, retry, err)
	}
	request.URL.Path = "/server/about"
	locked, retry, err = service.AuthFailureLocked(request)
	if err != nil || !locked || retry < 1 {
		t.Fatalf("cross-route lockout locked=%v retry=%d err=%v", locked, retry, err)
	}
	if _, err := execServerForTest(db, `UPDATE rate_limits SET window_start=? WHERE key=?`, time.Now().UTC().Unix()-int64(authWindow.Seconds())-1, failedLoginKey(request)); err != nil {
		t.Fatal(err)
	}
	if locked, _, err := service.AuthFailureLocked(request); err != nil || locked {
		t.Fatalf("expired API lockout locked=%v err=%v", locked, err)
	}
}

func TestAPITokenFailuresAreLimitedByPrefixAcrossIPs(t *testing.T) {
	service, _ := newRateLimitService(t)
	service.cfg = &config.Config{}
	service.cfg.Server.RateLimit.AuthFailures.Window = 60
	service.cfg.Server.RateLimit.AuthFailures.PrefixRequests = 2
	service.cfg.Server.RateLimit.AuthFailures.GlobalRequests = 10
	token := "adm_1234" + strings.Repeat("a", 28)
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/mail/domains", nil)
		request.RemoteAddr = "192.0.2." + strconv.Itoa(10+attempt) + ":443"
		request.Header.Set("Authorization", "Bearer "+token)
		blocked, _, err := service.RecordAPITokenFailure(request)
		if err != nil || blocked {
			t.Fatalf("prefix attempt %d blocked=%v err=%v", attempt+1, blocked, err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/mail/domains", nil)
	request.RemoteAddr = "198.51.100.20:443"
	request.Header.Set("Authorization", "Bearer "+token)
	blocked, retry, err := service.RecordAPITokenFailure(request)
	if err != nil || !blocked || retry < 1 {
		t.Fatalf("third same-prefix attempt blocked=%v retry=%d err=%v", blocked, retry, err)
	}
}

func TestAPITokenFailuresAreLimitedGloballyAcrossPrefixes(t *testing.T) {
	service, _ := newRateLimitService(t)
	service.cfg = &config.Config{}
	service.cfg.Server.RateLimit.AuthFailures.Window = 60
	service.cfg.Server.RateLimit.AuthFailures.PrefixRequests = 10
	service.cfg.Server.RateLimit.AuthFailures.GlobalRequests = 2
	for index, prefix := range []string{"adm_0000", "usr_1111", "org_2222"} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/mail/domains", nil)
		request.RemoteAddr = "192.0.2." + strconv.Itoa(10+index) + ":443"
		request.Header.Set("Authorization", "Bearer "+prefix+strings.Repeat("x", 28))
		blocked, _, err := service.RecordAPITokenFailure(request)
		if err != nil || blocked != (index == 2) {
			t.Fatalf("global attempt %d blocked=%v err=%v", index+1, blocked, err)
		}
	}
}

func newRateLimitService(t *testing.T) (*Service, *database.DB) {
	t.Helper()
	base := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(base, 0755); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, "postelyra-ratelimit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	return &Service{db: db}, db
}
