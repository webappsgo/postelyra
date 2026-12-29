package server

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestParseMtaSTSPolicy(t *testing.T) {
	policy, err := parseMtaSTSPolicy("version: STSv1\nmode: enforce\nmx: mx.example.test\nmx: *.backup.example.test\nmax_age: 86400\n")
	if err != nil {
		t.Fatalf("parse MTA-STS policy: %v", err)
	}
	if policy.Mode != "enforce" || len(policy.MX) != 2 || policy.MaxAge != 24*time.Hour {
		t.Fatalf("parsed MTA-STS policy = %#v", policy)
	}
	if !policy.allowsMX("mx.example.test.") || !policy.allowsMX("mail.backup.example.test") {
		t.Fatalf("policy rejected an allowed MX host: %#v", policy.MX)
	}
	if policy.allowsMX("example.test") || policy.allowsMX("deep.mail.backup.example.test") {
		t.Fatalf("policy accepted an out-of-pattern MX host: %#v", policy.MX)
	}
}

func TestParseMtaSTSPolicyRejectsInvalidEnforcementData(t *testing.T) {
	for _, body := range []string{
		"mode: enforce\nmx: mx.example.test\nmax_age: 86400\n",
		"version: STSv1\nmode: enforce\nmx: *.*.example.test\nmax_age: 86400\n",
		"version: STSv1\nmode: enforce\nmx: mx.example.test\nmax_age: 31557601\n",
	} {
		if _, err := parseMtaSTSPolicy(body); err == nil {
			t.Fatalf("parseMtaSTSPolicy(%q) succeeded, want an error", body)
		}
	}
}

func TestMtaSTSPolicyLoaderUsesCachedPolicyWhenRefreshFails(t *testing.T) {
	now := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	cache := &mtaSTSPolicyCache{}
	lookupErr := error(nil)
	fetchCount := 0
	loader := mtaSTSPolicyLoader{
		cache: cache,
		lookupTXT: func(_ context.Context, name string) ([]string, error) {
			if name != "_mta-sts.example.test" {
				t.Fatalf("MTA-STS TXT lookup name = %q", name)
			}
			return []string{"v=STSv1; id=policy-1"}, lookupErr
		},
		fetch: func(_ context.Context, domain string) (mtaSTSPolicy, error) {
			fetchCount++
			if domain != "example.test" {
				t.Fatalf("MTA-STS policy domain = %q", domain)
			}
			return mtaSTSPolicy{Mode: "enforce", MX: []string{"mx.example.test"}, MaxAge: time.Hour}, nil
		},
		now: func() time.Time { return now },
	}
	policy, err := loader.load(context.Background(), "Example.Test.")
	if err != nil || policy == nil || policy.Mode != "enforce" || fetchCount != 1 {
		t.Fatalf("initial MTA-STS policy = %#v, fetches=%d, err=%v", policy, fetchCount, err)
	}
	lookupErr = errors.New("DNS temporarily unavailable")
	policy, err = loader.load(context.Background(), "example.test")
	if err != nil || policy == nil || policy.Mode != "enforce" || fetchCount != 1 {
		t.Fatalf("cached MTA-STS policy = %#v, fetches=%d, err=%v", policy, fetchCount, err)
	}
}
