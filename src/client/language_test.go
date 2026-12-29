package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResolveClientLanguagePrecedenceAndFallback(t *testing.T) {
	for _, test := range []struct {
		name                   string
		flag, config, lc, lang string
		want                   string
	}{
		{name: "flag wins", flag: "fr", config: "de", lc: "es", lang: "it", want: "fr"},
		{name: "config wins", config: "de", lc: "es", lang: "it", want: "de"},
		{name: "LC_ALL wins", lc: "ar", lang: "it", want: "ar"},
		{name: "locale suffix", lang: "es_MX.UTF-8", want: "es"},
		{name: "unsupported falls back", flag: "ko", config: "fr", want: "en"},
		{name: "empty defaults", want: "en"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveClientLanguage(test.flag, test.config, test.lc, test.lang); got != test.want {
				t.Fatalf("resolved language = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAPIClientSendsAcceptLanguage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("Accept-Language = %q, want fr", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
	}))
	defer server.Close()
	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	client := apiClient{cfg: cfg, language: "fr"}
	if _, _, err := client.request(context.Background(), http.MethodGet, "/api/v1/server/healthz", nil); err != nil {
		t.Fatalf("request: %v", err)
	}
}
