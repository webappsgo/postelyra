package customdomain

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestDNSProvidersListsLegoRegistry(t *testing.T) {
	providers := DNSProviders()
	if len(providers) < 100 {
		t.Fatalf("DNS provider registry returned %d providers, want full lego registry", len(providers))
	}
	if !sort.StringsAreSorted(providers) {
		t.Fatal("DNS provider registry is not sorted")
	}
	found := false
	for _, provider := range providers {
		if provider == "dnsupdate" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("lego registry does not include the RFC 2136 dnsupdate provider")
	}
}

func TestBuildDNSProviderAcceptsRFC2136AliasAndRestoresEnvironment(t *testing.T) {
	old, hadOld := os.LookupEnv("DNSUPDATE_NAMESERVER")
	if err := os.Unsetenv("DNSUPDATE_NAMESERVER"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadOld {
			_ = os.Setenv("DNSUPDATE_NAMESERVER", old)
		} else {
			_ = os.Unsetenv("DNSUPDATE_NAMESERVER")
		}
	})
	provider, err := buildDNSProvider("rfc2136", map[string]string{"DNSUPDATE_NAMESERVER": "127.0.0.1:53"})
	if err != nil || provider == nil {
		t.Fatalf("buildDNSProvider(rfc2136) = %T, %v", provider, err)
	}
	if value, exists := os.LookupEnv("DNSUPDATE_NAMESERVER"); exists {
		t.Fatalf("provider constructor leaked credential into process environment: %q", value)
	}
}

func TestBuildDNSProviderRejectsEmptyCredentials(t *testing.T) {
	if _, err := buildDNSProvider("cloudflare", nil); err == nil {
		t.Fatal("buildDNSProvider accepted empty credential map")
	}
}

func TestConfigureDNSChallengeEncryptsCredentialsAndReturnsSafeDomain(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "dns-challenge.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO custom_domains (owner_type,owner_id,domain,verification_status,verification_token,status) VALUES ('user',7,'dns.example.net','verified','hidden','active')`); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	manager.encryptionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("d", 32)))
	credential := "dnsupdate-secret"
	item, err := manager.ConfigureDNSChallenge(context.Background(), "user", 7, "dns.example.net", "rfc2136", map[string]string{"DNSUPDATE_NAMESERVER": "127.0.0.1:53", "DNSUPDATE_TSIG_SECRET": credential})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), credential) || item.SSLChallenge != "dns-01" {
		t.Fatalf("safe domain response leaked credentials or omitted challenge: %s", encoded)
	}
	var stored string
	if err := queryUsersForTest(db, `SELECT ssl_credentials FROM custom_domains WHERE id=?`, item.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, credential) || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("stored DNS credentials are not encrypted: %q", stored)
	}
}
