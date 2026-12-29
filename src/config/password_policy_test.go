package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPasswordPolicyDefaultsAndComplianceMinimums(t *testing.T) {
	for _, test := range []struct {
		name       string
		compliance string
		want       PasswordPolicy
	}{
		{name: "defaults", want: PasswordPolicy{MinLength: 8}},
		{name: "HIPAA floor", compliance: "hipaa: true", want: PasswordPolicy{MinLength: 12, RequireUppercase: true, RequireNumber: true, RequireSpecial: true, MaxAgeDays: 90, HistoryCount: 12}},
		{name: "SOC 2 floor is not weakened", compliance: "soc2: true", want: PasswordPolicy{MinLength: 16, RequireUppercase: true, RequireLowercase: true, RequireNumber: true, RequireSpecial: true, MaxAgeDays: 180, HistoryCount: 20}},
		{name: "PCI DSS floor", compliance: "pci_dss: true", want: PasswordPolicy{MinLength: 12, RequireUppercase: true, RequireNumber: true, RequireSpecial: true, MaxAgeDays: 90, HistoryCount: 12}},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			contents := "db:\n  driver: sqlite\n  name: ':memory:'\n"
			if test.compliance != "" {
				contents += "server:\n  compliance:\n    " + test.compliance + "\n"
			}
			if strings.HasPrefix(test.name, "SOC") {
				contents += "security:\n  password:\n    min_length: 16\n    require_lowercase: true\n    max_age_days: 180\n    history_count: 20\n"
			}
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFiles(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := cfg.Server.Security.Password; got != test.want {
				t.Fatalf("password policy = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	policy := PasswordPolicy{MinLength: 8, RequireUppercase: true, RequireLowercase: true, RequireNumber: true, RequireSpecial: true}
	for _, password := range []string{"short", "alllower123!", "ALLUPPER123!", "MixedCase!!", "MixedCase123", " MixedCase123!", "MixedCase123! "} {
		if err := ValidatePassword(password, policy); err == nil {
			t.Errorf("ValidatePassword(%q) accepted an invalid password", password)
		}
	}
	if err := ValidatePassword("MixedCase123!", policy); err != nil {
		t.Fatalf("ValidatePassword accepted a compliant password: %v", err)
	}
	if err := ValidatePassword("Äbcdefgh1!", policy); err != nil {
		t.Fatalf("ValidatePassword rejected Unicode letter classes: %v", err)
	}
}

func TestUpdatePasswordPolicyPreservesOtherSecuritySettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	configPath := filepath.Join(filepath.Dir(path), "server.d", "security.yml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	initial := "server:\n  security:\n    allowlist:\n      - cidr: 192.0.2.0/24\n        description: office\n    password:\n      min_length: 8\n"
	if err := os.WriteFile(configPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(path)
	t.Cleanup(func() { SetConfigPath(previous) })
	got, err := UpdatePasswordPolicy(PasswordPolicy{MinLength: 14, RequireLowercase: true})
	if err != nil {
		t.Fatalf("UpdatePasswordPolicy: %v", err)
	}
	if got.MinLength != 14 || !got.RequireLowercase {
		t.Fatalf("updated policy = %#v", got)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"192.0.2.0/24", "description: office", "min_length: 14", "require_lowercase: true"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved config lost %q: %s", expected, data)
		}
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("security config permissions = %04o, want 0600", info.Mode().Perm())
	}
}
