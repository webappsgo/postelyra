package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestUpdateGeoIPSettingsValidatesAndPreservesOtherDropInValues(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	dropIn := filepath.Join(filepath.Dir(configPath), "server.d", "geoip.yml")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := GeoIPSettings{
		DenyCountries: []string{"cn", "RU", "CN"}, AllowCountries: []string{"us", "CA"},
		UnknownBehavior: "block", TorBehavior: "allow",
		ContentRestrictions: map[string][]string{"US": {"page:privacy"}},
		Presets:             map[string][]string{"Trusted North America": {"us", "CA"}},
	}
	if err := UpdateGeoIPSettings(settings); err != nil {
		t.Fatalf("UpdateGeoIPSettings: %v", err)
	}
	info, err := os.Stat(dropIn)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("GeoIP configuration file mode = %v, %v; want 0600", info, err)
	}
	data, err := os.ReadFile(dropIn)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	server := document["server"].(map[string]any)
	if server["mode"] != "test" {
		t.Fatalf("unrelated GeoIP drop-in value = %#v, want preserved mode", server["mode"])
	}
	geoip := server["geoip"].(map[string]any)
	if geoip["unknown_behavior"] != "block" || geoip["tor_behavior"] != "allow" {
		t.Fatalf("GeoIP behavior settings = %#v", geoip)
	}
	if !strings.Contains(string(data), "Trusted North America") || !strings.Contains(string(data), "page:privacy") {
		t.Fatalf("GeoIP presets or content restrictions missing: %s", data)
	}
}

func TestUpdateGeoIPSettingsRejectsInvalidValuesWithoutWriting(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	for name, settings := range map[string]GeoIPSettings{
		"country":          {DenyCountries: []string{"not-a-code"}},
		"unknown behavior": {UnknownBehavior: "ignore"},
		"preset name":      {Presets: map[string][]string{"../secrets": {"US"}}},
		"content id":       {ContentRestrictions: map[string][]string{"US": {"../secrets"}}},
	} {
		if err := UpdateGeoIPSettings(settings); err == nil {
			t.Errorf("UpdateGeoIPSettings accepted invalid %s", name)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), "server.d", "geoip.yml")); !os.IsNotExist(err) {
		t.Fatalf("invalid settings created GeoIP configuration file: %v", err)
	}
}
