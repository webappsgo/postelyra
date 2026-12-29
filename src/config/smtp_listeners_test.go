package config

import "testing"

func TestNormalizeSMTPListenersDefaultsAndEnvironmentOverrides(t *testing.T) {
	t.Setenv("SMTP_MX_PORT", "2525")
	t.Setenv("SMTP_SUBMISSION_PORT", "2587")
	t.Setenv("SMTP_SMTPS_PORT", "2465")
	settings := SMTPListenersConfig{}
	if err := normalizeSMTPListeners(&settings, "127.0.0.1"); err != nil {
		t.Fatalf("normalize SMTP listeners: %v", err)
	}
	profiles := []struct {
		name string
		got  SMTPListenerProfileConfig
		port int
	}{
		{name: "mx", got: settings.MX, port: 2525},
		{name: "submission", got: settings.Submission, port: 2587},
		{name: "smtps", got: settings.SMTPS, port: 2465},
	}
	for _, profile := range profiles {
		if profile.got.Enabled == nil || !bool(*profile.got.Enabled) || profile.got.Address != "127.0.0.1" || profile.got.Port != profile.port {
			t.Errorf("%s profile = %+v", profile.name, profile.got)
		}
	}
}

func TestNormalizeSMTPListenersRejectsInvalidOverridesAndAddresses(t *testing.T) {
	t.Run("invalid port override", func(t *testing.T) {
		t.Setenv("SMTP_MX_PORT", "twenty-five")
		settings := SMTPListenersConfig{}
		if err := normalizeSMTPListeners(&settings, "[::]"); err == nil {
			t.Fatal("invalid SMTP_MX_PORT was accepted")
		}
	})
	t.Run("invalid address", func(t *testing.T) {
		t.Setenv("SMTP_MX_PORT", "")
		settings := SMTPListenersConfig{MX: SMTPListenerProfileConfig{Address: "mail.example.test", Port: 25}}
		if err := normalizeSMTPListeners(&settings, "[::]"); err == nil {
			t.Fatal("hostname listener address was accepted")
		}
	})
	t.Run("mismatched IPv6 brackets", func(t *testing.T) {
		t.Setenv("SMTP_MX_PORT", "")
		settings := SMTPListenersConfig{MX: SMTPListenerProfileConfig{Address: "[::", Port: 25}}
		if err := normalizeSMTPListeners(&settings, "[::]"); err == nil {
			t.Fatal("mismatched IPv6 brackets were accepted")
		}
	})
}

func TestNormalizeSMTPListenersDefaultsStandardPorts(t *testing.T) {
	for _, name := range []string{"SMTP_MX_PORT", "SMTP_SUBMISSION_PORT", "SMTP_SMTPS_PORT"} {
		t.Setenv(name, "")
	}
	settings := SMTPListenersConfig{}
	if err := normalizeSMTPListeners(&settings, "[::]"); err != nil {
		t.Fatalf("normalize SMTP listeners: %v", err)
	}
	if settings.MX.Port != 25 || settings.Submission.Port != 587 || settings.SMTPS.Port != 465 {
		t.Fatalf("standard SMTP ports = %d, %d, %d", settings.MX.Port, settings.Submission.Port, settings.SMTPS.Port)
	}
}
