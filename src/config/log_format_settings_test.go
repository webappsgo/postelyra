package config

import "testing"

func TestLogFormatSettingsValidation(t *testing.T) {
	s := DefaultLogFormatSettings()
	s.AccessType = "custom"
	s.AccessCustom = "{remote_ip} {request_id}"
	if err := s.Validate(); err != nil { t.Fatal(err) }
	s.AccessCustom = "{secret}"
	if err := s.Validate(); err == nil { t.Fatal("unknown custom variable accepted") }
	s = DefaultLogFormatSettings(); s.SecurityType = "custom"
	if err := s.Validate(); err == nil { t.Fatal("custom security format accepted") }
}
