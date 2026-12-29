package config

import "testing"

func TestValidateI2PConfigBounds(t *testing.T) {
	settings := DefaultI2PConfig()
	if failures := ValidateI2PConfig(settings); len(failures) != 0 {
		t.Fatalf("default I2P config is invalid: %+v", failures)
	}
	settings.InboundLength = 0
	settings.OutboundLength = 7
	settings.InboundQuantity = 1
	settings.OutboundQuantity = 16
	settings.SignatureType = 0
	settings.BootstrapTimeout = 600
	if failures := ValidateI2PConfig(settings); len(failures) != 0 {
		t.Fatalf("inclusive I2P boundaries rejected: %+v", failures)
	}
	tests := []struct {
		name   string
		change func(*I2PConfig)
	}{
		{"virtual_port", func(cfg *I2PConfig) { cfg.VirtualPort = 0 }},
		{"inbound_length", func(cfg *I2PConfig) { cfg.InboundLength = 8 }},
		{"outbound_quantity", func(cfg *I2PConfig) { cfg.OutboundQuantity = 17 }},
		{"signature_type", func(cfg *I2PConfig) { cfg.SignatureType = 1 }},
		{"bootstrap_timeout", func(cfg *I2PConfig) { cfg.BootstrapTimeout = 601 }},
		{"sam_address", func(cfg *I2PConfig) { cfg.SAMAddress = "localhost" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			invalid := DefaultI2PConfig()
			test.change(&invalid)
			if failures := ValidateI2PConfig(invalid); len(failures) == 0 {
				t.Fatalf("invalid %s was accepted", test.name)
			}
		})
	}
}

func TestApplyI2PDefaultsIgnoresInitOnlyEnvironment(t *testing.T) {
	t.Setenv("I2P_ENABLED", "false")
	settings := DefaultI2PConfig()
	enabled := Boolean(true)
	settings.Enabled = &enabled
	if err := applyI2PDefaults(&settings, false); err != nil {
		t.Fatalf("applyI2PDefaults: %v", err)
	}
	if !bool(*settings.Enabled) {
		t.Fatal("I2P_ENABLED overrode the saved setting during normal configuration loading")
	}
}
