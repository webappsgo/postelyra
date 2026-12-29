package main

import (
	"strings"
	"testing"
)

func TestPrintHelpUsesSelectedLocale(t *testing.T) {
	var help strings.Builder
	printHelp(&help, "es")
	if !strings.Contains(help.String(), "Uso:") || !strings.Contains(help.String(), "Muestra la ayuda") {
		t.Fatalf("Spanish CLI help was not translated: %q", help.String())
	}
}
