package main

import (
	"strings"
	"testing"
)

func TestPrintAdminAndShellHelpUseSelectedLocale(t *testing.T) {
	var admin strings.Builder
	if err := printAdminHelp(&admin, "server", "es"); err != nil {
		t.Fatalf("print admin help: %v", err)
	}
	if !strings.Contains(admin.String(), "Administración del servidor") || !strings.Contains(admin.String(), "Uso:") {
		t.Fatalf("Spanish admin help was not translated: %q", admin.String())
	}
	var shell strings.Builder
	if err := printShellHelp(&shell, "bash", "es"); err != nil {
		t.Fatalf("print shell help: %v", err)
	}
	if !strings.Contains(shell.String(), "Integración de shell") || !strings.Contains(shell.String(), "Uso:") {
		t.Fatalf("Spanish shell help was not translated: %q", shell.String())
	}
}
