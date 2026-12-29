package main

import "testing"

func TestLocalizedTUICommandLabels(t *testing.T) {
	commands := localizedTUICommands("es")
	if len(commands) != len(tuiCommands) {
		t.Fatalf("localized command count = %d, want %d", len(commands), len(tuiCommands))
	}
	if commands[0] != "Iniciar sesión" || commands[len(commands)-1] != "Salir" {
		t.Fatalf("unexpected Spanish menu labels: %#v", commands)
	}
}
