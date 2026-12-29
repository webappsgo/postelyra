package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/server"
)

func TestGenerateWritesPrivateSnapshotFiles(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "generated")
	if err := generate(outputDir); err != nil {
		t.Fatalf("generate snapshots: %v", err)
	}

	serverInstance := server.New(&config.Config{}, nil)
	wantOpenAPI, wantGraphQL, err := serverInstance.APISpecSnapshots()
	if err != nil {
		t.Fatalf("generate expected snapshots: %v", err)
	}
	for name, want := range map[string][]byte{
		"openapi.json":   wantOpenAPI,
		"schema.graphql": wantGraphQL,
	} {
		path := filepath.Join(outputDir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("%s permissions = %04o, want 0600", name, mode)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(got) != string(want) {
			t.Errorf("%s does not match the generated API snapshot", name)
		}
	}
}
