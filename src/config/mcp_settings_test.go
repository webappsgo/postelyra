package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadMCPHelpConfigFromMergedFiles(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("page:\n  help:\n    content: |\n      General help.\n    mcp: |\n      ## Project tools\n\n      Base content.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load base MCP help content: %v", err)
	}
	if loaded.Page.Help.Content != "General help.\n" || loaded.Page.Help.MCP != "## Project tools\n\nBase content.\n" {
		t.Fatalf("base page help = %#v", loaded.Page.Help)
	}

	areaDirectory := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(areaDirectory, "20-help.yml")
	if err := os.WriteFile(dropInPath, []byte("page:\n  help:\n    mcp: |\n      ## Project tools\n\n      Drop-in content.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load drop-in MCP help content: %v", err)
	}
	if loaded.Page.Help.Content != "General help.\n" || loaded.Page.Help.MCP != "## Project tools\n\nDrop-in content.\n" {
		t.Fatalf("merged page help = %#v", loaded.Page.Help)
	}
}

func TestUpdateHelpPageContentWritesMergedConfigValue(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	if err := UpdateHelpPageContent("## Help\n\nManage only your own resources.\n"); err != nil {
		t.Fatalf("UpdateHelpPageContent: %v", err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load updated help config: %v", err)
	}
	if loaded.Page.Help.Content != "## Help\n\nManage only your own resources.\n" {
		t.Fatalf("loaded help content = %q", loaded.Page.Help.Content)
	}
}

func TestLoadMCPHelpConfigDefaultsEmpty(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load default MCP help config: %v", err)
	}
	if loaded.Page.Help.Content != "" || loaded.Page.Help.MCP != "" {
		t.Fatalf("default page help = %#v, want empty content and project section", loaded.Page.Help)
	}
}

func TestConfigWatcherReloadsMCPHelpConfig(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	events := make(chan ConfigReload, 1)
	watcher, err := NewConfigWatcher(configPath, initial, func(event ConfigReload) { events <- event })
	if err != nil {
		t.Fatalf("create config watcher: %v", err)
	}
	watcher.interval = time.Hour
	if watcher.fingerprint, err = configFileFingerprint(configPath); err != nil {
		t.Fatalf("fingerprint initial config: %v", err)
	}
	areaDirectory := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(areaDirectory, "20-help.yml")
	if err := os.WriteFile(dropInPath, []byte("page:\n  help:\n    mcp: |\n      ## Project tools\n\n      Reloaded content.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := watcher.pollOnce(); err != nil {
		t.Fatalf("poll changed MCP help config: %v", err)
	}
	select {
	case event := <-events:
		if event.Snapshot.Page.Help.MCP != "## Project tools\n\nReloaded content.\n" {
			t.Fatalf("reloaded MCP help = %q", event.Snapshot.Page.Help.MCP)
		}
		if !slices.Contains(event.HotReload, "page.help.mcp") {
			t.Fatalf("hot reload keys = %v, want page.help.mcp", event.HotReload)
		}
	case <-time.After(time.Second):
		t.Fatal("MCP help reload event was not delivered")
	}
}

func TestUpdateMCPHelpEditsWinningMergedConfigSource(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("page:\n  help:\n    content: General help\n    mcp: Base section\nserver:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	areaDirectory := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(areaDirectory, "30-help.yml")
	if err := os.WriteFile(dropInPath, []byte("page:\n  help:\n    mcp: Operator section\nserver:\n  fqdn: mail.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	if err := UpdateMCPHelp("## Mail operations\n\nUse the visible API tools.\n"); err != nil {
		t.Fatalf("UpdateMCPHelp: %v", err)
	}
	base, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	dropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(base) != "page:\n  help:\n    content: General help\n    mcp: Base section\nserver:\n  port: 8080\n" {
		t.Fatalf("base source changed unexpectedly: %s", base)
	}
	if !strings.Contains(string(dropIn), "mcp:") || !strings.Contains(string(dropIn), "Use the visible API tools.") || !strings.Contains(string(dropIn), "fqdn: mail.example.test") {
		t.Fatalf("winning source was not updated while preserving unrelated keys: %s", dropIn)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load updated merged config: %v", err)
	}
	if loaded.Page.Help.MCP != "## Mail operations\n\nUse the visible API tools.\n" {
		t.Fatalf("merged MCP project section = %q", loaded.Page.Help.MCP)
	}
}

func TestUpdateHelpPageConfigWritesBothFieldsTogether(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\npage:\n  help:\n    content: Old help\n    mcp: Old project section\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	mcp := "## Project operations\n\nUse the current mail tools.\n"
	if err := UpdateHelpPageConfig("## General help\n\nManage mail safely.\n", &mcp); err != nil {
		t.Fatalf("UpdateHelpPageConfig: %v", err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load updated Help config: %v", err)
	}
	if loaded.Page.Help.Content != "## General help\n\nManage mail safely.\n" || loaded.Page.Help.MCP != mcp {
		t.Fatalf("updated Help config = %#v", loaded.Page.Help)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "port: 8080") {
		t.Fatalf("unrelated server setting was not preserved: %s", data)
	}
}
