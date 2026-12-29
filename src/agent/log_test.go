package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentLogRotationParsing(t *testing.T) {
	for _, test := range []struct {
		value string
		want  string
		valid bool
	}{
		{value: "", valid: true},
		{value: "daily,2mb", valid: true},
		{value: "monthly,1gb", valid: true},
		{value: "weekly,0mb", valid: false},
		{value: "weekly,not-a-size", valid: false},
		{value: "hourly", valid: false},
	} {
		_, _, err := parseRotation(test.value)
		if (err == nil) != test.valid {
			t.Errorf("parseRotation(%q) error = %v", test.value, err)
		}
	}
}

func TestAgentLoggerWritesRotatesAndClosesPrivateFiles(t *testing.T) {
	directory := t.TempDir()
	logger, err := OpenAgentLogger(LogConfig{Level: "debug", Rotate: "daily,1mb", Keep: "1"}, directory)
	if err != nil {
		t.Fatal(err)
	}
	logger.Info(strings.Repeat("x", 1<<20))
	logger.Warn("rotation trigger")
	logger.Error("after rotation")
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "agent.log")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("active log file info = %v, %v", info, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "after rotation") {
		t.Fatalf("active log contents = %q, %v", contents, err)
	}
	rotated, err := filepath.Glob(path + ".*")
	if err != nil || len(rotated) != 1 {
		t.Fatalf("rotated log files = %v, %v", rotated, err)
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("closing an already closed logger: %v", err)
	}
}
