package main

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func TestClientVersionIncludesBuildMetadataWithoutColor(t *testing.T) {
	var output strings.Builder
	if err := writeClientVersion(&output); err != nil {
		t.Fatalf("write client version: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n")
	commit := CommitID
	if len(commit) > 7 {
		commit = commit[:7]
	}
	wantFirst := fmt.Sprintf("%s %s (%s)", name, Version, commit)
	if len(lines) != 4 || lines[0] != wantFirst || lines[1] != "Built: "+BuildDate || lines[2] != "Go: "+runtime.Version() || lines[3] != "OS/Arch: "+runtime.GOOS+"/"+runtime.GOARCH {
		t.Fatalf("client version output = %#v", lines)
	}
	if strings.Contains(output.String(), "\x1b[") {
		t.Fatal("client version output contains ANSI color")
	}
}
