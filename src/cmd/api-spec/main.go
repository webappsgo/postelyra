package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/server"
)

func main() {
	outputDir := flag.String("output-dir", "", "directory for generated API spec candidates")
	flag.Parse()
	if *outputDir == "" {
		fmt.Fprintln(os.Stderr, "--output-dir is required")
		os.Exit(2)
	}
	if err := generate(*outputDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(outputDir string) error {
	outputDir, err := filepath.Abs(outputDir)
	if err != nil {
		return fmt.Errorf("resolve output directory: %w", err)
	}
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	serverInstance := server.New(&config.Config{}, nil)
	openAPI, graphQL, err := serverInstance.APISpecSnapshots()
	if err != nil {
		return fmt.Errorf("generate API snapshots: %w", err)
	}
	for name, contents := range map[string][]byte{"openapi.json": openAPI, "schema.graphql": graphQL} {
		path := filepath.Join(outputDir, name)
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return nil
}
