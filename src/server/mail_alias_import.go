package server

import (
	"bufio"
	"fmt"
	"strings"
)

const maxSystemMailAliasesImportBytes = 1 << 20

func parseSystemMailAliasesImport(source string) ([]systemMailAlias, error) {
	if len(source) > maxSystemMailAliasesImportBytes {
		return nil, fmt.Errorf("alias file exceeds the 1 MiB import limit")
	}

	aliases := make([]systemMailAlias, 0)
	seen := make(map[string]struct{})
	var pending string
	pendingLine := 0
	lineNumber := 0
	flush := func() error {
		if pending == "" {
			return nil
		}
		line := strings.TrimSpace(pending)
		if comment := strings.Index(line, " #"); comment >= 0 {
			line = strings.TrimSpace(line[:comment])
		}
		name, destinationsText, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		destinationsText = strings.TrimSpace(destinationsText)
		if !ok || !systemAliasNamePattern.MatchString(name) || destinationsText == "" {
			return fmt.Errorf("invalid alias entry on line %d", pendingLine)
		}
		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate alias name on line %d", pendingLine)
		}
		destinations := strings.Split(destinationsText, ",")
		alias := systemMailAlias{Name: key, Enabled: true, Destinations: make([]string, 0, len(destinations))}
		for _, destination := range destinations {
			destination = strings.TrimSpace(destination)
			if !validMailAddress(destination) {
				return fmt.Errorf("unsupported destination on line %d: only email addresses are accepted; local accounts, files, includes, and commands are rejected", pendingLine)
			}
			alias.Destinations = append(alias.Destinations, destination)
		}
		if !validSystemMailAlias(alias) {
			return fmt.Errorf("invalid alias entry on line %d", pendingLine)
		}
		seen[key] = struct{}{}
		aliases = append(aliases, alias)
		pending = ""
		return nil
	}

	scanner := bufio.NewScanner(strings.NewReader(source))
	scanner.Buffer(make([]byte, 64*1024), maxSystemMailAliasesImportBytes+1)
	for scanner.Scan() {
		lineNumber++
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			if pending == "" {
				return nil, fmt.Errorf("unexpected continuation on line %d", lineNumber)
			}
			pending += " " + trimmed
			continue
		}
		if err := flush(); err != nil {
			return nil, err
		}
		pending, pendingLine = raw, lineNumber
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read alias file: %w", err)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(aliases) == 0 {
		return nil, fmt.Errorf("alias file contains no supported entries")
	}
	return aliases, nil
}

func mergeSystemMailAliases(current, imported []systemMailAlias) []systemMailAlias {
	merged := append([]systemMailAlias(nil), current...)
	for _, alias := range imported {
		replaced := false
		for index := range merged {
			if strings.EqualFold(merged[index].Name, alias.Name) {
				merged[index] = alias
				replaced = true
				break
			}
		}
		if !replaced {
			merged = append(merged, alias)
		}
	}
	return merged
}
