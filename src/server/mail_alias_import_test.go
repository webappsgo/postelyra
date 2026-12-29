package server

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseSystemMailAliasesImport(t *testing.T) {
	got, err := parseSystemMailAliasesImport("# managed aliases\npostmaster: admin@example.test, ops@example.test,\n\tbackup@example.test\nroot: admin@example.test # default operator\n")
	if err != nil {
		t.Fatalf("parseSystemMailAliasesImport() error = %v", err)
	}
	want := []systemMailAlias{
		{Name: "postmaster", Destinations: []string{"admin@example.test", "ops@example.test", "backup@example.test"}, Enabled: true},
		{Name: "root", Destinations: []string{"admin@example.test"}, Enabled: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed aliases = %#v, want %#v", got, want)
	}
}

func TestParseSystemMailAliasesImportRejectsUnsafeOrAmbiguousEntries(t *testing.T) {
	for _, source := range []string{
		"root: |/bin/sh\n",
		"root: /var/mail/root\n",
		"root: :include:/etc/aliases.d/root\n",
		"root: localuser\n",
		"root: admin@example.test\nROOT: ops@example.test\n",
		"\tadmin@example.test\n",
		"root: admin@example.test,\n",
		"root admin@example.test\n",
		"# comments only\n",
	} {
		if _, err := parseSystemMailAliasesImport(source); err == nil {
			t.Errorf("parseSystemMailAliasesImport(%q) unexpectedly succeeded", source)
		}
	}
	if _, err := parseSystemMailAliasesImport(strings.Repeat("x", maxSystemMailAliasesImportBytes+1)); err == nil {
		t.Fatal("oversized alias file was accepted")
	}
}

func TestMergeSystemMailAliasesReplacesNamesAndPreservesOthers(t *testing.T) {
	current := []systemMailAlias{
		{Name: "administrator", Destinations: []string{"admin@example.test"}, Enabled: true},
		{Name: "root", Destinations: []string{"admin@example.test"}, Enabled: true},
	}
	imported := []systemMailAlias{{Name: "ROOT", Destinations: []string{"ops@example.test"}, Enabled: true}, {Name: "postmaster", Destinations: []string{"ops@example.test"}, Enabled: true}}
	want := []systemMailAlias{
		{Name: "administrator", Destinations: []string{"admin@example.test"}, Enabled: true},
		{Name: "ROOT", Destinations: []string{"ops@example.test"}, Enabled: true},
		{Name: "postmaster", Destinations: []string{"ops@example.test"}, Enabled: true},
	}
	got := mergeSystemMailAliases(current, imported)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merged aliases = %#v, want %#v", got, want)
	}
	if current[1].Name != "root" {
		t.Fatal("merge mutated the existing alias slice")
	}
}
