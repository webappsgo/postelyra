package config

import (
	"path/filepath"
	"testing"
)

func TestResolveSQLitePath(t *testing.T) {
	dbDir := filepath.Join(string(filepath.Separator), "var", "lib", "postelyra", "db")
	for _, test := range []struct {
		name string
		raw  string
		want string
	}{
		{name: "file URL", raw: "file:///var/lib/postelyra/db/server.db", want: "/var/lib/postelyra/db/server.db"},
		{name: "escaped file URL", raw: "file:///var/lib/postelyra/db/mail%20data.db", want: "/var/lib/postelyra/db/mail data.db"},
		{name: "sqlite URL", raw: "sqlite:///var/lib/postelyra/db/server.db", want: "/var/lib/postelyra/db/server.db"},
		{name: "relative path", raw: "server.db", want: filepath.Join(dbDir, "server.db")},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := ResolveSQLitePath(test.raw, dbDir)
			if err != nil || got != test.want {
				t.Fatalf("ResolveSQLitePath(%q) = %q, %v; want %q", test.raw, got, err, test.want)
			}
		})
	}
	for _, raw := range []string{"file:///var/lib/postelyra/db/server.db?mode=ro", "file://remote/db.sqlite", ""} {
		if _, err := ResolveSQLitePath(raw, dbDir); err == nil {
			t.Errorf("ResolveSQLitePath(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestDatabaseURLDriverMappings(t *testing.T) {
	tests := []struct {
		url    string
		driver string
	}{
		{"postgres://db.example.test/postelyra", "pgx"},
		{"postgresql://db.example.test/postelyra", "pgx"},
		{"mysql://db.example.test/postelyra", "mysql"},
		{"mariadb://db.example.test/postelyra", "mysql"},
		{"sqlserver://db.example.test/postelyra", "mssql"},
		{"mssql://db.example.test/postelyra", "mssql"},
		{"libsql://db.example.test", "libsql"},
		{"https://db.example.test", "libsql"},
		{"sqlite:///var/lib/postelyra/server.db", "sqlite"},
		{"sqlite3:///var/lib/postelyra/server.db", "sqlite"},
		{"file:///var/lib/postelyra/server.db", "sqlite"},
	}
	for _, test := range tests {
		t.Run(test.url, func(t *testing.T) {
			got, err := DatabaseURLDriver(test.url)
			if err != nil || got != test.driver {
				t.Fatalf("DatabaseURLDriver(%q) = %q, %v; want %q", test.url, got, err, test.driver)
			}
		})
	}
}

func TestDatabaseURLRejectsUnsupportedSchemesAndDriverMismatches(t *testing.T) {
	for _, raw := range []string{"", "db.example.test/postelyra", "jdbc:postgresql://db.example.test/postelyra", "https://%zz"} {
		if _, err := DatabaseURLDriver(raw); err == nil {
			t.Errorf("DatabaseURLDriver(%q) unexpectedly succeeded", raw)
		}
	}
	if err := ValidateDatabaseURL("sqlite", "postgres://db.example.test/postelyra"); err == nil {
		t.Fatal("ValidateDatabaseURL accepted a mismatched driver")
	}
	if err := ValidateDatabaseURL("", "postgres://db.example.test/postelyra"); err != nil {
		t.Fatalf("ValidateDatabaseURL did not infer the driver: %v", err)
	}
}

func TestValidateLibSQLConnectionURL(t *testing.T) {
	for _, raw := range []string{
		"libsql://db.example.test",
		"https://db.example.test",
	} {
		if err := ValidateDatabaseURL("libsql", raw); err != nil {
			t.Errorf("ValidateDatabaseURL(%q): %v", raw, err)
		}
	}
	for _, raw := range []string{
		"libsql:///missing-host",
		"libsql://user:password@db.example.test",
		"libsql://db.example.test?authToken=secret",
		"libsql://db.example.test?tls=true",
	} {
		if err := ValidateDatabaseURL("libsql", raw); err == nil {
			t.Errorf("ValidateDatabaseURL(%q) unexpectedly succeeded", raw)
		}
	}
	if err := ValidateDatabaseURL("libsql", "http://127.0.0.1:8080"); err != nil {
		t.Fatalf("private HTTP libSQL URL was rejected: %v", err)
	}
	if err := ValidateDatabaseURL("libsql", "http://8.8.8.8:8080"); err == nil {
		t.Fatal("public HTTP libSQL URL was accepted")
	}
}
