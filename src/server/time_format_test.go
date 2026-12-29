package server

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestFormatPageTimeUsesUserPreferencesAndTimezone(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Timezone = "UTC"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(id,username,email,password,timezone) VALUES(7,'page-user','page@example.test','hash','Asia/Tokyo')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_preferences(user_id,date_format,time_format) VALUES(7,'DD/MM/YYYY','12h')`); err != nil {
		t.Fatal(err)
	}
	server := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := httptest.NewRequest("GET", "/users/preferences", nil)
	request.Header.Set("X-Test-Identity", "user")
	value := time.Date(2026, time.January, 2, 15, 4, 0, 0, time.UTC)
	want := i18n.FormatRequestTime(value, "en", "DD/MM/YYYY", "12h", "Asia/Tokyo", "UTC", false)
	if got := server.formatPageTime(request, value, false); got != want {
		t.Fatalf("formatPageTime() = %q, want %q", got, want)
	}
	date := i18n.FormatRequestDate(value, "en", "DD/MM/YYYY", "Asia/Tokyo", "UTC", false)
	if got := server.formatPageTime(request, value, true); got != date {
		t.Fatalf("date-only formatPageTime() = %q, want %q", got, date)
	}
}
