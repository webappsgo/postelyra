package server

import (
	"testing"
	"time"
)

func TestSecurityCleanupRetiresOnlyExpiredPreviousSecrets(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for _, record := range []struct {
		name  string
		until time.Time
	}{{"installation_secret", now.Add(-time.Second)}, {"encryption_key", now.Add(time.Hour)}} {
		for key, value := range map[string]string{
			record.name + "_previous":       "stored-previous-value",
			record.name + "_previous_until": record.until.Format(time.RFC3339Nano),
		} {
			if _, err := testServerStore(t, db).Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, key, value, now.Format(time.RFC3339Nano)); err != nil {
				t.Fatalf("insert %s: %v", key, err)
			}
		}
	}
	if err := s.cleanupExpiredPreviousSecrets(t.Context(), now); err != nil {
		t.Fatalf("cleanupExpiredPreviousSecrets: %v", err)
	}
	for _, test := range []struct {
		name string
		want int
	}{{"installation_secret_previous", 0}, {"installation_secret_previous_until", 0}, {"encryption_key_previous", 1}, {"encryption_key_previous_until", 1}} {
		var count int
		if err := db.ReadServerRow(t.Context(), `SELECT COUNT(*) FROM app_secrets WHERE name=?`, []any{test.name}, &count); err != nil {
			t.Fatal(err)
		}
		if count != test.want {
			t.Errorf("%s rows = %d, want %d", test.name, count, test.want)
		}
	}
}
