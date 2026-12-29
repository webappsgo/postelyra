package server

import (
	"reflect"
	"testing"
	"time"
)

func TestAdminFormattingHelpers(t *testing.T) {
	now := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		created time.Time
		want    string
	}{
		{"just now", now.Add(-30 * time.Second), "just now"},
		{"one minute", now.Add(-time.Minute), "1 minute ago"},
		{"many minutes", now.Add(-3 * time.Minute), "3 minutes ago"},
		{"hours", now.Add(-2 * time.Hour), "2 hours ago"},
		{"yesterday", now.Add(-24 * time.Hour), "yesterday"},
		{"days", now.Add(-72 * time.Hour), "3 days ago"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := relativeNotificationTime(now, test.created); got != test.want {
				t.Fatalf("relativeNotificationTime() = %q, want %q", got, test.want)
			}
		})
	}
	if pluralSuffix(1) != "" || pluralSuffix(0) != "s" || pluralSuffix(2) != "s" {
		t.Fatal("plural suffix formatting is incorrect")
	}
	if got := parseGeoIPCountryField("US, CA\nGB\tFR"); !reflect.DeepEqual(got, []string{"US", "CA", "GB", "FR"}) {
		t.Fatalf("parsed country list = %#v", got)
	}
	value := "daily"
	if got := stringPointer(value); got == nil || *got != value {
		t.Fatalf("stringPointer() = %v", got)
	}
}
