package config

import "testing"

func TestParseByteSize(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{value: "10MB", want: 10_000_000},
		{value: "2MiB", want: 2 * 1024 * 1024},
		{value: "512KB", want: 512_000},
	} {
		got, err := ParseByteSize(test.value)
		if err != nil || got != test.want {
			t.Errorf("ParseByteSize(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}
	for _, value := range []string{"", "10", "0B", "-1MB", "10XB", "1.1B"} {
		if got, err := ParseByteSize(value); err == nil || got != 0 {
			t.Errorf("ParseByteSize(%q) = %d, %v; want an error", value, got, err)
		}
	}
}

func TestDefaultMaxActiveRequestsIsWithinContract(t *testing.T) {
	if got := DefaultMaxActiveRequests(); got < 32 || got > 4096 {
		t.Fatalf("default max active requests = %d, want 32 through 4096", got)
	}
}
