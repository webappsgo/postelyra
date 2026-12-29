package pidfile

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestWriteCheckAndRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "postelyra.pid")
	if err := Write(path); err != nil {
		t.Fatalf("Write: %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(contents)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("PID contents = %q, want current process ID", contents)
	}
	pid, running, err := Check(path)
	if err != nil || pid != os.Getpid() || !running {
		t.Fatalf("Check = (%d, %v, %v), want (%d, true, nil)", pid, running, err, os.Getpid())
	}
	if err := Remove(path); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := Remove(path); err != nil {
		t.Fatalf("Remove missing file should be idempotent: %v", err)
	}
	if _, running, err := Check(path); err != nil || running {
		t.Fatalf("Check missing file = (_, %v, %v), want not running", running, err)
	}
}

func TestCheckInvalidAndStalePID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "postelyra.pid")
	for _, contents := range []string{"", "-1\n", "not-a-pid\n"} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Check(path); err == nil {
			t.Errorf("Check(%q) succeeded for an invalid PID", contents)
		}
	}
	if err := os.WriteFile(path, []byte("2147483647\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pid, running, err := Check(path)
	if err != nil || pid != 2147483647 || running {
		t.Fatalf("stale PID Check = (%d, %v, %v), want (2147483647, false, nil)", pid, running, err)
	}
}
