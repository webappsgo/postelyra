package app

import (
	"os"
	"os/user"
	"syscall"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	service "github.com/webappsgo/postelyra/src/svcmgr"
)

func TestPrepareAuditLogPermissionsUserMode(t *testing.T) {
	permissions, err := prepareAuditLogPermissions(t.TempDir(), config.AuditPermissionSettings{
		File: "events.log", Group: "readers",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if permissions.file != "events.log" || permissions.mode != 0600 {
		t.Fatalf("user-mode audit permissions = %#v", permissions)
	}
}

func TestPrepareAuditLogPermissionsSystemGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("system-mode ownership requires root")
	}
	serviceUser := &user.User{Username: service.ServiceAccountName(), Uid: "65534", Gid: "65534"}
	lookupUser := func(string) (*user.User, error) { return serviceUser, nil }
	lookupGroup := func(name string) (*user.Group, error) {
		if name != "readers" {
			return nil, user.UnknownGroupError(name)
		}
		return &user.Group{Name: name, Gid: "65534"}, nil
	}
	for _, test := range []struct {
		group string
		mode  os.FileMode
		dir   os.FileMode
	}{{"readers", 0640, 02750}, {"missing", 0600, 0755}} {
		directory := t.TempDir()
		anchorPath := directory + "/events.anchor"
		if err := os.WriteFile(anchorPath, []byte("anchor"), 0644); err != nil {
			t.Fatal(err)
		}
		permissions, err := prepareAuditLogPermissionsWithLookups(directory, config.AuditPermissionSettings{
			File: "events.log", Group: test.group,
		}, true, lookupUser, lookupGroup)
		if err != nil {
			t.Fatal(err)
		}
		if permissions.mode != test.mode {
			t.Fatalf("group %q audit file mode = %04o, want %04o", test.group, permissions.mode, test.mode)
		}
		directoryInfo, err := os.Stat(directory)
		if err != nil {
			t.Fatalf("stat audit directory: %v", err)
		}
		if directoryInfo.Mode().Perm() != test.dir.Perm() || directoryInfo.Mode()&os.ModeSetgid != test.dir&os.ModeSetgid {
			t.Fatalf("group %q audit directory mode = %v, want %v", test.group, directoryInfo.Mode(), test.dir)
		}
		fileInfo, err := os.Stat(directory + "/events.log")
		if err != nil {
			t.Fatalf("stat audit file: %v", err)
		}
		if fileInfo.Mode().Perm() != test.mode {
			t.Fatalf("group %q audit file mode = %04o, want %04o", test.group, fileInfo.Mode().Perm(), test.mode)
		}
		fileStat, ok := fileInfo.Sys().(*syscall.Stat_t)
		if !ok || fileStat.Uid != 65534 || fileStat.Gid != 65534 {
			t.Fatalf("group %q audit file owner = %#v", test.group, fileInfo.Sys())
		}
		anchorInfo, err := os.Stat(anchorPath)
		if err != nil {
			t.Fatalf("stat audit anchor: %v", err)
		}
		if anchorInfo.Mode().Perm() != 0600 {
			t.Fatalf("group %q audit anchor mode = %04o, want 0600", test.group, anchorInfo.Mode().Perm())
		}
	}
}

func TestPrepareAuditLogPermissionsRejectsAnchorSymlink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("system-mode ownership requires root")
	}
	directory := t.TempDir()
	target := directory + "/outside.anchor"
	if err := os.WriteFile(target, []byte("not an anchor"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, directory+"/audit.anchor"); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	account := &user.User{Username: service.ServiceAccountName(), Uid: "65534", Gid: "65534"}
	lookupUser := func(string) (*user.User, error) { return account, nil }
	lookupGroup := func(string) (*user.Group, error) { return &user.Group{Name: "readers", Gid: "65534"}, nil }
	if _, err := prepareAuditLogPermissionsWithLookups(directory, config.AuditPermissionSettings{
		File: "audit.log", Group: "readers",
	}, true, lookupUser, lookupGroup); err == nil {
		t.Fatal("system-mode audit permissions accepted a symlinked anchor")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("symlink target mode changed to %04o", info.Mode().Perm())
	}
}
