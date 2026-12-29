package svcmgr

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/paths"
)

var reservedSystemIDs = map[int]struct{}{
	101: {}, 102: {}, 103: {}, 104: {}, 105: {}, 106: {}, 107: {}, 108: {}, 109: {}, 110: {},
	170: {}, 171: {}, 172: {}, 173: {}, 174: {}, 175: {}, 176: {}, 177: {}, 178: {}, 179: {},
	980: {}, 981: {}, 982: {}, 983: {}, 984: {}, 985: {}, 986: {}, 987: {}, 988: {}, 989: {},
	990: {}, 991: {}, 992: {}, 993: {}, 994: {}, 995: {}, 996: {}, 997: {}, 998: {}, 999: {}, 65534: {},
}

// PrepareSystemAccount creates the dedicated service identity when startup is privileged.
func PrepareSystemAccount(configDirectory, dataDirectory string) error {
	if os.Geteuid() != 0 || runtime.GOOS == "windows" {
		return nil
	}
	if configDirectory == "" || dataDirectory == "" {
		defaultPaths := paths.GetDefaultPaths()
		if configDirectory == "" {
			configDirectory = defaultPaths.Config
		}
		if dataDirectory == "" {
			dataDirectory = defaultPaths.Data
		}
	}
	accountName, available, err := serviceAccountCandidate(name)
	if err != nil {
		return err
	}
	if !available {
		accountName, available, err = serviceAccountCandidate(projectName)
		if err != nil {
			return err
		}
		if !available {
			return fmt.Errorf("neither %q nor the dedicated fallback account %q is safe to use", name, projectName)
		}
	}
	serviceAccountName = accountName
	if dataDirectory == "" {
		dataDirectory = paths.GetDefaultPaths().Data
	}
	var account *user.User
	_, lookupErr := user.Lookup(accountName)
	if lookupErr == nil {
		return nil
	}
	if !errors.Is(lookupErr, user.UnknownUserError(accountName)) {
		return fmt.Errorf("look up service account %q: %w", accountName, lookupErr)
	}
	id, err := findAvailableSystemID()
	if err != nil {
		return err
	}
	if err := createSystemGroup(accountName, id); err != nil {
		return err
	}
	if err := createSystemUser(accountName, id, dataDirectory); err != nil {
		return err
	}
	account, err = user.Lookup(accountName)
	if err != nil {
		return fmt.Errorf("verify service account %q: %w", accountName, err)
	}
	group, err := user.LookupGroup(accountName)
	if err != nil {
		return fmt.Errorf("verify service group %q: %w", accountName, err)
	}
	if account.Uid != strconv.Itoa(id) || account.Gid != strconv.Itoa(id) || group.Gid != strconv.Itoa(id) {
		return fmt.Errorf("created service account %q has unexpected UID/GID", accountName)
	}
	return writeServiceAccountMarker(configDirectory, accountName)
}

func serviceAccountCandidate(candidate string) (string, bool, error) {
	group, groupErr := user.LookupGroup(candidate)
	account, userErr := user.Lookup(candidate)
	groupMissing := errors.Is(groupErr, user.UnknownGroupError(candidate))
	userMissing := errors.Is(userErr, user.UnknownUserError(candidate))
	if (groupErr != nil && !groupMissing) || (userErr != nil && !userMissing) {
		return "", false, fmt.Errorf("look up service identity %q: %w", candidate, errors.Join(groupErr, userErr))
	}
	if groupMissing && userMissing {
		return candidate, true, nil
	}
	if groupErr == nil && userErr == nil && account.Uid == account.Gid && account.Gid == group.Gid {
		id, err := strconv.Atoi(account.Uid)
		if err == nil && id >= 200 && id <= 899 {
			if _, reserved := reservedSystemIDs[id]; !reserved {
				return candidate, true, nil
			}
		}
	}
	return candidate, false, nil
}

func writeServiceAccountMarker(configDirectory, accountName string) error {
	if err := os.MkdirAll(configDirectory, 0755); err != nil {
		return fmt.Errorf("create service account marker directory: %w", err)
	}
	marker := filepath.Join(configDirectory, ".service-account")
	file, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if os.IsExist(err) {
			return nil
		}
		return fmt.Errorf("create service account ownership marker: %w", err)
	}
	if _, err := fmt.Fprintln(file, accountName); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return fmt.Errorf("write service account ownership marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return fmt.Errorf("sync service account ownership marker: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("close service account ownership marker: %w", err)
	}
	return nil
}

func containerMountRoots(appPaths *paths.Paths) []string {
	if appPaths == nil {
		return nil
	}
	var roots []string
	seen := make(map[string]struct{}, 2)
	for _, path := range []string{appPaths.Config, appPaths.Data} {
		path = filepath.Clean(path)
		for _, root := range []string{"/config", "/data"} {
			if path == root || !strings.HasPrefix(path, root+string(filepath.Separator)) {
				continue
			}
			if _, exists := seen[root]; exists {
				continue
			}
			seen[root] = struct{}{}
			roots = append(roots, root)
		}
	}
	return roots
}

func ensureDirectoryTraversable(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect container mount directory %s: %w", directory, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("container mount path %s is not a directory", directory)
	}
	mode := info.Mode().Perm() | 0111
	if mode != info.Mode().Perm() {
		if err := os.Chmod(directory, mode); err != nil {
			return fmt.Errorf("make container mount directory %s traversable: %w", directory, err)
		}
	}
	return nil
}

// DeleteSystemAccount removes only the application-owned account and group after service uninstall.
func DeleteSystemAccount(configDirectory string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	marker := filepath.Join(configDirectory, ".service-account")
	contents, err := os.ReadFile(marker)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read service account ownership marker: %w", err)
	}
	accountName := strings.TrimSpace(string(contents))
	if accountName != name && accountName != projectName {
		return fmt.Errorf("service account ownership marker contains an invalid account name")
	}
	if _, err := user.Lookup(accountName); err == nil {
		switch runtime.GOOS {
		case "linux":
			if executable, lookupErr := exec.LookPath("userdel"); lookupErr == nil {
				if err := runAccountCommand(executable, accountName); err != nil {
					return err
				}
			} else if executable, lookupErr := exec.LookPath("deluser"); lookupErr == nil {
				if err := runAccountCommand(executable, accountName); err != nil {
					return err
				}
			} else {
				return errors.New("no supported system user deletion tool is available")
			}
		case "freebsd":
			if err := runAccountCommand("pw", "userdel", "-n", accountName); err != nil {
				return err
			}
		case "darwin":
			if err := runAccountCommand("dscl", ".", "-delete", "/Users/"+accountName); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, user.UnknownUserError(accountName)) {
		return fmt.Errorf("look up service account before uninstall: %w", err)
	}
	if _, err := user.LookupGroup(accountName); err == nil {
		switch runtime.GOOS {
		case "linux":
			if executable, lookupErr := exec.LookPath("groupdel"); lookupErr == nil {
				if err := runAccountCommand(executable, accountName); err != nil {
					return err
				}
			} else if executable, lookupErr := exec.LookPath("delgroup"); lookupErr == nil {
				if err := runAccountCommand(executable, accountName); err != nil {
					return err
				}
			} else {
				return errors.New("no supported system group deletion tool is available")
			}
		case "freebsd":
			if err := runAccountCommand("pw", "groupdel", "-n", accountName); err != nil {
				return err
			}
		case "darwin":
			if err := runAccountCommand("dscl", ".", "-delete", "/Groups/"+accountName); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, user.UnknownGroupError(accountName)) {
		return fmt.Errorf("look up service group before uninstall: %w", err)
	}
	return os.Remove(marker)
}

// VerifyDirectoryWritable probes the configured backup path without changing its contents.
func VerifyDirectoryWritable(directory string) error {
	probe, err := os.CreateTemp(directory, ".postelyra-write-probe-*")
	if err == nil {
		name := probe.Name()
		if chmodErr := probe.Chmod(0600); chmodErr != nil {
			err = errors.Join(chmodErr, probe.Close(), os.Remove(name))
			return fmt.Errorf("backup path %s rejected a private write probe: %w", directory, err)
		}
		if closeErr := probe.Close(); closeErr != nil {
			_ = os.Remove(name)
			return fmt.Errorf("backup path %s write probe could not close: %w", directory, closeErr)
		}
		if removeErr := os.Remove(name); removeErr != nil {
			return fmt.Errorf("backup path %s write probe could not be removed: %w", directory, removeErr)
		}
		return nil
	}
	info, statErr := os.Stat(directory)
	owner := "unknown"
	mode := "unknown"
	if statErr == nil {
		mode = info.Mode().Perm().String()
		if current, currentErr := user.Current(); currentErr == nil {
			owner = current.Username
		}
	}
	return fmt.Errorf("backup path %s is not writable by %s (mode %s): %w", directory, owner, mode, err)
}

func findAvailableSystemID() (int, error) {
	minimum, maximum := 200, 899
	if runtime.GOOS == "darwin" {
		minimum, maximum = 200, 399
	}
	for id := maximum; id >= minimum; id-- {
		if _, reserved := reservedSystemIDs[id]; reserved {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(id)); err == nil {
			continue
		} else {
			var lookupErr user.UnknownUserIdError
			if !errors.As(err, &lookupErr) {
				continue
			}
		}
		if _, err := user.LookupGroupId(strconv.Itoa(id)); err == nil {
			continue
		} else {
			var lookupErr user.UnknownGroupIdError
			if !errors.As(err, &lookupErr) {
				continue
			}
		}
		return id, nil
	}
	return 0, errors.New("no available UID/GID in the safe system range")
}

func createSystemGroup(accountName string, id int) error {
	value := strconv.Itoa(id)
	switch runtime.GOOS {
	case "linux":
		if executable, err := exec.LookPath("groupadd"); err == nil {
			return runAccountCommand(executable, "--system", "--gid", value, accountName)
		}
		if executable, err := exec.LookPath("addgroup"); err == nil {
			return runAccountCommand(executable, "-S", "-g", value, accountName)
		}
	case "freebsd":
		return runAccountCommand("pw", "groupadd", "-n", accountName, "-g", value)
	case "darwin":
		for _, args := range [][]string{{".", "-create", "/Groups/" + accountName}, {".", "-create", "/Groups/" + accountName, "PrimaryGroupID", value}, {".", "-create", "/Groups/" + accountName, "Password", "*"}} {
			if err := runAccountCommand("dscl", args...); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.New("no supported system group creation tool is available")
}

func createSystemUser(accountName string, id int, home string) error {
	value := strconv.Itoa(id)
	switch runtime.GOOS {
	case "linux":
		if executable, err := exec.LookPath("useradd"); err == nil {
			return runAccountCommand(executable, "--system", "--uid", value, "--gid", value, "--home-dir", home, "--no-create-home", "--shell", nologinShell(), "--comment", accountName+" service account", accountName)
		}
		if executable, err := exec.LookPath("adduser"); err == nil {
			return runAccountCommand(executable, "-S", "-D", "-H", "-u", value, "-G", accountName, "-h", home, "-s", nologinShell(), "-g", accountName+" service account", accountName)
		}
	case "freebsd":
		return runAccountCommand("pw", "useradd", "-n", accountName, "-u", value, "-g", value, "-d", home, "-s", nologinShell(), "-c", accountName+" service account")
	case "darwin":
		commands := [][]string{
			{".", "-create", "/Users/" + accountName}, {".", "-create", "/Users/" + accountName, "UniqueID", value},
			{".", "-create", "/Users/" + accountName, "PrimaryGroupID", value}, {".", "-create", "/Users/" + accountName, "UserShell", "/usr/bin/false"},
			{".", "-create", "/Users/" + accountName, "RealName", accountName + " service account"}, {".", "-create", "/Users/" + accountName, "NFSHomeDirectory", home},
			{".", "-create", "/Users/" + accountName, "Password", "*"}, {".", "-create", "/Users/" + accountName, "IsHidden", "1"},
		}
		for _, args := range commands {
			if err := runAccountCommand("dscl", args...); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.New("no supported system user creation tool is available")
}

func nologinShell() string {
	for _, shell := range []string{"/sbin/nologin", "/usr/sbin/nologin"} {
		if info, err := os.Stat(shell); err == nil && info.Mode().IsRegular() {
			return shell
		}
	}
	return "/sbin/nologin"
}

func runAccountCommand(executable string, args ...string) error {
	output, err := exec.Command(executable, args...).CombinedOutput()
	if err == nil {
		return nil
	}
	message := strings.TrimSpace(string(output))
	if message == "" {
		return fmt.Errorf("%s failed: %w", filepath.Base(executable), err)
	}
	return fmt.Errorf("%s failed: %s", filepath.Base(executable), message)
}
