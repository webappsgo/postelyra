//go:build !windows

package app

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

func renamePath(oldPath, newPath string) error {
	return os.Rename(oldPath, newPath)
}

func syncDirectory(directory string) error {
	file, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	return errors.Join(syncErr, closeErr)
}

func terminationSignals() []os.Signal {
	return []os.Signal{syscall.SIGTERM}
}

func configureDetachedProcess(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func replaceProcess(executable string, arguments, environment []string) error {
	return syscall.Exec(executable, arguments, environment)
}

func openPathNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, syscall.EBADF
	}
	return file, nil
}

func fileOwnerIdentity(file *os.File) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", syscall.EINVAL
	}
	return strconv.FormatUint(uint64(stat.Uid), 10) + ":" + strconv.FormatUint(uint64(stat.Gid), 10), nil
}

func currentOwnerIdentity() (string, error) {
	return strconv.Itoa(os.Geteuid()), nil
}

func systemOwnerIdentity() string {
	return "0"
}

func ownerMatches(owner, expected string) bool {
	return owner == expected || strings.SplitN(owner, ":", 2)[0] == expected
}

func pathOwnerIdentity(path string) (string, error) {
	file, err := openPathNoFollow(path)
	if err != nil {
		return "", err
	}
	owner, ownerErr := fileOwnerIdentity(file)
	closeErr := file.Close()
	return owner, errors.Join(ownerErr, closeErr)
}

func preserveFileOwner(file *os.File, identity string) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return syscall.EINVAL
	}
	parts := strings.SplitN(identity, ":", 2)
	uid, err := strconv.Atoi(parts[0])
	if err != nil {
		return err
	}
	gid := int(stat.Gid)
	if len(parts) == 2 {
		gid, err = strconv.Atoi(parts[1])
		if err != nil {
			return err
		}
	}
	return file.Chown(uid, gid)
}

func pathOwnedByCurrentUser(path string) bool {
	file, err := openPathNoFollow(path)
	if err != nil {
		return false
	}
	owner, err := fileOwnerIdentity(file)
	current, currentErr := currentOwnerIdentity()
	closeErr := file.Close()
	return err == nil && currentErr == nil && closeErr == nil && ownerMatches(owner, current)
}

func ownerWritablePath(path string, mode os.FileMode) bool {
	return mode.Perm()&0200 != 0
}

func protectedUpdateMode(mode os.FileMode) bool {
	return mode.Perm() == 0600
}

func expectedOwnerForAccount(name string) (string, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return "", err
	}
	if _, err := strconv.Atoi(account.Uid); err != nil {
		return "", err
	}
	return account.Uid, nil
}
