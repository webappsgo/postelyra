//go:build windows

package app

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"syscall"

	"golang.org/x/sys/windows"
)

func configureDetachedProcess(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
	}
}

func terminationSignals() []os.Signal {
	return nil
}

func renamePath(oldPath, newPath string) error {
	oldName, err := windows.UTF16PtrFromString(oldPath)
	if err != nil {
		return err
	}
	newName, err := windows.UTF16PtrFromString(newPath)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(oldName, newName, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func syncDirectory(string) error {
	return nil
}

func replaceProcess(executable string, arguments, environment []string) error {
	commandArguments := []string(nil)
	if len(arguments) > 1 {
		commandArguments = arguments[1:]
	}
	command := exec.Command(executable, commandArguments...)
	command.Env = environment
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := command.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

func openPathNoFollow(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("path is a reparse point")
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("could not create file handle")
	}
	return file, nil
}

func fileOwnerIdentity(file *os.File) (string, error) {
	handle := windows.Handle(file.Fd())
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	return owner.String(), nil
}

func currentOwnerIdentity() (string, error) {
	account, err := user.Current()
	if err != nil {
		return "", err
	}
	return account.Uid, nil
}

func systemOwnerIdentity() string {
	return "S-1-5-32-544"
}

func ownerMatches(owner, expected string) bool {
	return owner == expected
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
	owner, err := fileOwnerIdentity(file)
	if err != nil {
		return err
	}
	if owner != identity {
		return errors.New("file owner changed while replacing the file")
	}
	return nil
}

func pathOwnedByCurrentUser(path string) bool {
	file, err := openPathNoFollow(path)
	if err != nil {
		return false
	}
	owner, err := fileOwnerIdentity(file)
	current, currentErr := currentOwnerIdentity()
	closeErr := file.Close()
	return err == nil && currentErr == nil && closeErr == nil && owner == current
}

func ownerWritablePath(path string, mode os.FileMode) bool {
	return pathOwnedByCurrentUser(path) && mode.Perm()&0200 != 0
}

func protectedUpdateMode(mode os.FileMode) bool {
	return mode.Perm()&0200 == 0
}

func expectedOwnerForAccount(name string) (string, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return "", err
	}
	return account.Uid, nil
}
