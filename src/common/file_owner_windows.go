//go:build windows

package common

import "golang.org/x/sys/windows"

func FileOwnedByCurrentUser(path string) (bool, error) {
	security, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	if security == nil {
		return false, nil
	}
	owner, _, err := security.Owner()
	if err != nil || owner == nil {
		return false, err
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return false, err
	}
	return owner.Equals(user.User.Sid), nil
}
