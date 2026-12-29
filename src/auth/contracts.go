package auth

// Principal identifies an authenticated panel identity. OrgID is required for
// regular users and ignored for Server Admins.
type Principal struct {
	ID                 int64
	Username           string
	Kind               string
	Role               string
	RoleID             int64
	OrgID              int64
	Scope              string
	MustChangePassword bool
}

// SetupInput contains the initial account credentials submitted through the
// first-run setup wizard.
type SetupInput struct {
	Token                    string
	Username                 string
	Email                    string
	Password                 string
	AppName                  string
	FQDN                     string
	Mode                     string
	Timezone                 string
	BackupEncryptionPassword string
	EnableTOTP               bool
	HTTPSMode                string
	EnableMultiUser          *bool
}

// SetupResult contains credentials shown exactly once after setup completes.
type SetupResult struct{ APIToken string }

// ExternalLoginResult contains the result of issuing credentials after an
// external provider has authenticated and resolved an existing local account.
type ExternalLoginResult struct {
	Principal    Principal
	Token        string
	PartialToken string
	Requires2FA  bool
}
