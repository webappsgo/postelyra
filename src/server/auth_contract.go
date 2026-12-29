package server

import "net/http"

import "github.com/webappsgo/postelyra/src/auth"

// Principal preserves the server package API while auth owns the shared contract.
type Principal = auth.Principal

// SetupInput is the first-run setup request contract.
type SetupInput = auth.SetupInput

// SetupResult contains credentials shown exactly once after setup completes.
type SetupResult = auth.SetupResult

// Authenticator is the boundary between HTTP pages and credential/session
// storage. Implementations own password verification, cookie signing, session
// expiry, rate limiting, and CSRF token validation.
type Authenticator interface {
	Authenticate(*http.Request) (Principal, bool)
	AuthenticateAPI(*http.Request) (Principal, bool)
	Login(http.ResponseWriter, *http.Request) error
	Logout(http.ResponseWriter, *http.Request) error
	SetupRequired() (bool, error)
	VerifySetupToken(string) error
	CompleteSetup(http.ResponseWriter, *http.Request, SetupInput) (SetupResult, error)
	CSRFToken(*http.Request) string
	ValidateCSRF(*http.Request, string) bool
}
