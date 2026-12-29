package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"gopkg.in/yaml.v3"
)

var setupWorkflowMu sync.Mutex

type setupWorkflowState struct {
	TokenHash        string `yaml:"token_hash"`
	AdminID          int64  `yaml:"admin_id"`
	Username         string `yaml:"username"`
	Email            string `yaml:"email"`
	APITokenHash     string `yaml:"api_token_hash"`
	APITokenPrefix   string `yaml:"api_token_prefix"`
	AppName          string `yaml:"app_name"`
	FQDN             string `yaml:"fqdn"`
	Mode             string `yaml:"mode"`
	Timezone         string `yaml:"timezone"`
	BackupEncrypted  bool   `yaml:"backup_encrypted"`
	EnableTOTP       bool   `yaml:"enable_totp"`
	HTTPSMode        string `yaml:"https_mode"`
	EnableMultiUser  bool   `yaml:"enable_multi_user"`
	AccountComplete  bool   `yaml:"account_complete"`
	ConfigComplete   bool   `yaml:"config_complete"`
	SecurityComplete bool   `yaml:"security_complete"`
	ServicesComplete bool   `yaml:"services_complete"`
}

// CreateSetupAccount creates the primary administrator while the setup token
// remains valid. Every later setup operation is authorized by that token.
func (s *Service) CreateSetupAccount(ctx context.Context, token, username, email, password string) (int64, error) {
	if err := s.VerifySetupToken(token); err != nil {
		return 0, err
	}
	username = strings.TrimSpace(username)
	email = strings.TrimSpace(email)
	policy := s.cfg.Server.Security.Password
	policy.MinLength = max(policy.MinLength, 12)
	if !setupUsernamePattern.MatchString(username) || config.IsReservedIdentityName(username) || config.ValidatePassword(password, policy) != nil {
		return 0, errors.New("invalid setup account fields")
	}
	if email != "" {
		address, err := mail.ParseAddress(email)
		if err != nil || address.Address != email {
			return 0, errors.New("invalid setup email address")
		}
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		return 0, fmt.Errorf("hash setup password: %w", err)
	}
	setupWorkflowMu.Lock()
	defer setupWorkflowMu.Unlock()
	state, err := s.setupStateForToken(token)
	if err != nil {
		return 0, err
	}
	if state.AccountComplete {
		return 0, errors.New("setup account has already been created")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var adminID int64
	err = s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var existingPassword string
		lookupErr := tx.QueryRowContext(ctx, s.statement("SELECT id, password FROM admins WHERE is_primary = 1 LIMIT 1")).Scan(&adminID, &existingPassword)
		if errors.Is(lookupErr, sql.ErrNoRows) {
			now := time.Now().UTC().Unix()
			insert := "INSERT INTO admins (username,email,password,password_changed_at,role,is_primary,enabled,source) VALUES (?,?,?,?,'admin',1,1,'local')"
			if s.db.Driver() == "pgx" {
				insert = "INSERT INTO admins (username,email,password,password_changed_at,role,is_primary,enabled,source) VALUES ($1,$2,$3,$4,'admin',1,1,'local') RETURNING id"
				if err := tx.QueryRowContext(ctx, insert, username, email, passwordHash, now).Scan(&adminID); err != nil {
					return fmt.Errorf("create primary admin: %w", err)
				}
			} else {
				result, err := tx.ExecContext(ctx, insert, username, email, passwordHash, now)
				if err != nil {
					return fmt.Errorf("create primary admin: %w", err)
				}
				adminID, err = result.LastInsertId()
				if err != nil {
					return fmt.Errorf("read primary admin ID: %w", err)
				}
			}
		} else if lookupErr != nil {
			return fmt.Errorf("read primary admin: %w", lookupErr)
		} else {
			now := time.Now().UTC().Unix()
			update := s.statement("UPDATE admins SET username=?,email=?,password=?,password_changed_at=?,temporary_password=0,enabled=1,failed_attempts=0,locked_until=NULL,updated_at=? WHERE id=? AND is_primary=1")
			result, err := tx.ExecContext(ctx, update, username, email, passwordHash, now, now, adminID)
			if err != nil {
				return fmt.Errorf("reset primary admin account: %w", err)
			}
			if changed, err := result.RowsAffected(); err != nil || changed != 1 {
				return errors.New("primary admin changed during setup")
			}
			if existingPassword != "" {
				if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM tokens WHERE owner_type=? AND owner_id=?"), "admin", adminID); err != nil {
					return fmt.Errorf("revoke previous primary admin tokens: %w", err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("setup account transaction: %w", err)
	}
	state.AdminID = adminID
	state.Username = username
	state.Email = email
	state.AccountComplete = true
	if err := s.writeSetupState(state); err != nil {
		return 0, fmt.Errorf("save setup workflow state: %w", err)
	}
	return adminID, nil
}

// GenerateSetupAPIToken issues the setup administrator's one-time API token.
func (s *Service) GenerateSetupAPIToken(ctx context.Context, setupToken string) (string, error) {
	if err := s.VerifySetupToken(setupToken); err != nil {
		return "", err
	}
	setupWorkflowMu.Lock()
	defer setupWorkflowMu.Unlock()
	state, err := s.setupStateForToken(setupToken)
	if err != nil {
		return "", err
	}
	if !state.AccountComplete || state.AdminID == 0 {
		return "", errors.New("create the administrator account before issuing its API token")
	}
	raw, err := randomAPIToken()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(raw))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM tokens WHERE owner_type=? AND owner_id=? AND name=?"), "admin", state.AdminID, "initial setup"); err != nil {
			return fmt.Errorf("replace pending setup API token: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement("INSERT INTO tokens (owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) VALUES (?,?,?,?,?,'global',?)"), "admin", state.AdminID, "initial setup", hex.EncodeToString(digest[:]), raw[:8], time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("save setup API token: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("setup API token transaction: %w", err)
	}
	state.APITokenHash = hex.EncodeToString(digest[:])
	state.APITokenPrefix = raw[:8]
	if err := s.writeSetupState(state); err != nil {
		return "", fmt.Errorf("save setup API token state: %w", err)
	}
	return raw, nil
}

// SetupWorkflowStep returns the next page step without exposing persisted
// credentials or relying on a browser session.
func (s *Service) SetupWorkflowStep(token string) (int, error) {
	if err := s.VerifySetupToken(token); err != nil {
		return 0, err
	}
	setupWorkflowMu.Lock()
	defer setupWorkflowMu.Unlock()
	state, err := s.setupStateForToken(token)
	if err != nil {
		return 0, err
	}
	switch {
	case !state.AccountComplete:
		return 1, nil
	case !state.APITokenComplete():
		return 2, nil
	case !state.ConfigComplete:
		return 3, nil
	case !state.SecurityComplete:
		return 4, nil
	case !state.ServicesComplete:
		return 5, nil
	default:
		return 6, nil
	}
}

// SaveSetupConfiguration stages validated public server settings for the final
// setup commit without writing the active configuration early.
func (s *Service) SaveSetupConfiguration(ctx context.Context, token, appName, fqdn, mode, timezone string) error {
	return s.updateSetupState(ctx, token, func(state *setupWorkflowState) error {
		if !state.AccountComplete || !state.APITokenComplete() {
			return errors.New("create the administrator account and issue its API token before configuring the server")
		}
		appName = strings.TrimSpace(appName)
		fqdn = strings.TrimSpace(fqdn)
		if len(appName) < 2 || len(appName) > 100 || (mode != "production" && mode != "development") {
			return errors.New("invalid setup configuration")
		}
		if _, err := time.LoadLocation(timezone); err != nil {
			return errors.New("invalid setup timezone")
		}
		if fqdn != "" && !validSetupDomain(fqdn) {
			return errors.New("invalid setup domain")
		}
		state.AppName, state.FQDN, state.Mode, state.Timezone = appName, fqdn, mode, timezone
		state.ConfigComplete = true
		return nil
	})
}

// SaveSetupSecurity stages the setup security choices and encrypts an optional
// backup password immediately so plaintext is never written to disk.
func (s *Service) SaveSetupSecurity(ctx context.Context, token, backupPassword string, enableTOTP bool) error {
	return s.updateSetupState(ctx, token, func(state *setupWorkflowState) error {
		if !state.ConfigComplete {
			return errors.New("save server configuration before saving security settings")
		}
		if backupPassword != "" {
			if len(backupPassword) < 12 || strings.TrimSpace(backupPassword) != backupPassword {
				return errors.New("backup encryption password must be at least 12 characters and have no surrounding whitespace")
			}
			path := config.GetConfigPath()
			if path == "" {
				return errors.New("configuration path is unavailable")
			}
			if err := setBackupSecret(filepath.Join(filepath.Dir(path), "secrets.yml"), s.cfg.Server.Security.EncryptionKey, backupPassword); err != nil {
				return fmt.Errorf("save encrypted backup password: %w", err)
			}
			state.BackupEncrypted = true
		}
		state.EnableTOTP = enableTOTP
		state.SecurityComplete = true
		return nil
	})
}

// SaveSetupServices stages HTTPS and multi-user choices for final persistence.
func (s *Service) SaveSetupServices(ctx context.Context, token, httpsMode string, enableMultiUser bool) error {
	return s.updateSetupState(ctx, token, func(state *setupWorkflowState) error {
		if !state.SecurityComplete {
			return errors.New("save security settings before configuring services")
		}
		if httpsMode != "auto" && httpsMode != "required" && httpsMode != "disabled" {
			return errors.New("invalid HTTPS mode")
		}
		state.HTTPSMode = httpsMode
		state.EnableMultiUser = enableMultiUser
		state.ServicesComplete = true
		return nil
	})
}

// CompleteSetupWorkflow saves staged settings, consumes the setup token and
// establishes the administrator session after all six wizard steps succeed.
func (s *Service) CompleteSetupWorkflow(w http.ResponseWriter, r *http.Request, token string) error {
	if err := s.VerifySetupToken(token); err != nil {
		return err
	}
	setupWorkflowMu.Lock()
	defer setupWorkflowMu.Unlock()
	state, err := s.setupStateForToken(token)
	if err != nil {
		return err
	}
	if !state.AccountComplete || !state.APITokenComplete() || !state.ConfigComplete || !state.SecurityComplete || !state.ServicesComplete {
		return errors.New("complete every setup step before finishing")
	}
	if state.EnableTOTP {
		var mfaState string
		if err := s.readUserRow(r.Context(), s.statement("SELECT state FROM totp_secrets WHERE user_type=? AND user_id=?"), []any{"admin", state.AdminID}, &mfaState); err != nil || mfaState != "active" {
			return errors.New("enable and verify two-factor authentication before completing setup")
		}
	}
	input := SetupInput{
		Token: token, Username: state.Username, Email: state.Email, AppName: state.AppName, FQDN: state.FQDN,
		Mode: state.Mode, Timezone: state.Timezone, HTTPSMode: state.HTTPSMode, EnableTOTP: state.EnableTOTP,
		EnableMultiUser: &state.EnableMultiUser,
	}
	if err := s.persistSetupConfig(input); err != nil {
		return fmt.Errorf("save setup configuration: %w", err)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, err := s.writeUser(ctx, s.statement("UPDATE admins SET enabled=1,updated_at=? WHERE id=? AND is_primary=1"), time.Now().UTC().Unix(), state.AdminID); err != nil {
		return fmt.Errorf("activate setup administrator: %w", err)
	}
	logger.AuditRequest(r, "admin.setup_completed", "anonymous", map[string]any{"actor_type": "admin", "ip": clientIP(r), "source": "web", "category": "security", "target_type": "admin", "primary": true})
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return err
	}
	if err := os.Remove(tokenPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("invalidate setup token: %w", err)
	}
	_ = os.Remove(s.setupStatePath())
	identity := account{id: state.AdminID, username: state.Username, role: "admin", enabled: true, typeName: "admin"}
	if err := s.createSession(w, r, identity); err != nil {
		slog.Warn("setup completed but automatic login failed", "error", err.Error())
	}
	return nil
}

func (state setupWorkflowState) APITokenComplete() bool {
	return len(state.APITokenHash) == sha256.Size*2 && state.APITokenPrefix != ""
}

func (s *Service) updateSetupState(ctx context.Context, token string, update func(*setupWorkflowState) error) error {
	if err := s.VerifySetupToken(token); err != nil {
		return err
	}
	setupWorkflowMu.Lock()
	defer setupWorkflowMu.Unlock()
	state, err := s.setupStateForToken(token)
	if err != nil {
		return err
	}
	if err := update(&state); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.writeSetupState(state)
}

func (s *Service) setupStateForToken(token string) (setupWorkflowState, error) {
	digest := sha256.Sum256([]byte(token))
	want := hex.EncodeToString(digest[:])
	state, err := s.readSetupState()
	if errors.Is(err, os.ErrNotExist) {
		return setupWorkflowState{TokenHash: want}, nil
	}
	if err != nil {
		return setupWorkflowState{}, err
	}
	if subtle.ConstantTimeCompare([]byte(state.TokenHash), []byte(want)) != 1 {
		return setupWorkflowState{TokenHash: want}, nil
	}
	return state, nil
}

func (s *Service) setupStatePath() string {
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(tokenPath), "setup_workflow.yml")
}

func (s *Service) readSetupState() (setupWorkflowState, error) {
	path := s.setupStatePath()
	if path == "" {
		return setupWorkflowState{}, errors.New("configuration path is unavailable")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return setupWorkflowState{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return setupWorkflowState{}, errors.New("setup workflow file must be a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return setupWorkflowState{}, err
	}
	var state setupWorkflowState
	if err := yaml.Unmarshal(data, &state); err != nil {
		return setupWorkflowState{}, fmt.Errorf("read setup workflow state: %w", err)
	}
	return state, nil
}

func (s *Service) writeSetupState(state setupWorkflowState) error {
	path := s.setupStatePath()
	if path == "" {
		return errors.New("configuration path is unavailable")
	}
	data, err := yaml.Marshal(state)
	if err != nil {
		return err
	}
	return writeSecureFile(path, data)
}

func validSetupDomain(value string) bool {
	if len(value) > 253 || strings.ContainsAny(value, "/:@ ") || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}
