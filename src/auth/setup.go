package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
	"gopkg.in/yaml.v3"
)

var setupUsernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{1,38}$`)

func (s *Service) SetupRequired() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(tokenPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return false, errors.New("setup token file must be a private regular file")
	}
	var admins int64
	if err := s.db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		return q.QueryRowContext(ctx, "SELECT COUNT(*) FROM admins").Scan(&admins)
	}); err != nil {
		return false, fmt.Errorf("read admin setup state: %w", err)
	}
	return true, nil
}

func (s *Service) VerifySetupToken(token string) error {
	if len(token) != 32 {
		return errors.New("invalid setup token")
	}
	if _, err := hex.DecodeString(token); err != nil {
		return errors.New("invalid setup token")
	}
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return err
	}
	info, err := os.Lstat(tokenPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("invalid setup token")
	}
	stored, err := os.ReadFile(tokenPath)
	if err != nil {
		return errors.New("invalid setup token")
	}
	_, encodedHash, err := parseSetupTokenRecord(string(stored))
	if err != nil {
		return errors.New("invalid setup token")
	}
	expected, err := hex.DecodeString(encodedHash)
	if err != nil || len(expected) != sha256.Size {
		return errors.New("invalid setup token")
	}
	actual := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
		return errors.New("invalid setup token")
	}
	return nil
}

func (s *Service) SetupTokenScope(token string) (string, error) {
	if err := s.VerifySetupToken(token); err != nil {
		return "", err
	}
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return "", err
	}
	stored, err := os.ReadFile(tokenPath)
	if err != nil {
		return "", errors.New("invalid setup token")
	}
	scope, _, err := parseSetupTokenRecord(string(stored))
	return scope, err
}

func parseSetupTokenRecord(value string) (string, string, error) {
	line := strings.TrimSpace(strings.SplitN(value, "\n", 2)[0])
	if len(line) == sha256.Size*2 {
		if _, err := hex.DecodeString(line); err != nil {
			return "", "", errors.New("invalid setup token record")
		}
		return "setup", line, nil
	}
	parts := strings.Split(line, ":")
	if len(parts) == 2 && parts[0] == "recovery" && len(parts[1]) == sha256.Size*2 {
		if _, err := hex.DecodeString(parts[1]); err != nil {
			return "", "", errors.New("invalid setup token record")
		}
		return "restore", parts[1], nil
	}
	if len(parts) != 3 || parts[0] != "recovery" || (parts[1] != "restore" && parts[1] != "credentials") || len(parts[2]) != sha256.Size*2 {
		return "", "", errors.New("invalid setup token record")
	}
	if _, err := hex.DecodeString(parts[2]); err != nil {
		return "", "", errors.New("invalid setup token record")
	}
	return parts[1], parts[2], nil
}

func (s *Service) CompleteSetup(w http.ResponseWriter, r *http.Request, input SetupInput) (SetupResult, error) {
	if err := s.VerifySetupToken(input.Token); err != nil {
		return SetupResult{}, err
	}
	policy := s.cfg.Server.Security.Password
	policy.MinLength = max(policy.MinLength, 12)
	if !setupUsernamePattern.MatchString(input.Username) || config.IsReservedIdentityName(input.Username) || len(input.Email) > 254 || !strings.Contains(input.Email, "@") || config.ValidatePassword(input.Password, policy) != nil {
		return SetupResult{}, errors.New("invalid setup account fields")
	}
	if input.EnableTOTP {
		return SetupResult{}, errors.New("TOTP enrollment is not available")
	}
	if input.Mode != "production" && input.Mode != "development" {
		return SetupResult{}, errors.New("invalid application mode")
	}
	if _, err := time.LoadLocation(input.Timezone); err != nil {
		return SetupResult{}, errors.New("invalid timezone")
	}
	passwordHash, err := HashPassword(input.Password)
	if err != nil {
		return SetupResult{}, err
	}
	apiToken, err := randomAPIToken()
	if err != nil {
		return SetupResult{}, err
	}
	tokenDigest := sha256.Sum256([]byte(apiToken))
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var adminID int64
	err = s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var existingPassword string
		lookupErr := tx.QueryRowContext(ctx, "SELECT id, password FROM admins WHERE is_primary = 1 LIMIT 1").Scan(&adminID, &existingPassword)
		if errors.Is(lookupErr, sql.ErrNoRows) {
			now := time.Now().UTC().Unix()
			insert := "INSERT INTO admins (username, email, password, password_changed_at, role, is_primary, enabled, source) VALUES (?, ?, ?, ?, 'admin', 1, 1, 'local')"
			if s.db.Driver() == "pgx" {
				insert = "INSERT INTO admins (username, email, password, password_changed_at, role, is_primary, enabled, source) VALUES ($1, $2, $3, $4, 'admin', 1, 1, 'local') RETURNING id"
				err = tx.QueryRowContext(ctx, insert, input.Username, input.Email, passwordHash, now).Scan(&adminID)
			} else {
				var result sql.Result
				result, err = tx.ExecContext(ctx, insert, input.Username, input.Email, passwordHash, now)
				if err == nil {
					adminID, err = result.LastInsertId()
				}
			}
			if err != nil {
				return fmt.Errorf("create primary admin: %w", err)
			}
		} else if lookupErr != nil {
			return fmt.Errorf("check primary admin: %w", lookupErr)
		} else {
			if existingPassword != "" {
				return errors.New("setup has already been completed")
			}
			query := "UPDATE admins SET username = ?, email = ?, password = ?, password_changed_at = ?, temporary_password = 0, enabled = 1, failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ? AND is_primary = 1 AND password = ''"
			if s.db.Driver() == "pgx" {
				query = "UPDATE admins SET username = $1, email = $2, password = $3, password_changed_at = $4, temporary_password = 0, enabled = 1, failed_attempts = 0, locked_until = NULL, updated_at = $5 WHERE id = $6 AND is_primary = 1 AND password = ''"
			}
			now := time.Now().UTC().Unix()
			result, err := tx.ExecContext(ctx, query, input.Username, input.Email, passwordHash, now, now, adminID)
			if err != nil {
				return fmt.Errorf("reset primary admin credentials: %w", err)
			}
			if changed, err := result.RowsAffected(); err != nil || changed != 1 {
				return errors.New("setup recovery state changed; retry the setup")
			}
			deleteTokens := "DELETE FROM tokens WHERE owner_type = ? AND owner_id = ?"
			if s.db.Driver() == "pgx" {
				deleteTokens = "DELETE FROM tokens WHERE owner_type = $1 AND owner_id = $2"
			}
			if _, err := tx.ExecContext(ctx, deleteTokens, "admin", adminID); err != nil {
				return fmt.Errorf("revoke primary admin API tokens: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, s.statement("INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope, created_at) VALUES (?, ?, ?, ?, ?, 'global', ?)"), "admin", adminID, "initial setup", hex.EncodeToString(tokenDigest[:]), apiToken[:8], time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("create initial API token: %w", err)
		}
		if err := s.persistSetupConfig(input); err != nil {
			return fmt.Errorf("save setup configuration: %w", err)
		}
		return nil
	})
	if err != nil {
		return SetupResult{}, err
	}
	logger.AuditRequest(r, "admin.setup_completed", "anonymous", map[string]any{"actor_type": "admin", "ip": clientIP(r), "source": "web", "category": "security", "target_type": "admin", "primary": true})
	tokenPath, err := s.setupTokenPath()
	if err == nil {
		if removeErr := os.Remove(tokenPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			slog.Warn("could not remove consumed setup token", "error", removeErr.Error())
		}
	}
	identity := account{id: adminID, username: input.Username, role: "admin", enabled: true, typeName: "admin"}
	if err := s.createSession(w, r, identity); err != nil {
		slog.Warn("setup completed but automatic login failed", "error", err.Error())
	}
	return SetupResult{APIToken: apiToken}, nil
}

func randomAPIToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	value := make([]byte, 32)
	limit := big.NewInt(int64(len(alphabet)))
	for index := range value {
		selection, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		value[index] = alphabet[selection.Int64()]
	}
	return "adm_" + string(value), nil
}

func (s *Service) setupTokenPath() (string, error) {
	configPath := config.GetConfigPath()
	if configPath == "" {
		return "", errors.New("configuration path is not initialized")
	}
	return filepath.Join(filepath.Dir(configPath), "setup_token.txt"), nil
}

func (s *Service) persistSetupConfig(input SetupInput) error {
	path := config.GetConfigPath()
	if path == "" {
		return errors.New("configuration path is not initialized")
	}
	if input.BackupEncryptionPassword != "" && (len(input.BackupEncryptionPassword) < 12 || strings.TrimSpace(input.BackupEncryptionPassword) != input.BackupEncryptionPassword) {
		return errors.New("backup encryption password must be at least 12 characters and have no leading or trailing whitespace")
	}
	updated := *s.cfg
	if input.AppName != "" {
		updated.Server.AppName = input.AppName
	}
	if input.FQDN != "" {
		updated.Server.FQDN = input.FQDN
	}
	updated.Server.Mode = input.Mode
	updated.Server.Timezone = input.Timezone
	if input.EnableMultiUser != nil {
		updated.Server.Users.Enabled = config.Boolean(*input.EnableMultiUser)
	}
	updated.Server.SSL.Enabled = input.HTTPSMode != "disabled"
	updated.Server.SSL.LetsEncrypt = input.HTTPSMode == "auto"
	updated.Server.SSL.Email = input.Email
	encoded, err := yaml.Marshal(&updated)
	if err != nil {
		return fmt.Errorf("encode setup configuration: %w", err)
	}
	if input.BackupEncryptionPassword != "" {
		if err := setBackupSecret(filepath.Join(filepath.Dir(path), "secrets.yml"), s.cfg.Server.Security.EncryptionKey, input.BackupEncryptionPassword); err != nil {
			return err
		}
	}
	if err := writeSecureFile(path, encoded); err != nil {
		return err
	}
	*s.cfg = updated
	return nil
}

func writeSecureFile(path string, data []byte) error {
	if data == nil {
		return errors.New("could not encode configuration")
	}
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".setup-*-")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer common.RemoveOnReturn(tempPath, "remove temporary setup configuration")
	if err := temp.Chmod(0600); err != nil {
		common.CloseOnReturn(temp, "close setup configuration after chmod failure")
		return err
	}
	if _, err := temp.Write(data); err != nil {
		common.CloseOnReturn(temp, "close setup configuration after write failure")
		return err
	}
	if err := temp.Sync(); err != nil {
		common.CloseOnReturn(temp, "close setup configuration after sync failure")
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(directory, "sync setup configuration directory")
	return directory.Sync()
}

func setBackupSecret(path, encryptionKey, password string) error {
	encrypted, err := config.EncryptSecret(encryptionKey, password)
	if err != nil {
		return fmt.Errorf("encrypt backup password: %w", err)
	}
	values := map[string]any{}
	data, err := os.ReadFile(path)
	if err == nil {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return statErr
		}
		if info.Mode().Perm()&0077 != 0 {
			return errors.New("secrets file permissions must be 0600")
		}
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	serverValues, _ := values["server"].(map[string]any)
	if serverValues == nil {
		serverValues = map[string]any{}
		values["server"] = serverValues
	}
	backupValues, _ := serverValues["backup"].(map[string]any)
	if backupValues == nil {
		backupValues = map[string]any{}
		serverValues["backup"] = backupValues
	}
	backupValues["encryption_password"] = encrypted
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writeSecureFile(path, encoded)
}
