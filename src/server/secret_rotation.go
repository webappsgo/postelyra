package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/logger"
)

const installationSecretGracePeriod = 7 * 24 * time.Hour

type secretRotationAuditIntent struct {
	Actor     string `json:"actor"`
	Reason    string `json:"reason"`
	SourceIP  string `json:"source_ip"`
	StartedAt string `json:"started_at"`
}

// RotateSecret dispatches a supported manual secret rotation for trusted local
// maintenance commands and the authenticated administrative workflow.
func (s *Server) RotateSecret(ctx context.Context, name, actor, reason, sourceIP string) error {
	actor = secretRotationAuditActor(actor)
	switch name {
	case "installation_secret":
		return s.rotateInstallationSecret(ctx, actor, reason, sourceIP)
	case "encryption_key":
		return s.rotateEncryptionKey(ctx, actor, reason, sourceIP)
	default:
		return fmt.Errorf("unsupported secret rotation %q", name)
	}
}

func secretRotationAuditActor(actor string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(actor)), "cli:") {
		return "cli"
	}
	if strings.EqualFold(strings.TrimSpace(actor), "system") {
		return "system"
	}
	return "anonymous"
}

func (s *Server) rotateInstallationSecret(ctx context.Context, requestActor, reason, sourceIP string) error {
	if s.db == nil || !s.db.HasServerStore() {
		return errors.New("primary server database is unavailable")
	}
	if err := s.ensureSecretRotationAvailable(ctx); err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) < 10 || len([]rune(reason)) > 500 {
		return errors.New("reason must contain 10 to 500 characters")
	}
	oldSecret, err := s.db.EnsureAppSecret("installation_secret")
	if err != nil {
		return fmt.Errorf("load installation secret: %w", err)
	}
	defer wipeBytes(oldSecret)
	newSecret := make([]byte, 32)
	if _, err := rand.Read(newSecret); err != nil {
		return fmt.Errorf("generate installation secret: %w", err)
	}
	defer wipeBytes(newSecret)
	oldEncoded := base64.StdEncoding.EncodeToString(oldSecret)
	newEncoded := base64.StdEncoding.EncodeToString(newSecret)
	startedAt := time.Now().UTC()
	previousUntil := startedAt.Add(installationSecretGracePeriod)
	intent := secretRotationAuditIntent{Actor: requestActor, Reason: reason, SourceIP: sourceIP, StartedAt: startedAt.Format(time.RFC3339Nano)}
	intentJSON, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("encode secret rotation audit intent: %w", err)
	}
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		var current string
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), "installation_secret").Scan(&current); err != nil {
			return fmt.Errorf("read current installation secret: %w", err)
		}
		if current != oldEncoded {
			return errors.New("installation secret changed during rotation; retry the operation")
		}
		var previousUntilValue string
		previousErr := tx.QueryRowContext(ctx, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), "installation_secret_previous_until").Scan(&previousUntilValue)
		if previousErr == nil {
			until, parseErr := time.Parse(time.RFC3339Nano, previousUntilValue)
			if parseErr != nil {
				return errors.New("previous installation secret has invalid expiry metadata")
			}
			if startedAt.Before(until) {
				return errors.New("a previous installation secret is still inside its grace period")
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM app_secrets WHERE name IN (?,?,?)`), "installation_secret_previous", "installation_secret_previous_until", "installation_secret_rotation_audit"); err != nil {
				return fmt.Errorf("retire expired installation secret state: %w", err)
			}
		} else if previousErr != sql.ErrNoRows {
			return fmt.Errorf("read previous installation secret expiry: %w", previousErr)
		}

		privateEncoded := ""
		privateErr := tx.QueryRowContext(ctx, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), securityPGPPrivateSecret).Scan(&privateEncoded)
		if privateErr != nil && privateErr != sql.ErrNoRows {
			return fmt.Errorf("read encrypted OpenPGP private key: %w", privateErr)
		}
		rotatedPrivate := ""
		if privateErr == nil {
			privateCiphertext, decodeErr := base64.StdEncoding.DecodeString(privateEncoded)
			if decodeErr != nil {
				return errors.New("stored OpenPGP private key encoding is invalid")
			}
			plain, decryptErr := decryptSecurityPrivateKey(oldSecret, privateCiphertext)
			if decryptErr != nil {
				return fmt.Errorf("decrypt OpenPGP private key before rotation: %w", decryptErr)
			}
			defer wipeBytes(plain)
			ciphertext, encryptErr := encryptSecurityPrivateKey(newSecret, plain)
			if encryptErr != nil {
				return fmt.Errorf("encrypt OpenPGP private key after rotation: %w", encryptErr)
			}
			rotatedPrivate = base64.StdEncoding.EncodeToString(ciphertext)
		}

		stamp := startedAt.Format(time.RFC3339Nano)
		for name, value := range map[string]string{
			"installation_secret_previous":       oldEncoded,
			"installation_secret_previous_until": previousUntil.Format(time.RFC3339Nano),
			"installation_secret_rotation_audit": string(intentJSON),
		} {
			if err := writeAppSecretTx(ctx, tx, s.profileQuery, name, value, stamp); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE app_secrets SET value=?,version=version+1,updated_at=? WHERE name=? AND value=?`), newEncoded, stamp, "installation_secret", oldEncoded)
		if err != nil {
			return fmt.Errorf("persist new installation secret: %w", err)
		}
		if rows, rowsErr := result.RowsAffected(); rowsErr != nil || rows != 1 {
			return errors.New("installation secret changed during rotation; retry the operation")
		}
		if rotatedPrivate != "" {
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE app_secrets SET value=?,version=version+1,updated_at=? WHERE name=?`), rotatedPrivate, stamp, securityPGPPrivateSecret); err != nil {
				return fmt.Errorf("persist rotated OpenPGP private key: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("rotate installation secret: %w", err)
	}
	event := map[string]interface{}{"reason": reason, "source_ip": sourceIP, "started_at": startedAt.Format(time.RFC3339Nano)}
	if requestActor == "anonymous" {
		event["actor_type"] = "admin"
	}
	logger.Audit("security.installation_secret_rotated", requestActor, event)
	if _, err := s.db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "installation_secret_rotation_audit"); err != nil {
		return fmt.Errorf("clear completed secret rotation audit intent: %w", err)
	}
	return nil
}

func (s *Server) ensureSecretRotationAvailable(ctx context.Context) error {
	if err := s.db.HealthCheck(ctx); err != nil {
		return fmt.Errorf("secret rotation refused: database health check failed: %w", err)
	}
	if degraded, _, _, _ := s.db.MirrorStatus(); degraded {
		return errors.New("secret rotation refused: remote database is unavailable and the local mirror is active")
	}
	if s.cfg == nil || strings.TrimSpace(s.cfg.Server.Cluster.ClusterID) == "" {
		return nil
	}
	var degradedNode string
	if err := s.db.ReadServerRow(ctx, s.profileQuery(`SELECT id FROM nodes WHERE status=? ORDER BY id LIMIT 1`), []any{"degraded"}, &degradedNode); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("secret rotation refused: cluster health could not be checked: %w", err)
	}
	return fmt.Errorf("secret rotation refused: cluster node %s reports degraded health", degradedNode)
}

func (s *Server) recoverInstallationSecretRotationAudit(ctx context.Context) error {
	if s.db == nil || !s.db.HasServerStore() {
		return nil
	}
	var raw string
	err := s.db.ReadServerRow(ctx, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), []any{"installation_secret_rotation_audit"}, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pending installation-secret audit intent: %w", err)
	}
	var intent secretRotationAuditIntent
	if err := json.Unmarshal([]byte(raw), &intent); err != nil || intent.Actor == "" || intent.Reason == "" || intent.StartedAt == "" {
		return errors.New("pending installation-secret audit intent is invalid")
	}
	event := map[string]interface{}{
		"reason": intent.Reason, "source_ip": intent.SourceIP, "started_at": intent.StartedAt, "recovered": true,
	}
	if intent.Actor == "anonymous" {
		event["actor_type"] = "admin"
	}
	logger.Audit("security.installation_secret_rotated", intent.Actor, event)
	if _, err := s.db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "installation_secret_rotation_audit"); err != nil {
		return fmt.Errorf("clear recovered installation-secret audit intent: %w", err)
	}
	return nil
}

func writeAppSecretTx(ctx context.Context, tx *sql.Tx, bind func(string) string, name, value, timestamp string) error {
	result, err := tx.ExecContext(ctx, bind(`UPDATE app_secrets SET value=?,version=version+1,updated_at=? WHERE name=?`), value, timestamp, name)
	if err != nil {
		return fmt.Errorf("update application secret %q: %w", name, err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check application secret %q update: %w", name, err)
	}
	if rows > 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, bind(`INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`), name, value, timestamp); err != nil {
		return fmt.Errorf("insert application secret %q: %w", name, err)
	}
	return nil
}
