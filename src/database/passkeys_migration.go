package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// startupRPIDFromConfiguredOrigin returns the RP ID for a configured public
// origin. An unresolved origin never yields a guessed RP ID.
func startupRPIDFromConfiguredOrigin(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" || net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ""
	}
	return host
}

// MigrateCanonicalPasskeysAtStartupURL applies the legacy migration after the
// application URL resolver has produced its startup URL.
func (db *DB) MigrateCanonicalPasskeysAtStartupURL(startupURL string) error {
	db.startupRPID = startupRPIDFromConfiguredOrigin(startupURL)
	return db.migrateCanonicalPasskeys()
}

// migrateCanonicalPasskeys upgrades the predecessor's canonical passkeys
// table, whose public_key stored a serialized WebAuthn credential.
func (db *DB) migrateCanonicalPasskeys() error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	var legacyRows int64
	if err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE rp_id IS NULL OR credential_json IS NULL`).Scan(&legacyRows)
	}); err != nil {
		return fmt.Errorf("inspect passkeys rows: %w", err)
	}
	if legacyRows == 0 {
		return nil
	}
	if db.startupRPID == "" {
		slog.Warn("older passkeys were left unchanged because the startup URL did not resolve to a hostname; passkey login is unavailable until it does")
		return nil
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,user_type,user_id,public_key,credential_id FROM passkeys WHERE rp_id IS NULL OR credential_json IS NULL`)
		if err != nil {
			return fmt.Errorf("read legacy passkeys: %w", err)
		}
		type legacyPasskey struct {
			id, kind, publicKey string
			owner               int64
			credentialID        sql.NullString
		}
		var values []legacyPasskey
		for rows.Next() {
			var value legacyPasskey
			if err := rows.Scan(&value.id, &value.kind, &value.owner, &value.publicKey, &value.credentialID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy passkey: %w", err)
			}
			values = append(values, value)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read legacy passkeys: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close legacy passkeys: %w", err)
		}
		for _, value := range values {
		credentialIDFromCredential, readable := parseSerializedLegacyCredential(value.publicKey)
			credentialID := value.credentialID.String
			if credentialID == "" {
				if readable {
					credentialID = credentialIDFromCredential
				} else {
					credentialID = value.id
				}
			}
			state := "active"
			if !readable {
				state = "unreadable"
				slog.Warn("legacy passkey credential cannot be read; it was preserved as unreadable", "id", value.id, "user_type", value.kind, "user_id", value.owner)
			}
			if _, err := tx.ExecContext(ctx, db.bind(`UPDATE passkeys SET credential_id=?,rp_id=?,credential_json=?,state=? WHERE id=?`), credentialID, db.startupRPID, value.publicKey, state, value.id); err != nil {
				return fmt.Errorf("backfill legacy passkey %q: %w", value.id, err)
			}
			if readable {
				// The predecessor identified WebAuthn users by their account key.
				handle := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(value.owner, 10)))
				var exists int
				if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM webauthn_users WHERE user_type=? AND user_id=? AND rp_id=?`), value.kind, value.owner, db.startupRPID).Scan(&exists); err != nil {
					return fmt.Errorf("check WebAuthn handle for legacy passkey %q: %w", value.id, err)
				}
				if exists == 0 {
					if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO webauthn_users(user_type,user_id,rp_id,user_handle) VALUES(?,?,?,?)`), value.kind, value.owner, db.startupRPID, handle); err != nil {
						return fmt.Errorf("create WebAuthn handle for legacy passkey %q: %w", value.id, err)
					}
				}
			}
		}
		if err := tightenLegacyPasskeyColumns(ctx, tx, db.driver); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE UNIQUE INDEX idx_passkeys_credential_id ON passkeys(credential_id)`); err != nil {
			return fmt.Errorf("create unique passkey credential index: %w", err)
		}
		return nil
	})
}

func parseSerializedLegacyCredential(value string) (string, bool) {
	var credential webauthn.Credential
	if err := json.Unmarshal([]byte(value), &credential); err != nil || len(credential.ID) == 0 || len(credential.PublicKey) == 0 {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(credential.ID), true
}

func tightenLegacyPasskeyColumns(ctx context.Context, tx *sql.Tx, driver string) error {
	if driver == "sqlite" || driver == "libsql" || driver == "turso" {
		return rebuildLegacyPasskeysSQLite(ctx, tx)
	}
	statements := []string{
		`ALTER TABLE passkeys ALTER COLUMN credential_id SET NOT NULL`,
		`ALTER TABLE passkeys ALTER COLUMN rp_id SET NOT NULL`,
		`ALTER TABLE passkeys ALTER COLUMN credential_json SET NOT NULL`,
	}
	switch driver {
	case "mysql", "mariadb":
		statements = []string{
			`ALTER TABLE passkeys MODIFY COLUMN credential_id TEXT NOT NULL`,
			`ALTER TABLE passkeys MODIFY COLUMN rp_id TEXT NOT NULL`,
			`ALTER TABLE passkeys MODIFY COLUMN credential_json TEXT NOT NULL`,
		}
	case "sqlserver", "mssql":
		statements = []string{
			`ALTER TABLE passkeys ALTER COLUMN credential_id NVARCHAR(MAX) NOT NULL`,
			`ALTER TABLE passkeys ALTER COLUMN rp_id NVARCHAR(MAX) NOT NULL`,
			`ALTER TABLE passkeys ALTER COLUMN credential_json NVARCHAR(MAX) NOT NULL`,
		}
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("tighten legacy passkey columns with %q: %w", statement, err)
		}
	}
	return nil
}

func rebuildLegacyPasskeysSQLite(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
		return fmt.Errorf("defer passkey foreign-key validation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE passkeys_mfa_migration (
		id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL,
		sign_count INTEGER NOT NULL DEFAULT 0, transports TEXT, aaguid TEXT,
		rp_id TEXT NOT NULL, credential_json TEXT NOT NULL,
		state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('pending_ack','active','unreadable')),
		pending_expires_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), last_used INTEGER
	)`); err != nil {
		return fmt.Errorf("create passkey migration table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO passkeys_mfa_migration(id,credential_id,user_type,user_id,name,public_key,sign_count,transports,aaguid,rp_id,credential_json,state,pending_expires_at,created_at,last_used) SELECT id,credential_id,user_type,user_id,name,public_key,sign_count,transports,aaguid,rp_id,credential_json,state,pending_expires_at,created_at,last_used FROM passkeys`); err != nil {
		return fmt.Errorf("copy passkeys into tightened table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE passkeys`); err != nil {
		return fmt.Errorf("replace old passkeys table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE passkeys_mfa_migration RENAME TO passkeys`); err != nil {
		return fmt.Errorf("rename tightened passkeys table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type,user_id)`); err != nil {
		return fmt.Errorf("recreate passkey owner index: %w", err)
	}
	return nil
}
