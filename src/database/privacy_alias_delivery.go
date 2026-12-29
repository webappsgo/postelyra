package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/mail"
	"strings"
	"time"
)

type PrivacyAliasDelivery struct {
	ID             int64
	OwnerUserID    int64
	OrganizationID int64
	Address        string
	MailboxAddress string
	RelayDomain    string
	OriginalSender string
}

func (db *DB) GetEnabledPrivacyAlias(ctx context.Context, address string) (PrivacyAliasDelivery, error) {
	if db == nil || strings.TrimSpace(address) == "" {
		return PrivacyAliasDelivery{}, sql.ErrNoRows
	}
	var alias PrivacyAliasDelivery
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT a.id,a.owner_user_id,a.org_id,a.address,m.local_part || '@' || d.domain,rd.domain FROM privacy_aliases a JOIN mail_mailboxes m ON m.id=a.mailbox_id JOIN mail_domains d ON d.id=m.domain_id JOIN privacy_relay_domains rd ON rd.id=a.relay_domain_id WHERE lower(a.address)=lower(?) AND a.enabled=1 AND rd.verified=1 AND rd.enabled=1 AND m.enabled=1`), address).
			Scan(&alias.ID, &alias.OwnerUserID, &alias.OrganizationID, &alias.Address, &alias.MailboxAddress, &alias.RelayDomain)
	})
	return alias, err
}

func (db *DB) UpdatePrivacyAlias(ctx context.Context, aliasID, ownerUserID int64, label *string, enabled *bool, now time.Time) error {
	if db == nil || aliasID < 1 || ownerUserID < 1 || (label == nil && enabled == nil) || (label != nil && len(*label) > 120) {
		return errors.New("privacy alias update is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var currentLabel string
		var currentEnabled bool
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT label,enabled FROM privacy_aliases WHERE id=? AND owner_user_id=?`), aliasID, ownerUserID).Scan(&currentLabel, &currentEnabled); err != nil {
			return err
		}
		if label != nil {
			currentLabel = *label
		}
		if enabled != nil {
			currentEnabled = *enabled
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE privacy_aliases SET label=?,enabled=?,updated_at=? WHERE id=? AND owner_user_id=?`), currentLabel, currentEnabled, now.UTC().Unix(), aliasID, ownerUserID); err != nil {
			return err
		}
		if enabled != nil && !currentEnabled {
			if _, err := tx.ExecContext(ctx, db.Bind(`DELETE FROM privacy_alias_reply_routes WHERE alias_id=?`), aliasID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (db *DB) DeletePrivacyAlias(ctx context.Context, aliasID, ownerUserID int64) error {
	if db == nil || aliasID < 1 || ownerUserID < 1 {
		return errors.New("privacy alias deletion is invalid")
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.Bind(`DELETE FROM privacy_aliases WHERE id=? AND owner_user_id=?`), aliasID, ownerUserID)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted == 0 {
			return sql.ErrNoRows
		}
		_, err = tx.ExecContext(ctx, db.Bind(`DELETE FROM privacy_alias_reply_routes WHERE alias_id=?`), aliasID)
		return err
	})
}

func (db *DB) CreatePrivacyAliasReplyRoute(ctx context.Context, aliasID int64, ownerUserID int64, originalSender string, now time.Time) (string, error) {
	parsedSender, err := mail.ParseAddress(strings.TrimSpace(originalSender))
	if db == nil || aliasID < 1 || ownerUserID < 1 || err != nil || parsedSender.Address == "" || len(parsedSender.Address) > 254 || strings.ContainsAny(parsedSender.Address, "\r\n\x00") {
		return "", errors.New("privacy alias reply route is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errors.New("privacy alias reply token could not be generated")
	}
	token := "r" + base64.RawURLEncoding.EncodeToString(random[:])
	digest := sha256.Sum256([]byte(token))
	err = db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT 1 FROM privacy_aliases WHERE id=? AND owner_user_id=? AND enabled=1`), aliasID, ownerUserID).Scan(&exists); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO privacy_alias_reply_routes(token_hash,alias_id,original_sender,expires_at,created_at) VALUES(?,?,?,?,?)`), hex.EncodeToString(digest[:]), aliasID, parsedSender.Address, now.UTC().Add(30*24*time.Hour).Unix(), now.UTC().Unix())
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (db *DB) ResolvePrivacyAliasReplyRoute(ctx context.Context, token string, now time.Time) (PrivacyAliasDelivery, error) {
	if db == nil || len(token) < 32 || len(token) > 128 {
		return PrivacyAliasDelivery{}, sql.ErrNoRows
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	digest := sha256.Sum256([]byte(token))
	var alias PrivacyAliasDelivery
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT a.id,a.owner_user_id,a.org_id,a.address,m.local_part || '@' || d.domain,rd.domain,r.original_sender FROM privacy_alias_reply_routes r JOIN privacy_aliases a ON a.id=r.alias_id JOIN mail_mailboxes m ON m.id=a.mailbox_id JOIN mail_domains d ON d.id=m.domain_id JOIN privacy_relay_domains rd ON rd.id=a.relay_domain_id WHERE r.token_hash=? AND r.expires_at>? AND a.enabled=1 AND m.enabled=1 AND rd.verified=1 AND rd.enabled=1`), hex.EncodeToString(digest[:]), now.UTC().Unix()).
			Scan(&alias.ID, &alias.OwnerUserID, &alias.OrganizationID, &alias.Address, &alias.MailboxAddress, &alias.RelayDomain, &alias.OriginalSender)
	})
	return alias, err
}

func (db *DB) RevokePrivacyAliasReplyRoute(ctx context.Context, token string) error {
	if db == nil || len(token) < 32 || len(token) > 128 {
		return errors.New("privacy alias reply token is invalid")
	}
	digest := sha256.Sum256([]byte(token))
	_, err := db.WriteUsersExec(ctx, `DELETE FROM privacy_alias_reply_routes WHERE token_hash=?`, hex.EncodeToString(digest[:]))
	return err
}
