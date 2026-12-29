package server

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

const deliveryCookieName = "postelyra_delivery"

func (s *Server) storeDeliveryView(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, pagePath, value string) bool {
	if ownerType != "admin" && ownerType != "user" || ownerID < 1 || pagePath == "" || value == "" {
		return false
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false
	}
	key := sha256.Sum256(nonce[:])
	encrypted, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, value)
	if err != nil {
		return false
	}
	expiresAt := time.Now().UTC().Add(60 * time.Second).Unix()
	err = s.db.WriteServer(r.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.Context(), s.profileQuery(`INSERT INTO delivery_views(id_hash,owner_type,owner_id,value_enc,page_path,expires_at) VALUES(?,?,?,?,?,?)`), hex.EncodeToString(key[:]), ownerType, ownerID, encrypted, pagePath, expiresAt)
		return err
	})
	if err != nil {
		return false
	}
	http.SetCookie(w, &http.Cookie{Name: deliveryCookieName, Value: base64.RawURLEncoding.EncodeToString(nonce[:]), Path: pagePath, MaxAge: 60, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteStrictMode})
	return true
}

func (s *Server) consumeDeliveryView(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, pagePath string) (string, bool) {
	http.SetCookie(w, &http.Cookie{Name: deliveryCookieName, Value: "", Path: pagePath, MaxAge: -1, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteStrictMode})
	cookie, err := r.Cookie(deliveryCookieName)
	if err != nil || (ownerType != "admin" && ownerType != "user") || ownerID < 1 {
		return "", false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(nonce) != 32 {
		return "", false
	}
	digest := sha256.Sum256(nonce)
	idHash := hex.EncodeToString(digest[:])
	var encrypted string
	consumed := false
	var options *sql.TxOptions
	if s.db.Driver() != "libsql" {
		options = &sql.TxOptions{Isolation: sql.LevelSerializable}
	}
	err = s.db.WriteServerWithOptions(r.Context(), options, func(tx *sql.Tx) error {
		var expiresAt int64
		if err := tx.QueryRowContext(r.Context(), s.profileQuery(`SELECT value_enc,expires_at FROM delivery_views WHERE id_hash=? AND owner_type=? AND owner_id=? AND page_path=?`), idHash, ownerType, ownerID, pagePath).Scan(&encrypted, &expiresAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		result, err := tx.ExecContext(r.Context(), s.profileQuery(`DELETE FROM delivery_views WHERE id_hash=?`), idHash)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		consumed = deleted == 1 && expiresAt > time.Now().UTC().Unix()
		return nil
	})
	if err != nil || !consumed {
		return "", false
	}
	value, err := config.DecryptSecret(s.cfg.Server.Security.EncryptionKey, encrypted)
	if err != nil {
		return "", false
	}
	return value, true
}
