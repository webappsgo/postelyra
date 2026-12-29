package agent

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/mailrelay"
)

var (
	ErrMailSpoolFull     = errors.New("agent mail spool is full")
	ErrMailSpoolConflict = errors.New("agent mail spool identifier already has different content")
)

type SpooledMail struct {
	ID           string
	AgentID      string
	EnvelopeFrom string
	EnvelopeTo   []string
	Message      []byte
	MessageSize  int64
	Attempts     int
	NextAttempt  time.Time
	CreatedAt    time.Time
}

type MailSpoolStats struct {
	MessageCount int64
	StorageBytes int64
}

type spoolPayload struct {
	AgentID      string   `json:"agent_id"`
	EnvelopeFrom string   `json:"envelope_from"`
	EnvelopeTo   []string `json:"envelope_to"`
	Message      []byte   `json:"message"`
}

func loadOrCreateSpoolKey(path string) ([]byte, error) {
	if err := ensurePrivateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, err
		}
		if _, err := file.Write(key); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, err
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, err
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(path)
			return nil, err
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("agent mail spool key must be a regular file")
	}
	owned, err := common.FileOwnedByCurrentUser(path)
	if err != nil || !owned {
		return nil, errors.New("agent mail spool key must be owned by the agent user")
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, err
		}
	}
	opened, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = opened.Close() }()
	openedInfo, err := opened.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		return nil, errors.New("agent mail spool key changed while opening")
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(opened, key); err != nil {
		return nil, errors.New("agent mail spool key is incomplete")
	}
	var extra [1]byte
	if count, err := opened.Read(extra[:]); count != 0 || err != io.EOF {
		return nil, errors.New("agent mail spool key has an invalid size")
	}
	return key, nil
}

func (s *State) EnqueueMail(id, envelopeFrom string, envelopeTo []string, message []byte, maxBytes int64, now time.Time) error {
	if s == nil || s.store == nil || len(s.spoolKey) != 32 {
		return errors.New("agent mail spool is unavailable")
	}
	agentID, err := s.Get("agent_id")
	if err != nil || strings.TrimSpace(agentID) == "" || len(agentID) > 128 {
		return errors.New("agent mail spool requires an enrolled identity")
	}
	if len(id) < 20 || len(id) > 128 || strings.ContainsAny(id, "\r\n\x00") ||
		len(envelopeFrom) > 254 || strings.ContainsAny(envelopeFrom, "\r\n\x00") || len(envelopeTo) == 0 || len(envelopeTo) > 100 ||
		len(message) == 0 || len(message) > mailrelay.MaxMessageBytes || maxBytes < 1 {
		return errors.New("agent mail spool input is invalid")
	}
	for _, recipient := range envelopeTo {
		if recipient == "" || len(recipient) > 254 || strings.ContainsAny(recipient, "\r\n\x00") {
			return errors.New("agent mail spool recipient is invalid")
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	payload, err := json.Marshal(spoolPayload{AgentID: agentID, EnvelopeFrom: envelopeFrom, EnvelopeTo: append([]string(nil), envelopeTo...), Message: message})
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(s.spoolKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := append(nonce, gcm.Seal(nil, nonce, payload, []byte(id))...)
	return s.store.Write(context.Background(), func(tx *sql.Tx) error {
		var encrypted []byte
		var existingSize int64
		err := tx.QueryRowContext(context.Background(), `SELECT encrypted_payload,message_size FROM agent_mail_spool WHERE id=?`, id).Scan(&encrypted, &existingSize)
		if err == nil {
			stored, decryptErr := decryptSpoolPayload(gcm, id, encrypted)
			if decryptErr != nil {
				return errors.New("stored agent mail spool entry is corrupt")
			}
			if stored.AgentID == agentID && existingSize == int64(len(message)) && stored.EnvelopeFrom == envelopeFrom && equalRecipients(stored.EnvelopeTo, envelopeTo) && string(stored.Message) == string(message) {
				return nil
			}
			return ErrMailSpoolConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var usedBytes int64
		if err := tx.QueryRowContext(context.Background(), `SELECT COALESCE(SUM(storage_bytes),0) FROM agent_mail_spool`).Scan(&usedBytes); err != nil {
			return err
		}
		if int64(len(sealed))+usedBytes > maxBytes {
			return ErrMailSpoolFull
		}
		_, err = tx.ExecContext(context.Background(), `INSERT INTO agent_mail_spool(id,agent_id,encrypted_payload,message_size,storage_bytes,attempts,next_attempt_at,created_at) VALUES(?,?,?,?,?,0,?,?)`, id, agentID, sealed, len(message), len(sealed), now.Unix(), now.Unix())
		return err
	})
}

func (s *State) MailSpoolStats() (MailSpoolStats, error) {
	var stats MailSpoolStats
	if s == nil || s.store == nil {
		return stats, errors.New("agent mail spool is unavailable")
	}
	err := s.store.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRowContext(context.Background(), `SELECT COUNT(*),COALESCE(SUM(storage_bytes),0) FROM agent_mail_spool`).Scan(&stats.MessageCount, &stats.StorageBytes)
	})
	return stats, err
}

func (s *State) PendingMail(limit int, now time.Time) ([]SpooledMail, error) {
	if s == nil || s.store == nil || len(s.spoolKey) != 32 || limit < 1 || limit > 1000 {
		return nil, errors.New("agent mail spool query is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	block, err := aes.NewCipher(s.spoolKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	items := make([]SpooledMail, 0, limit)
	err = s.store.Read(context.Background(), func(query database.ReadQuerier) (resultErr error) {
		rows, err := query.QueryContext(context.Background(), `SELECT id,agent_id,encrypted_payload,message_size,attempts,next_attempt_at,created_at FROM agent_mail_spool WHERE next_attempt_at<=? ORDER BY created_at,id LIMIT ?`, now.UTC().Unix(), limit)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
		for rows.Next() {
			var item SpooledMail
			var encrypted []byte
			var nextAttempt, created int64
			if err := rows.Scan(&item.ID, &item.AgentID, &encrypted, &item.MessageSize, &item.Attempts, &nextAttempt, &created); err != nil {
				return err
			}
			payload, err := decryptSpoolPayload(gcm, item.ID, encrypted)
			if err != nil {
				return errors.New("stored agent mail spool entry is corrupt")
			}
			if payload.AgentID != "" && payload.AgentID != item.AgentID {
				return errors.New("stored agent mail identity is inconsistent")
			}
			item.EnvelopeFrom, item.EnvelopeTo, item.Message = payload.EnvelopeFrom, payload.EnvelopeTo, payload.Message
			item.NextAttempt, item.CreatedAt = time.Unix(nextAttempt, 0).UTC(), time.Unix(created, 0).UTC()
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *State) DeferMail(id string, nextAttempt time.Time) error {
	if s == nil || s.store == nil || len(id) < 20 || len(id) > 128 || nextAttempt.IsZero() {
		return errors.New("agent mail retry input is invalid")
	}
	return s.store.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.ExecContext(context.Background(), `UPDATE agent_mail_spool SET attempts=attempts+1,next_attempt_at=? WHERE id=?`, nextAttempt.UTC().Unix(), id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (s *State) WakePendingMail(now time.Time) error {
	if s == nil || s.store == nil || now.IsZero() {
		return errors.New("agent mail wake request is invalid")
	}
	now = now.UTC()
	return s.store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE agent_mail_spool SET next_attempt_at=? WHERE next_attempt_at>?`, now.Unix(), now.Unix())
		return err
	})
}

func (s *State) AcknowledgeMail(id string) error {
	if s == nil || s.store == nil || len(id) < 20 || len(id) > 128 {
		return errors.New("agent mail acknowledgement is invalid")
	}
	return s.store.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.ExecContext(context.Background(), `DELETE FROM agent_mail_spool WHERE id=?`, id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func decryptSpoolPayload(gcm cipher.AEAD, id string, encrypted []byte) (spoolPayload, error) {
	var payload spoolPayload
	if len(encrypted) < gcm.NonceSize()+gcm.Overhead() {
		return payload, errors.New("encrypted payload is truncated")
	}
	nonce, ciphertext := encrypted[:gcm.NonceSize()], encrypted[gcm.NonceSize():]
	decoded, err := gcm.Open(nil, nonce, ciphertext, []byte(id))
	if err != nil {
		return payload, err
	}
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return spoolPayload{}, err
	}
	if len(payload.EnvelopeTo) == 0 || len(payload.Message) == 0 {
		return spoolPayload{}, errors.New("encrypted payload is incomplete")
	}
	return payload, nil
}

func equalRecipients(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for i := range first {
		if first[i] != second[i] {
			return false
		}
	}
	return true
}
