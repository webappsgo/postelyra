package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

const (
	securityKeyserverMaxAttempts = 8
	securityKeyserverRetryBase   = time.Minute
	securityKeyserverRetryMax    = 6 * time.Hour
	securityKeyserverHTTPTimeout = 30 * time.Second
	securityKeyserverBodyLimit   = 16 << 10
)

type keyserverAttempt struct {
	Attempts    int        `json:"attempts"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	Final       bool       `json:"final,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

type keyserverState struct {
	Version      int                                    `json:"version"`
	Fingerprints map[string]map[string]keyserverAttempt `json:"fingerprints"`
}

type keyserverResponseError struct {
	status int
	retry  bool
}

func (e *keyserverResponseError) Error() string {
	return fmt.Sprintf("OpenPGP keyserver returned HTTP %d", e.status)
}

func securityKeyserverStateFile(configPath string) (string, error) {
	files, err := securityKeyDirectory(configPath)
	if err != nil {
		return "", err
	}
	return filepath.Join(files.directory, "keyservers.state"), nil
}

func readKeyserverState(path string) (keyserverState, error) {
	state := keyserverState{Version: 1, Fingerprints: make(map[string]map[string]keyserverAttempt)}
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return keyserverState{}, err
	}
	if err := json.Unmarshal(contents, &state); err != nil {
		return keyserverState{}, fmt.Errorf("decode OpenPGP keyserver state: %w", err)
	}
	if state.Version != 1 || state.Fingerprints == nil {
		return keyserverState{}, errors.New("unsupported OpenPGP keyserver state format")
	}
	for fingerprint, hosts := range state.Fingerprints {
		if len(fingerprint) != 40 || hosts == nil {
			return keyserverState{}, errors.New("invalid OpenPGP keyserver state")
		}
		for host, attempt := range hosts {
			if host == "" || attempt.Attempts < 0 || attempt.Attempts > securityKeyserverMaxAttempts {
				return keyserverState{}, errors.New("invalid OpenPGP keyserver attempt state")
			}
		}
	}
	return state, nil
}

func writeKeyserverState(path string, state keyserverState) error {
	if state.Version != 1 || state.Fingerprints == nil {
		return errors.New("invalid OpenPGP keyserver state")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return err
	}
	contents, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	contents = append(contents, '\n')
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	temporary := path + "." + hex.EncodeToString(suffix[:]) + ".tmp"
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(contents)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		_ = os.Remove(temporary)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(temporary)
		return closeErr
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func keyserverRetryDelay(attempt int) time.Duration {
	delay := securityKeyserverRetryBase
	for count := 1; count < attempt && delay < securityKeyserverRetryMax; count++ {
		delay *= 2
	}
	if delay > securityKeyserverRetryMax {
		return securityKeyserverRetryMax
	}
	return delay
}

func keyserverSubmissionURL(host string) string {
	if strings.EqualFold(host, "keys.openpgp.org") {
		return "https://keys.openpgp.org/vks/v1/upload"
	}
	return "https://" + host + "/pks/add"
}

func submitOpenPGPKey(ctx context.Context, client *http.Client, host, fingerprint string, public []byte) error {
	var request *http.Request
	var err error
	if strings.EqualFold(host, "keys.openpgp.org") {
		var encoded []byte
		encoded, err = json.Marshal(map[string]string{"keytext": string(public)})
		if err == nil {
			request, err = http.NewRequestWithContext(ctx, http.MethodPost, keyserverSubmissionURL(host), bytes.NewReader(encoded))
		}
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{"keytext": []string{string(public)}}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, keyserverSubmissionURL(host), strings.NewReader(form.Encode()))
		if err == nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return &keyserverResponseError{status: http.StatusBadRequest}
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, securityKeyserverBodyLimit))
		_ = response.Body.Close()
	}()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, securityKeyserverBodyLimit+1))
	if err != nil {
		return err
	}
	if len(responseBody) > securityKeyserverBodyLimit {
		return &keyserverResponseError{status: http.StatusBadRequest}
	}
	if response.StatusCode != http.StatusOK {
		return &keyserverResponseError{status: response.StatusCode, retry: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500}
	}
	if strings.EqualFold(host, "keys.openpgp.org") {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		if err := json.Unmarshal(responseBody, &result); err != nil || result.Fingerprint == "" || result.Status == "" || !strings.EqualFold(result.Fingerprint, fingerprint) {
			return &keyserverResponseError{status: http.StatusBadRequest}
		}
	}
	return nil
}

func (s *Server) publishSecurityKeypair(ctx context.Context) error {
	return s.publishSecurityKeypairAt(ctx, time.Now().UTC(), false, false)
}

func (s *Server) republishSecurityKeypair(ctx context.Context) error {
	return s.publishSecurityKeypairAt(ctx, time.Now().UTC(), true, false)
}

func (s *Server) retrySecurityKeyservers(ctx context.Context) error {
	return s.publishSecurityKeypairAt(ctx, time.Now().UTC(), false, true)
}

func (s *Server) publishSecurityKeypairAt(ctx context.Context, now time.Time, force, dueOnly bool) error {
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	public, metadata, err := s.securityKeypairPublic(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(s.cfg.Web.Security.Keyservers) == 0 {
		return nil
	}
	statePath, err := securityKeyserverStateFile(config.GetConfigPath())
	if err != nil {
		return err
	}
	state, err := readKeyserverState(statePath)
	if err != nil {
		return err
	}
	servers := state.Fingerprints[metadata.Fingerprint]
	if servers == nil {
		servers = make(map[string]keyserverAttempt)
		state.Fingerprints[metadata.Fingerprint] = servers
	}
	client := &http.Client{
		Timeout:       securityKeyserverHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, configuredHost := range s.cfg.Web.Security.Keyservers {
		host := strings.ToLower(strings.TrimSpace(configuredHost))
		if host == "" {
			continue
		}
		attempt, exists := servers[host]
		if attempt.PublishedAt != nil || attempt.Final || attempt.Attempts >= securityKeyserverMaxAttempts {
			continue
		}
		if dueOnly && (attempt.NextAttempt == nil || now.Before(*attempt.NextAttempt)) {
			continue
		}
		if !force && attempt.NextAttempt != nil && now.Before(*attempt.NextAttempt) {
			continue
		}
		if !exists {
			attempt = keyserverAttempt{}
		}
		attempt.Attempts++
		reservationTime := now.UTC().Add(keyserverRetryDelay(attempt.Attempts))
		attempt.NextAttempt = &reservationTime
		attempt.LastError = ""
		servers[host] = attempt
		if err := writeKeyserverState(statePath, state); err != nil {
			return fmt.Errorf("persist OpenPGP keyserver attempt before submission: %w", err)
		}
		err := submitOpenPGPKey(ctx, client, host, metadata.Fingerprint, public)
		if err == nil {
			publishedAt := now.UTC()
			attempt.PublishedAt = &publishedAt
			attempt.NextAttempt = nil
			attempt.Final = false
			logger.Infof("OpenPGP public key published to keyserver %s", host)
		} else {
			var responseErr *keyserverResponseError
			transient := !errors.As(err, &responseErr) || responseErr.retry
			attempt.LastError = safeKeyserverError(err)
			if transient && attempt.Attempts < securityKeyserverMaxAttempts {
				next := now.UTC().Add(keyserverRetryDelay(attempt.Attempts))
				attempt.NextAttempt = &next
				logger.Warnf("OpenPGP keyserver submission to %s failed; retry %d scheduled", host, attempt.Attempts)
			} else {
				attempt.Final = true
				logger.Warnf("OpenPGP keyserver rejected the key submission to %s (HTTP failure is final)", host)
			}
		}
		servers[host] = attempt
		if err := writeKeyserverState(statePath, state); err != nil {
			return fmt.Errorf("persist OpenPGP keyserver state: %w", err)
		}
	}
	return s.syncPublishedKeyserverMetadata(ctx, metadata, servers)
}

func (s *Server) syncPublishedKeyserverMetadata(ctx context.Context, metadata securityKeyMetadata, servers map[string]keyserverAttempt) error {
	type publishedKeyserver struct {
		Host        string    `json:"host"`
		PublishedAt time.Time `json:"published_at"`
	}
	published := make([]publishedKeyserver, 0)
	for host, attempt := range servers {
		if attempt.PublishedAt != nil {
			published = append(published, publishedKeyserver{Host: host, PublishedAt: attempt.PublishedAt.UTC()})
		}
	}
	sort.Slice(published, func(i, j int) bool { return published[i].Host < published[j].Host })
	encoded, err := json.Marshal(published)
	if err != nil {
		return err
	}
	if string(encoded) == metadata.KeyserversPublish {
		return nil
	}
	result, err := serverExec(ctx, s.db, s.profileQuery(`UPDATE security_key_metadata SET keyservers_published=? WHERE id=1 AND fingerprint=?`), string(encoded), metadata.Fingerprint)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated != 1 {
		return errors.New("OpenPGP key metadata changed while updating keyserver publication state")
	}
	return nil
}

func safeKeyserverError(err error) string {
	var responseErr *keyserverResponseError
	if errors.As(err, &responseErr) {
		return responseErr.Error()
	}
	message := strings.TrimSpace(err.Error())
	if len(message) > 256 {
		message = message[:256]
	}
	return message
}
