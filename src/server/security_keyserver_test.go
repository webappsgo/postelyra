package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type keyserverRoundTripper func(*http.Request) (*http.Response, error)

func (fn keyserverRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestKeyserverSubmissionFormatsAndVKSResponse(t *testing.T) {
	public := []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n")
	fingerprint := strings.Repeat("A1", 20)

	var sawVKS bool
	vksClient := &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		sawVKS = true
		if request.Method != http.MethodPost || request.URL.String() != "https://keys.openpgp.org/vks/v1/upload" || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected VKS request: %s %s %q", request.Method, request.URL, request.Header.Get("Content-Type"))
		}
		var payload map[string]string
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil || payload["keytext"] != string(public) {
			t.Errorf("VKS keytext = %q, err %v", payload["keytext"], err)
		}
		return keyserverResponse(http.StatusOK, `{"key_fpr":"`+fingerprint+`","status":"published"}`), nil
	})}
	if err := submitOpenPGPKey(context.Background(), vksClient, "keys.openpgp.org", fingerprint, public); err != nil {
		t.Fatalf("submit VKS key: %v", err)
	}
	if !sawVKS {
		t.Fatal("VKS request was not sent")
	}

	var sawHKP bool
	hkpClient := &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		sawHKP = true
		if request.Method != http.MethodPost || request.URL.String() != "https://keyserver.ubuntu.com/pks/add" || request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unexpected HKP request: %s %s %q", request.Method, request.URL, request.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(request.Body)
		values, parseErr := url.ParseQuery(string(body))
		if err != nil || parseErr != nil || values.Get("keytext") != string(public) {
			t.Errorf("HKP keytext = %q, read err %v, parse err %v", values.Get("keytext"), err, parseErr)
		}
		return keyserverResponse(http.StatusOK, ""), nil
	})}
	if err := submitOpenPGPKey(context.Background(), hkpClient, "keyserver.ubuntu.com", fingerprint, public); err != nil {
		t.Fatalf("submit HKP key: %v", err)
	}
	if !sawHKP {
		t.Fatal("HKP request was not sent")
	}
}

func TestKeyserverRetryClassification(t *testing.T) {
	for _, test := range []struct {
		status int
		retry  bool
	}{{http.StatusTooManyRequests, true}, {http.StatusServiceUnavailable, true}, {http.StatusBadRequest, false}, {http.StatusForbidden, false}} {
		client := &http.Client{Transport: keyserverRoundTripper(func(*http.Request) (*http.Response, error) {
			return keyserverResponse(test.status, ""), nil
		})}
		err := submitOpenPGPKey(context.Background(), client, "keyserver.example.test", strings.Repeat("AB", 20), []byte("key"))
		var responseErr *keyserverResponseError
		if !errors.As(err, &responseErr) || responseErr.retry != test.retry {
			t.Errorf("status %d retry classification = %#v, err %v", test.status, responseErr, err)
		}
	}
}

func TestKeyserverStatePersistsAndRetryDelayIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security", "keyservers.state")
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	next := now.Add(securityKeyserverRetryBase)
	fingerprint := strings.Repeat("B2", 20)
	state := keyserverState{
		Version: 1,
		Fingerprints: map[string]map[string]keyserverAttempt{
			fingerprint: {"keys.openpgp.org": {Attempts: 1, NextAttempt: &next}},
		},
	}
	if err := writeKeyserverState(path, state); err != nil {
		t.Fatalf("writeKeyserverState: %v", err)
	}
	restored, err := readKeyserverState(path)
	if err != nil {
		t.Fatalf("readKeyserverState: %v", err)
	}
	if restored.Fingerprints[fingerprint]["keys.openpgp.org"].NextAttempt == nil || !restored.Fingerprints[fingerprint]["keys.openpgp.org"].NextAttempt.Equal(next) {
		t.Fatalf("persisted retry time = %#v, want %s", restored.Fingerprints[fingerprint]["keys.openpgp.org"], next)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("state file mode = %04o, want 0600", info.Mode().Perm())
	}
	if keyserverRetryDelay(1) != time.Minute || keyserverRetryDelay(2) != 2*time.Minute || keyserverRetryDelay(10) != securityKeyserverRetryMax {
		t.Fatal("keyserver exponential retry delay does not follow the configured bounds")
	}
}

func keyserverResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}
