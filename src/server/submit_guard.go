package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"

	"github.com/webappsgo/postelyra/src/paths"
)

type guardedResponse struct {
	header http.Header
	status int
	body   []byte
}

type inFlightSubmit struct {
	done     chan struct{}
	response guardedResponse
	waiters  int
}

type inFlightSubmitGuard struct {
	mu      sync.Mutex
	entries map[string]*inFlightSubmit
}

func newInFlightSubmitGuard() *inFlightSubmitGuard {
	return &inFlightSubmitGuard{entries: make(map[string]*inFlightSubmit)}
}

func (s *Server) inFlightSubmitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || isOneShotTokenSubmit(r) {
			next.ServeHTTP(w, r)
			return
		}
		tempDir := paths.GetDefaultPaths().Temp
		if s.applicationPaths != nil && s.applicationPaths.Temp != "" {
			tempDir = s.applicationPaths.Temp
		}
		if err := os.MkdirAll(tempDir, 0700); err != nil {
			http.Error(w, "request deduplication is unavailable", http.StatusServiceUnavailable)
			return
		}
		bodyFile, err := os.CreateTemp(tempDir, ".postelyra-submit-*")
		if err != nil {
			http.Error(w, "request deduplication is unavailable", http.StatusServiceUnavailable)
			return
		}
		bodyPath := bodyFile.Name()
		if r.Body == nil {
			r.Body = http.NoBody
		}
		hasher := sha256.New()
		if _, err := io.Copy(io.MultiWriter(bodyFile, hasher), r.Body); err != nil {
			_ = bodyFile.Close()
			_ = os.Remove(bodyPath)
			http.Error(w, "unable to read request body", http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()
		if _, err := bodyFile.Seek(0, io.SeekStart); err != nil {
			_ = bodyFile.Close()
			_ = os.Remove(bodyPath)
			http.Error(w, "request deduplication is unavailable", http.StatusServiceUnavailable)
			return
		}
		r.Body = bodyFile
		defer func() {
			_ = bodyFile.Close()
			_ = os.Remove(bodyPath)
		}()
		key := submitGuardKey(r, hasher.Sum(nil), s.cfg.Server.Session.Admin.CookieName, s.cfg.Server.Session.User.CookieName)
		guard := s.submitGuard
		guard.mu.Lock()
		if existing := guard.entries[key]; existing != nil {
			existing.waiters++
			guard.mu.Unlock()
			releaseWaiter := func() {
				guard.mu.Lock()
				existing.waiters--
				if existing.waiters == 0 && guard.entries[key] == existing {
					delete(guard.entries, key)
				}
				guard.mu.Unlock()
			}
			select {
			case <-existing.done:
				releaseWaiter()
				replayGuardedResponse(w, existing.response)
			case <-r.Context().Done():
				releaseWaiter()
				return
			}
			return
		}
		entry := &inFlightSubmit{done: make(chan struct{})}
		guard.entries[key] = entry
		guard.mu.Unlock()

		recorder := httptest.NewRecorder()
		completed := false
		defer func() {
			if !completed {
				guard.mu.Lock()
				entry.response = guardedResponse{header: make(http.Header), status: http.StatusInternalServerError}
				if entry.waiters == 0 && guard.entries[key] == entry {
					delete(guard.entries, key)
				}
				close(entry.done)
				guard.mu.Unlock()
			}
		}()
		next.ServeHTTP(recorder, r)
		result := recorder.Result()
		guard.mu.Lock()
		entry.response = guardedResponse{header: result.Header.Clone(), status: result.StatusCode, body: append([]byte(nil), recorder.Body.Bytes()...)}
		completed = true
		if entry.waiters == 0 && guard.entries[key] == entry {
			delete(guard.entries, key)
		}
		close(entry.done)
		guard.mu.Unlock()
		wrote := guardedResponse{header: result.Header.Clone(), status: result.StatusCode, body: append([]byte(nil), recorder.Body.Bytes()...)}
		replayGuardedResponse(w, wrote)
	})
}

func isOneShotTokenSubmit(r *http.Request) bool {
	if r == nil || r.Method != http.MethodPost {
		return false
	}
	if r.URL.Query().Get("token") != "" {
		return true
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(segments) == 5 && segments[0] == "api" && segments[2] == "server" && segments[3] == "auth" && segments[4] == "verify":
		return true
	case len(segments) == 4 && segments[0] == "server" && segments[1] == "auth" && (segments[2] == "verify" || segments[2] == "activate"):
		return true
	case len(segments) == 5 && segments[0] == "server" && segments[1] == "auth" && segments[2] == "invite":
		return true
	case len(segments) == 4 && segments[0] == "orgs" && segments[1] == "invite" && segments[2] == "accept":
		return true
	case len(segments) == 5 && segments[0] == "orgs" && segments[2] == "email" && segments[3] == "verify":
		return true
	case len(segments) >= 5 && segments[0] == "server" && segments[1] == "security" && segments[2] == "reports" && segments[len(segments)-2] == "status":
		return true
	default:
		return false
	}
}

func submitGuardKey(r *http.Request, bodyHash []byte, cookieNames ...string) string {
	identity := ""
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if strings.Contains(name, "session") || strings.Contains(name, "owner") || containsFold(cookieNames, cookie.Name) {
			identity = "cookie:" + digestText(name+":"+cookie.Value)
			break
		}
	}
	if identity == "" && r.Header.Get("Authorization") != "" {
		identity = "credential:" + digestText(r.Header.Get("Authorization"))
	}
	if identity == "" {
		identity = "address:" + digestText(clientAddress(r.RemoteAddr))
	}
	keyMaterial := identity + "\x00" + r.Method + "\x00" + r.URL.Path + "\x00" + hex.EncodeToString(bodyHash)
	return digestText(keyMaterial)
}

func containsFold(values []string, value string) bool {
	for _, candidate := range values {
		if candidate != "" && strings.EqualFold(candidate, value) {
			return true
		}
	}
	return false
}

func clientAddress(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func digestText(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func replayGuardedResponse(w http.ResponseWriter, response guardedResponse) {
	for name, values := range response.header {
		w.Header()[name] = append([]string(nil), values...)
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
