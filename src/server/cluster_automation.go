package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/logger"
)

type clusterIdentityResponse struct {
	InstanceID string  `json:"instance_id"`
	NodeID     string  `json:"node_id"`
	ClusterID  *string `json:"cluster_id"`
	Role       string  `json:"role"`
	PrimaryURL string  `json:"primary_url"`
	JoinURL    string  `json:"join_url"`
}

func registerClusterAutomationRoutes(registry *api.Registry, s *Server) {
	root := "/api/{api_version}/server/{admin_path}/nodes/api-key"
	addAPIRoute(registry, api.Route{Method: http.MethodPut, Path: root, OperationID: "setClusterAPIKey", Summary: "Set or replace the global cluster automation key", Auth: "operator", Listed: false, Request: map[string]any{"key": "string"}, Response: map[string]any{"updated": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleClusterAPIKey)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: root, OperationID: "removeClusterAPIKey", Summary: "Remove the global cluster automation key", Auth: "operator", Listed: false, Response: map[string]any{"removed": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleClusterAPIKey)})
	addAPIRoute(registry, api.Route{
		Method:      http.MethodGet,
		Path:        "/api/{api_version}/server/cluster/identity",
		OperationID: "getClusterIdentity",
		Summary:     "Get this server identity for automated cluster joining",
		Auth:        "none",
		Listed:      false,
		Response:    clusterIdentityResponse{},
		Handler:     s.handleClusterIdentity,
	})
}

func (s *Server) handleClusterAPIKey(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	var request struct {
		Key               string          `json:"key"`
		Confirm           string          `json:"confirm"`
		Reason            string          `json:"reason"`
		Password          string          `json:"password"`
		TOTPCode          string          `json:"totp_code"`
		ChallengeID       string          `json:"challenge_id"`
		Credential        json.RawMessage `json:"credential"`
		SecondFactorType  string          `json:"second_factor_type"`
		SecondFactorProof json.RawMessage `json:"second_factor_proof"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || len(principal.Username) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "The cluster API key request is invalid."})
		return
	}
	value := ""
	if r.Method == http.MethodPut {
		if !validClusterAPIKey(request.Key) || request.Confirm != "SET CLUSTER API KEY" {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "The cluster API key must contain 64 to 512 printable ASCII characters."})
			return
		}
		value = request.Key
	} else if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "This method is not supported."})
		return
	}
	if r.Method == http.MethodDelete && request.Confirm != "REMOVE CLUSTER API KEY" || len([]rune(request.Reason)) < 10 || len([]rune(request.Reason)) > 500 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "The confirmation or reason is invalid."})
		return
	}
	input := adminProfileTokenInput{CurrentPassword: request.Password, TOTPCode: request.TOTPCode, ChallengeID: request.ChallengeID, Credential: request.Credential, SecondFactorType: request.SecondFactorType, SecondFactorProof: request.SecondFactorProof}
	if err := s.verifyAdminProfileTokenReauthentication(r.Context(), r, principal, input); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "REAUTHENTICATION_REQUIRED", "message": "Fresh administrator verification is required."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.persistClusterAPIKey(ctx, r, value, strings.TrimSpace(request.Reason)); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UNAVAILABLE", "message": "The cluster API key could not be updated."})
		return
	}
	result := "updated"
	if r.Method == http.MethodDelete {
		result = "removed"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{result: true}})
}

func (s *Server) handleClusterIdentity(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasServerStore() || !s.validClusterAPIKey(r) {
		s.rejectInvalidBearer(w, r)
		return
	}
	scheme, host := requestOrigin(s, r)
	response, err := s.clusterIdentity(r.Context(), scheme+"://"+host)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Cluster identity is temporarily unavailable.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (s *Server) validClusterAPIKey(r *http.Request) bool {
	if s.db == nil || !s.db.HasServerStore() {
		return false
	}
	provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if provided == r.Header.Get("Authorization") || !validClusterAPIKey(provided) {
		return false
	}
	if s.clusterAPIKeyMatches(r.Context(), provided) {
		return true
	}
	configured := os.Getenv("CLUSTER_API_KEY")
	exists, err := s.clusterAPIKeyExists(r.Context())
	if err != nil || exists || strings.TrimSpace(s.cfg.Server.Cluster.ClusterID) != "" || !validClusterAPIKey(configured) {
		return false
	}
	configuredHash := sha256.Sum256([]byte(configured))
	return subtle.ConstantTimeCompare(providedHashForKey(provided), configuredHash[:]) == 1
}

func (s *Server) clusterAPIKeyMatches(parent context.Context, provided string) bool {
	if !validClusterAPIKey(provided) || s.db == nil || !s.db.HasServerStore() {
		return false
	}
	providedHash := sha256.Sum256([]byte(provided))
	var stored string
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	err := serverRow(ctx, s.db, s.profileQuery(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`), "cluster.api_key_hash").Scan(&stored)
	if err != nil || len(stored) != hex.EncodedLen(len(providedHash)) {
		return false
	}
	storedHash, err := hex.DecodeString(stored)
	if err != nil || len(storedHash) != len(providedHash) {
		return false
	}
	return subtle.ConstantTimeCompare(providedHash[:], storedHash) == 1
}

func validClusterAPIKey(value string) bool {
	if len(value) < 64 || len(value) > 512 {
		return false
	}
	for _, character := range value {
		if character < '!' || character > '~' {
			return false
		}
	}
	return true
}

func providedHashForKey(value string) []byte {
	hash := sha256.Sum256([]byte(value))
	return hash[:]
}

func (s *Server) persistClusterAPIKey(ctx context.Context, request *http.Request, value, reason string) error {
	if s.db == nil || !s.db.HasServerStore() {
		return sql.ErrConnDone
	}
	if value != "" && !validClusterAPIKey(value) {
		return sql.ErrNoRows
	}
	action := "cluster.api_key_set"
	if value == "" {
		action = "cluster.api_key_removed"
	}
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		if value == "" {
			if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM srv_cluster_state WHERE key=? AND node_id=''`), "cluster.api_key_hash"); err != nil {
				return err
			}
			return nil
		}
		hash := sha256.Sum256([]byte(value))
		stored := hex.EncodeToString(hash[:])
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE srv_cluster_state SET value=?,updated_at=? WHERE key=? AND node_id=''`), stored, time.Now().UTC(), "cluster.api_key_hash")
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, s.profileQuery(`INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?)`), "cluster.api_key_hash", "", stored, time.Now().UTC())
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	fields := map[string]any{"category": "cluster", "target_type": "cluster", "target_id": "api_key"}
	if reason != "" {
		fields["reason"] = reason
	}
	if request == nil {
		logger.Audit(action, "system", fields)
	} else {
		s.auditRequest(request, action, "", fields)
	}
	return nil
}

func (s *Server) clusterIdentity(ctx context.Context, requestURL string) (clusterIdentityResponse, error) {
	if s.clusterInstanceID == "" {
		return clusterIdentityResponse{}, context.DeadlineExceeded
	}
	response := clusterIdentityResponse{
		InstanceID: s.clusterInstanceID,
		NodeID:     s.cfg.Server.Cluster.ID,
		Role:       "standalone",
		PrimaryURL: strings.TrimRight(s.cfg.Server.Cluster.PublicURL, "/"),
	}
	if response.PrimaryURL == "" {
		response.PrimaryURL = strings.TrimRight(requestURL, "/")
	}
	apiVersion := strings.Trim(strings.TrimSpace(s.cfg.Server.APIVersion), "/")
	if apiVersion == "" {
		apiVersion = "v1"
	}
	response.JoinURL = response.PrimaryURL + "/api/" + apiVersion + "/server/" + strings.Trim(s.cfg.Server.AdminPath, "/") + "/nodes/join"
	clusterID, err := s.db.ReadClusterState(ctx, "cluster.id")
	if errors.Is(err, sql.ErrNoRows) {
		return response, nil
	}
	if err != nil {
		return clusterIdentityResponse{}, err
	}
	if strings.TrimSpace(clusterID) == "" {
		return response, nil
	}
	response.ClusterID = &clusterID
	response.Role = "member"
	nodes, err := s.listClusterNodes(ctx)
	if err != nil {
		return clusterIdentityResponse{}, err
	}
	primaryID, err := s.electClusterPrimary(ctx, nodes)
	if err != nil {
		return clusterIdentityResponse{}, err
	}
	if primaryID == "" {
		return clusterIdentityResponse{}, sql.ErrNoRows
	}
	if primaryID == response.NodeID {
		response.Role = "primary"
	}
	var primaryURL string
	if primaryID == response.NodeID {
		primaryURL = response.PrimaryURL
	} else if err := serverRow(ctx, s.db, s.profileQuery(`SELECT public_url FROM nodes WHERE id=?`), primaryID).Scan(&primaryURL); err != nil {
		return clusterIdentityResponse{}, err
	}
	if primaryURL == "" && primaryID == response.NodeID {
		primaryURL = requestURL
	}
	response.PrimaryURL = strings.TrimRight(primaryURL, "/")
	response.JoinURL = response.PrimaryURL + "/api/" + apiVersion + "/server/" + strings.Trim(s.cfg.Server.AdminPath, "/") + "/nodes/join"
	return response, nil
}

func newClusterInstanceID() string {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(random[:])
}

func (s *Server) requestClusterIdentity(ctx context.Context, endpoint, key string) (clusterIdentityResponse, error) {
	parsed, err := parseClusterAutomationURL(endpoint, false)
	if err != nil {
		return clusterIdentityResponse{}, err
	}
	version := strings.Trim(strings.TrimSpace(s.cfg.Server.APIVersion), "/")
	if version == "" {
		version = "v1"
	}
	parsed.Path = "/api/" + url.PathEscape(version) + "/server/cluster/identity"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return clusterIdentityResponse{}, err
	}
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return clusterIdentityResponse{}, fmt.Errorf("cluster identity endpoint is unreachable")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return clusterIdentityResponse{}, fmt.Errorf("cluster identity endpoint returned status %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool                    `json:"ok"`
		Data clusterIdentityResponse `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&envelope); err != nil || !envelope.OK || envelope.Data.InstanceID == "" {
		return clusterIdentityResponse{}, fmt.Errorf("cluster identity endpoint returned an invalid response")
	}
	return envelope.Data, nil
}

func parseClusterAutomationURL(raw string, allowPath bool) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("cluster API server must be a valid URL without credentials, query, or fragment")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, fmt.Errorf("cluster API server must use HTTPS, except for private addresses and service names")
	}
	if !allowPath && parsed.Path != "" && parsed.Path != "/" {
		return nil, fmt.Errorf("cluster API server must not include a path")
	}
	if parsed.Scheme == "http" && !privateClusterHost(parsed.Hostname()) {
		return nil, fmt.Errorf("cluster API credentials cannot be sent over HTTP to a public host")
	}
	return parsed, nil
}

func privateClusterHost(host string) bool {
	if host == "" {
		return false
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.IsLoopback() || address.IsPrivate()
	}
	return !strings.Contains(host, ".") && net.ParseIP(host) == nil
}

func (s *Server) runAutomatedClusterJoin(ctx context.Context) {
	key := os.Getenv("CLUSTER_API_KEY")
	endpoint := strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER"))
	if key == "" && endpoint == "" {
		if s.clusterAPIKeyStored(ctx) {
			logger.Warn("CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
		}
		return
	}
	if key != "" && !validClusterAPIKey(key) {
		logger.Errorf("CLUSTER_API_KEY is invalid; it must contain 64 to 512 printable ASCII characters")
		return
	}
	if endpoint != "" && key == "" {
		logger.Errorf("CLUSTER_API_SERVER is set but CLUSTER_API_KEY is missing or invalid")
		return
	}
	if key == "" {
		return
	}
	if s.clusterAPIKeyStored(ctx) {
		logger.Warn("CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
	}
	if strings.TrimSpace(s.cfg.Server.Cluster.ClusterID) != "" {
		return
	}
	if endpoint == "" {
		if err := s.initializeAutomatedClusterPrimary(ctx, key); err != nil {
			logger.Errorf("automated cluster primary initialization failed: %v", err)
		} else {
			logger.Warn("CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
		}
		return
	}
	parsed, err := parseClusterAutomationURL(endpoint, false)
	if err != nil {
		logger.Errorf("CLUSTER_API_SERVER is invalid: %v", err)
		return
	}
	if parsed.Scheme == "http" {
		logger.Warnf("CLUSTER_API_SERVER uses HTTP for private host %s", parsed.Host)
	}
	s.setMaintenanceFailure("cluster_join", "Waiting to join the configured cluster primary", false)
	backoff := 5 * time.Second
	nextWarning := time.Time{}
	for ctx.Err() == nil {
		identity, identityErr := s.discoverClusterPrimary(ctx, endpoint, key)
		if identityErr == nil && identity.InstanceID == s.clusterInstanceID {
			if err := s.initializeAutomatedClusterPrimary(ctx, key); err != nil {
				identityErr = err
			} else {
				s.clearMaintenanceFailure()
				return
			}
		}
		if identityErr == nil && identity.Role == "primary" {
			hostname := strings.TrimSpace(s.cfg.Server.FQDN)
			if hostname == "" {
				hostname, identityErr = os.Hostname()
			}
			if identityErr == nil {
				var payload NodeBootstrap
				payload, identityErr = s.requestClusterBootstrapAt(ctx, identity.JoinURL, hostname, key)
				if identityErr == nil {
					identityErr = s.ApplyNodeBootstrap(ctx, payload, key)
					if identityErr == nil {
						return
					}
				}
			}
		}
		if identityErr == nil {
			identityErr = fmt.Errorf("configured cluster target is not a primary")
		}
		if time.Now().After(nextWarning) {
			logger.Warnf("automated cluster join waiting for %s: %v", endpoint, identityErr)
			nextWarning = time.Now().Add(5 * time.Minute)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
	}
}

func (s *Server) discoverClusterPrimary(ctx context.Context, endpoint, key string) (clusterIdentityResponse, error) {
	current := endpoint
	for hop := 0; hop <= 3; hop++ {
		identity, err := s.requestClusterIdentity(ctx, current, key)
		if err != nil {
			return clusterIdentityResponse{}, err
		}
		if identity.Role != "member" {
			return identity, nil
		}
		if hop == 3 || strings.TrimSpace(identity.PrimaryURL) == "" {
			return clusterIdentityResponse{}, fmt.Errorf("cluster primary discovery exceeded three member hops")
		}
		current = identity.PrimaryURL
	}
	return clusterIdentityResponse{}, fmt.Errorf("cluster primary discovery failed")
}

func (s *Server) initializeAutomatedClusterPrimary(ctx context.Context, key string) error {
	if s.db == nil || !s.db.HasServerStore() || s.db.Driver() == "sqlite" || !isSharedCacheConfig(s.cfg.Server.Cache) {
		return fmt.Errorf("automated cluster initialization requires a remote database and shared cache")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.db.HealthCheck(probeCtx); err != nil {
		return fmt.Errorf("shared database is unavailable")
	}
	if s.cacheClient == nil || s.cacheClient.Ping(probeCtx) != nil {
		return fmt.Errorf("shared cache is unavailable")
	}
	clusterID, err := s.initializeClusterIdentity(probeCtx, key)
	if err != nil {
		return fmt.Errorf("cluster identity could not be initialized")
	}
	identity := s.cfg.Server.Cluster
	if identity.ID == "" {
		identity.ID = defaultNodeID()
	}
	if identity.DisplayName == "" {
		identity.DisplayName = identity.ID
	}
	return s.registerCurrentClusterNode(probeCtx, identity, clusterID)
}

func (s *Server) clusterAPIKeyExists(ctx context.Context) (bool, error) {
	if s.db == nil || !s.db.HasServerStore() {
		return false, sql.ErrConnDone
	}
	var value string
	err := serverRow(ctx, s.db, s.profileQuery(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`), "cluster.api_key_hash").Scan(&value)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil && value != "", err
}

func (s *Server) clusterAPIKeyStored(ctx context.Context) bool {
	queryCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	ok, err := s.clusterAPIKeyExists(queryCtx)
	return err == nil && ok
}

func hostnameFromHostPort(value string) string {
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(value, "[]")
}
