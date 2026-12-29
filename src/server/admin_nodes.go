package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	appcache "github.com/webappsgo/postelyra/src/cache"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

var nodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var nodeHostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
var errNodeHostnameExists = fmt.Errorf("node hostname already exists")
var errClusterDatabaseUnavailable = errors.New("cluster database is unavailable")

func nodeText(r *http.Request, key string) string {
	return i18n.Translate(i18n.LangFromRequest(r), "server_admin.node_pages."+key)
}

func normalizeJoinHostname(value string) (string, bool) {
	hostname := strings.ToLower(strings.TrimSpace(value))
	if hostname == "" || len(hostname) > 253 || strings.HasSuffix(hostname, ".") || net.ParseIP(hostname) != nil || !nodeHostnamePattern.MatchString(hostname) {
		return "", false
	}
	return hostname, true
}

type clusterNodeView struct {
	ID            string     `json:"id"`
	DisplayName   string     `json:"display_name"`
	PublicURL     string     `json:"public_url"`
	Hostname      string     `json:"hostname"`
	Version       string     `json:"version"`
	CommitHash    string     `json:"commit_hash"`
	Status        string     `json:"status"`
	LastHeartbeat *time.Time `json:"last_heartbeat"`
	JoinedAt      time.Time  `json:"joined_at"`
	System        any        `json:"system,omitempty"`
	Database      any        `json:"database,omitempty"`
	Tor           any        `json:"tor,omitempty"`
}

type nodeIdentityPatch struct {
	ID          *string `json:"id"`
	DisplayName *string `json:"display_name"`
	PublicURL   *string `json:"public_url"`
}

type nodeTokenRequest struct {
	Hostname string `json:"hostname"`
	Label    string `json:"label"`
}

type nodeJoinRequest struct {
	Token    string `json:"token"`
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
}

func registerAdminNodeRoutes(registry *api.Registry, s *Server) {
	root := "/api/{api_version}/server/{admin_path}/nodes"
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: root, OperationID: "listClusterNodes", Summary: "List cluster nodes", Auth: "operator", Listed: false, Response: map[string]any{"nodes": []clusterNodeView{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminNodesAPI)},
		{Method: http.MethodPost, Path: root + "/tokens", OperationID: "createClusterJoinToken", Summary: "Create a one-time node join token", Auth: "operator", Listed: false, Request: nodeTokenRequest{}, Response: map[string]any{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminNodeTokenAPI)},
		{Method: http.MethodPost, Path: root + "/join", OperationID: "joinClusterNode", Summary: "Join this server to a cluster", Auth: "none", Listed: false, Request: nodeJoinRequest{}, Response: NodeBootstrap{}, Handler: s.handleAdminNodeJoinAPI},
		{Method: http.MethodPost, Path: root + "/leave", OperationID: "removeCurrentClusterNode", Summary: "Remove this node from the cluster", Auth: "operator", Listed: false, Response: map[string]any{"removed": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminNodeLeaveAPI)},
		{Method: http.MethodGet, Path: root + "/settings", OperationID: "getClusterNodeSettings", Summary: "Get this node identity", Auth: "operator", Listed: false, Response: config.ClusterIdentityConfig{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminNodeSettingsAPI)},
		{Method: http.MethodPatch, Path: root + "/settings", OperationID: "updateClusterNodeSettings", Summary: "Update this node identity", Auth: "operator", Listed: false, Request: nodeIdentityPatch{}, Response: config.ClusterIdentityConfig{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminNodeSettingsAPI)},
		{Method: http.MethodGet, Path: root + "/{node}", OperationID: "getClusterNode", Summary: "Get cluster node details", Auth: "operator", Listed: false, Response: clusterNodeView{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminNodesAPI)},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleAdminNodesPage(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.listClusterNodes(r.Context())
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Cluster node records could not be loaded.")
		return
	}
	rows := make([][]string, 0, len(nodes))
	cards := make([]pageCard, 0, len(nodes))
	for _, node := range nodes {
		status := nodeText(r, node.Status)
		rows = append(rows, []string{node.DisplayName, node.ID, status, node.Version, node.PublicURL, s.formatUpdateTime(r, node.LastHeartbeatValue(), nodeText(r, "never")), nodeText(r, "details")})
		cards = append(cards, pageCard{ID: "cluster-node-" + node.ID, Title: node.DisplayName, Body: []string{nodeText(r, "status") + ": " + status, nodeText(r, "version") + ": " + node.Version}, URL: "/server/" + s.cfg.Server.AdminPath + "/nodes/" + url.PathEscape(node.ID)})
	}
	paragraphs := []string{nodeText(r, "heartbeat_note")}
	if s.clusterAPIKeyStored(r.Context()) {
		paragraphs = append(paragraphs, nodeText(r, "cluster_api_key_warning"))
	}
	root := "/server/" + s.cfg.Server.AdminPath + "/nodes/api-key"
	reauthFields := func() []adminFormField {
		return []adminFormField{{Name: "password", Label: "Current administrator password", Type: "password", Required: true}, {Name: "totp_code", Label: "Authenticator code"}, {Name: "second_factor_type", Type: "hidden"}, {Name: "second_factor_proof", Type: "hidden"}, {Name: "challenge_id", Type: "hidden"}}
	}
	setFields := []adminFormField{{Name: "key", Label: "Cluster API key (64 to 512 printable ASCII characters)", Type: "password", Required: true, Min: "64", Max: "512"}, {Name: "confirm", Label: "Type SET CLUSTER API KEY", Required: true}, {Name: "reason", Label: "Reason (10 to 500 characters)", Type: "textarea", Required: true, Min: "10", Max: "500"}}
	setFields = append(setFields, reauthFields()...)
	removeFields := []adminFormField{{Name: "confirm", Label: "Type REMOVE CLUSTER API KEY", Required: true}, {Name: "reason", Label: "Reason (10 to 500 characters)", Type: "textarea", Required: true, Min: "10", Max: "500"}}
	removeFields = append(removeFields, reauthFields()...)
	s.renderAdminPage(w, r, adminPageData{Title: nodeText(r, "nodes_title"), Lead: nodeText(r, "nodes_lead"), SectionTitle: nodeText(r, "nodes_section"), Headers: []string{nodeText(r, "name"), nodeText(r, "id"), nodeText(r, "status"), nodeText(r, "version"), nodeText(r, "public_url"), nodeText(r, "last_heartbeat"), nodeText(r, "details")}, Rows: rows, Cards: cards, ListEmpty: nodeText(r, "empty"), Paragraphs: paragraphs, AdditionalForms: []adminForm{{Heading: "Set or replace cluster API key", Action: root, Submit: "Set cluster API key", Fields: setFields}, {Heading: "Remove cluster API key", Action: root + "/remove", Submit: "Remove cluster API key", Fields: removeFields}}})
}

func (s *Server) handleAdminClusterAPIKeyPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form security token is invalid.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	confirm := "SET CLUSTER API KEY"
	value := r.FormValue("key")
	if strings.HasSuffix(r.URL.Path, "/remove") {
		confirm = "REMOVE CLUSTER API KEY"
		value = ""
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if !ok || principal.Kind != "admin" || r.FormValue("confirm") != confirm || len([]rune(reason)) < 10 || len([]rune(reason)) > 500 || (value != "" && !validClusterAPIKey(value)) {
		s.writeFailure(w, r, http.StatusUnprocessableEntity, "The confirmation, key, or reason is invalid.")
		return
	}
	input := adminProfileTokenInput{CurrentPassword: r.FormValue("password"), TOTPCode: r.FormValue("totp_code"), ChallengeID: r.FormValue("challenge_id"), SecondFactorType: r.FormValue("second_factor_type"), SecondFactorProof: []byte(r.FormValue("second_factor_proof"))}
	if input.SecondFactorType == "passkey" {
		input.Credential = input.SecondFactorProof
	}
	if err := s.verifyAdminProfileTokenReauthentication(r.Context(), r, principal, input); err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "Fresh administrator verification is required.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.persistClusterAPIKey(ctx, r, value, reason); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The cluster API key could not be updated.")
		return
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/nodes", http.StatusSeeOther)
}

func (n clusterNodeView) LastHeartbeatValue() time.Time {
	if n.LastHeartbeat == nil {
		return time.Time{}
	}
	return *n.LastHeartbeat
}

func (s *Server) handleAdminNodeDetailPage(w http.ResponseWriter, r *http.Request) {
	node, err := s.getClusterNode(r.Context(), chi.URLParam(r, "node"))
	if err != nil {
		if err == sql.ErrNoRows {
			s.writeFailure(w, r, http.StatusNotFound, "The cluster node was not found.")
			return
		}
		s.writeFailure(w, r, http.StatusInternalServerError, "Cluster node details could not be loaded.")
		return
	}
	missing := nodeText(r, "unknown")
	fields := []pageField{
		{Label: nodeText(r, "id"), Value: node.ID},
		{Label: nodeText(r, "hostname"), Value: node.Hostname},
		{Label: nodeText(r, "status"), Value: nodeText(r, node.Status)},
		{Label: nodeText(r, "public_url"), Value: node.PublicURL},
		{Label: nodeText(r, "version"), Value: node.Version},
		{Label: nodeText(r, "commit"), Value: node.CommitHash},
		{Label: nodeText(r, "last_heartbeat"), Value: s.formatUpdateTime(r, node.LastHeartbeatValue(), nodeText(r, "never"))},
		{Label: nodeText(r, "system_status"), Value: nodeText(r, nodeMetricValue(node.System, "status", missing))},
		{Label: nodeText(r, "cpu_percent"), Value: nodeMetricPercent(node.System, "cpu_percent", missing)},
		{Label: nodeText(r, "memory_usage"), Value: nodeMetricBytes(node.System, "memory_used_bytes", "memory_total_bytes", missing)},
		{Label: nodeText(r, "disk_usage"), Value: nodeMetricBytes(node.System, "disk_used_bytes", "disk_total_bytes", missing)},
		{Label: nodeText(r, "database_status"), Value: nodeText(r, nodeMetricValue(node.Database, "status", missing))},
		{Label: nodeText(r, "database_latency"), Value: nodeMetricValue(node.Database, "latency_ms", missing)},
		{Label: nodeText(r, "tor_status"), Value: nodeText(r, nodeMetricValue(node.Tor, "status", missing))},
		{Label: nodeText(r, "onion_address"), Value: nodeMetricValue(node.Tor, "onion_address", missing)},
	}
	s.renderAdminPage(w, r, adminPageData{Title: nodeText(r, "node_title") + ": " + node.DisplayName, Lead: nodeText(r, "node_lead"), SectionTitle: nodeText(r, "node_section"), Fields: fields})
}

func nodeMetricValue(value any, key, fallback string) string {
	metrics, ok := value.(map[string]any)
	if !ok || metrics[key] == nil {
		return fallback
	}
	return fmt.Sprint(metrics[key])
}

func nodeMetricPercent(value any, key, fallback string) string {
	metrics, ok := value.(map[string]any)
	if !ok {
		return fallback
	}
	number, ok := metrics[key].(float64)
	if !ok || math.IsNaN(number) || math.IsInf(number, 0) {
		return fallback
	}
	return fmt.Sprintf("%.1f%%", number)
}

func nodeMetricBytes(value any, usedKey, totalKey, fallback string) string {
	metrics, ok := value.(map[string]any)
	if !ok {
		return fallback
	}
	used, usedOK := metrics[usedKey].(float64)
	total, totalOK := metrics[totalKey].(float64)
	if !usedOK || !totalOK || used < 0 || total < 0 {
		return fallback
	}
	return formatBytes(int64(used)) + " / " + formatBytes(int64(total))
}

func (s *Server) handleAdminNodesAddPage(w http.ResponseWriter, r *http.Request) {
	message := nodeText(r, "add_lead")
	if r.URL.Query().Get("joined") == "1" {
		message = "This node joined the cluster. Services will restart to apply shared settings."
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, nodeText(r, "csrf_error"))
			return
		}
		hostname, valid := normalizeJoinHostname(r.FormValue("hostname"))
		principal, _ := s.auth.Authenticate(r)
		if !valid {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, nodeText(r, "hostname"))
			return
		}
		token, expires, err := s.createNodeJoinToken(r.Context(), strings.TrimSpace(r.FormValue("label")), hostname, strconv.FormatInt(principal.ID, 10))
		if err != nil {
			s.writeFailure(w, r, http.StatusConflict, nodeText(r, "cluster_not_ready"))
			return
		}
		pagePath := "/server/" + s.cfg.Server.AdminPath + "/nodes/add"
		if !s.storeDeliveryView(w, r, "admin", principal.ID, pagePath, token+"|"+expires.UTC().Format(time.RFC3339)) {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The one-time join token could not be delivered. Generate a new token and try again.")
			return
		}
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/nodes/add", http.StatusSeeOther)
		return
	}
	hostname := strings.TrimSpace(s.cfg.Server.FQDN)
	fields := []pageField{}
	if principal, ok := s.auth.Authenticate(r); ok && principal.Kind == "admin" {
		pagePath := "/server/" + s.cfg.Server.AdminPath + "/nodes/add"
		if value, ok := s.consumeDeliveryView(w, r, "admin", principal.ID, pagePath); ok {
			if split := strings.LastIndexByte(value, '|'); split > 0 {
				if expires, err := time.Parse(time.RFC3339, value[split+1:]); err == nil {
					fields = append(fields,
						pageField{Label: nodeText(r, "join_token"), Value: value[:split]},
						pageField{Label: nodeText(r, "expires"), Value: s.formatPageTime(r, expires, false)},
						pageField{Label: nodeText(r, "primary_url"), Value: s.clusterJoinPrimaryURL(r)},
						pageField{Label: nodeText(r, "primary_admin_path"), Value: strings.TrimSpace(s.cfg.Server.AdminPath)},
					)
				}
			}
			w.Header().Set("Cache-Control", "no-store")
		}
	}
	s.renderAdminPage(w, r, adminPageData{Title: nodeText(r, "add_title"), Lead: message, SectionTitle: nodeText(r, "token_section"), Fields: fields, Form: &adminForm{Action: r.URL.Path, Submit: nodeText(r, "generate_token"), Fields: []adminFormField{{Name: "hostname", Label: nodeText(r, "hostname"), Value: hostname, Type: "text", Required: true}, {Name: "label", Label: nodeText(r, "display_name"), Type: "text", Max: "80"}}}, SecondaryForm: &adminForm{Action: r.URL.Path + "/join", Heading: nodeText(r, "join_section"), Submit: nodeText(r, "join_cluster"), Fields: []adminFormField{{Name: "primary_url", Label: nodeText(r, "primary_url"), Type: "url", Required: true}, {Name: "primary_admin_path", Label: nodeText(r, "primary_admin_path"), Value: "administration", Type: "text"}, {Name: "join_token", Label: nodeText(r, "join_token"), Type: "password", Required: true}}}})
}

func (s *Server) handleAdminNodeJoinPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, nodeText(r, "csrf_error"))
		return
	}
	primaryURL := strings.TrimSpace(r.FormValue("primary_url"))
	primaryAdminPath := strings.TrimSpace(r.FormValue("primary_admin_path"))
	if primaryAdminPath == "" {
		primaryAdminPath = "administration"
	}
	token := strings.TrimSpace(r.FormValue("join_token"))
	hostname := strings.TrimSpace(s.cfg.Server.FQDN)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	hostname, hostnameOK := normalizeJoinHostname(hostname)
	joinError := ""
	if !hostnameOK || !validJoinAdminPath(primaryAdminPath) || !regexp.MustCompile(`^node_[a-z2-7]{32}$`).MatchString(token) {
		joinError = nodeText(r, "invalid_token")
	} else {
		identity := s.cfg.Server.Cluster
		if identity.ID == "" {
			identity.ID = defaultNodeID()
		}
		if identity.DisplayName == "" {
			identity.DisplayName = identity.ID
		}
		if identity.PublicURL == "" {
			identity.PublicURL = s.clusterJoinPrimaryURL(r)
		}
		if identity.PublicURL == "" {
			joinError = "Save a valid Node Identity Public URL before joining the cluster."
		} else if err := s.validateNodeIdentity(r.Context(), identity); err != nil {
			joinError = err.Error()
		} else {
			bootstrap, err := s.requestClusterBootstrap(r.Context(), primaryURL, primaryAdminPath, hostname, token)
			if err == nil {
				err = s.ApplyNodeBootstrap(r.Context(), bootstrap, token)
			}
			if err != nil {
				joinError = "The cluster join could not be completed. Verify the primary URL, token, node identity, and shared service settings."
			} else {
				http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/nodes/add?joined=1", http.StatusSeeOther)
				return
			}
		}
	}
	data := adminPageData{Title: nodeText(r, "add_title"), Lead: nodeText(r, "add_lead"), SectionTitle: nodeText(r, "join_section"), Message: joinError, Form: &adminForm{Action: r.URL.Path, Submit: nodeText(r, "join_cluster"), Fields: []adminFormField{{Name: "primary_url", Label: nodeText(r, "primary_url"), Value: primaryURL, Type: "url", Required: true}, {Name: "primary_admin_path", Label: nodeText(r, "primary_admin_path"), Value: primaryAdminPath, Type: "text"}, {Name: "join_token", Label: nodeText(r, "join_token"), Type: "password", Required: true}}}}
	s.renderAdminPage(w, r, data)
}

func (s *Server) clusterJoinPrimaryURL(r *http.Request) string {
	parsed, err := url.Parse(s.BuildURL(r, "/"))
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	if parsed.Scheme != "https" {
		port := s.cfg.Server.HTTPSPort
		if port <= 0 {
			port = 443
		}
		parsed.Host = parsed.Hostname()
		if port != 443 {
			parsed.Host = net.JoinHostPort(parsed.Hostname(), strconv.Itoa(port))
		}
		parsed.Scheme = "https"
	}
	parsed.Path, parsed.RawPath, parsed.RawQuery, parsed.Fragment = "", "", "", ""
	return strings.TrimSuffix(parsed.String(), "/")
}

func (s *Server) handleAdminNodesSettingsPage(w http.ResponseWriter, r *http.Request) {
	identity := s.cfg.Server.Cluster
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form security token is invalid.")
			return
		}
		if postedID := strings.TrimSpace(r.FormValue("id")); postedID != "" {
			if identity.ClusterID != "" && postedID != identity.ID {
				message = "Node ID cannot be changed after joining."
			} else {
				identity.ID = postedID
			}
		}
		identity.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
		identity.PublicURL = strings.TrimSpace(r.FormValue("public_url"))
		if identity.ID == "" {
			identity.ID = defaultNodeID()
		}
		if message == "" {
			if err := s.persistNodeIdentity(r.Context(), identity); err != nil {
				message = err.Error()
			} else {
				http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
				return
			}
		}
	}
	s.renderAdminPage(w, r, adminPageData{Title: nodeText(r, "settings_title"), Lead: nodeText(r, "settings_lead"), SectionTitle: nodeText(r, "settings_section"), Message: message, Fields: []pageField{{Label: nodeText(r, "id"), Value: identity.ID}}, Form: &adminForm{Action: r.URL.Path, Submit: nodeText(r, "save_identity"), Fields: []adminFormField{{Name: "csrf_token", Type: "hidden", Value: s.csrfToken(w, r)}, {Name: "id", Label: nodeText(r, "id"), Value: identity.ID, Required: true, Min: "1", Max: "63", Pattern: `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`}, {Name: "display_name", Label: nodeText(r, "display_name"), Value: identity.DisplayName, Required: true, Min: "1", Max: "80"}, {Name: "public_url", Label: nodeText(r, "public_url"), Value: identity.PublicURL, Type: "url"}}}})
}

func (s *Server) handleAdminNodesRemovePage(w http.ResponseWriter, r *http.Request) {
	message := nodeText(r, "remove_lead")
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, nodeText(r, "csrf_error"))
			return
		}
		if r.FormValue("confirm") != "LEAVE" {
			s.writeFailure(w, r, http.StatusBadRequest, nodeText(r, "confirm_remove_error"))
			return
		}
		if err := s.removeCurrentClusterNode(r.Context(), r); err != nil {
			s.writeFailure(w, r, http.StatusConflict, "This node is not registered in a cluster.")
			return
		}
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/nodes", http.StatusSeeOther)
		return
	}
	s.renderAdminPage(w, r, adminPageData{Title: nodeText(r, "remove_title"), Lead: message, SectionTitle: nodeText(r, "remove_section"), Form: &adminForm{Action: r.URL.Path, Submit: nodeText(r, "remove_submit"), Fields: []adminFormField{{Name: "csrf_token", Type: "hidden", Value: s.csrfToken(w, r)}, {Name: "confirm", Label: nodeText(r, "confirm_remove"), Required: true}}}})
}

func (s *Server) handleAdminNodesAPI(w http.ResponseWriter, r *http.Request) {
	if chi.URLParam(r, "node") != "" {
		node, err := s.getClusterNode(r.Context(), chi.URLParam(r, "node"))
		if err == sql.ErrNoRows {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "The cluster node was not found."})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "DATABASE_ERROR", "message": "Node lookup failed."})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": node})
		return
	}
	nodes, err := s.listClusterNodes(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "DATABASE_ERROR", "message": "Node listing failed."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"nodes": nodes}})
}

func (s *Server) handleAdminNodeSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		identity := s.cfg.Server.Cluster
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"id": identity.ID, "display_name": identity.DisplayName, "public_url": identity.PublicURL}})
		return
	}
	var patch nodeIdentityPatch
	if !decodeProfileJSON(w, r, &patch) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BAD_REQUEST", "message": "The node identity request is invalid."})
		return
	}
	identity := s.cfg.Server.Cluster
	if patch.ID != nil {
		if identity.ClusterID != "" {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "CONFLICT", "message": "Node ID is immutable after joining."})
			return
		}
		identity.ID = strings.TrimSpace(*patch.ID)
	}
	if patch.DisplayName != nil {
		identity.DisplayName = strings.TrimSpace(*patch.DisplayName)
	}
	if patch.PublicURL != nil {
		identity.PublicURL = strings.TrimSpace(*patch.PublicURL)
	}
	if identity.ID == "" {
		identity.ID = defaultNodeID()
	}
	if err := s.persistNodeIdentity(r.Context(), identity); err != nil {
		if errors.Is(err, errClusterDatabaseUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "DATABASE_UNAVAILABLE", "message": "The cluster database is unavailable."})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"id": identity.ID, "display_name": identity.DisplayName, "public_url": identity.PublicURL}})
}

func (s *Server) persistNodeIdentity(ctx context.Context, identity config.ClusterIdentityConfig) error {
	if err := s.validateNodeIdentity(ctx, identity); err != nil {
		return err
	}
	previous := s.cfg.Server.Cluster
	if previous.ClusterID != "" && (s.db == nil || !s.db.HasServerStore()) {
		return errClusterDatabaseUnavailable
	}
	if err := config.UpdateClusterIdentity(identity); err != nil {
		return fmt.Errorf("node identity could not be persisted")
	}
	if previous.ClusterID != "" {
		query := s.profileQuery(`UPDATE nodes SET display_name=?,public_url=? WHERE id=?`)
		result, err := serverExec(ctx, s.db, query, identity.DisplayName, identity.PublicURL, identity.ID)
		if err == nil {
			var count int64
			count, err = result.RowsAffected()
			if err == nil && count != 1 {
				err = fmt.Errorf("node registry row is missing")
			}
		}
		if err != nil {
			rollbackErr := config.UpdateClusterIdentity(previous)
			return errors.Join(fmt.Errorf("node identity registry update failed"), rollbackErr)
		}
	}
	s.cfg.Server.Cluster = identity
	return nil
}

func (s *Server) handleAdminNodeTokenAPI(w http.ResponseWriter, r *http.Request) {
	var request nodeTokenRequest
	if !decodeProfileJSON(w, r, &request) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BAD_REQUEST", "message": "The node join token request is invalid."})
		return
	}
	hostname, valid := normalizeJoinHostname(request.Hostname)
	label := strings.TrimSpace(request.Label)
	if !valid || len([]rune(label)) > 80 || request.Label != "" && label == "" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "A valid joining hostname and label are required."})
		return
	}
	principal, _ := s.apiPrincipalForRequest(r)
	token, expires, err := s.createNodeJoinToken(r.Context(), label, hostname, strconv.FormatInt(principal.ID, 10))
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": map[string]string{"code": "cluster_not_ready", "message": "A shared remote database and Valkey cache are required."}})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"token": token, "hostname": hostname, "label": label, "expires_at": expires.UTC().Format(time.RFC3339)}})
}

func (s *Server) handleAdminNodeJoinAPI(w http.ResponseWriter, r *http.Request) {
	var request nodeJoinRequest
	if !decodeProfileJSON(w, r, &request) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BAD_REQUEST", "message": "The node join request is invalid."})
		return
	}
	hostname, valid := normalizeJoinHostname(request.Hostname)
	joinToken := strings.HasPrefix(request.Token, "node_") && len(request.Token) == 37
	clusterKey := validClusterAPIKey(request.Token)
	if (!joinToken && !clusterKey) || !valid {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BAD_REQUEST", "message": "The node join request is invalid."})
		return
	}
	if !s.secureRequest(r) && (!clusterKey || !privateClusterHost(hostnameFromHostPort(r.Host))) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]any{"ok": false, "error": "TLS_REQUIRED", "message": "Cluster enrollment requires HTTPS."})
		return
	}
	if clusterKey && !s.clusterAPIKeyMatches(r.Context(), request.Token) {
		r.Header.Set("Authorization", "Bearer "+request.Token)
		s.rejectInvalidBearer(w, r)
		return
	}
	request.Hostname = hostname
	if request.Version != currentBuild.Version {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "VERSION_MISMATCH", "message": "Joining node version must match this server."})
		return
	}
	bootstrap, err := s.consumeNodeJoinToken(r.Context(), request)
	if err != nil {
		status, code := http.StatusUnauthorized, "INVALID_TOKEN"
		if err == errNodeHostnameExists {
			status, code = http.StatusConflict, "HOSTNAME_EXISTS"
		}
		if strings.Contains(err.Error(), "unavailable") || strings.Contains(err.Error(), "bootstrap") {
			status, code = http.StatusConflict, "cluster_not_ready"
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": code, "message": "The cluster join request could not be completed."}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": bootstrap})
}

// ApplyNodeBootstrap preflights and atomically applies a node bootstrap payload.
func (s *Server) ApplyNodeBootstrap(ctx context.Context, payload NodeBootstrap, token string) error {
	if token == "" || payload.Cluster.ID == "" {
		return fmt.Errorf("bootstrap identity is incomplete")
	}
	secretBlob, ok := payload.Secrets["encrypted"].(string)
	if !ok {
		return fmt.Errorf("encrypted bootstrap secrets are missing")
	}
	secretPlain, err := decryptJoinSecret(secretBlob, token)
	if err != nil {
		return err
	}
	var secrets map[string]string
	if err := json.Unmarshal(secretPlain, &secrets); err != nil {
		return fmt.Errorf("bootstrap secret map is invalid")
	}
	keyBlob, ok := payload.Encryption["key_encrypted"].(string)
	if !ok {
		return fmt.Errorf("encrypted server key is missing")
	}
	key, err := decryptJoinSecret(keyBlob, token)
	if err != nil {
		return err
	}
	secrets["security.encryption_key"] = string(key)
	keyVersion, _ := payload.Encryption["key_version"].(float64)
	if keyVersion < 1 {
		return fmt.Errorf("bootstrap encryption key version is invalid")
	}
	secrets["security.encryption_key_version"] = strconv.Itoa(int(keyVersion))
	databaseSettings := map[string]any{"driver": payload.Database["driver"], "host": payload.Database["host"], "port": payload.Database["port"], "name": payload.Database["name"], "username": payload.Database["username"], "sslmode": payload.Database["sslmode"], "ssl_ca": payload.Database["ssl_ca"], "ssl_cert": payload.Database["ssl_cert"], "ssl_key": payload.Database["ssl_key"]}
	if value, ok := payload.Database["url_encrypted"].(string); ok && value != "" {
		decrypted, err := decryptJoinSecret(value, token)
		if err != nil {
			return err
		}
		secrets["db.url"] = string(decrypted)
	} else if value, ok := payload.Database["password_encrypted"].(string); ok && value != "" {
		decrypted, err := decryptJoinSecret(value, token)
		if err != nil {
			return err
		}
		secrets["db.password"] = string(decrypted)
	}
	cacheSettings := map[string]any{"type": payload.Cache["type"], "host": payload.Cache["host"], "port": payload.Cache["port"], "db": payload.Cache["db"], "username": payload.Cache["username"], "tls": payload.Cache["tls"], "tls_skip_verify": payload.Cache["tls_skip_verify"], "tls_ca": payload.Cache["tls_ca"], "tls_cert": payload.Cache["tls_cert"], "tls_key": payload.Cache["tls_key"]}
	if value, ok := payload.Cache["url_encrypted"].(string); ok && value != "" {
		decrypted, err := decryptJoinSecret(value, token)
		if err != nil {
			return err
		}
		secrets["server.cache.url"] = string(decrypted)
	} else if value, ok := payload.Cache["password_encrypted"].(string); ok && value != "" {
		decrypted, err := decryptJoinSecret(value, token)
		if err != nil {
			return err
		}
		secrets["server.cache.password"] = string(decrypted)
	}
	tlsBlob, ok := payload.TLSFiles["encrypted"].(string)
	if !ok {
		return fmt.Errorf("encrypted TLS files are missing")
	}
	tlsPlain, err := decryptJoinSecret(tlsBlob, token)
	if err != nil {
		return err
	}
	var tlsFiles map[string]string
	if err := json.Unmarshal(tlsPlain, &tlsFiles); err != nil {
		return fmt.Errorf("bootstrap TLS files are invalid")
	}
	identity := config.ClusterIdentityConfig{ID: s.cfg.Server.Cluster.ID, DisplayName: s.cfg.Server.Cluster.DisplayName, PublicURL: s.cfg.Server.Cluster.PublicURL, ClusterID: payload.Cluster.ID, PruneAfter: payload.Cluster.PruneAfter}
	if identity.ID == "" {
		identity.ID = defaultNodeID()
	}
	if identity.DisplayName == "" {
		identity.DisplayName = identity.ID
	}
	if err := s.validateNodeIdentity(ctx, identity); err != nil {
		return err
	}
	databaseConfig := config.DatabaseConfig{Driver: bootstrapString(databaseSettings["driver"]), Host: bootstrapString(databaseSettings["host"]), Username: bootstrapString(databaseSettings["username"]), Name: bootstrapString(databaseSettings["name"]), SSLMode: bootstrapString(databaseSettings["sslmode"])}
	if value, ok := databaseSettings["port"].(float64); ok {
		databaseConfig.Port = int(value)
	}
	if value, ok := databaseSettings["ssl_ca"].(string); ok {
		databaseConfig.SSLCA = value
	}
	if value, ok := databaseSettings["ssl_cert"].(string); ok {
		databaseConfig.SSLCert = value
	}
	if value, ok := databaseSettings["ssl_key"].(string); ok {
		databaseConfig.SSLKey = value
	}
	if value := secrets["db.password"]; value != "" {
		databaseConfig.Password = value
	}
	if value := secrets["db.url"]; value != "" {
		databaseConfig.URL = value
	}
	cacheConfig := config.CacheConfig{Type: bootstrapString(cacheSettings["type"]), Host: bootstrapString(cacheSettings["host"]), Username: bootstrapString(cacheSettings["username"]), TLSCA: bootstrapString(cacheSettings["tls_ca"]), TLSCert: bootstrapString(cacheSettings["tls_cert"]), TLSKey: bootstrapString(cacheSettings["tls_key"])}
	if value, ok := cacheSettings["port"].(float64); ok {
		cacheConfig.Port = int(value)
	}
	if value, ok := cacheSettings["db"].(float64); ok {
		cacheConfig.DB = int(value)
	}
	if value, ok := cacheSettings["tls"].(bool); ok {
		cacheConfig.TLS = config.Boolean(value)
	}
	if value, ok := cacheSettings["tls_skip_verify"].(bool); ok {
		setting := config.Boolean(value)
		cacheConfig.TLSSkipVerify = &setting
	}
	if value := secrets["server.cache.password"]; value != "" {
		cacheConfig.Password = value
	}
	if value := secrets["server.cache.url"]; value != "" {
		cacheConfig.URL = value
	}
	if err := probeClusterBootstrap(databaseConfig, cacheConfig, tlsFiles); err != nil {
		return err
	}
	_, databaseUsesURL := payload.Database["url_encrypted"]
	_, cacheUsesURL := payload.Cache["url_encrypted"]
	cachePassword, cachePasswordPresent := payload.Cache["password_encrypted"].(string)
	tokenID := ""
	if payload.TokenID != nil {
		tokenID = *payload.TokenID
		if tokenID == "" {
			return fmt.Errorf("bootstrap token identity is invalid")
		}
	}
	if err := s.recordJoinedNode(ctx, databaseConfig, identity, tokenID); err != nil {
		return fmt.Errorf("record joining node in shared registry: %w", err)
	}
	if err := config.ApplyClusterBootstrap(config.ClusterBootstrap{Identity: identity, Database: databaseSettings, Cache: cacheSettings, Secrets: secrets, TLSFiles: tlsFiles, DatabaseURL: databaseUsesURL, CacheURL: cacheUsesURL, CachePasswordPresent: cachePasswordPresent && cachePassword != ""}); err != nil {
		if rollbackErr := rollbackJoinedNode(ctx, databaseConfig, identity.ID, tokenID); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("remove incomplete node registration: %w", rollbackErr))
		}
		return err
	}
	s.cfg.Server.Cluster = identity
	via := "join_token"
	actor := "system"
	if payload.TokenID == nil {
		via = "api_key"
		actor = "cluster_api_key"
	}
	logger.Audit("cluster.node_joined", actor, map[string]any{"category": "cluster", "target_type": "node", "target_id": identity.ID, "node_id": identity.ID, "via": via})
	s.RequestServiceRestart()
	return nil
}

func rollbackJoinedNode(ctx context.Context, databaseConfig config.DatabaseConfig, nodeID, tokenID string) error {
	sharedConfig := &config.Config{}
	sharedConfig.Server.Database = databaseConfig
	sharedDB, err := database.Connect(sharedConfig)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(sharedDB, "close shared cluster database after failed join")
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	query := joinedNodeQuery(sharedDB.Driver(), `DELETE FROM nodes WHERE id=?`)
	return sharedDB.WriteServer(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, nodeID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("incomplete node registration was not found")
		}
		if tokenID != "" {
			update := joinedNodeQuery(sharedDB.Driver(), `UPDATE cluster_join_tokens SET used_by=NULL WHERE id=? AND used_by=?`)
			result, err := tx.ExecContext(ctx, update, tokenID, nodeID)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return fmt.Errorf("consumed join token registration was not found")
			}
		}
		return nil
	})
}

func (s *Server) recordJoinedNode(ctx context.Context, databaseConfig config.DatabaseConfig, identity config.ClusterIdentityConfig, tokenID string) error {
	sharedConfig := &config.Config{}
	sharedConfig.Server.Database = databaseConfig
	sharedDB, err := database.Connect(sharedConfig)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(sharedDB, "close shared cluster database")
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	hostname := strings.TrimSpace(s.cfg.Server.FQDN)
	if hostname == "" {
		hostname, err = os.Hostname()
		if err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	insert := joinedNodeQuery(sharedDB.Driver(), `INSERT INTO nodes(id,hostname,display_name,public_url,version,commit_hash,status,joined_at) VALUES(?,?,?,?,?,?,?,?)`)
	return sharedDB.WriteServer(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, insert, identity.ID, hostname, identity.DisplayName, identity.PublicURL, currentBuild.Version, currentBuild.Commit, "healthy", now); err != nil {
			return err
		}
		if tokenID == "" {
			return nil
		}
		update := joinedNodeQuery(sharedDB.Driver(), `UPDATE cluster_join_tokens SET used_by=? WHERE id=? AND used_at IS NOT NULL AND used_by IS NULL`)
		result, err := tx.ExecContext(ctx, update, identity.ID, tokenID)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return errors.Join(fmt.Errorf("consumed join token is unavailable"), err)
		}
		return nil
	})
}

func joinedNodeQuery(driver, statement string) string {
	if driver != "pgx" {
		return statement
	}
	for index := 1; strings.Contains(statement, "?"); index++ {
		statement = strings.Replace(statement, "?", fmt.Sprintf("$%d", index), 1)
	}
	return statement
}

func bootstrapString(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func probeClusterBootstrap(databaseConfig config.DatabaseConfig, cacheConfig config.CacheConfig, tlsFiles map[string]string) (resultErr error) {
	tempRoot := filepath.Join(os.TempDir(), "webappsgo", "postelyra")
	if err := os.MkdirAll(tempRoot, 0700); err != nil {
		return err
	}
	tempDir, err := os.MkdirTemp(tempRoot, "cluster-join-")
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := os.RemoveAll(tempDir); cleanupErr != nil {
			resultErr = errors.Join(resultErr, cleanupErr)
		}
	}()
	if len(tlsFiles) > 0 {
		if err := os.Mkdir(filepath.Join(tempDir, "ssl"), 0700); err != nil {
			return err
		}
	}
	for name, content := range tlsFiles {
		if filepath.Base(name) != name || strings.ContainsAny(name, "/\\") {
			return fmt.Errorf("invalid TLS file name")
		}
		if err := os.WriteFile(filepath.Join(tempDir, "ssl", name), []byte(content), 0600); err != nil {
			return err
		}
	}
	for _, reference := range []*string{&databaseConfig.SSLCA, &databaseConfig.SSLCert, &databaseConfig.SSLKey} {
		if *reference != "" {
			*reference = filepath.Join(tempDir, "ssl", filepath.Base(*reference))
		}
	}
	serverConfig := &config.Config{}
	serverConfig.Server.Database = databaseConfig
	db, err := database.Connect(serverConfig)
	if err != nil {
		return fmt.Errorf("shared database connection failed: %w", err)
	}
	cacheClient, cacheErr := appcache.New(cacheConfig, tempDir)
	dbErr := db.Close()
	if cacheErr != nil {
		return errors.Join(fmt.Errorf("shared cache connection failed: %w", cacheErr), dbErr)
	}
	cacheCloseErr := cacheClient.Close()
	if dbErr != nil || cacheCloseErr != nil {
		return errors.Join(dbErr, cacheCloseErr)
	}
	return nil
}

func decryptJoinSecret(encoded, token string) ([]byte, error) {
	if token == "" {
		return nil, fmt.Errorf("join token is required")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("encrypted bootstrap value is invalid")
	}
	salt := sha256.Sum256([]byte("cluster_join_" + token))
	key := argon2.IDKey([]byte(token), salt[:16], 3, 64*1024, 4, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize() {
		return nil, fmt.Errorf("encrypted bootstrap value is truncated")
	}
	plain, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("bootstrap authentication failed")
	}
	return plain, nil
}

// NodeBootstrap contains the authenticated cluster bootstrap response.
type NodeBootstrap struct {
	Cluster struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		PruneAfter string `json:"prune_after"`
	} `json:"cluster"`
	Database   map[string]any `json:"database"`
	Cache      map[string]any `json:"cache"`
	Encryption map[string]any `json:"encryption"`
	Secrets    map[string]any `json:"secrets"`
	TLSFiles   map[string]any `json:"tls_files"`
	TokenID    *string        `json:"token_id"`
}

func (s *Server) consumeNodeJoinToken(ctx context.Context, request nodeJoinRequest) (NodeBootstrap, error) {
	var result NodeBootstrap
	if s.db == nil || !s.db.HasServerStore() || !s.db.ClusterConfigEnabled() || !isSharedCacheConfig(s.cfg.Server.Cache) {
		return result, fmt.Errorf("cluster bootstrap unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		requestedHostname, validHostname := normalizeJoinHostname(request.Hostname)
		if !validHostname {
			return fmt.Errorf("joining hostname is invalid")
		}
		clusterKey := validClusterAPIKey(request.Token) && s.clusterAPIKeyMatches(ctx, request.Token)
		tokenID := ""
		if !clusterKey {
			hash := sha256.Sum256([]byte(request.Token))
			query := `SELECT id,hostname,expires_at,used_at,lockout_until FROM cluster_join_tokens WHERE token_hash=?`
			if s.db.Driver() == "pgx" || s.db.Driver() == "mysql" {
				query += ` FOR UPDATE`
			}
			var boundHostname string
			var expiresAt time.Time
			var usedAt, lockedUntil sql.NullTime
			if err := tx.QueryRowContext(ctx, s.profileQuery(query), hex.EncodeToString(hash[:])).Scan(&tokenID, &boundHostname, &expiresAt, &usedAt, &lockedUntil); err != nil {
				return err
			}
			now := time.Now().UTC()
			if !strings.EqualFold(boundHostname, requestedHostname) || now.After(expiresAt) || usedAt.Valid || (lockedUntil.Valid && now.Before(lockedUntil.Time)) {
				return fmt.Errorf("token is expired or used")
			}
		}
		var duplicateCount int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT COUNT(*) FROM nodes WHERE hostname=?`), request.Hostname).Scan(&duplicateCount); err != nil {
			return err
		}
		if duplicateCount > 0 {
			return errNodeHostnameExists
		}
		clusterID, err := s.ensureClusterID(ctx)
		if err != nil {
			return err
		}
		result.Cluster.ID = clusterID
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`), "cluster.name").Scan(&result.Cluster.Name); err != nil {
			return err
		}
		result.Cluster.PruneAfter = s.cfg.Server.Cluster.PruneAfter
		result.Database = map[string]any{"driver": s.cfg.Server.Database.Driver, "host": s.cfg.Server.Database.Host, "port": s.cfg.Server.Database.Port, "name": s.cfg.Server.Database.Name, "username": s.cfg.Server.Database.Username, "sslmode": s.cfg.Server.Database.SSLMode, "ssl_ca": s.cfg.Server.Database.SSLCA, "ssl_cert": s.cfg.Server.Database.SSLCert, "ssl_key": s.cfg.Server.Database.SSLKey}
		result.Cache = map[string]any{"type": s.cfg.Server.Cache.Type, "host": s.cfg.Server.Cache.Host, "port": s.cfg.Server.Cache.Port, "db": s.cfg.Server.Cache.DB, "username": s.cfg.Server.Cache.Username, "tls": bool(s.cfg.Server.Cache.TLS), "tls_skip_verify": s.cfg.Server.Cache.TLSSkipVerify != nil && bool(*s.cfg.Server.Cache.TLSSkipVerify), "tls_ca": s.cfg.Server.Cache.TLSCA, "tls_cert": s.cfg.Server.Cache.TLSCert, "tls_key": s.cfg.Server.Cache.TLSKey}
		secretValues := nodeJoinConnectionSecrets(s.cfg)
		if s.cfg.Server.Database.URL != "" {
			encrypted, err := encryptJoinSecret(s.cfg.Server.Database.URL, request.Token)
			if err != nil {
				return err
			}
			result.Database = map[string]any{"driver": s.cfg.Server.Database.Driver, "url_encrypted": encrypted}
		} else {
			encrypted, err := encryptJoinSecret(s.cfg.Server.Database.Password, request.Token)
			if err != nil {
				return err
			}
			result.Database["password_encrypted"] = encrypted
		}
		if s.cfg.Server.Cache.URL != "" {
			encrypted, err := encryptJoinSecret(s.cfg.Server.Cache.URL, request.Token)
			if err != nil {
				return err
			}
			result.Cache["url_encrypted"] = encrypted
		} else {
			encrypted, err := encryptJoinSecret(s.cfg.Server.Cache.Password, request.Token)
			if err != nil {
				return err
			}
			result.Cache["password_encrypted"] = encrypted
		}
		keyEncrypted, err := encryptJoinSecret(s.cfg.Server.Security.EncryptionKey, request.Token)
		if err != nil {
			return err
		}
		secretEncrypted, err := encryptJoinSecretMap(secretValues, request.Token)
		if err != nil {
			return err
		}
		tlsFiles, err := s.clusterTLSFiles()
		if err != nil {
			return err
		}
		tlsEncrypted, err := encryptJoinSecretMap(tlsFiles, request.Token)
		if err != nil {
			return err
		}
		result.Encryption = map[string]any{"key_encrypted": keyEncrypted, "key_version": s.cfg.Server.Security.EncryptionKeyVersion}
		result.Secrets = map[string]any{"encrypted": secretEncrypted}
		result.TLSFiles = map[string]any{"encrypted": tlsEncrypted}
		if !clusterKey {
			result.TokenID = &tokenID
		}
		if !clusterKey {
			now := time.Now().UTC()
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE cluster_join_tokens SET used_at=?,used_by=NULL,lockout_until=? WHERE id=? AND used_at IS NULL`), now, now.Add(90*24*time.Hour), tokenID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	return result, nil
}

func nodeJoinConnectionSecrets(cfg *config.Config) map[string]string {
	values := make(map[string]string, 2)
	if cfg == nil {
		return values
	}
	if cfg.Server.Database.URL != "" {
		values["db.url"] = cfg.Server.Database.URL
	} else {
		values["db.password"] = cfg.Server.Database.Password
	}
	if cfg.Server.Cache.URL != "" {
		values["server.cache.url"] = cfg.Server.Cache.URL
	} else {
		values["server.cache.password"] = cfg.Server.Cache.Password
	}
	return values
}

func encryptJoinSecret(value, token string) (string, error) {
	if value == "" {
		return "", nil
	}
	salt := sha256.Sum256([]byte("cluster_join_" + token))
	key := argon2.IDKey([]byte(token), salt[:16], 3, 64*1024, 4, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(append(nonce, gcm.Seal(nil, nonce, []byte(value), nil)...)), nil
}

func encryptJoinSecretMap(values map[string]string, token string) (string, error) {
	encoded, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return encryptJoinSecret(string(encoded), token)
}

func (s *Server) clusterTLSFiles() (map[string]string, error) {
	files := map[string]string{}
	for _, name := range []string{s.cfg.Server.Database.SSLCA, s.cfg.Server.Database.SSLCert, s.cfg.Server.Database.SSLKey, s.cfg.Server.Cache.TLSCA, s.cfg.Server.Cache.TLSCert, s.cfg.Server.Cache.TLSKey} {
		if name == "" {
			continue
		}
		if filepath.Base(name) != name || strings.ContainsAny(name, "/\\") {
			return nil, fmt.Errorf("invalid cache TLS file reference")
		}
		path := filepath.Join(filepath.Dir(config.GetConfigPath()), "ssl", name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return nil, fmt.Errorf("cache TLS file is unavailable")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		files[name] = string(data)
	}
	return files, nil
}

func (s *Server) handleAdminNodeLeaveAPI(w http.ResponseWriter, r *http.Request) {
	if err := s.removeCurrentClusterNode(r.Context(), r); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "CONFLICT", "message": "This node is not registered in a cluster."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"removed": true}})
}

func (s *Server) createNodeJoinToken(ctx context.Context, label, hostname, createdBy string) (string, time.Time, error) {
	if s.db == nil || !s.db.HasServerStore() || !s.db.ClusterConfigEnabled() || !isSharedCacheConfig(s.cfg.Server.Cache) {
		return "", time.Time{}, fmt.Errorf("cluster prerequisites are not configured")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.db.PingServer(probeCtx); err != nil {
		return "", time.Time{}, fmt.Errorf("shared database is unavailable: %w", err)
	}
	if s.cacheClient == nil || s.cacheClient.Ping(probeCtx) != nil {
		return "", time.Time{}, fmt.Errorf("shared cache is unavailable")
	}
	var secretCount, adminCount int
	if err := serverRow(probeCtx, s.db, `SELECT COUNT(*) FROM app_secrets`).Scan(&secretCount); err != nil || secretCount < 3 {
		return "", time.Time{}, fmt.Errorf("shared configuration migration is incomplete")
	}
	if err := usersRow(probeCtx, s.db, `SELECT COUNT(*) FROM admins`).Scan(&adminCount); err != nil || adminCount < 1 {
		return "", time.Time{}, fmt.Errorf("shared administrator migration is incomplete")
	}
	identity := s.cfg.Server.Cluster
	if identity.ID == "" {
		identity.ID = defaultNodeID()
	}
	if identity.DisplayName == "" {
		identity.DisplayName = identity.ID
	}
	if err := s.validateNodeIdentity(probeCtx, identity); err != nil {
		return "", time.Time{}, fmt.Errorf("node identity is not ready: %w", err)
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", time.Time{}, err
	}
	token := "node_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random[:20]))
	hash := sha256.Sum256([]byte(token))
	expires := time.Now().UTC().Add(15 * time.Minute)
	clusterID, err := s.ensureClusterID(probeCtx)
	if err != nil {
		return "", time.Time{}, err
	}
	if err := s.registerCurrentClusterNode(probeCtx, identity, clusterID); err != nil {
		return "", time.Time{}, err
	}
	query := s.profileQuery(`INSERT INTO cluster_join_tokens(id,token_hash,hostname,label,created_by,created_on,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)`)
	_, err = serverExec(probeCtx, s.db, query, fmt.Sprintf("%x", random[:16]), hex.EncodeToString(hash[:]), hostname, label, createdBy, identity.ID, time.Now().UTC(), expires)
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expires, nil
}

func (s *Server) registerCurrentClusterNode(ctx context.Context, identity config.ClusterIdentityConfig, clusterID string) error {
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	previous := s.cfg.Server.Cluster
	identity.ClusterID = clusterID
	if err := config.UpdateClusterIdentity(identity); err != nil {
		return err
	}
	query := `INSERT INTO nodes(id,hostname,display_name,public_url,version,commit_hash,status,joined_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`
	if s.db.Driver() == "mysql" {
		query = `INSERT IGNORE INTO nodes(id,hostname,display_name,public_url,version,commit_hash,status,joined_at) VALUES(?,?,?,?,?,?,?,?)`
	}
	_, err = serverExec(ctx, s.db, s.profileQuery(query), identity.ID, host, identity.DisplayName, identity.PublicURL, currentBuild.Version, currentBuild.Commit, "healthy", time.Now().UTC())
	if err != nil {
		return errors.Join(err, config.UpdateClusterIdentity(previous))
	}
	s.cfg.Server.Cluster = identity
	return nil
}

func (s *Server) ensureClusterID(ctx context.Context) (string, error) {
	return s.initializeClusterIdentity(ctx, "")
}

func (s *Server) initializeClusterIdentity(ctx context.Context, apiKey string) (string, error) {
	if s.db == nil || !s.db.HasServerStore() || s.cfg == nil {
		return "", sql.ErrConnDone
	}
	candidate, stateErr := s.db.ReadClusterState(ctx, "cluster.id")
	if stateErr != nil && !errors.Is(stateErr, sql.ErrNoRows) {
		return "", stateErr
	}
	if errors.Is(stateErr, sql.ErrNoRows) {
		candidate = ""
	}
	if candidate == "" {
		legacyErr := serverRow(ctx, s.db, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), "cluster_id").Scan(&candidate)
		if legacyErr != nil && !errors.Is(legacyErr, sql.ErrNoRows) {
			return "", legacyErr
		}
	}
	if candidate == "" {
		var entropy [12]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			return "", err
		}
		candidate = "cluster_" + hex.EncodeToString(entropy[:])
	}
	nodeID := strings.TrimSpace(s.cfg.Server.Cluster.ID)
	if nodeID == "" {
		nodeID = defaultNodeID()
	}
	appName := strings.TrimSpace(s.cfg.Server.AppName)
	if appName == "" {
		return "", errors.New("application name is required to initialize the cluster")
	}
	apiKeyHash := ""
	if apiKey != "" {
		if !validClusterAPIKey(apiKey) {
			return "", errors.New("cluster API key is invalid")
		}
		hash := sha256.Sum256([]byte(apiKey))
		apiKeyHash = hex.EncodeToString(hash[:])
	}
	clusterID, _, err := s.db.InitializeClusterState(ctx, candidate, appName+" cluster", apiKeyHash, nodeID)
	return clusterID, err
}

func isSharedCacheConfig(cache config.CacheConfig) bool {
	return (cache.Type == "valkey" || cache.Type == "redis") && (cache.URL != "" || cache.Host != "")
}

func (s *Server) listClusterNodes(ctx context.Context) ([]clusterNodeView, error) {
	if s.db == nil || !s.db.HasServerStore() {
		return nil, fmt.Errorf("database unavailable")
	}
	if !s.db.ClusterConfigEnabled() {
		return []clusterNodeView{}, nil
	}
	query := `SELECT id,display_name,public_url,hostname,version,commit_hash,status,last_heartbeat,joined_at FROM nodes ORDER BY id`
	nodes := []clusterNodeView{}
	err := serverRows(ctx, s.db, query, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var node clusterNodeView
			var heartbeat sql.NullTime
			if err := rows.Scan(&node.ID, &node.DisplayName, &node.PublicURL, &node.Hostname, &node.Version, &node.CommitHash, &node.Status, &heartbeat, &node.JoinedAt); err != nil {
				return err
			}
			if heartbeat.Valid {
				value := heartbeat.Time.UTC()
				node.LastHeartbeat = &value
			}
			node.Status = effectiveNodeStatus(node.Status, node.LastHeartbeat, time.Now().UTC())
			nodes = append(nodes, node)
		}
		return rows.Err()
	})
	return nodes, err
}

func (s *Server) updateClusterHeartbeat(ctx context.Context) error {
	nodeID := s.cfg.Server.Cluster.ID
	if nodeID == "" {
		return nil
	}
	if s.db == nil || !s.db.HasServerStore() {
		return fmt.Errorf("cluster database is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	databaseStatus := "healthy"
	var latency any
	if err := s.db.PingServer(ctx); err != nil {
		databaseStatus = "unavailable"
	} else {
		latency = time.Since(started).Milliseconds()
	}
	system := s.nodeSystemInfo()
	tor := map[string]any{"status": "disabled", "onion_address": nil}
	if s.torService != nil {
		tor["status"] = "enabled"
		tor["onion_address"] = s.torService.OnionAddress()
		if err := s.torService.Check(); err != nil {
			tor["status"] = "unavailable"
		}
	}
	databaseInfo := map[string]any{"status": databaseStatus, "latency_ms": latency}
	encodedSystem, err := json.Marshal(system)
	if err != nil {
		return err
	}
	encodedDB, err := json.Marshal(databaseInfo)
	if err != nil {
		return err
	}
	encodedTor, err := json.Marshal(tor)
	if err != nil {
		return err
	}
	versions := map[string]int64{}
	for _, secret := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		var version int64
		if err := serverRow(ctx, s.db, s.profileQuery(`SELECT version FROM app_secrets WHERE name=?`), secret).Scan(&version); err != nil && err != sql.ErrNoRows {
			return err
		}
		versions[secret] = version
	}
	status := "healthy"
	if databaseStatus != "healthy" {
		status = "degraded"
	}
	query := `UPDATE nodes SET last_heartbeat=?,status=?,version=?,commit_hash=?,system_info=?,database_info=?,tor_info=?,installation_secret_version=?,cookie_signing_key_version=?,csrf_token_secret_version=?,server_security_encryption_key_version=? WHERE id=?`
	result, err := serverExec(ctx, s.db, s.profileQuery(query), time.Now().UTC(), status, currentBuild.Version, currentBuild.Commit, string(encodedSystem), string(encodedDB), string(encodedTor), versions["installation_secret"], versions["cookie_signing_key"], versions["csrf_token_secret"], s.cfg.Server.Security.EncryptionKeyVersion, nodeID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		if err := s.cleanupRemovedClusterNode(ctx, nodeID); err != nil {
			return errors.Join(fmt.Errorf("cluster node registration disappeared; serving is disabled"), err)
		}
		return fmt.Errorf("cluster node registration disappeared; serving is disabled")
	}
	s.refreshClusterHealth(ctx)
	return nil
}

func (s *Server) pruneClusterNodes(ctx context.Context) error {
	if s.cfg == nil || strings.TrimSpace(s.cfg.Server.Cluster.ClusterID) == "" || s.cfg.Server.Cluster.ID == "" {
		return nil
	}
	if s.db == nil || !s.db.HasServerStore() {
		return fmt.Errorf("cluster database is unavailable")
	}
	threshold, enabled := clusterPruneThreshold(s.cfg.Server.Cluster.PruneAfter)
	if !enabled {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	primary, err := s.db.ReadClusterPrimary(ctx)
	if err != nil {
		return fmt.Errorf("cluster primary state is unavailable: %w", err)
	}
	if primary.NodeID != s.cfg.Server.Cluster.ID {
		return nil
	}
	prunedNodes := []string{}
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		cutoff := now.Add(-threshold)
		rows, err := tx.QueryContext(ctx, s.profileQuery(`SELECT id,last_heartbeat,installation_secret_version,cookie_signing_key_version,csrf_token_secret_version FROM nodes WHERE id<>? AND last_heartbeat IS NOT NULL AND last_heartbeat<?`), s.cfg.Server.Cluster.ID, cutoff)
		if err != nil {
			return err
		}
		type staleNode struct {
			id        string
			heartbeat time.Time
			versions  map[string]int64
		}
		stale := []staleNode{}
		for rows.Next() {
			var node staleNode
			var heartbeat sql.NullTime
			var installation, cookie, csrf int64
			if err := rows.Scan(&node.id, &heartbeat, &installation, &cookie, &csrf); err != nil {
				return errors.Join(err, rows.Close())
			}
			if heartbeat.Valid {
				node.heartbeat = heartbeat.Time.UTC()
			}
			node.versions = map[string]int64{
				"installation_secret": installation, "cookie_signing_key": cookie,
				"csrf_token_secret": csrf,
			}
			stale = append(stale, node)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, node := range stale {
			result, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM nodes WHERE id=? AND id<>? AND last_heartbeat<?`), node.id, s.cfg.Server.Cluster.ID, cutoff)
			if err != nil {
				return err
			}
			deleted, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if deleted == 0 {
				continue
			}
			prunedNodes = append(prunedNodes, node.id)
			for name, version := range node.versions {
				if version == 0 {
					continue
				}
				query := `INSERT INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES(?,?,?,?) ON CONFLICT(name,version,node_id) DO NOTHING`
				if s.db.Driver() == "mysql" {
					query = `INSERT IGNORE INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES(?,?,?,?)`
				}
				if _, err := tx.ExecContext(ctx, s.profileQuery(query), name, version, node.id, now.Format(time.RFC3339)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, nodeID := range prunedNodes {
		logger.Audit("cluster.node_pruned", "system", map[string]any{"source": "scheduler", "category": "cluster", "target_type": "node", "target_id": nodeID, "node_id": s.cfg.Server.Cluster.ID, "severity": "warn", "threshold": threshold.String()})
	}
	return nil
}

func clusterPruneThreshold(value string) (time.Duration, bool) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "0" {
		return 0, false
	}
	if value == "" {
		return time.Hour, true
	}
	unit := time.Hour
	amount := value
	switch {
	case strings.HasSuffix(value, "m"):
		unit, amount = time.Minute, strings.TrimSuffix(value, "m")
	case strings.HasSuffix(value, "h"):
		amount = strings.TrimSuffix(value, "h")
	case strings.HasSuffix(value, "d"):
		unit, amount = 24*time.Hour, strings.TrimSuffix(value, "d")
	}
	number, err := strconv.ParseFloat(amount, 64)
	if err != nil || number <= 0 || number > float64((1<<63-1)/unit) {
		return time.Hour, true
	}
	threshold := time.Duration(number * float64(unit))
	if threshold < time.Minute {
		return time.Hour, true
	}
	return threshold, true
}

func (s *Server) refreshClusterHealth(ctx context.Context) {
	identity := s.cfg.Server.Cluster
	if identity.ClusterID == "" {
		s.storeClusterHealth(clusterInfo{})
		return
	}
	nodes, err := s.listClusterNodes(ctx)
	if err != nil {
		s.storeClusterHealth(clusterInfo{Enabled: true, Status: "disconnected"})
		return
	}
	primaryID, err := s.electClusterPrimary(ctx, nodes)
	if err != nil {
		s.storeClusterHealth(clusterInfo{Enabled: true, Status: "disconnected", NodeCount: len(nodes)})
		return
	}
	health := clusterInfo{Enabled: true, Status: "connected", NodeCount: len(nodes)}
	for _, node := range nodes {
		if node.Status != "healthy" || node.PublicURL == "" {
			continue
		}
		health.Nodes = append(health.Nodes, node.PublicURL)
		if node.ID == primaryID {
			health.Primary = node.PublicURL
		}
	}
	if primaryID == "" {
		health.Status = "disconnected"
	} else if identity.ID == primaryID {
		health.Role = "primary"
	} else {
		health.Role = "member"
	}
	s.storeClusterHealth(health)
}

func (s *Server) electClusterPrimary(ctx context.Context, nodes []clusterNodeView) (string, error) {
	if s.db == nil || !s.db.HasServerStore() {
		return "", fmt.Errorf("cluster database is unavailable")
	}
	candidates := make([]clusterNodeView, 0, len(nodes))
	for _, node := range nodes {
		if node.Status == "healthy" {
			candidates = append(candidates, node)
		}
	}
	if len(candidates) == 0 {
		return "", nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].ID < candidates[j].ID })
	localID := strings.TrimSpace(s.cfg.Server.Cluster.ID)
	candidateID := candidates[0].ID
	for range 16 {
		current, err := s.db.ReadClusterPrimary(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			if candidateID != localID {
				return "", nil
			}
			created, inserted, createErr := s.db.CreateClusterPrimary(ctx, localID)
			if createErr != nil {
				return "", createErr
			}
			if inserted {
				return created.NodeID, nil
			}
			continue
		}
		if err != nil {
			return "", err
		}
		for _, candidate := range candidates {
			if candidate.ID == current.NodeID {
				return current.NodeID, nil
			}
		}
		if candidateID != localID {
			return "", nil
		}
		next := database.ClusterPrimary{NodeID: localID, Epoch: current.Epoch + 1}
		changed, casErr := s.db.CompareAndSwapClusterPrimary(ctx, current, next)
		if casErr != nil {
			return "", casErr
		}
		if changed {
			return next.NodeID, nil
		}
	}
	return "", fmt.Errorf("cluster primary election contention exceeded retry limit")
}

func (s *Server) storeClusterHealth(health clusterInfo) {
	s.clusterHealthMu.Lock()
	s.clusterHealth = health
	s.clusterHealthMu.Unlock()
}

func (s *Server) clusterHealthSnapshot() clusterInfo {
	if s == nil {
		return clusterInfo{}
	}
	s.clusterHealthMu.RLock()
	health := s.clusterHealth
	s.clusterHealthMu.RUnlock()
	if s.cfg != nil && s.cfg.Server.Cluster.ClusterID != "" && !health.Enabled {
		return clusterInfo{Enabled: true, Status: "disconnected"}
	}
	return health
}

func (s *Server) nodeSystemInfo() map[string]any {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	var cpuPercent any
	if total, idle, ok := nodeHostCPUCounts(); ok {
		s.cpuSampleMu.Lock()
		if s.cpuSampleValid && total > s.cpuSampleTotal && idle >= s.cpuSampleIdle {
			deltaTotal := total - s.cpuSampleTotal
			deltaIdle := idle - s.cpuSampleIdle
			percent := 100 * float64(deltaTotal-deltaIdle) / float64(deltaTotal)
			cpuPercent = percent
		}
		s.cpuSampleTotal, s.cpuSampleIdle, s.cpuSampleValid = total, idle, true
		s.cpuSampleMu.Unlock()
	}
	var memoryUsed, memoryTotal any
	if used, total, ok := nodeHostMemory(); ok {
		memoryUsed, memoryTotal = used, total
	}
	var diskUsed, diskTotal any
	diskPath := "/"
	if s.applicationPaths != nil && s.applicationPaths.Data != "" {
		diskPath = s.applicationPaths.Data
	}
	if total, _, available, err := common.FilesystemCapacity(diskPath); err == nil && total > 0 {
		if available <= total {
			diskTotal = total
			diskUsed = total - available
		}
	}
	return map[string]any{"cpu_percent": cpuPercent, "memory_used_bytes": memoryUsed, "memory_total_bytes": memoryTotal, "disk_used_bytes": diskUsed, "disk_total_bytes": diskTotal, "goroutines": runtime.NumGoroutine(), "heap_alloc_bytes": memory.Alloc}
}

func nodeHostCPUCounts() (uint64, uint64, bool) {
	var data []byte
	var err error
	freeBSD := runtime.GOOS == "freebsd"
	if freeBSD {
		data, err = runNodeSysctl("kern.cp_time")
	} else if runtime.GOOS == "linux" {
		data, err = os.ReadFile("/proc/stat")
	} else {
		return 0, 0, false
	}
	if err != nil {
		return 0, 0, false
	}
	return parseNodeCPUCounts(data, freeBSD)
}

func parseNodeCPUCounts(data []byte, freeBSD bool) (uint64, uint64, bool) {
	line := strings.SplitN(string(data), "\n", 2)[0]
	var fields []string
	if freeBSD {
		fields = strings.FieldsFunc(line, func(value rune) bool { return value == ',' || value == ' ' || value == '\t' })
	} else {
		fields = strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			return 0, 0, false
		}
		fields = fields[1:]
	}
	if len(fields) < 5 {
		return 0, 0, false
	}
	var total, idle uint64
	for index, field := range fields {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		if ^uint64(0)-total < value {
			return 0, 0, false
		}
		total += value
		if freeBSD && index == len(fields)-1 || !freeBSD && (index == 3 || index == 4) {
			idle += value
		}
	}
	return total, idle, true
}

func nodeHostMemory() (uint64, uint64, bool) {
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return 0, 0, false
		}
		values := map[string]uint64{}
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Fields(line)
			if len(parts) >= 2 && (parts[0] == "MemTotal:" || parts[0] == "MemAvailable:") {
				value, err := strconv.ParseUint(parts[1], 10, 64)
				if err == nil && value <= ^uint64(0)/1024 {
					values[parts[0]] = value * 1024
				}
			}
		}
		total, hasTotal := values["MemTotal:"]
		available, hasAvailable := values["MemAvailable:"]
		if !hasTotal || !hasAvailable || available > total {
			return 0, 0, false
		}
		return total - available, total, true
	}
	if runtime.GOOS != "freebsd" {
		return 0, 0, false
	}
	total, totalOK := nodeSysctlUint("hw.physmem")
	freePages, freeOK := nodeSysctlUint("vm.stats.vm.v_free_count")
	cachePages, cacheOK := nodeSysctlUint("vm.stats.vm.v_cache_count")
	pageSize := uint64(os.Getpagesize())
	if !totalOK || !freeOK || !cacheOK || pageSize == 0 || freePages > ^uint64(0)-cachePages {
		return 0, 0, false
	}
	availablePages := freePages + cachePages
	if availablePages > ^uint64(0)/pageSize {
		return 0, 0, false
	}
	available := availablePages * pageSize
	if available > total {
		available = total
	}
	return total - available, total, true
}

func nodeSysctlUint(name string) (uint64, bool) {
	data, err := runNodeSysctl(name)
	if err != nil {
		return 0, false
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	return value, err == nil
}

func runNodeSysctl(name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "sysctl", "-n", name).Output()
}

func (s *Server) getClusterNode(ctx context.Context, id string) (clusterNodeView, error) {
	var node clusterNodeView
	if s.db == nil || !s.db.HasServerStore() || !s.db.ClusterConfigEnabled() {
		return node, sql.ErrNoRows
	}
	var heartbeat sql.NullTime
	query := s.profileQuery(`SELECT id,display_name,public_url,hostname,version,commit_hash,status,last_heartbeat,joined_at,system_info,database_info,tor_info FROM nodes WHERE id = ?`)
	var systemRaw, databaseRaw, torRaw sql.NullString
	err := serverRow(ctx, s.db, query, id).Scan(&node.ID, &node.DisplayName, &node.PublicURL, &node.Hostname, &node.Version, &node.CommitHash, &node.Status, &heartbeat, &node.JoinedAt, &systemRaw, &databaseRaw, &torRaw)
	if err != nil {
		return node, err
	}
	if heartbeat.Valid {
		value := heartbeat.Time.UTC()
		node.LastHeartbeat = &value
	}
	node.Status = effectiveNodeStatus(node.Status, node.LastHeartbeat, time.Now().UTC())
	if node.LastHeartbeat == nil || time.Since(*node.LastHeartbeat) >= 90*time.Second {
		node.System = map[string]any{"status": "degraded", "cpu_percent": nil, "memory_used_bytes": nil, "memory_total_bytes": nil, "disk_used_bytes": nil, "disk_total_bytes": nil}
		node.Database = map[string]any{"status": "degraded", "latency_ms": nil}
		node.Tor = map[string]any{"status": "degraded", "onion_address": nil}
	} else {
		node.System = decodeNodeJSON(systemRaw)
		node.Database = decodeNodeJSON(databaseRaw)
		node.Tor = decodeNodeJSON(torRaw)
	}
	return node, nil
}

func decodeNodeJSON(raw sql.NullString) any {
	if !raw.Valid {
		return map[string]any{"status": "degraded"}
	}
	var value any
	if json.Unmarshal([]byte(raw.String), &value) != nil {
		return map[string]any{"status": "degraded"}
	}
	return value
}

func effectiveNodeStatus(status string, heartbeat *time.Time, now time.Time) string {
	if heartbeat == nil {
		return "offline"
	}
	age := now.Sub(*heartbeat)
	if age < 0 {
		return "degraded"
	}
	if status == "stale" && age < 90*time.Second {
		return "stale"
	}
	if age < 90*time.Second {
		return "healthy"
	}
	if age < 5*time.Minute {
		return "degraded"
	}
	return "offline"
}

func (s *Server) removeCurrentClusterNode(ctx context.Context, request *http.Request) error {
	if s.db == nil || !s.db.HasServerStore() || s.cfg.Server.Cluster.ID == "" {
		return fmt.Errorf("not a cluster node")
	}
	removedNodeID := s.cfg.Server.Cluster.ID
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, s.profileQuery(`SELECT name,version FROM app_secrets`))
		if err != nil {
			return err
		}
		type secretVersion struct {
			name    string
			version int64
		}
		versions := []secretVersion{}
		for rows.Next() {
			var item secretVersion
			if err := rows.Scan(&item.name, &item.version); err != nil {
				return errors.Join(err, rows.Close())
			}
			versions = append(versions, item)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, item := range versions {
			query := `INSERT INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES(?,?,?,?) ON CONFLICT(name,version,node_id) DO NOTHING`
			if s.db.Driver() == "mysql" {
				query = `INSERT IGNORE INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES(?,?,?,?)`
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(query), item.name, item.version, s.cfg.Server.Cluster.ID, time.Now().UTC().Format(time.RFC3339)); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM nodes WHERE id=?`), s.cfg.Server.Cluster.ID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("not registered")
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.auditRequest(request, "cluster.node_removed", "", map[string]any{"category": "cluster", "target_type": "node", "target_id": s.cfg.Server.Cluster.ID, "reason": "self-removal", "severity": "warn"})
	return s.cleanupRemovedClusterNode(ctx, removedNodeID)
}

func (s *Server) cleanupRemovedClusterNode(ctx context.Context, removedNodeID string) error {
	s.restartMu.Lock()
	s.clusterRemoved = true
	s.restartMu.Unlock()
	s.RequestServiceRestart()
	if s.cacheClient != nil {
		if err := s.cacheClient.Close(); err != nil {
			return fmt.Errorf("close cluster cache: %w", err)
		}
	}
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close cluster database: %w", err)
	}
	if s.applicationPaths == nil || s.applicationPaths.DBDir == "" {
		return fmt.Errorf("application database directory is unavailable")
	}
	rollbackDatabases, err := archiveStandaloneDatabases(s.applicationPaths.DBDir)
	if err != nil {
		return err
	}
	databasePath := filepath.Join(s.applicationPaths.DBDir, "server.db")
	if err := config.ResetClusterToStandalone(databasePath); err != nil {
		return errors.Join(err, rollbackDatabases())
	}
	if err := config.ClearClusterSecrets(); err != nil {
		return fmt.Errorf("clear removed-node cluster secrets: %w", err)
	}
	s.cfg.Server.Security.EncryptionKey = ""
	s.cfg.Server.Security.EncryptionKeyVersion = 0
	s.cfg.Server.Metrics.Auth.Tokens = map[string]string{}
	if err := config.ClearClusterPrivateKey(); err != nil {
		return err
	}
	s.cfg.Server.Cluster = config.ClusterIdentityConfig{}
	s.cfg.Server.StandaloneAfterClusterRemoval = true
	s.cfg.Server.Database = config.DatabaseConfig{Driver: "sqlite", Name: databasePath}
	s.cfg.Server.Cache = config.CacheConfig{Type: "memory"}
	localDB, err := database.Connect(s.cfg)
	if err != nil {
		return fmt.Errorf("create fresh standalone databases: %w", err)
	}
	if err := localDB.EnsureSchema(); err != nil {
		return errors.Join(fmt.Errorf("initialize fresh standalone databases: %w", err), localDB.Close())
	}
	if err := localDB.Close(); err != nil {
		return fmt.Errorf("close fresh standalone databases: %w", err)
	}
	logger.Audit("cluster.removed_self_cleanup", "system", map[string]interface{}{"node_id": removedNodeID, "database_driver": "sqlite"})
	return nil
}

func archiveStandaloneDatabases(directory string) (func() error, error) {
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("database directory is unavailable or unsafe")
	}
	suffix := fmt.Sprintf(".cluster-removed-%d", time.Now().UTC().UnixNano())
	type move struct{ source, target string }
	moved := []move{}
	rollback := func() error {
		var rollbackErr error
		for index := len(moved) - 1; index >= 0; index-- {
			if restoreErr := os.Rename(moved[index].target, moved[index].source); restoreErr != nil {
				rollbackErr = errors.Join(rollbackErr, restoreErr)
			}
		}
		return rollbackErr
	}
	for _, name := range []string{"server.db", "server.db-wal", "server.db-shm", "users.db", "users.db-wal", "users.db-shm"} {
		source := filepath.Join(directory, name)
		target := source + suffix
		fileInfo, statErr := os.Lstat(source)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil {
			return nil, errors.Join(statErr, rollback())
		}
		if !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 {
			return nil, errors.Join(fmt.Errorf("standalone database file %s is not regular", name), rollback())
		}
		if _, statErr = os.Lstat(target); statErr == nil {
			return nil, errors.Join(fmt.Errorf("standalone database archive already exists"), rollback())
		} else if !os.IsNotExist(statErr) {
			return nil, errors.Join(statErr, rollback())
		}
		if err := os.Rename(source, target); err != nil {
			return nil, errors.Join(err, rollback())
		}
		moved = append(moved, move{source: source, target: target})
	}
	return rollback, nil
}

func (s *Server) validateNodeIdentity(ctx context.Context, identity config.ClusterIdentityConfig) error {
	if !nodeIDPattern.MatchString(identity.ID) {
		return fmt.Errorf("node ID must be a 1 to 63 character lowercase ASCII slug")
	}
	if len([]rune(identity.DisplayName)) < 1 || len([]rune(identity.DisplayName)) > 80 {
		return fmt.Errorf("display name must be 1 to 80 characters")
	}
	if identity.ID != s.cfg.Server.Cluster.ID && s.db != nil && s.db.HasServerStore() && s.db.ClusterConfigEnabled() {
		var count int
		query := s.profileQuery(`SELECT COUNT(*) FROM nodes WHERE id=? AND id<>?`)
		if err := serverRow(ctx, s.db, query, identity.ID, s.cfg.Server.Cluster.ID).Scan(&count); err != nil {
			return fmt.Errorf("cluster registry is unavailable")
		}
		if count != 0 {
			return fmt.Errorf("node ID is already in use")
		}
	}
	if identity.PublicURL == "" {
		return nil
	}
	parsed, err := url.Parse(identity.PublicURL)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Hostname() == "" || parsed.Port() != "" && parsed.Port() != "443" {
		return fmt.Errorf("public URL must be an HTTPS origin without credentials, path, query, or fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("public URL must use a public DNS name")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("public URL host must resolve to public addresses")
	}
	for _, address := range addresses {
		ip := address.IP
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return fmt.Errorf("public URL host must resolve only to public addresses")
		}
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	dialAddress := net.JoinHostPort(addresses[0].IP.String(), port)
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, dialAddress)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(identity.PublicURL, "/")+"/server/healthz", nil)
	if err != nil {
		return fmt.Errorf("public URL is invalid")
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("public URL health check failed")
	}
	defer common.CloseOnReturn(response.Body, "close cluster bootstrap response")
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("public URL health check must return HTTP 200 without redirects")
	}
	var health healthResponse
	if json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&health) != nil || health.Status != "healthy" {
		return fmt.Errorf("public URL health response is not healthy")
	}
	return nil
}

func defaultNodeID() string {
	host, err := os.Hostname()
	if err == nil {
		return nodeIDForHostname(host)
	}
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "node-00000000"
	}
	return "node-" + hex.EncodeToString(random[:])
}

func nodeIDForHostname(host string) string {
	label := strings.ToLower(strings.SplitN(host, ".", 2)[0])
	if nodeIDPattern.MatchString(label) {
		return label
	}
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "node-00000000"
	}
	return "node-" + hex.EncodeToString(random[:])
}
