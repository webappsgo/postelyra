package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

type auditRequestMetadataKey struct{}

type auditRequestMetadataOverride struct {
	source, peerIP, userAgent string
}

// WithAuditRequestMetadata attaches trusted transport metadata to a synthetic
// request dispatched through an existing handler. It preserves original
// source, peer IP, and User-Agent values for audit records.
func WithAuditRequestMetadata(request *http.Request, source, peerIP, userAgent string) *http.Request {
	if request == nil {
		return nil
	}
	metadata := auditRequestMetadataOverride{source: source, peerIP: peerIP, userAgent: userAgent}
	return request.WithContext(context.WithValue(request.Context(), auditRequestMetadataKey{}, metadata))
}

func (s *Server) auditRequest(request *http.Request, event, _ string, fields map[string]interface{}) {
	if request == nil {
		logger.Audit(event, "system", fields)
		return
	}
	var authenticator Authenticator
	if s != nil {
		authenticator = s.auth
	}
	actorID, metadata := requestAuditMetadata(authenticator, request, fields)
	var db *database.DB
	if s != nil {
		db = s.db
	}
	metadata = sanitizeAuditMetadata(request.Context(), db, metadata)
	switch metadata["actor_type"] {
	case "user":
		var ok bool
		actorID, ok = metadata["actor_id"].(string)
		if !ok || actorID == "" {
			metadata["actor_type"] = "anonymous"
			actorID = ""
			metadata["actor_id"] = ""
		}
	case "admin":
		actorID = ""
	}
	logger.AuditRequest(request, event, actorID, metadata)
}

func sanitizeAuditMetadata(ctx context.Context, db *database.DB, fields map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(fields))
	actorType, _ := fields["actor_type"].(string)
	targetType, _ := fields["target_type"].(string)
	for key, value := range fields {
		normalized := strings.ToLower(strings.TrimSpace(key))
		switch normalized {
		case "username", "user_name", "email", "email_address", "actor_name", "admin_id":
			continue
		case "actor_id":
			if actorType == "admin" {
				result[key] = ""
				continue
			}
			if actorType == "user" {
				if subjectRef, ok := auditSubjectReference(ctx, db, value); ok {
					result[key] = subjectRef
					continue
				}
				result[key] = ""
				continue
			}
			result[key] = value
		case "user_id":
			if subjectRef, ok := auditSubjectReference(ctx, db, value); ok {
				result["subject_ref"] = subjectRef
			}
		case "target_id":
			if targetType == "admin" {
				continue
			}
			if targetType == "user" {
				if subjectRef, ok := auditSubjectReference(ctx, db, value); ok {
					result["subject_ref"] = subjectRef
				}
				continue
			}
			result[key] = value
		default:
			result[key] = value
		}
	}
	return result
}

func auditSubjectReference(ctx context.Context, db *database.DB, value interface{}) (string, bool) {
	userID, ok := auditUserID(value)
	if !ok || db == nil {
		return "", false
	}
	subjectRef, err := db.GetOrCreatePrivacySubject(ctx, userID)
	return subjectRef, err == nil
}

func auditUserID(value interface{}) (int64, bool) {
	switch id := value.(type) {
	case int:
		return int64(id), id > 0
	case int64:
		return id, id > 0
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
		return parsed, err == nil && parsed > 0
	default:
		return 0, false
	}
}

func (s *Server) auditRequestAsAccount(request *http.Request, event, kind string, accountID int64, fields map[string]interface{}) {
	if request == nil || accountID < 1 || (kind != "admin" && kind != "user") {
		s.auditRequest(request, event, "", fields)
		return
	}
	if kind == "admin" {
		if value, exists := fields["user_id"]; exists {
			clean := make(map[string]interface{}, len(fields))
			for key, field := range fields {
				if key != "user_id" {
					clean[key] = field
				}
			}
			clean["admin_id"] = value
			fields = clean
		}
	}
	principal := Principal{ID: accountID, Kind: kind}
	request = request.WithContext(context.WithValue(request.Context(), apiPrincipalContextKey{}, principal))
	s.auditRequest(request, event, "", fields)
}

func requestAuditMetadata(authenticator Authenticator, request *http.Request, fields map[string]interface{}) (string, map[string]interface{}) {
	metadata := make(map[string]interface{}, len(fields)+5)
	for key, value := range fields {
		metadata[key] = value
	}
	actorType, actorID := "anonymous", ""
	principal, authenticated := request.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !authenticated && authenticator != nil && strings.HasPrefix(request.URL.Path, "/api/") {
		principal, authenticated = authenticator.AuthenticateAPI(request)
	}
	if !authenticated && authenticator != nil {
		principal, authenticated = authenticator.Authenticate(request)
	}
	if authenticated {
		actorType = principal.Kind
		if principal.ID > 0 {
			actorID = strconv.FormatInt(principal.ID, 10)
		}
	}
	if actorType != "admin" && actorType != "user" && actorType != "anonymous" {
		actorType, actorID = "anonymous", ""
	}
	metadata["actor_type"] = actorType
	metadata["actor_id"] = actorID
	override, hasOverride := request.Context().Value(auditRequestMetadataKey{}).(auditRequestMetadataOverride)
	if hasOverride && override.peerIP != "" {
		metadata["ip"] = override.peerIP
	} else {
		metadata["ip"] = profileClientIP(request)
	}
	if hasOverride && override.userAgent != "" {
		metadata["user_agent"] = override.userAgent
	} else {
		metadata["user_agent"] = request.UserAgent()
	}
	if hasOverride && override.source != "" {
		metadata["source"] = override.source
	} else {
		switch {
		case request.URL.Path == "/mcp" || strings.HasPrefix(request.URL.Path, "/mcp/"):
			metadata["source"] = "mcp"
		case strings.HasPrefix(request.URL.Path, "/api/"):
			metadata["source"] = "api"
		default:
			metadata["source"] = "web"
		}
	}
	return actorID, metadata
}
