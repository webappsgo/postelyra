package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

type organizationProfileResponse struct {
	ID          int64  `json:"id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Avatar      struct {
		Type string            `json:"type"`
		URLs map[string]string `json:"urls"`
	} `json:"avatar"`
	Website     string    `json:"website,omitempty"`
	Location    string    `json:"location,omitempty"`
	Visibility  string    `json:"visibility"`
	MemberCount int       `json:"member_count"`
	CreatedAt   time.Time `json:"created_at"`
	YourRole    string    `json:"your_role,omitempty"`
}

type organizationCreateRequest struct {
	Name         string `json:"name"`
	Slug         string `json:"slug"`
	OwnerID      int64  `json:"owner_id,omitempty"`
	CreationCode string `json:"creation_code,omitempty"`
}

type organizationProfileUpdateRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Website     *string `json:"website"`
	Location    *string `json:"location"`
	Visibility  *string `json:"visibility"`
}

type organizationDeleteRequest struct {
	Confirm  string `json:"confirm"`
	Password string `json:"password"`
}

type organizationListResponse struct {
	Items []organizationListItem `json:"items"`
}

type organizationListItem struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
	YourRole    string `json:"your_role"`
	MemberCount int    `json:"member_count"`
}

func organizationCreationMode(mode string) string {
	if mode == "" {
		return "open"
	}
	return mode
}

func (s *Server) handleOrganizationsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization storage is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		if principal.Kind != "user" && principal.Kind != "admin" {
			writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "This identity cannot list organizations.", "")
			return
		}
		items, err := s.store.ListOrganizations(ctx, principal)
		if err != nil {
			organizationAPIError(w, err)
			return
		}
		response := organizationListResponse{Items: make([]organizationListItem, 0, len(items))}
		for _, item := range items {
			response.Items = append(response.Items, organizationListItem{ID: item.ID, Name: item.Name, Slug: item.Slug, Description: item.Description, YourRole: item.Role, MemberCount: item.MemberCount})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization storage is unavailable.", "")
		return
	}
	var input organizationCreateRequest
	if err := decodeStrictJSON(r, &input); err != nil || len(strings.TrimSpace(input.Name)) < 2 || len(strings.TrimSpace(input.Name)) > 100 || !validSlug(input.Slug) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Organization name or slug is invalid.", "")
		return
	}
	mode := organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode)
	ownerID := principal.ID
	if mode == "open" && principal.Kind == "user" && principal.ID > 0 {
		if input.OwnerID != 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Users cannot choose another organization owner.", "")
			return
		}
	} else if mode == "admin_only" && principal.Kind == "admin" && input.OwnerID > 0 {
		ownerID = input.OwnerID
	} else if mode == "invite" && principal.Kind == "user" && principal.ID > 0 && strings.TrimSpace(input.CreationCode) != "" {
		store, ok := s.store.(*SQLPanelStore)
		if !ok {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization storage is unavailable.", "")
			return
		}
		err := store.CreateOrganizationWithInvite(ctx, principal, strings.TrimSpace(input.Name), input.Slug, strings.TrimSpace(input.CreationCode))
		if err != nil {
			organizationAPIError(w, err)
			return
		}
	} else {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization creation is not available to this identity under the configured policy.", "")
		return
	}
	if principal.Kind == "admin" {
		store, ok := s.store.(*SQLPanelStore)
		if !ok {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization storage is unavailable.", "")
			return
		}
		err := store.CreateOrganizationForOwner(ctx, principal, strings.TrimSpace(input.Name), input.Slug, ownerID)
		if err != nil {
			organizationAPIError(w, err)
			return
		}
	} else if mode != "invite" {
		if principal.Kind != "user" || principal.ID < 1 {
			writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "A regular-user identity is required to create an organization.", "")
			return
		}
		if err := s.store.CreateOrganization(ctx, principal, strings.TrimSpace(input.Name), input.Slug); err != nil {
			organizationAPIError(w, err)
			return
		}
	}
	var profile organizationProfileResponse
	var createdAt int64
	var avatarURL string
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT o.id,o.slug,o.name,COALESCE(o.description,''),COALESCE(o.avatar_type,'gravatar'),COALESCE(o.avatar_url,''),COALESCE(o.website,''),COALESCE(o.location,''),o.visibility,(SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id),o.created_at FROM orgs o WHERE o.slug=?`), input.Slug).Scan(&profile.ID, &profile.Slug, &profile.Name, &profile.Description, &profile.Avatar.Type, &avatarURL, &profile.Website, &profile.Location, &profile.Visibility, &profile.MemberCount, &createdAt)
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The organization was created but its profile could not be loaded.", "")
		return
	}
	profile.CreatedAt = time.Unix(createdAt, 0).UTC()
	profile.Avatar.URLs = s.organizationAvatarURLs(ctx, profile.ID, profile.Avatar.Type, avatarURL, s.torRequestHost(r) != "")
	profile.YourRole = "owner"
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": profile})
}

func (s *Server) handleOrganizationProfileAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization profiles are unavailable.", "")
		return
	}
	principal, authenticated := s.apiPrincipalForRequest(r)
	if r.Method == http.MethodDelete {
		if !authenticated || s.store == nil {
			writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
			return
		}
		store, ok := s.store.(*SQLPanelStore)
		if !ok {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization storage is unavailable.", "")
			return
		}
		var input organizationDeleteRequest
		if err := decodeStrictJSON(r, &input); err != nil || input.Confirm != chi.URLParam(r, "slug") || input.Password == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Organization deletion confirmation is invalid.", "")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		var organizationName string
		if err := usersRow(ctx, s.db, s.profileQuery(`SELECT o.name FROM orgs o JOIN org_members m ON m.org_id=o.id AND m.user_id=o.owner_id AND m.role='owner' WHERE o.slug=? AND o.owner_id=?`), chi.URLParam(r, "slug"), principal.ID).Scan(&organizationName); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				organizationAPIError(w, ErrResourceNotFound)
			} else {
				organizationAPIError(w, err)
			}
			return
		}
		if err := s.deleteOrganization(ctx, store, principal, chi.URLParam(r, "slug"), organizationName, input.Password); err != nil {
			organizationAPIError(w, err)
			return
		}
		s.auditRequest(r, "org.deleted", principal.Username, map[string]any{"organization": chi.URLParam(r, "slug"), "source": "api"})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodPatch {
		if !authenticated || s.store == nil {
			writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
			return
		}
		store, ok := s.store.(*SQLPanelStore)
		if !ok {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization settings are unavailable.", "")
			return
		}
		var patch organizationProfileUpdateRequest
		if err := decodeStrictJSON(r, &patch); err != nil || (patch.Name == nil && patch.Description == nil && patch.Website == nil && patch.Location == nil && patch.Visibility == nil) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Organization profile update is invalid.", "")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		settings, err := store.getOrganizationSettings(ctx, principal, chi.URLParam(r, "slug"))
		if err == nil {
			if patch.Name != nil {
				settings.Name = *patch.Name
			}
			if patch.Description != nil {
				settings.Description = *patch.Description
			}
			if patch.Website != nil {
				settings.Website = *patch.Website
			}
			if patch.Location != nil {
				settings.Location = *patch.Location
			}
			if patch.Visibility != nil {
				settings.Visibility = *patch.Visibility
			}
			err = store.saveOrganizationSettings(ctx, principal, chi.URLParam(r, "slug"), settings)
			if err == nil {
				s.dispatchOrganizationEmailNotification(ctx, settings.ID, "org.settings_updated")
			}
		}
		if err != nil {
			organizationAPIError(w, err)
			return
		}
		profile, err := s.loadOrganizationProfile(ctx, chi.URLParam(r, "slug"), s.torRequestHost(r) != "")
		if err != nil {
			organizationAPIError(w, err)
			return
		}
		profile.YourRole = settings.Role
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": profile})
		return
	}
	if !authenticated && r.Header.Get("Authorization") != "" {
		s.rejectInvalidBearer(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var profile organizationProfileResponse
	var createdAt int64
	var avatarURL string
	query := s.sqlPanelQuery(`SELECT o.id,o.slug,o.name,COALESCE(o.description,''),COALESCE(o.avatar_type,'gravatar'),COALESCE(o.avatar_url,''),COALESCE(o.website,''),COALESCE(o.location,''),o.visibility,COUNT(m.user_id),o.created_at FROM orgs o LEFT JOIN org_members m ON m.org_id=o.id WHERE o.slug=? GROUP BY o.id,o.slug,o.name,o.description,o.avatar_type,o.avatar_url,o.website,o.location,o.visibility,o.created_at`)
	err := usersRow(ctx, s.db, query, chi.URLParam(r, "slug")).Scan(&profile.ID, &profile.Slug, &profile.Name, &profile.Description, &profile.Avatar.Type, &avatarURL, &profile.Website, &profile.Location, &profile.Visibility, &profile.MemberCount, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization profile not found.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization profile could not be loaded.", "")
		return
	}
	if profile.Visibility == "private" {
		if !authenticated || !s.organizationProfileMember(ctx, principal, profile.ID) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization profile not found.", "")
			return
		}
	}
	if authenticated {
		profile.YourRole = s.organizationProfileRole(ctx, principal, profile.ID)
	}
	profile.CreatedAt = time.Unix(createdAt, 0).UTC()
	profile.Avatar.URLs = s.organizationAvatarURLs(ctx, profile.ID, profile.Avatar.Type, avatarURL, s.torRequestHost(r) != "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": profile})
}

func (s *Server) loadOrganizationProfile(ctx context.Context, slug string, torRequest bool) (organizationProfileResponse, error) {
	var profile organizationProfileResponse
	var avatarURL string
	var createdAt int64
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT o.id,o.slug,o.name,COALESCE(o.description,''),COALESCE(o.avatar_type,'gravatar'),COALESCE(o.avatar_url,''),COALESCE(o.website,''),COALESCE(o.location,''),o.visibility,(SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id),o.created_at FROM orgs o WHERE o.slug=?`), slug).Scan(&profile.ID, &profile.Slug, &profile.Name, &profile.Description, &profile.Avatar.Type, &avatarURL, &profile.Website, &profile.Location, &profile.Visibility, &profile.MemberCount, &createdAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return organizationProfileResponse{}, ErrResourceNotFound
		}
		return organizationProfileResponse{}, err
	}
	profile.CreatedAt = time.Unix(createdAt, 0).UTC()
	profile.Avatar.URLs = s.organizationAvatarURLs(ctx, profile.ID, profile.Avatar.Type, avatarURL, torRequest)
	return profile, nil
}

func (s *Server) organizationAvatarURLs(ctx context.Context, organizationID int64, avatarType, storedURL string, torRequest bool) map[string]string {
	expectedURL := fmt.Sprintf("/uploads/avatars/org_%d_original.png", organizationID)
	if avatarType == "upload" && storedURL == expectedURL {
		return avatarURLs(storedURL, "", false)
	}
	urls := map[string]string{}
	if avatarType != "gravatar" || torRequest {
		return urls
	}
	var email string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(u.email,'') FROM orgs o LEFT JOIN users u ON u.id=o.owner_id WHERE o.id=?`), organizationID).Scan(&email); err != nil {
		return urls
	}
	return avatarURLs("", email, false)
}

func (s *Server) handleOrgProfilePage(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		if s.auth != nil {
			if _, authenticated := s.auth.Authenticate(r); authenticated {
				s.handleOrgHome(w, r)
				return
			}
		}
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization profiles are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var profile organizationProfileResponse
	var createdAt int64
	var avatarURL string
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT o.id,o.slug,o.name,COALESCE(o.description,''),COALESCE(o.avatar_url,''),COALESCE(o.website,''),COALESCE(o.location,''),o.visibility,COUNT(m.user_id),o.created_at FROM orgs o LEFT JOIN org_members m ON m.org_id=o.id WHERE o.slug=? GROUP BY o.id,o.slug,o.name,o.description,o.avatar_url,o.website,o.location,o.visibility,o.created_at`), chi.URLParam(r, "slug")).Scan(&profile.ID, &profile.Slug, &profile.Name, &profile.Description, &avatarURL, &profile.Website, &profile.Location, &profile.Visibility, &profile.MemberCount, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		s.writeFailure(w, r, http.StatusNotFound, "Organization profile not found.")
		return
	}
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization profile could not be loaded.")
		return
	}
	principal, authenticated := Principal{}, false
	if s.auth != nil {
		principal, authenticated = s.auth.Authenticate(r)
	}
	member := authenticated && s.organizationProfileMember(ctx, principal, profile.ID)
	if profile.Visibility == "private" && !member {
		s.writeFailure(w, r, http.StatusNotFound, "Organization profile not found.")
		return
	}
	profile.CreatedAt = time.Unix(createdAt, 0).UTC()
	data := pageData{Title: profile.Name, Description: profile.Description, Lead: "Organization profile", SectionTitle: "Organization", Fields: []pageField{{Label: "Slug", Value: profile.Slug}, {Label: "Visibility", Value: profile.Visibility}, {Label: "Members", Value: formatInt(int64(profile.MemberCount))}, {Label: "Created", Value: s.formatPageTime(r, profile.CreatedAt, true)}}}
	if avatarURL == fmt.Sprintf("/uploads/avatars/org_%d_original.png", profile.ID) {
		data.Fields = append(data.Fields, pageField{Label: "Avatar URL", Value: avatarURL})
	}
	if profile.Website != "" {
		data.Fields = append(data.Fields, pageField{Label: "Website", Value: profile.Website})
	}
	if profile.Location != "" {
		data.Fields = append(data.Fields, pageField{Label: "Location", Value: profile.Location})
	}
	if member {
		profile.YourRole = s.organizationProfileRole(ctx, principal, profile.ID)
		base := "/orgs/" + profile.Slug
		data.Fields = append(data.Fields, pageField{Label: "Your role", Value: profile.YourRole})
		data.Cards = []pageCard{{ID: "settings", Title: "Organization settings", Body: []string{"Manage the organization profile and member defaults."}, URL: base + "/settings"}, {ID: "mail-domains", Title: "Mail domains", Body: []string{"Manage the email domains owned by this organization."}, URL: base + "/mail/domains"}, {ID: "transactional-mail", Title: "Transactional mail", Body: []string{"Review submitted messages and their delivery events."}, URL: base + "/mail/messages"}, {ID: "mail-webhooks", Title: "Delivery webhooks", Body: []string{"Configure signed delivery-event notifications."}, URL: base + "/mail/webhooks"}, {ID: "panel-domains", Title: "Custom panel domains", Body: []string{"Verify a domain to serve the panel under your organization's hostname."}, URL: base + "/domains"}, {ID: "aliases", Title: "Email aliases", Body: []string{"Route addresses at your domains to their destinations."}, URL: base + "/aliases"}, {ID: "forwards", Title: "Mail forwarding", Body: []string{"Manage forwarding destinations for organization mailboxes."}, URL: base + "/forwards"}, {ID: "mailboxes", Title: "Mailboxes", Body: []string{"Create and manage organization mailboxes."}, URL: base + "/mailboxes"}, {ID: "members", Title: "Members", Body: []string{"Review organization membership."}, URL: base + "/members"}, {ID: "invitations", Title: "Invitations", Body: []string{"Invite people and manage pending invitations."}, URL: base + "/members/invite"}, {ID: "tokens", Title: "API tokens", Body: []string{"Manage tokens used by organization integrations."}, URL: base + "/tokens"}, {ID: "email", Title: "Email notifications", Body: []string{"Choose a verified address and organization notification preferences."}, URL: base + "/email"}, {ID: "security", Title: "Security", Body: []string{"Review audit events and active member sessions."}, URL: base + "/security"}}
		if events, eventErr := s.recentOrganizationAuditEvents(ctx, profile.ID); eventErr == nil && len(events) > 0 {
			fields := make([]pageField, 0, len(events))
			for _, event := range events {
				fields = append(fields, pageField{Label: s.formatPageTime(r, event.CreatedAt, false), Value: organizationEventTitle(event.EventType)})
			}
			body := "Recent organization events appear here when email delivery is unavailable."
			if s.emailTransportAvailable() {
				body = "Recent organization events."
			}
			data.Cards = append(data.Cards, pageCard{ID: "recent-activity", Title: "Recent activity", Body: []string{body}, Fields: fields, Layout: "checks", URL: base + "/security/audit"})
		}
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) organizationProfileMember(ctx context.Context, principal Principal, orgID int64) bool {
	switch principal.Kind {
	case "admin":
		return false
	case "org":
		return principal.OrgID == orgID
	case "user":
		var exists int
		return usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT 1 FROM org_members WHERE org_id=? AND user_id=?`), orgID, principal.ID).Scan(&exists) == nil
	default:
		return false
	}
}

func (s *Server) organizationProfileRole(ctx context.Context, principal Principal, orgID int64) string {
	switch principal.Kind {
	case "admin":
		return "admin"
	case "org":
		if principal.OrgID == orgID {
			return "owner"
		}
	case "user":
		var role string
		if usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), orgID, principal.ID).Scan(&role) == nil {
			return role
		}
	}
	return ""
}
