package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/database"
)

var roleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

var rolePermissionNames = []string{"read", "write", "delete", "moderate"}

type userRole struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	Builtin     bool     `json:"builtin"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

func canonicalRolePermissions(name string) []string {
	switch name {
	case "admin":
		return []string{"read", "write", "delete", "moderate"}
	case "moderator":
		return []string{"read", "write", "moderate"}
	case "user":
		return []string{"read"}
	default:
		return nil
	}
}

func normalizeRoleName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !roleNamePattern.MatchString(name) {
		return "", errors.New("role name must be a lowercase slug of 1 to 64 characters")
	}
	return name, nil
}

func normalizeRolePermissions(values []string) ([]string, error) {
	allowed := make(map[string]bool, len(rolePermissionNames))
	for _, permission := range rolePermissionNames {
		allowed[permission] = true
	}
	seen := make(map[string]bool, len(values))
	for _, permission := range values {
		if !allowed[permission] {
			return nil, fmt.Errorf("unknown permission %q", permission)
		}
		seen[permission] = true
	}
	result := make([]string, 0, len(seen))
	for _, permission := range rolePermissionNames {
		if seen[permission] {
			result = append(result, permission)
		}
	}
	return result, nil
}

func (s *Server) seedConfiguredUserRoles(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("user-role storage is unavailable")
	}
	roles := map[string][]string{
		"admin":     canonicalRolePermissions("admin"),
		"moderator": canonicalRolePermissions("moderator"),
		"user":      canonicalRolePermissions("user"),
	}
	for name, permissions := range s.cfg.Server.Users.Roles.Permissions {
		normalized, err := normalizeRoleName(name)
		if err != nil || normalized != name || len(canonicalRolePermissions(name)) != 0 {
			return fmt.Errorf("invalid custom role name %q", name)
		}
		permissions, err = normalizeRolePermissions(permissions)
		if err != nil {
			return fmt.Errorf("invalid permissions for role %q: %w", name, err)
		}
		roles[name] = permissions
	}
	for _, name := range s.cfg.Server.Users.Roles.Available {
		if _, exists := roles[name]; !exists {
			return fmt.Errorf("role %q has no configured permissions", name)
		}
	}
	if s.cfg.Server.Users.Roles.Default != "" {
		if _, exists := roles[s.cfg.Server.Users.Roles.Default]; !exists {
			return fmt.Errorf("default role %q is unavailable", s.cfg.Server.Users.Roles.Default)
		}
	}
	if err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		names := []string{"admin", "moderator", "user"}
		customNames := make([]string, 0, len(roles)-len(names))
		for name := range roles {
			if len(canonicalRolePermissions(name)) == 0 {
				customNames = append(customNames, name)
			}
		}
		sort.Strings(customNames)
		names = append(names, customNames...)
		for _, name := range names {
			permissions := roles[name]
			encoded, err := json.Marshal(permissions)
			if err != nil {
				return err
			}
			builtin := 0
			if len(canonicalRolePermissions(name)) != 0 {
				builtin = 1
			}
			var existingID int64
			err = tx.QueryRowContext(ctx, s.db.Bind(`SELECT id FROM server_roles WHERE name=?`), name).Scan(&existingID)
			if errors.Is(err, sql.ErrNoRows) {
				if _, err := tx.ExecContext(ctx, s.db.Bind(`INSERT INTO server_roles (name,permissions_json,builtin) VALUES (?,?,?)`), name, string(encoded), builtin); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, s.db.Bind(`UPDATE users SET role_id=(SELECT server_roles.id FROM server_roles WHERE server_roles.name=users.role) WHERE role_id IS NULL AND EXISTS (SELECT 1 FROM server_roles WHERE server_roles.name=users.role)`)); err != nil {
			return err
		}
		var unmapped int64
		err := tx.QueryRowContext(ctx, s.db.Bind(`SELECT COUNT(*) FROM users LEFT JOIN server_roles ON server_roles.name=users.role WHERE users.role_id IS NULL AND server_roles.id IS NULL`)).Scan(&unmapped)
		if err != nil {
			return err
		}
		if unmapped > 0 {
			return errors.New("legacy user role has no configured role")
		}
		return nil
	}); err != nil {
		return err
	}
	return s.db.MigrateUserRoleIDNotNull(ctx)
}

func (s *Server) listUserRoles(ctx context.Context) ([]userRole, error) {
	if err := s.seedConfiguredUserRoles(ctx); err != nil {
		return nil, err
	}
	roles := []userRole{}
	err := s.db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		rows, err := q.QueryContext(ctx, s.db.Bind(`SELECT id,name,permissions_json,builtin,created_at,updated_at FROM server_roles ORDER BY builtin DESC,name ASC`))
		if err != nil {
			return err
		}
		defer common.CloseOnReturn(rows, "close user role query")
		for rows.Next() {
			var role userRole
			var encoded string
			var builtin int
			if err := rows.Scan(&role.ID, &role.Name, &encoded, &builtin, &role.CreatedAt, &role.UpdatedAt); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(encoded), &role.Permissions); err != nil {
				return err
			}
			role.Builtin = builtin != 0
			roles = append(roles, role)
		}
		return rows.Err()
	})
	return roles, err
}

func (s *Server) getUserRole(ctx context.Context, id string) (userRole, error) {
	var role userRole
	var encoded string
	var builtin int
	if err := s.seedConfiguredUserRoles(ctx); err != nil {
		return role, err
	}
	roleID, parseErr := strconv.ParseInt(id, 10, 64)
	if parseErr != nil || roleID < 1 {
		return role, sql.ErrNoRows
	}
	err := s.db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		return q.QueryRowContext(ctx, s.db.Bind(`SELECT id,name,permissions_json,builtin,created_at,updated_at FROM server_roles WHERE id=?`), roleID).Scan(&role.ID, &role.Name, &encoded, &builtin, &role.CreatedAt, &role.UpdatedAt)
	})
	if err != nil {
		return role, err
	}
	err = json.Unmarshal([]byte(encoded), &role.Permissions)
	role.Builtin = builtin != 0
	return role, err
}

func (s *Server) configuredUserRoleID(ctx context.Context, name string) (int64, error) {
	if err := s.seedConfiguredUserRoles(ctx); err != nil {
		return 0, err
	}
	var id int64
	err := s.db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		return q.QueryRowContext(ctx, s.db.Bind(`SELECT id FROM server_roles WHERE name=?`), name).Scan(&id)
	})
	return id, err
}

func (s *Server) saveUserRole(ctx context.Context, id, name string, permissions []string, create bool) error {
	if err := s.seedConfiguredUserRoles(ctx); err != nil {
		return err
	}
	name, err := normalizeRoleName(name)
	if err != nil {
		return err
	}
	permissions, err = normalizeRolePermissions(permissions)
	if err != nil {
		return err
	}
	if len(canonicalRolePermissions(name)) != 0 {
		if create {
			return fmt.Errorf("duplicate role name %q", name)
		}
		return errors.New("built-in roles are immutable")
	}
	encoded, err := json.Marshal(permissions)
	if err != nil {
		return err
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if create {
			_, err := tx.ExecContext(ctx, s.db.Bind(`INSERT INTO server_roles (name,permissions_json,builtin) VALUES (?,?,0)`), name, string(encoded))
			return err
		}
		roleID, parseErr := strconv.ParseInt(id, 10, 64)
		if parseErr != nil || roleID < 1 {
			return sql.ErrNoRows
		}
		result, err := tx.ExecContext(ctx, s.db.Bind(`UPDATE server_roles SET name=?,permissions_json=?,updated_at=? WHERE id=? AND builtin=0`), name, string(encoded), time.Now().Unix(), roleID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (s *Server) deleteUserRole(ctx context.Context, id, replacement string) error {
	if err := s.seedConfiguredUserRoles(ctx); err != nil {
		return err
	}
	roleID, parseErr := strconv.ParseInt(id, 10, 64)
	if parseErr != nil || roleID < 1 {
		return sql.ErrNoRows
	}
	replacementID, parseErr := strconv.ParseInt(replacement, 10, 64)
	if parseErr != nil || replacementID < 1 {
		return errors.New("replacement role id is invalid")
	}
	if roleID == replacementID {
		return errors.New("replacement role must be different")
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var builtin int
		if err := tx.QueryRowContext(ctx, s.db.Bind(`SELECT builtin FROM server_roles WHERE id=?`), roleID).Scan(&builtin); err != nil {
			return err
		}
		if builtin != 0 {
			return errors.New("built-in roles are immutable")
		}
		var replacementFound int64
		if err := tx.QueryRowContext(ctx, s.db.Bind(`SELECT id FROM server_roles WHERE id=?`), replacementID).Scan(&replacementFound); err != nil {
			return errors.New("replacement role id is stale")
		}
		if _, err := tx.ExecContext(ctx, s.db.Bind(`UPDATE users SET role_id=? WHERE role_id=?`), replacementID, roleID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.db.Bind(`DELETE FROM server_roles WHERE id=? AND builtin=0`), roleID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func registerAdminUserRoleRoutes(registry *api.Registry, s *Server) {
	root := "/server/" + s.cfg.Server.AdminPath + "/users/roles"
	s.router.Method(http.MethodGet, root, s.requireMultiUserFeature(s.requireAdmin(http.HandlerFunc(s.handleAdminUserRolesPage))))
	s.router.Method(http.MethodPost, root, s.requireMultiUserFeature(s.requireAdmin(http.HandlerFunc(s.handleAdminUserRolesPage))))
	s.router.Method(http.MethodGet, root+"/{id}", s.requireMultiUserFeature(s.requireAdmin(http.HandlerFunc(s.handleAdminUserRolePage))))
	s.router.Method(http.MethodPost, root+"/{id}", s.requireMultiUserFeature(s.requireAdmin(http.HandlerFunc(s.handleAdminUserRolePage))))
	s.router.Method(http.MethodPost, root+"/{id}/delete", s.requireMultiUserFeature(s.requireAdmin(http.HandlerFunc(s.handleAdminUserRoleDeletePage))))
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/roles", OperationID: "listUserRoles", Summary: "List regular-user roles", Auth: "operator", Response: map[string]any{"roles": []userRole{}}, Handler: guardedAPIHandler(s.requireMultiUserAPI, s.handleAdminUserRolesAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/roles", OperationID: "createUserRole", Summary: "Create a regular-user role", Auth: "operator", Request: map[string]any{"name": "lowercase role slug", "permissions": rolePermissionNames}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireMultiUserAPI, s.handleAdminUserRolesAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/roles/{id}", OperationID: "getUserRole", Summary: "Get a regular-user role", Auth: "operator", Handler: guardedAPIHandler(s.requireMultiUserAPI, s.handleAdminUserRolesAPI)},
		{Method: http.MethodPatch, Path: "/api/{api_version}/server/{admin_path}/roles/{id}", OperationID: "updateUserRole", Summary: "Update a custom regular-user role", Auth: "operator", Request: map[string]any{"name": "lowercase role slug", "permissions": rolePermissionNames}, Handler: guardedAPIHandler(s.requireMultiUserAPI, s.handleAdminUserRolesAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/roles/{id}", OperationID: "deleteUserRole", Summary: "Delete a custom role and reassign its users", Auth: "operator", Request: map[string]any{"replacement_role_id": "existing role id"}, Handler: guardedAPIHandler(s.requireMultiUserAPI, s.handleAdminUserRolesAPI)},
	} {
		route.MountedWhen = "PART 34 Multi-User enabled"
		addAPIRoute(registry, route)
	}
}

func (s *Server) requireMultiUserFeature(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !bool(s.cfg.Server.Users.Enabled) {
			s.writeFailure(w, r, http.StatusNotFound, "The requested page could not be found.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireMultiUserAPI(next http.Handler) http.Handler {
	return s.requireMultiUserFeature(s.requireAdminAPI(next))
}

func (s *Server) handleAdminUserRolesAPI(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id := chi.URLParam(r, "id")
	if id == "" {
		if r.Method == http.MethodGet {
			roles, err := s.listUserRoles(ctx)
			if err != nil {
				writeBearerError(w, 503, "ROLE_STORAGE_UNAVAILABLE", "Role storage is unavailable.", "")
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"roles": roles}})
			return
		}
		var input struct {
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		}
		if !decodeLargeJSON(w, r, &input) {
			return
		}
		err := s.saveUserRole(ctx, "", input.Name, input.Permissions, true)
		if err != nil {
			roleAPIError(w, err)
			return
		}
		roles, err := s.listUserRoles(ctx)
		if err != nil {
			writeBearerError(w, 503, "ROLE_STORAGE_UNAVAILABLE", "Role storage is unavailable.", "")
			return
		}
		for _, role := range roles {
			if role.Name == strings.ToLower(strings.TrimSpace(input.Name)) {
				writeJSON(w, 201, map[string]any{"ok": true, "data": map[string]any{"role": role}})
				return
			}
		}
		writeBearerError(w, 503, "ROLE_STORAGE_UNAVAILABLE", "The created role could not be loaded.", "")
		return
	}
	if r.Method == http.MethodGet {
		role, err := s.getUserRole(ctx, id)
		if err != nil {
			roleAPIError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"role": role}})
		return
	}
	if r.Method == http.MethodPatch {
		var input struct {
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		}
		if !decodeLargeJSON(w, r, &input) {
			return
		}
		if _, err := s.getUserRole(ctx, id); err != nil {
			roleAPIError(w, err)
			return
		}
		err := s.saveUserRole(ctx, id, input.Name, input.Permissions, false)
		if err != nil {
			roleAPIError(w, err)
			return
		}
		role, err := s.getUserRole(ctx, id)
		if err != nil {
			roleAPIError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"role": role}})
		return
	}
	if r.Method == http.MethodDelete {
		var input struct {
			ReplacementRoleID string `json:"replacement_role_id"`
		}
		if !decodeLargeJSON(w, r, &input) {
			return
		}
		err := s.deleteUserRole(ctx, id, input.ReplacementRoleID)
		if err != nil {
			roleAPIError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]bool{"deleted": true}})
	}
}

func roleAPIError(w http.ResponseWriter, err error) {
	status, code := http.StatusInternalServerError, "ROLE_OPERATION_FAILED"
	switch {
	case errors.Is(err, sql.ErrNoRows):
		status, code = http.StatusUnprocessableEntity, "STALE_ROLE_ID"
	case strings.Contains(err.Error(), "immutable"):
		status, code = http.StatusForbidden, "BUILTIN_ROLE_IMMUTABLE"
	case strings.Contains(err.Error(), "unknown permission"), strings.Contains(err.Error(), "role name"), strings.Contains(err.Error(), "replacement role"):
		status, code = http.StatusUnprocessableEntity, "INVALID_ROLE"
	case strings.Contains(strings.ToLower(err.Error()), "unique"), strings.Contains(strings.ToLower(err.Error()), "duplicate"):
		status, code = http.StatusConflict, "ROLE_NAME_EXISTS"
	}
	writeBearerError(w, status, code, "Role request could not be completed.", "")
}

func (s *Server) handleAdminUserRolesPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.roles.csrf"))
			return
		}
		permissions := submittedRolePermissions(r)
		if err := s.saveUserRole(r.Context(), "", r.FormValue("name"), permissions, true); err != nil {
			roles, _ := s.listUserRoles(r.Context())
			page := userRolesPageData(lang, r.URL.Path, roles, r.FormValue("name"), permissions)
			page.StatusCode = http.StatusUnprocessableEntity
			page.Message = i18n.Translate(lang, "server_admin.roles.invalid")
			s.renderAdminPage(w, r, page)
			return
		}
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/users/roles?saved=1", http.StatusSeeOther)
		return
	}
	roles, err := s.listUserRoles(r.Context())
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.roles.unavailable"))
		return
	}
	page := userRolesPageData(lang, r.URL.Path, roles, "", nil)
	base := "server_admin.roles."
	if r.URL.Query().Get("saved") == "1" {
		page.Message = i18n.Translate(lang, base+"created")
	}
	if r.URL.Query().Get("deleted") == "1" {
		page.Message = i18n.Translate(lang, base+"deleted")
	}
	s.renderAdminPage(w, r, page)
}

func userRolesPageData(lang, path string, roles []userRole, name string, permissions []string) adminPageData {
	rows := make([][]string, 0, len(roles))
	cards := make([]pageCard, 0, len(roles))
	for _, role := range roles {
		perms := append([]string(nil), role.Permissions...)
		sort.Strings(perms)
		roleID := strconv.FormatInt(role.ID, 10)
		detailPath := path + "/" + roleID
		rows = append(rows, []string{role.Name, strings.Join(perms, ", "), roleKindLabel(lang, role.Builtin), detailPath})
		cards = append(cards, pageCard{ID: "role-" + roleID, Title: role.Name, Body: []string{roleKindLabel(lang, role.Builtin), strings.Join(perms, ", ")}, URL: detailPath})
	}
	base := "server_admin.roles."
	fields := []adminFormField{{Name: "name", Label: i18n.Translate(lang, base+"name"), Value: name, Required: true, Pattern: "[a-z][a-z0-9_-]{0,63}"}}
	for _, permission := range rolePermissionNames {
		fields = append(fields, adminFormField{Name: "permission_" + permission, Label: i18n.Translate(lang, base+"permission_"+permission), Type: "checkbox", Value: permission, Checked: containsRolePermission(permissions, permission)})
	}
	return adminPageData{Title: i18n.Translate(lang, base+"title"), Lead: i18n.Translate(lang, base+"lead"), SectionTitle: i18n.Translate(lang, base+"list"), Headers: []string{i18n.Translate(lang, base+"name"), i18n.Translate(lang, base+"permissions"), i18n.Translate(lang, base+"type"), i18n.Translate(lang, base+"edit")}, Rows: rows, ListEmpty: i18n.Translate(lang, base+"empty"), Cards: cards, Form: &adminForm{Action: path, Submit: i18n.Translate(lang, base+"create"), Fields: fields}}
}

func roleKindLabel(lang string, builtin bool) string {
	key := "custom"
	if builtin {
		key = "builtin"
	}
	return i18n.Translate(lang, "server_admin.roles."+key)
}

func (s *Server) handleAdminUserRolePage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	id := chi.URLParam(r, "id")
	role, err := s.getUserRole(r.Context(), id)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, i18n.Translate(lang, "server_admin.roles.not_found"))
		return
	}
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.roles.csrf"))
			return
		}
		if role.Builtin {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.roles.immutable"))
			return
		}
		if err := s.saveUserRole(r.Context(), id, r.FormValue("name"), submittedRolePermissions(r), false); err != nil {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, i18n.Translate(lang, "server_admin.roles.invalid"))
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	fields := []adminFormField{{Name: "name", Label: i18n.Translate(lang, "server_admin.roles.name"), Value: role.Name, Required: true, Pattern: "[a-z][a-z0-9_-]{0,63}", Disabled: role.Builtin}}
	for _, permission := range rolePermissionNames {
		fields = append(fields, adminFormField{Name: "permission_" + permission, Label: i18n.Translate(lang, "server_admin.roles.permission_"+permission), Type: "checkbox", Value: permission, Checked: containsRolePermission(role.Permissions, permission), Disabled: role.Builtin})
	}
	page := adminPageData{Title: role.Name, Lead: i18n.Translate(lang, "server_admin.roles.edit_lead"), SectionTitle: i18n.Translate(lang, "server_admin.roles.edit"), Message: "", Form: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "server_admin.roles.save"), ReadOnly: role.Builtin, Fields: fields}}
	if role.Builtin {
		page.Paragraphs = []string{i18n.Translate(lang, "server_admin.roles.immutable")}
	}
	if r.URL.Query().Get("saved") == "1" {
		page.Message = i18n.Translate(lang, "server_admin.roles.saved")
	}
	if !role.Builtin {
		replacement := []formOption{}
		roles, _ := s.listUserRoles(r.Context())
		for _, other := range roles {
			if other.ID != role.ID {
				replacement = append(replacement, formOption{Value: strconv.FormatInt(other.ID, 10), Label: other.Name})
			}
		}
		page.SecondaryForm = &adminForm{Action: r.URL.Path + "/delete", Submit: i18n.Translate(lang, "server_admin.roles.delete"), Fields: []adminFormField{{Name: "confirm", Label: i18n.Translate(lang, "server_admin.roles.confirm_name"), Required: true}, {Name: "replacement_role_id", Label: i18n.Translate(lang, "server_admin.roles.replacement"), Options: replacement}}}
	}
	s.renderAdminPage(w, r, page)
}

func containsRolePermission(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func submittedRolePermissions(r *http.Request) []string {
	permissions := make([]string, 0, len(rolePermissionNames))
	for _, permission := range rolePermissionNames {
		if formBool(r, "permission_"+permission) {
			permissions = append(permissions, permission)
		}
	}
	return permissions
}

func (s *Server) handleAdminUserRoleDeletePage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	id := chi.URLParam(r, "id")
	role, err := s.getUserRole(r.Context(), id)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, i18n.Translate(lang, "server_admin.roles.not_found"))
		return
	}
	if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.roles.csrf"))
		return
	}
	if r.FormValue("confirm") != role.Name {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "server_admin.roles.confirm_error"))
		return
	}
	if err := s.deleteUserRole(r.Context(), id, r.FormValue("replacement_role_id")); err != nil {
		s.writeFailure(w, r, http.StatusConflict, i18n.Translate(lang, "server_admin.roles.delete_failed"))
		return
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/users/roles?deleted=1", http.StatusSeeOther)
}
