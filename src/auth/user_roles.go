package auth

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/webappsgo/postelyra/src/database"
)

var errInvalidUserPermission = errors.New("invalid regular-user permission")

var validUserPermissions = map[string]bool{"read": true, "write": true, "delete": true, "moderate": true}

// UserHasPermission resolves the current role through users.role_id on every
// authorization check so role edits and reassignment take effect immediately.
func (s *Service) UserHasPermission(ctx context.Context, userID int64, permission string) (bool, error) {
	if s.db == nil || userID < 1 || !validUserPermissions[permission] {
		return false, errInvalidUserPermission
	}
	allowed := false
	err := s.db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		var encoded string
		if err := q.QueryRowContext(ctx, s.statement(`SELECT server_roles.permissions_json FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=? AND users.enabled=1`), userID).Scan(&encoded); err != nil {
			return err
		}
		var permissions []string
		if err := json.Unmarshal([]byte(encoded), &permissions); err != nil {
			return err
		}
		for _, value := range permissions {
			if value == permission {
				allowed = true
				break
			}
		}
		return nil
	})
	return allowed, err
}
