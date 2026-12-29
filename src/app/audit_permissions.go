package app

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/config"
	service "github.com/webappsgo/postelyra/src/svcmgr"
)

type auditLogPermissions struct {
	file string
	mode os.FileMode
}

func prepareAuditLogPermissions(logDirectory string, settings config.AuditPermissionSettings, systemMode bool) (auditLogPermissions, error) {
	return prepareAuditLogPermissionsWithLookups(logDirectory, settings, systemMode, user.Lookup, user.LookupGroup)
}

func prepareAuditLogPermissionsWithLookups(logDirectory string, settings config.AuditPermissionSettings, systemMode bool, lookupUser func(string) (*user.User, error), lookupGroup func(string) (*user.Group, error)) (auditLogPermissions, error) {
	permissions := auditLogPermissions{file: settings.File, mode: 0600}
	if settings.FileInvalid || !config.IsValidAuditFileName(permissions.file) {
		permissions.file = "audit.log"
	}
	if !systemMode {
		return permissions, nil
	}

	account, err := lookupUser(service.ServiceAccountName())
	if err != nil {
		return auditLogPermissions{}, fmt.Errorf("look up service account for audit-log ownership: %w", err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid < 1 {
		return auditLogPermissions{}, fmt.Errorf("service account %q has an invalid UID", account.Username)
	}
	serviceGID, err := strconv.Atoi(account.Gid)
	if err != nil || serviceGID < 1 {
		return auditLogPermissions{}, fmt.Errorf("service account %q has an invalid GID", account.Username)
	}

	groupID := serviceGID
	groupValid := false
	if settings.Group != "" && !settings.GroupInvalid {
		group, lookupErr := lookupGroup(settings.Group)
		if lookupErr == nil {
			groupID, err = strconv.Atoi(group.Gid)
			groupValid = err == nil && groupID >= 0
		}
		if lookupErr != nil || !groupValid {
			slog.Warn("configured audit log group is unavailable; using private permissions", "group", settings.Group)
			groupID = serviceGID
		}
	}
	if groupValid {
		permissions.mode = 0640
	}

	if err := os.Chown(logDirectory, uid, groupID); err != nil {
		if groupValid {
			slog.Warn("cannot assign audit log directory group; using private permissions", "group", settings.Group, "error", err)
			groupValid = false
			groupID = serviceGID
			permissions.mode = 0600
			if ownerErr := os.Chown(logDirectory, uid, serviceGID); ownerErr != nil {
				return auditLogPermissions{}, errors.Join(fmt.Errorf("set audit log directory owner: %w", ownerErr), fmt.Errorf("set audit log group: %w", err))
			}
		} else {
			return auditLogPermissions{}, fmt.Errorf("set audit log directory owner: %w", err)
		}
	}
	directoryMode := os.FileMode(0755)
	if groupValid {
		directoryMode = 02750
	}
	if err := os.Chmod(logDirectory, directoryMode); err != nil {
		return auditLogPermissions{}, fmt.Errorf("set audit log directory mode: %w", err)
	}

	auditPath := filepath.Join(logDirectory, permissions.file)
	if info, statErr := os.Lstat(auditPath); statErr == nil && !info.Mode().IsRegular() {
		return auditLogPermissions{}, fmt.Errorf("audit log path is not a regular file: %s", auditPath)
	} else if statErr != nil && !os.IsNotExist(statErr) {
		return auditLogPermissions{}, fmt.Errorf("inspect audit log path %s: %w", auditPath, statErr)
	}
	file, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, permissions.mode)
	if err != nil {
		return auditLogPermissions{}, fmt.Errorf("create audit log %s: %w", auditPath, err)
	}
	if err := file.Close(); err != nil {
		return auditLogPermissions{}, fmt.Errorf("close audit log %s: %w", auditPath, err)
	}
	if err := os.Chown(auditPath, uid, groupID); err != nil {
		if groupValid {
			slog.Warn("cannot assign audit log group; using private permissions", "group", settings.Group, "error", err)
			groupValid = false
			groupID = serviceGID
			permissions.mode = 0600
			if ownerErr := os.Chown(auditPath, uid, serviceGID); ownerErr != nil {
				return auditLogPermissions{}, errors.Join(fmt.Errorf("set audit log owner: %w", ownerErr), fmt.Errorf("set audit log group: %w", err))
			}
			if ownerErr := os.Chown(logDirectory, uid, serviceGID); ownerErr != nil {
				return auditLogPermissions{}, fmt.Errorf("restore audit log directory group: %w", ownerErr)
			}
			if modeErr := os.Chmod(logDirectory, 0755); modeErr != nil {
				return auditLogPermissions{}, fmt.Errorf("restore audit log directory mode: %w", modeErr)
			}
		} else {
			return auditLogPermissions{}, fmt.Errorf("set audit log owner: %w", err)
		}
	}
	if err := os.Chmod(auditPath, permissions.mode); err != nil {
		return auditLogPermissions{}, fmt.Errorf("set audit log mode: %w", err)
	}
	stem := strings.TrimSuffix(permissions.file, filepath.Ext(permissions.file))
	anchorPath := filepath.Join(logDirectory, stem+".anchor")
	if info, statErr := os.Lstat(anchorPath); statErr == nil {
		if !info.Mode().IsRegular() {
			return auditLogPermissions{}, fmt.Errorf("audit anchor path is not a regular file: %s", anchorPath)
		}
		if err := os.Chown(anchorPath, uid, serviceGID); err != nil {
			return auditLogPermissions{}, fmt.Errorf("set audit anchor owner: %w", err)
		}
		if err := os.Chmod(anchorPath, 0600); err != nil {
			return auditLogPermissions{}, fmt.Errorf("set audit anchor mode: %w", err)
		}
	} else if !os.IsNotExist(statErr) {
		return auditLogPermissions{}, fmt.Errorf("inspect audit anchor path %s: %w", anchorPath, statErr)
	}
	return permissions, nil
}
