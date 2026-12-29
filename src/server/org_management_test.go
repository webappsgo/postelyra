package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestNormalizeOrgInviteEmail(t *testing.T) {
	got, err := normalizeOrgInviteEmail("  USER@example.test  ")
	if err != nil || got != "user@example.test" {
		t.Fatalf("normalizeOrgInviteEmail = %q, %v", got, err)
	}
	for _, invalid := range []string{"not-an-email", "User <user@example.test>", strings.Repeat("a", 250) + "@example.test"} {
		if _, err := normalizeOrgInviteEmail(invalid); err == nil {
			t.Errorf("normalizeOrgInviteEmail(%q) succeeded", invalid)
		}
	}
}

func TestOrganizationRequire2FARequiresOwnerFactorBeforeEnabling(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-owner-mfa.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	users := testUsersStore(t, db)
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'secure-org','Secure Org',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
	} {
		if _, err := users.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store := NewSQLPanelStore(db)
	item := organizationSettings{Name: "Secure Org", Visibility: "public", DefaultMemberRole: "member", Require2FA: true, AllowInvites: false, ShowMembers: true, ShowActivity: false}
	owner := Principal{ID: 7, Kind: "user", Username: "owner"}
	if err := store.saveOrganizationSettings(context.Background(), owner, "secure-org", item); err != errOrganizationOwnerRequires2FA {
		t.Fatalf("enable organization 2FA without owner factor = %v, want owner-factor conflict", err)
	}
	var enabled int
	if err := users.QueryRow(`SELECT COALESCE(require_2fa,0) FROM org_preferences WHERE org_id=3`).Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("failed enable persisted require_2fa=%d, query error %v", enabled, err)
	}
	if _, err := users.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('user',7,'encrypted-secret','active')`); err != nil {
		t.Fatal(err)
	}
	if err := store.saveOrganizationSettings(context.Background(), owner, "secure-org", item); err != nil {
		t.Fatalf("enable organization 2FA with active owner TOTP: %v", err)
	}
	var allowInvites, showMembers, showActivity int
	if err := users.QueryRow(`SELECT require_2fa,allow_invites,show_members,show_activity FROM org_preferences WHERE org_id=3`).Scan(&enabled, &allowInvites, &showMembers, &showActivity); err != nil || enabled != 1 || allowInvites != 0 || showMembers != 1 || showActivity != 0 {
		t.Fatalf("successful settings save persisted require_2fa=%d allow_invites=%d show_members=%d show_activity=%d, query error %v", enabled, allowInvites, showMembers, showActivity, err)
	}
	item.AllowInvites = true
	if err := store.saveOrganizationSettings(context.Background(), owner, "secure-org", item); err != nil {
		t.Fatalf("enable organization invitations: %v", err)
	}
	if err := users.QueryRow(`SELECT allow_invites FROM org_preferences WHERE org_id=3`).Scan(&allowInvites); err != nil || allowInvites != 1 {
		t.Fatalf("enabled invitation preference = %d, query error %v", allowInvites, err)
	}
	saved, err := store.getOrganizationSettings(context.Background(), owner, "secure-org")
	if err != nil || !saved.AllowInvites || !saved.ShowMembers || saved.ShowActivity {
		t.Fatalf("loaded organization preferences = %#v, query error %v", saved, err)
	}
}

func TestNewOrgInviteTokenStoresOnlyDigest(t *testing.T) {
	token, hash, err := newOrgInviteToken()
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || len(hash) != sha256.Size*2 || hash == token {
		t.Fatalf("unexpected invite token/hash lengths: token=%d hash=%d", len(token), len(hash))
	}
	digest := sha256.Sum256([]byte(token))
	if hash != hex.EncodeToString(digest[:]) {
		t.Fatal("invite hash is not the SHA-256 digest of the token")
	}
}

func TestOrganizationSettingsPayloadUsesCanonicalSectionsAndPermissions(t *testing.T) {
	for _, tt := range []struct {
		name      string
		role      string
		canEdit   bool
		canDelete bool
	}{
		{name: "owner", role: "owner", canEdit: true, canDelete: true},
		{name: "admin", role: "admin", canEdit: true},
		{name: "member", role: "member"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := organizationSettingsPayload(organizationSettings{
				Name: "Example Org", Slug: "example-org", Description: "Mail hosting",
				Website: "https://example.test", Location: "Remote", Visibility: "private",
				DefaultMemberRole: "member", Require2FA: true, AllowInvites: true,
				ShowMembers: true, ShowActivity: false, Role: tt.role,
			}, 3)
			if payload.General.Name != "Example Org" || payload.General.Slug != "example-org" || payload.Members.MemberCount != 3 || !payload.Members.Require2FA || !payload.Members.AllowInvites {
				t.Fatalf("organization settings fields were not mapped: %#v", payload)
			}
			if payload.Permissions.CanEditSettings != tt.canEdit || payload.Permissions.CanDeleteOrg != tt.canDelete || payload.Permissions.CanManageBilling != tt.canDelete {
				t.Fatalf("permissions for %s = %#v", tt.role, payload.Permissions)
			}
			if !payload.Visibility.ShowMembers || payload.Visibility.ShowActivity {
				t.Fatalf("visibility preferences = %#v", payload.Visibility)
			}
		})
	}
}
