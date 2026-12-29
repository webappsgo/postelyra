package server

import (
	"context"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
)

func TestResolvePasskeyAccountRejectsAmbiguousIdentity(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	passwordHash, err := auth.HashPassword("ambiguous passkey login test password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (username,email,password,enabled) VALUES ('shared-admin','same@example.test',?,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,enabled,verified) VALUES ('shared-user','same@example.test',?,1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.resolvePasskeyAccount(context.Background(), "same@example.test"); err == nil {
		t.Fatal("ambiguous admin and user email resolved to an account")
	}
}
