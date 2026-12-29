package auth

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestArgon2PasswordRoundTripAndMalformedInputs(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if hash == "correct horse battery staple" || hash[:10] != "$argon2id$" {
		t.Fatalf("password was not stored as a PHC Argon2id hash: %q", hash)
	}
	if valid, err := VerifyPassword(hash, "correct horse battery staple"); err != nil || !valid {
		t.Fatalf("VerifyPassword correct password = %v, %v", valid, err)
	}
	if valid, err := VerifyPassword(hash, "incorrect"); err != nil || valid {
		t.Fatalf("VerifyPassword wrong password = %v, %v; want false,nil", valid, err)
	}
	for _, bad := range []string{"", "$argon2id$v=19$m=999999,t=3,p=2$c2FsdHNhbHQ$YWJjZGVmZ2hpamtsbW5vcA", "$argon2id$v=19$m=x,t=3,p=2$c2FsdHNhbHQ$YWJjZGVmZ2hpamtsbW5vcA"} {
		if _, err := VerifyPassword(bad, "password"); err == nil {
			t.Errorf("VerifyPassword(%q) accepted malformed hash", bad)
		}
	}
}

func TestHashPasswordRejectsBlankAndTrimmedVariants(t *testing.T) {
	for _, value := range []string{"", " password", "password "} {
		if _, err := HashPassword(value); err == nil {
			t.Errorf("HashPassword(%q) accepted invalid input", value)
		}
	}
}

func TestVerifyPasswordSupportsLegacyBcrypt(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("legacy password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := VerifyPassword(string(hash), "legacy password"); err != nil || !valid {
		t.Fatalf("legacy bcrypt match = %v, %v", valid, err)
	}
	if valid, err := VerifyPassword(string(hash), "wrong"); err != nil || valid {
		t.Fatalf("legacy bcrypt mismatch = %v, %v", valid, err)
	}
}
