package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	argonTime      uint32 = 3
	argonMemory    uint32 = 64 * 1024
	argonThreads   uint8  = 4
	argonKeyLength uint32 = 32
	argonSaltLen          = 16
)

var errInvalidPasswordHash = errors.New("invalid password hash")

// HashPassword creates a PHC-formatted Argon2id password hash.
func HashPassword(password string) (string, error) {
	if password == "" || strings.TrimSpace(password) != password {
		return "", errors.New("password must be non-empty and have no leading or trailing whitespace")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLength)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

// VerifyPassword compares a candidate password with an Argon2id or legacy bcrypt hash.
func VerifyPassword(encoded, password string) (bool, error) {
	if strings.HasPrefix(encoded, "$2") {
		err := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password))
		if err == nil {
			return true, nil
		}
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, nil
		}
		return false, err
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, errInvalidPasswordHash
	}
	params := make(map[string]uint32, 3)
	for _, param := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(param, "=", 2)
		if len(pair) != 2 {
			return false, errInvalidPasswordHash
		}
		value, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, errInvalidPasswordHash
		}
		params[pair[0]] = uint32(value)
	}
	memory, timeCost, threads := params["m"], params["t"], params["p"]
	if memory < 8*1024 || memory > argonMemory || timeCost == 0 || timeCost > 10 || threads == 0 || threads > 4 {
		return false, errInvalidPasswordHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errInvalidPasswordHash
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(salt) < 8 || len(salt) > 64 || len(expected) < 16 || len(expected) > 64 {
		return false, errInvalidPasswordHash
	}
	actual := argon2.IDKey([]byte(password), salt, timeCost, memory, uint8(threads), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}
