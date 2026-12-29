package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"golang.org/x/crypto/hkdf"
)

const (
	securityPGPPublicSecret  = "pgp_pub"
	securityPGPPrivateSecret = "pgp_priv_enc"
	securityKeyKDFInfo       = "postelyra/openpgp/private-key/v1"
	securityKeyEnvelope      = "PGPKEY1\x00"
	securityKeyLifetime      = 2 * 365 * 24 * time.Hour
	securityRetiredKeyAge    = 30 * 24 * time.Hour
)

type securityKeyMetadata struct {
	Fingerprint       string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	LastRotatedAt     *time.Time
	KeyserversPublish string
	Revoked           bool
}

type securityKeyFiles struct {
	directory string
	public    string
	private   string
	old       string
	stagedPub string
	stagedKey string
	stagedOld string
	signature string
	stagedSig string
}

type securityKeyMaterial struct {
	entity           *openpgp.Entity
	publicArmored    []byte
	privateEncrypted []byte
	fingerprint      string
	createdAt        time.Time
	expiresAt        time.Time
}

func securityKeyDirectory(configPath string) (securityKeyFiles, error) {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return securityKeyFiles{}, errors.New("server configuration path is unavailable")
	}
	directory := filepath.Join(filepath.Dir(configPath), "security")
	return securityKeyFiles{
		directory: directory,
		public:    filepath.Join(directory, "pgp.pub.asc"),
		private:   filepath.Join(directory, "pgp.priv.asc.enc"),
		old:       filepath.Join(directory, "pgp.priv.old.asc.enc"),
		stagedPub: filepath.Join(directory, "pgp.pub.asc.new"),
		stagedKey: filepath.Join(directory, "pgp.priv.asc.enc.new"),
		stagedOld: filepath.Join(directory, "pgp.priv.old.asc.enc.new"),
		signature: filepath.Join(directory, "pgp.pub.asc.sig"),
		stagedSig: filepath.Join(directory, "pgp.pub.asc.sig.new"),
	}, nil
}

func (s *Server) securityKeyFiles() (securityKeyFiles, error) {
	return securityKeyDirectory(config.GetConfigPath())
}

func securityKeyKDF(installationSecret []byte) ([]byte, error) {
	if len(installationSecret) != 32 {
		return nil, errors.New("installation secret must contain 32 bytes")
	}
	key := make([]byte, 32)
	reader := hkdf.New(sha256.New, installationSecret, []byte("postelyra-openpgp-private-key"), []byte(securityKeyKDFInfo))
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

func encryptSecurityPrivateKey(installationSecret, plain []byte) ([]byte, error) {
	key, err := securityKeyKDF(installationSecret)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, len(securityKeyEnvelope)+len(nonce))
	copy(out, securityKeyEnvelope)
	copy(out[len(securityKeyEnvelope):], nonce)
	return aead.Seal(out, nonce, plain, []byte(securityKeyKDFInfo)), nil
}

func decryptSecurityPrivateKey(installationSecret, encrypted []byte) ([]byte, error) {
	if !bytes.HasPrefix(encrypted, []byte(securityKeyEnvelope)) {
		return nil, errors.New("unsupported encrypted OpenPGP private-key format")
	}
	key, err := securityKeyKDF(installationSecret)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	start := len(securityKeyEnvelope)
	if len(encrypted) < start+aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("encrypted OpenPGP private key is truncated")
	}
	nonce := encrypted[start : start+aead.NonceSize()]
	return aead.Open(nil, nonce, encrypted[start+aead.NonceSize():], []byte(securityKeyKDFInfo))
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func (s *Server) generateSecurityKeyMaterial() (*securityKeyMaterial, error) {
	name := strings.TrimSpace(s.cfg.Server.AppName)
	if name == "" {
		name = "postelyra"
	}
	email := strings.TrimSpace(s.cfg.Server.Contact.Security.Email)
	if email == "" {
		return nil, errors.New("security contact email is not configured")
	}
	now := time.Now().UTC().Truncate(time.Second)
	keyConfig := &packet.Config{
		Algorithm:              packet.PubKeyAlgoEdDSA,
		Curve:                  packet.Curve25519,
		KeyLifetimeSecs:        uint32(securityKeyLifetime / time.Second),
		Time:                   func() time.Time { return now },
		DefaultHash:            crypto.SHA256,
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
	}
	entity, err := openpgp.NewEntity(name+" Security", "", email, keyConfig)
	if err != nil {
		return nil, fmt.Errorf("generate OpenPGP keypair: %w", err)
	}
	var public bytes.Buffer
	publicArmor, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := entity.Serialize(publicArmor); err != nil {
		return nil, err
	}
	if err := publicArmor.Close(); err != nil {
		return nil, err
	}
	var private bytes.Buffer
	defer func() { wipeBytes(private.Bytes()) }()
	privateArmor, err := armor.Encode(&private, openpgp.PrivateKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := entity.SerializePrivateWithoutSigning(privateArmor, nil); err != nil {
		return nil, err
	}
	if err := privateArmor.Close(); err != nil {
		return nil, err
	}
	privateArmored := append([]byte(nil), private.Bytes()...)
	secret, err := s.db.EnsureAppSecret("installation_secret")
	if err != nil {
		wipeBytes(privateArmored)
		return nil, fmt.Errorf("load installation secret: %w", err)
	}
	encrypted, err := encryptSecurityPrivateKey(secret, privateArmored)
	wipeBytes(secret)
	wipeBytes(privateArmored)
	if err != nil {
		return nil, err
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	return &securityKeyMaterial{
		entity:           entity,
		publicArmored:    append([]byte(nil), public.Bytes()...),
		privateEncrypted: encrypted,
		fingerprint:      fingerprint,
		createdAt:        now,
		expiresAt:        now.Add(securityKeyLifetime),
	}, nil
}

func (s *Server) loadSecurityKeyMetadata(ctx context.Context) (securityKeyMetadata, error) {
	var metadata securityKeyMetadata
	if s.db == nil || !s.db.HasServerStore() {
		return securityKeyMetadata{}, errors.New("database unavailable")
	}
	var created, expires string
	var rotated sql.NullString
	err := serverRow(ctx, s.db, s.profileQuery(`SELECT fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked FROM security_key_metadata WHERE id=1`)).Scan(&metadata.Fingerprint, &created, &expires, &rotated, &metadata.KeyserversPublish, &metadata.Revoked)
	if err != nil {
		return securityKeyMetadata{}, err
	}
	metadata.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return securityKeyMetadata{}, errors.New("invalid OpenPGP key metadata")
	}
	metadata.ExpiresAt, err = time.Parse(time.RFC3339Nano, expires)
	if err != nil {
		return securityKeyMetadata{}, errors.New("invalid OpenPGP key metadata")
	}
	if rotated.Valid {
		parsed, parseErr := time.Parse(time.RFC3339Nano, rotated.String)
		if parseErr != nil {
			return securityKeyMetadata{}, errors.New("invalid OpenPGP rotation metadata")
		}
		metadata.LastRotatedAt = &parsed
	}
	return metadata, nil
}

func (s *Server) loadSecurityKeySecrets(ctx context.Context) ([]byte, []byte, error) {
	var publicEncoded, privateEncoded string
	if s.db == nil || !s.db.HasServerStore() {
		return nil, nil, errors.New("database unavailable")
	}
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), securityPGPPublicSecret).Scan(&publicEncoded); err != nil {
		return nil, nil, err
	}
	if err := serverRow(ctx, s.db, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), securityPGPPrivateSecret).Scan(&privateEncoded); err != nil {
		return nil, nil, err
	}
	public, err := base64.StdEncoding.DecodeString(publicEncoded)
	if err != nil || len(public) == 0 {
		return nil, nil, errors.New("invalid stored OpenPGP public key")
	}
	private, err := base64.StdEncoding.DecodeString(privateEncoded)
	if err != nil || len(private) == 0 {
		return nil, nil, errors.New("invalid stored OpenPGP private key")
	}
	return public, private, nil
}

func (s *Server) securityKeypairPublic(ctx context.Context) ([]byte, securityKeyMetadata, error) {
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	if metadata.Revoked {
		return nil, securityKeyMetadata{}, sql.ErrNoRows
	}
	public, _, err := s.loadSecurityKeySecrets(ctx)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(public))
	if err != nil || len(entities) == 0 || strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint)) != metadata.Fingerprint {
		return nil, securityKeyMetadata{}, errors.New("stored OpenPGP public key does not match metadata")
	}
	return public, metadata, nil
}

func (s *Server) securityKeypairPrivate(ctx context.Context) (*openpgp.Entity, securityKeyMetadata, error) {
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	if metadata.Revoked {
		return nil, securityKeyMetadata{}, sql.ErrNoRows
	}
	public, encryptedPrivate, err := s.loadSecurityKeySecrets(ctx)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	installationSecret, err := s.db.EnsureAppSecret("installation_secret")
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	private, err := decryptSecurityPrivateKey(installationSecret, encryptedPrivate)
	wipeBytes(installationSecret)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	defer wipeBytes(private)
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(private))
	if err != nil || len(entities) == 0 {
		return nil, securityKeyMetadata{}, errors.New("stored OpenPGP private key is invalid")
	}
	publicEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(public))
	if err != nil || len(publicEntities) == 0 || strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint)) != metadata.Fingerprint || strings.ToUpper(hex.EncodeToString(publicEntities[0].PrimaryKey.Fingerprint)) != metadata.Fingerprint {
		return nil, securityKeyMetadata{}, errors.New("stored OpenPGP keypair does not match metadata")
	}
	return entities[0], metadata, nil
}

func (s *Server) persistSecurityKeySecret(ctx context.Context, tx *sql.Tx, name string, value []byte) error {
	var existing string
	err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), name).Scan(&existing)
	encoded := base64.StdEncoding.EncodeToString(value)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err == sql.ErrNoRows {
		_, err = tx.ExecContext(ctx, s.profileQuery(`INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`), name, encoded, now)
		return err
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.profileQuery(`UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`), encoded, now, name)
	return err
}

func writeSecurityStageFile(path string, contents []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(contents)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return closeErr
	}
	return nil
}

func writeSecurityKeyStage(files securityKeyFiles, material *securityKeyMaterial, retiredPrivate, signature []byte) error {
	if err := os.MkdirAll(files.directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(files.directory, 0700); err != nil {
		return err
	}
	for _, path := range []string{files.stagedPub, files.stagedKey, files.stagedOld, files.stagedSig} {
		if _, err := os.Stat(path); err == nil {
			return errors.New("an OpenPGP staged key operation already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := writeSecurityStageFile(files.stagedPub, material.publicArmored); err != nil {
		return err
	}
	if err := writeSecurityStageFile(files.stagedKey, material.privateEncrypted); err != nil {
		discardSecurityKeyStage(files)
		return err
	}
	if len(retiredPrivate) > 0 {
		if err := writeSecurityStageFile(files.stagedOld, retiredPrivate); err != nil {
			discardSecurityKeyStage(files)
			return err
		}
	}
	if len(signature) > 0 {
		if err := writeSecurityStageFile(files.stagedSig, signature); err != nil {
			discardSecurityKeyStage(files)
			return err
		}
	}
	return syncSecurityKeyDirectory(files.directory)
}

func finalizeSecurityKeyStage(files securityKeyFiles) error {
	if _, err := os.Stat(files.stagedPub); err != nil {
		return err
	}
	if _, err := os.Stat(files.stagedKey); err != nil {
		return err
	}
	if _, err := os.Stat(files.stagedOld); err == nil {
		_ = os.Remove(files.old)
		if err := os.Rename(files.stagedOld, files.old); err != nil {
			return err
		}
	}
	if err := os.Rename(files.stagedPub, files.public); err != nil {
		return err
	}
	if err := os.Rename(files.stagedKey, files.private); err != nil {
		return err
	}
	if _, err := os.Stat(files.stagedSig); err == nil {
		if err := os.Rename(files.stagedSig, files.signature); err != nil {
			return err
		}
	} else {
		_ = os.Remove(files.signature)
	}
	return syncSecurityKeyDirectory(files.directory)
}

func discardSecurityKeyStage(files securityKeyFiles) {
	for _, path := range []string{files.stagedPub, files.stagedKey, files.stagedOld, files.stagedSig} {
		_ = os.Remove(path)
	}
}

func syncSecurityKeyDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func signRotatedSecurityPublicKey(oldPrivate *openpgp.Entity, newPublic []byte) ([]byte, error) {
	var signature bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&signature, oldPrivate, bytes.NewReader(newPublic), nil); err != nil {
		return nil, err
	}
	return signature.Bytes(), nil
}

func (s *Server) generateSecurityKeypair(ctx context.Context) (securityKeyMetadata, error) {
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	if _, err := s.loadSecurityKeyMetadata(ctx); err == nil || !errors.Is(err, sql.ErrNoRows) {
		return securityKeyMetadata{}, errors.New("security OpenPGP keypair already exists or metadata is unavailable")
	}
	material, err := s.generateSecurityKeyMaterial()
	if err != nil {
		return securityKeyMetadata{}, err
	}
	files, err := s.securityKeyFiles()
	if err != nil {
		return securityKeyMetadata{}, err
	}
	if err := writeSecurityKeyStage(files, material, nil, nil); err != nil {
		return securityKeyMetadata{}, err
	}
	metadata := securityKeyMetadata{
		Fingerprint: material.fingerprint, CreatedAt: material.createdAt,
		ExpiresAt: material.expiresAt, KeyserversPublish: "[]",
	}
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, s.profileQuery(`INSERT INTO security_key_metadata(id,fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked) VALUES(1,?,?,?,?,?,?)`),
			metadata.Fingerprint, metadata.CreatedAt.Format(time.RFC3339Nano), metadata.ExpiresAt.Format(time.RFC3339Nano), nil, metadata.KeyserversPublish, false)
		if err == nil {
			err = s.persistSecurityKeySecret(ctx, tx, securityPGPPublicSecret, material.publicArmored)
		}
		if err == nil {
			err = s.persistSecurityKeySecret(ctx, tx, securityPGPPrivateSecret, material.privateEncrypted)
		}
		return err
	})
	if err != nil {
		discardSecurityKeyStage(files)
		if database.IsCommitError(err) {
			return securityKeyMetadata{}, fmt.Errorf("OpenPGP keypair commit outcome is uncertain; startup recovery is required: %w", err)
		}
		return securityKeyMetadata{}, err
	}
	if err := finalizeSecurityKeyStage(files); err != nil {
		return securityKeyMetadata{}, fmt.Errorf("OpenPGP keypair committed; startup recovery is required: %w", err)
	}
	return metadata, nil
}

func (s *Server) importSecurityKeypair(ctx context.Context, armored, passphrase []byte, allowIdentityMismatch bool) (securityKeyMetadata, error) {
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(entities) != 1 {
		return securityKeyMetadata{}, errors.New("upload must contain exactly one OpenPGP private key")
	}
	entity := entities[0]
	if err := entity.DecryptPrivateKeys(passphrase); err != nil {
		return securityKeyMetadata{}, errors.New("OpenPGP private-key passphrase is invalid")
	}
	expectedName := strings.TrimSpace(s.cfg.Server.AppName)
	if expectedName == "" {
		expectedName = "postelyra"
	}
	expectedIdentity := expectedName + " Security <" + strings.TrimSpace(s.cfg.Server.Contact.Security.Email) + ">"
	identityMatches := false
	for _, identity := range entity.Identities {
		if identity.Name == expectedIdentity {
			identityMatches = true
			break
		}
	}
	if !identityMatches && !allowIdentityMismatch {
		return securityKeyMetadata{}, errors.New("OpenPGP key identity differs from the configured security identity")
	}
	var public bytes.Buffer
	publicArmor, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		return securityKeyMetadata{}, err
	}
	if err := entity.Serialize(publicArmor); err != nil {
		return securityKeyMetadata{}, err
	}
	if err := publicArmor.Close(); err != nil {
		return securityKeyMetadata{}, err
	}
	var private bytes.Buffer
	defer func() { wipeBytes(private.Bytes()) }()
	privateArmor, err := armor.Encode(&private, openpgp.PrivateKeyType, nil)
	if err != nil {
		return securityKeyMetadata{}, err
	}
	if err := entity.SerializePrivateWithoutSigning(privateArmor, nil); err != nil {
		return securityKeyMetadata{}, err
	}
	if err := privateArmor.Close(); err != nil {
		return securityKeyMetadata{}, err
	}
	privatePlain := append([]byte(nil), private.Bytes()...)
	secret, err := s.db.EnsureAppSecret("installation_secret")
	if err != nil {
		wipeBytes(privatePlain)
		return securityKeyMetadata{}, err
	}
	privateEncrypted, err := encryptSecurityPrivateKey(secret, privatePlain)
	wipeBytes(secret)
	wipeBytes(privatePlain)
	if err != nil {
		return securityKeyMetadata{}, err
	}
	if _, err := s.loadSecurityKeyMetadata(ctx); err == nil {
		var revoked bool
		if err := serverRow(ctx, s.db, s.profileQuery(`SELECT revoked FROM security_key_metadata WHERE id=1`)).Scan(&revoked); err != nil || !revoked {
			return securityKeyMetadata{}, errors.New("an active security OpenPGP keypair already exists")
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return securityKeyMetadata{}, err
	}
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC().Truncate(time.Second)
	}
	expiresAt := createdAt.Add(securityKeyLifetime)
	for _, identity := range entity.Identities {
		if identity.SelfSignature != nil && identity.SelfSignature.KeyLifetimeSecs != nil {
			expiresAt = createdAt.Add(time.Duration(*identity.SelfSignature.KeyLifetimeSecs) * time.Second)
			break
		}
	}
	metadata := securityKeyMetadata{
		Fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint)),
		CreatedAt:   createdAt, ExpiresAt: expiresAt, KeyserversPublish: "[]",
	}
	material := &securityKeyMaterial{publicArmored: public.Bytes(), privateEncrypted: privateEncrypted}
	files, err := s.securityKeyFiles()
	if err != nil {
		return securityKeyMetadata{}, err
	}
	if err := writeSecurityKeyStage(files, material, nil, nil); err != nil {
		return securityKeyMetadata{}, err
	}
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		var oldFingerprint string
		err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT fingerprint FROM security_key_metadata WHERE id=1`)).Scan(&oldFingerprint)
		switch err {
		case sql.ErrNoRows:
			_, err = tx.ExecContext(ctx, s.profileQuery(`INSERT INTO security_key_metadata(id,fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked) VALUES(1,?,?,?,?,?,?)`), metadata.Fingerprint, createdAt.Format(time.RFC3339Nano), expiresAt.Format(time.RFC3339Nano), nil, metadata.KeyserversPublish, false)
		case nil:
			_, err = tx.ExecContext(ctx, s.profileQuery(`UPDATE security_key_metadata SET fingerprint=?,created_at=?,expires_at=?,last_rotated_at=NULL,keyservers_published=?,revoked=? WHERE id=1`), metadata.Fingerprint, createdAt.Format(time.RFC3339Nano), expiresAt.Format(time.RFC3339Nano), metadata.KeyserversPublish, false)
		}
		if err == nil {
			err = s.persistSecurityKeySecret(ctx, tx, securityPGPPublicSecret, public.Bytes())
		}
		if err == nil {
			err = s.persistSecurityKeySecret(ctx, tx, securityPGPPrivateSecret, privateEncrypted)
		}
		return err
	})
	if err != nil {
		discardSecurityKeyStage(files)
		if database.IsCommitError(err) {
			return securityKeyMetadata{}, fmt.Errorf("import commit outcome is uncertain; startup recovery is required: %w", err)
		}
		return securityKeyMetadata{}, err
	}
	if err := finalizeSecurityKeyStage(files); err != nil {
		return securityKeyMetadata{}, fmt.Errorf("OpenPGP key imported; startup recovery is required: %w", err)
	}
	return metadata, nil
}

func (s *Server) deleteSecurityKeypair(ctx context.Context) error {
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	if _, err := s.loadSecurityKeyMetadata(ctx); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE security_key_metadata SET revoked=? WHERE id=1`), true)
		if err == nil {
			_, err = tx.ExecContext(ctx, s.profileQuery(`DELETE FROM app_secrets WHERE name=? OR name=?`), securityPGPPublicSecret, securityPGPPrivateSecret)
		}
		return err
	})
	if err != nil {
		return err
	}
	files, err := s.securityKeyFiles()
	if err != nil {
		return err
	}
	for _, path := range []string{files.public, files.private, files.old, files.signature} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	discardSecurityKeyStage(files)
	return syncSecurityKeyDirectory(files.directory)
}

// recoverSecurityKeypairRotation runs before contact submissions are accepted.
// The database fingerprint is the transaction commit marker for staged files.
func (s *Server) recoverSecurityKeypairRotation(ctx context.Context) error {
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	files, err := s.securityKeyFiles()
	if err != nil {
		return err
	}
	if _, err := os.Stat(files.stagedPub); errors.Is(err, os.ErrNotExist) {
		// A crash can occur after the staged public key was renamed but before
		// the private key rename. The DB is authoritative after commit.
		discardSecurityKeyStage(files)
		return s.syncSecurityKeypairFiles(ctx)
	} else if err != nil {
		return err
	}
	stagedPublic, err := os.ReadFile(files.stagedPub)
	if err != nil {
		return err
	}
	stagedFingerprint, err := securityKeyFingerprint(stagedPublic)
	if err != nil {
		discardSecurityKeyStage(files)
		return s.syncSecurityKeypairFiles(ctx)
	}
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		discardSecurityKeyStage(files)
		if err := removeSecurityKeyFiles(files); err != nil {
			return err
		}
		return nil
	}
	if err != nil {
		return err
	}
	if stagedFingerprint != metadata.Fingerprint {
		discardSecurityKeyStage(files)
		return s.syncSecurityKeypairFiles(ctx)
	}
	return finalizeSecurityKeyStage(files)
}

// InitializeSecurityState reconciles staged key rotations and restores active key files before the HTTP listener starts.
func (s *Server) InitializeSecurityState(ctx context.Context) error {
	if err := s.recoverSecurityKeypairRotation(ctx); err != nil {
		return fmt.Errorf("recover security key rotation: %w", err)
	}
	return s.syncSecurityKeypairFiles(ctx)
}

func (s *Server) rotateSecurityKeypair(ctx context.Context) (securityKeyMetadata, error) {
	s.securityKeyMu.Lock()
	defer s.securityKeyMu.Unlock()
	oldEntity, _, err := s.securityKeypairPrivate(ctx)
	if err != nil {
		return securityKeyMetadata{}, err
	}
	files, err := s.securityKeyFiles()
	if err != nil {
		return securityKeyMetadata{}, err
	}
	material, err := s.generateSecurityKeyMaterial()
	if err != nil {
		return securityKeyMetadata{}, err
	}
	signature, err := signRotatedSecurityPublicKey(oldEntity, material.publicArmored)
	if err != nil {
		return securityKeyMetadata{}, fmt.Errorf("sign rotated OpenPGP public key: %w", err)
	}
	_, oldPrivateEncrypted, err := s.loadSecurityKeySecrets(ctx)
	if err != nil {
		return securityKeyMetadata{}, err
	}
	if err := writeSecurityKeyStage(files, material, oldPrivateEncrypted, signature); err != nil {
		return securityKeyMetadata{}, err
	}
	newMetadata := securityKeyMetadata{
		Fingerprint: material.fingerprint, CreatedAt: material.createdAt, ExpiresAt: material.expiresAt,
		LastRotatedAt: &material.createdAt, KeyserversPublish: "[]",
	}
	err = s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		if err := s.reencryptSecurityReports(ctx, tx, oldEntity, material.entity); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE security_key_metadata SET fingerprint=?,created_at=?,expires_at=?,last_rotated_at=?,keyservers_published=?,revoked=? WHERE id=1`),
			newMetadata.Fingerprint, newMetadata.CreatedAt.Format(time.RFC3339Nano), newMetadata.ExpiresAt.Format(time.RFC3339Nano), newMetadata.LastRotatedAt.Format(time.RFC3339Nano), newMetadata.KeyserversPublish, false)
		if err == nil {
			err = s.persistSecurityKeySecret(ctx, tx, securityPGPPublicSecret, material.publicArmored)
		}
		if err == nil {
			err = s.persistSecurityKeySecret(ctx, tx, securityPGPPrivateSecret, material.privateEncrypted)
		}
		return err
	})
	if err != nil {
		discardSecurityKeyStage(files)
		if database.IsCommitError(err) {
			return securityKeyMetadata{}, fmt.Errorf("OpenPGP key rotation commit outcome is uncertain; startup recovery is required: %w", err)
		}
		return securityKeyMetadata{}, err
	}
	if err := finalizeSecurityKeyStage(files); err != nil {
		return securityKeyMetadata{}, fmt.Errorf("OpenPGP key rotation committed; startup recovery is required: %w", err)
	}
	return newMetadata, nil
}

func (s *Server) reencryptSecurityReports(ctx context.Context, tx *sql.Tx, oldKey, newKey *openpgp.Entity) error {
	rows, err := tx.QueryContext(ctx, s.profileQuery(`SELECT tracking_id,body_enc FROM security_reports WHERE body_alg='pgp'`))
	if err != nil {
		return err
	}
	type reportCiphertext struct {
		trackingID string
		body       []byte
	}
	reports := make([]reportCiphertext, 0)
	for rows.Next() {
		var report reportCiphertext
		if err := rows.Scan(&report.trackingID, &report.body); err != nil {
			_ = rows.Close()
			return err
		}
		reports = append(reports, report)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, report := range reports {
		plain, err := decryptSecurityPGP(oldKey, report.body)
		if err != nil {
			return fmt.Errorf("decrypt security report during key rotation: %w", err)
		}
		encrypted, err := encryptSecurityPGP(newKey, plain)
		wipeBytes(plain)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE security_reports SET body_enc=? WHERE tracking_id=?`), encrypted, report.trackingID); err != nil {
			return err
		}
	}
	return nil
}

func encryptSecurityPGP(recipient *openpgp.Entity, plain []byte) ([]byte, error) {
	var message bytes.Buffer
	writer, err := openpgp.Encrypt(&message, []*openpgp.Entity{recipient}, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(plain); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return message.Bytes(), nil
}

func decryptSecurityPGP(recipient *openpgp.Entity, ciphertext []byte) ([]byte, error) {
	message, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), openpgp.EntityList{recipient}, nil, nil)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(message.UnverifiedBody)
}

func securityKeyFingerprint(armored []byte) (string, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(entities) == 0 {
		return "", errors.New("invalid OpenPGP key")
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint))
	if len(fingerprint) != 40 {
		return "", errors.New("OpenPGP key is not an RFC 4880 v4 key")
	}
	return fingerprint, nil
}

func (s *Server) exportSecurityPrivateKey(ctx context.Context) ([]byte, securityKeyMetadata, error) {
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	if metadata.Revoked {
		return nil, securityKeyMetadata{}, sql.ErrNoRows
	}
	_, encrypted, err := s.loadSecurityKeySecrets(ctx)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	secret, err := s.db.EnsureAppSecret("installation_secret")
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	plain, err := decryptSecurityPrivateKey(secret, encrypted)
	wipeBytes(secret)
	if err != nil {
		return nil, securityKeyMetadata{}, err
	}
	fingerprint, err := securityKeyFingerprint(plain)
	if err != nil || fingerprint != metadata.Fingerprint {
		wipeBytes(plain)
		return nil, securityKeyMetadata{}, errors.New("stored OpenPGP private key does not match metadata")
	}
	return plain, metadata, nil
}

func (s *Server) syncSecurityKeypairFiles(ctx context.Context) error {
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		files, fileErr := s.securityKeyFiles()
		if fileErr != nil {
			return fileErr
		}
		return removeSecurityKeyFiles(files)
	}
	if err != nil {
		return err
	}
	if metadata.Revoked {
		files, err := s.securityKeyFiles()
		if err != nil {
			return err
		}
		return removeSecurityKeyFiles(files)
	}
	public, private, err := s.loadSecurityKeySecrets(ctx)
	if err != nil {
		return err
	}
	fingerprint, err := securityKeyFingerprint(public)
	if err != nil || fingerprint != metadata.Fingerprint {
		return errors.New("stored OpenPGP public key does not match metadata")
	}
	files, err := s.securityKeyFiles()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(files.directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(files.directory, 0700); err != nil {
		return err
	}
	if err := atomicSecurityFile(files.public, public); err != nil {
		return err
	}
	if err := atomicSecurityFile(files.private, private); err != nil {
		return err
	}
	return nil
}

func removeSecurityKeyFiles(files securityKeyFiles) error {
	for _, path := range []string{files.public, files.private, files.old, files.signature} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if _, err := os.Stat(files.directory); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return syncSecurityKeyDirectory(files.directory)
}

func atomicSecurityFile(path string, contents []byte) error {
	var randomName [8]byte
	if _, err := rand.Read(randomName[:]); err != nil {
		return err
	}
	temporary := path + "." + hex.EncodeToString(randomName[:]) + ".tmp"
	if err := writeSecurityStageFile(temporary, contents); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return syncSecurityKeyDirectory(filepath.Dir(path))
}

// cleanupRetiredSecurityPrivateKey is called by the daily security_cleanup task.
// The committed rotation time is the retention clock, not the file's mtime.
func (s *Server) cleanupRetiredSecurityPrivateKey(ctx context.Context, now time.Time) error {
	files, err := s.securityKeyFiles()
	if err != nil {
		return err
	}
	metadata, err := s.loadSecurityKeyMetadata(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if metadata.LastRotatedAt == nil || now.UTC().Before(metadata.LastRotatedAt.Add(securityRetiredKeyAge)) {
		return nil
	}
	if err := os.Remove(files.old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
