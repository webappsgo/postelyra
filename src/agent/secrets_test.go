package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestLocalSMTPSecretsAreEncryptedAndPreserveOtherValues(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "config")
	if err := ensurePrivateDirectory(directory); err != nil { t.Fatal(err) }
	secrets, err := LoadLocalSecrets(directory)
	if err != nil { t.Fatal(err) }
	path := filepath.Join(directory, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	data = append(data, []byte("other_component:\n  retained: value\n")...)
	if err := os.WriteFile(path, data, 0600); err != nil { t.Fatal(err) }
	if err := secrets.SetSMTPCredentials(directory, "relay-user", "relay-password"); err != nil { t.Fatal(err) }
	data, err = os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	text := string(data)
	if strings.Contains(text, "relay-user") || strings.Contains(text, "relay-password") { t.Fatal("SMTP credential was written in plaintext") }
	if !strings.Contains(text, "other_component") || !strings.Contains(text, "retained: value") { t.Fatal("updating agent secrets discarded unrelated entries") }
	loaded, err := LoadLocalSecrets(directory)
	if err != nil { t.Fatal(err) }
	if loaded.SMTPUsername != "relay-user" || loaded.SMTPPassword != "relay-password" { t.Fatal("encrypted SMTP credentials did not restore") }
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 { t.Fatalf("secrets file mode is %v, err=%v", info.Mode().Perm(), err) }
	if _, err := config.DecryptSecret(loaded.encryptionKey, "plaintext"); err == nil { t.Fatal("invalid encrypted value unexpectedly decrypted") }
}
