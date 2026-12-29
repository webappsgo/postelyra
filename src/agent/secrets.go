package agent

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"gopkg.in/yaml.v3"
)

type LocalSecrets struct {
	encryptionKey string
	SMTPUsername  string
	SMTPPassword  string
}

func LoadLocalSecrets(configDir string) (LocalSecrets, error) {
	var secrets LocalSecrets
	if err := ensurePrivateDirectory(configDir); err != nil {
		return secrets, err
	}
	path := filepath.Join(configDir, "secrets.yml")
	if err := requirePrivateSecretFile(path); err != nil {
		return secrets, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		secrets.encryptionKey, err = generateLocalEncryptionKey()
		if err != nil {
			return secrets, err
		}
		if err := saveLocalSecrets(path, secrets); err != nil {
			return LocalSecrets{}, err
		}
		return secrets, nil
	}
	if err != nil {
		return secrets, agentErrorf("agent.cli.error.read_agent_secrets", "read agent secrets", nil, err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return secrets, errors.New("agent secrets file is malformed; refusing to overwrite it")
	}
	security := lookupYAMLMapping(root.Content[0], "security")
	if security == nil || security.Kind != yaml.MappingNode {
		return secrets, errors.New("agent secrets security mapping is missing or invalid")
	}
	keyNode := lookupYAMLMapping(security, "encryption_key")
	if keyNode == nil || keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
		return secrets, errors.New("agent local encryption key is missing or invalid")
	}
	keyBytes, decodeErr := base64.StdEncoding.DecodeString(keyNode.Value)
	if decodeErr != nil || len(keyBytes) != 32 {
		return secrets, errors.New("agent local encryption key is invalid")
	}
	secrets.encryptionKey = keyNode.Value
	agent := lookupYAMLMapping(root.Content[0], "agent")
	if agent != nil && agent.Kind != yaml.MappingNode {
		return LocalSecrets{}, errors.New("agent secrets mapping is invalid")
	}
	passwordNode := lookupYAMLMapping(agent, "smtp_password")
	if passwordNode != nil {
		if passwordNode.Kind != yaml.ScalarNode || passwordNode.Tag != "!!str" || !strings.HasPrefix(passwordNode.Value, "enc:v1:") {
			return LocalSecrets{}, errors.New("stored SMTP credential is not encrypted")
		}
		password, err := config.DecryptSecret(secrets.encryptionKey, passwordNode.Value)
		if err != nil {
			return LocalSecrets{}, agentErrorf("agent.cli.error.decrypt_agent_smtp_credential", "decrypt agent SMTP credential", nil, err)
		}
		secrets.SMTPPassword = password
	}
	usernameNode := lookupYAMLMapping(agent, "smtp_username")
	if usernameNode != nil {
		if usernameNode.Kind != yaml.ScalarNode || usernameNode.Tag != "!!str" || !strings.HasPrefix(usernameNode.Value, "enc:v1:") {
			return LocalSecrets{}, errors.New("stored SMTP username is not encrypted")
		}
		username, err := config.DecryptSecret(secrets.encryptionKey, usernameNode.Value)
		if err != nil {
			return LocalSecrets{}, agentErrorf("agent.cli.error.decrypt_agent_smtp_username", "decrypt agent SMTP username", nil, err)
		}
		secrets.SMTPUsername = username
	}
	return secrets, nil
}

func (s *LocalSecrets) SetSMTPPassword(configDir, password string) error {
	return s.SetSMTPCredentials(configDir, s.SMTPUsername, password)
}

func (s *LocalSecrets) SetSMTPCredentials(configDir, username, password string) error {
	if s == nil || s.encryptionKey == "" {
		return errors.New("agent local encryption key is unavailable")
	}
	if strings.ContainsAny(username+password, "\r\n\x00") || len(username) > 255 || len(password) > 4096 {
		return errors.New("SMTP credential contains invalid characters")
	}
	s.SMTPUsername = username
	s.SMTPPassword = password
	path := filepath.Join(configDir, "secrets.yml")
	return saveLocalSecrets(path, *s)
}

func (s *LocalSecrets) ClearSMTPCredentials(configDir string) error {
	if s == nil || s.encryptionKey == "" {
		return errors.New("agent local encryption key is unavailable")
	}
	s.SMTPUsername, s.SMTPPassword = "", ""
	return saveLocalSecrets(filepath.Join(configDir, "secrets.yml"), *s)
}

func generateLocalEncryptionKey() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", agentErrorf("agent.cli.error.generate_agent_local_encryption_key", "generate agent local encryption key", nil, err)
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

func saveLocalSecrets(path string, secrets LocalSecrets) error {
	if secrets.encryptionKey == "" {
		return errors.New("agent local encryption key is required")
	}
	if err := requirePrivateSecretFile(path); err != nil {
		return err
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if existing, err := os.ReadFile(path); err == nil {
		var document yaml.Node
		if err := yaml.Unmarshal(existing, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return errors.New("agent secrets file is malformed; refusing to overwrite it")
		}
		root = document.Content[0]
	} else if !errors.Is(err, os.ErrNotExist) {
		return agentErrorf("agent.cli.error.read_agent_secrets_before_update", "read agent secrets before update", nil, err)
	}
	security := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if old := lookupYAMLMapping(root, "security"); old != nil {
		if old.Kind != yaml.MappingNode {
			return errors.New("agent secrets security mapping is invalid")
		}
		security = old
	}
	setYAMLMapping(security, "encryption_key", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: secrets.encryptionKey})
	setYAMLMapping(root, "security", security)
	if secrets.SMTPUsername != "" || secrets.SMTPPassword != "" {
		encryptedPassword, err := config.EncryptSecret(secrets.encryptionKey, secrets.SMTPPassword)
		if err != nil {
			return agentErrorf("agent.cli.error.encrypt_agent_smtp_credential", "encrypt agent SMTP credential", nil, err)
		}
		encryptedUsername, err := config.EncryptSecret(secrets.encryptionKey, secrets.SMTPUsername)
		if err != nil {
			return agentErrorf("agent.cli.error.encrypt_agent_smtp_username", "encrypt agent SMTP username", nil, err)
		}
		agent := lookupYAMLMapping(root, "agent")
		if agent == nil {
			agent = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		} else if agent.Kind != yaml.MappingNode {
			return errors.New("agent secrets mapping is invalid")
		}
		setYAMLMapping(agent, "smtp_username", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encryptedUsername})
		setYAMLMapping(agent, "smtp_password", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: encryptedPassword})
		setYAMLMapping(root, "agent", agent)
	} else if agent := lookupYAMLMapping(root, "agent"); agent != nil {
		if agent.Kind != yaml.MappingNode {
			return errors.New("agent secrets mapping is invalid")
		}
		deleteYAMLMapping(agent, "smtp_username")
		deleteYAMLMapping(agent, "smtp_password")
	}
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	data, err := yaml.Marshal(&document)
	if err != nil {
		return agentErrorf("agent.cli.error.encode_agent_secrets", "encode agent secrets", nil, err)
	}
	return atomicPrivateWrite(path, data)
}

func requirePrivateSecretFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return agentErrorf("agent.cli.error.inspect_agent_secrets", "inspect agent secrets", nil, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("agent secrets file must be a regular 0600 file; refusing to read or overwrite it")
	}
	owned, err := common.FileOwnedByCurrentUser(path)
	if err != nil || !owned {
		return errors.New("agent secrets file must be owned by the agent user")
	}
	return nil
}

func secureExistingPrivateFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return agentErrorf("agent.cli.error.inspect_private_file", "inspect private file {path}", map[string]string{"path": path}, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return agentErrorf("agent.cli.error.private_file_must_be_regular", "private file {path} must be a regular file", map[string]string{"path": path}, nil)
	}
	owned, err := common.FileOwnedByCurrentUser(path)
	if err != nil || !owned {
		return agentErrorf("agent.cli.error.private_file_owner_invalid", "private file {path} must be owned by the agent user", map[string]string{"path": path}, nil)
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return agentErrorf("agent.cli.error.secure_private_file", "secure private file {path}", map[string]string{"path": path}, err)
		}
	}
	return nil
}

func lookupYAMLMapping(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func setYAMLMapping(mapping *yaml.Node, key string, value *yaml.Node) {
	if existing := lookupYAMLMapping(mapping, key); existing != nil {
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value == key {
				mapping.Content[i+1] = value
				return
			}
		}
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func deleteYAMLMapping(mapping *yaml.Node, key string) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content = append(mapping.Content[:i], mapping.Content[i+2:]...)
			return
		}
	}
}
