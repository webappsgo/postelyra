package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSetupWorkflowRequiresOrderedStepsAndConsumesToken(t *testing.T) {
	service, db, directory, setupToken := newSetupWorkflowFixture(t)
	if step, err := service.SetupWorkflowStep("invalid"); err == nil || step != 0 {
		t.Fatalf("SetupWorkflowStep accepted an invalid token: step=%d err=%v", step, err)
	}
	assertSetupWorkflowStep(t, service, setupToken, 1)
	if _, err := service.GenerateSetupAPIToken(t.Context(), setupToken); err == nil {
		t.Fatal("setup API token was issued before account creation")
	}
	if err := service.SaveSetupServices(t.Context(), setupToken, "disabled", false); err == nil {
		t.Fatal("services were configured before the security step")
	}
	adminID, err := service.CreateSetupAccount(t.Context(), setupToken, "steward", "admin@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CreateSetupAccount: %v", err)
	}
	if adminID <= 0 {
		t.Fatalf("admin ID = %d", adminID)
	}
	assertSetupWorkflowStep(t, service, setupToken, 2)
	apiToken, err := service.GenerateSetupAPIToken(t.Context(), setupToken)
	if err != nil {
		t.Fatalf("GenerateSetupAPIToken: %v", err)
	}
	if !strings.HasPrefix(apiToken, "adm_") {
		t.Fatalf("setup API token prefix = %q", apiToken[:4])
	}
	assertSetupWorkflowStep(t, service, setupToken, 3)
	digest := sha256.Sum256([]byte(apiToken))
	var storedHash string
	if err := queryUsersForTest(db, "SELECT token_hash FROM tokens WHERE name='initial setup' AND owner_id=?", adminID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(digest[:]) || storedHash == apiToken {
		t.Fatal("setup API token was not stored only as a SHA-256 hash")
	}
	if err := service.SaveSetupConfiguration(t.Context(), setupToken, "Mail Admin", "mail.example.test", "production", "UTC"); err != nil {
		t.Fatalf("SaveSetupConfiguration: %v", err)
	}
	assertSetupWorkflowStep(t, service, setupToken, 4)
	if err := service.SaveSetupSecurity(t.Context(), setupToken, "", false); err != nil {
		t.Fatalf("SaveSetupSecurity: %v", err)
	}
	assertSetupWorkflowStep(t, service, setupToken, 5)
	if err := service.SaveSetupServices(t.Context(), setupToken, "disabled", true); err != nil {
		t.Fatalf("SaveSetupServices: %v", err)
	}
	assertSetupWorkflowStep(t, service, setupToken, 6)
	request := httptest.NewRequest("POST", "/api/v1/server/administration/setup/complete", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	response := httptest.NewRecorder()
	if err := service.CompleteSetupWorkflow(response, request, setupToken); err != nil {
		t.Fatalf("CompleteSetupWorkflow: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "setup_token.txt")); !os.IsNotExist(err) {
		t.Fatalf("setup token remains after completion: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "setup_workflow.yml")); !os.IsNotExist(err) {
		t.Fatalf("setup workflow state remains after completion: %v", err)
	}
	if required, err := service.SetupRequired(); err != nil || required {
		t.Fatalf("SetupRequired after completion = (%v, %v)", required, err)
	}
	apiRequest := httptest.NewRequest("GET", "/api/v1/server/administration/steward/profile", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	if principal, ok := service.AuthenticateAPI(apiRequest); !ok || principal.ID != adminID {
		t.Fatalf("setup API token authentication = (%#v, %v)", principal, ok)
	}
	configData, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(configData), "app_name: Mail Admin") || !strings.Contains(string(configData), "enabled: true") {
		t.Fatalf("setup configuration was not persisted: %s", configData)
	}
}

func assertSetupWorkflowStep(t *testing.T, service *Service, token string, want int) {
	t.Helper()
	step, err := service.SetupWorkflowStep(token)
	if err != nil || step != want {
		t.Fatalf("SetupWorkflowStep() = (%d, %v), want (%d, nil)", step, err, want)
	}
}

func newSetupWorkflowFixture(t *testing.T) (*Service, *database.DB, string, string) {
	t.Helper()
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	cfg := &config.Config{}
	cfg.Server.AppName = "postelyra"
	cfg.Server.Timezone = "UTC"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	const setupToken = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(setupToken))
	if err := os.WriteFile(filepath.Join(directory, "setup_token.txt"), []byte(hex.EncodeToString(digest[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	service, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return service, db, directory, setupToken
}
