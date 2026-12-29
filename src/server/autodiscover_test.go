package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestVersionedAPIRootMatchesAutodiscoverAndRedirectsTrailingSlash(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.test,mail.example.test,second.example.test")

	s := testServer()
	s.cfg.Server.Update.CLIMinVersion = "1.2.3"
	root := httptest.NewRecorder()
	rootRequest := httptest.NewRequest(http.MethodGet, "http://request.example.test/api/v1", nil)
	rootRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(root, rootRequest)
	discovery := httptest.NewRecorder()
	discoveryRequest := httptest.NewRequest(http.MethodGet, "http://request.example.test/api/autodiscover", nil)
	discoveryRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(discovery, discoveryRequest)
	if root.Code != http.StatusOK || discovery.Code != http.StatusOK {
		t.Fatalf("root/discovery statuses = %d/%d", root.Code, discovery.Code)
	}
	var rootBody, discoveryBody map[string]any
	if err := json.Unmarshal(root.Body.Bytes(), &rootBody); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(discovery.Body.Bytes(), &discoveryBody); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rootBody, discoveryBody) {
		t.Fatalf("API root and autodiscover differ: root=%s discovery=%s", root.Body.String(), discovery.Body.String())
	}
	data, _ := rootBody["data"].(map[string]any)
	apiInfo, _ := data["api"].(map[string]any)
	if data["name"] != "postelyra" || apiInfo["current_version"] != "v1" || data["cli_min_version"] != "1.2.3" {
		t.Fatalf("discovery data = %#v", data)
	}
	if versions, exists := data["agent_versions"].(map[string]any); !exists || len(versions) != 0 {
		t.Fatalf("empty agent release inventory = %#v, want an empty object", data["agent_versions"])
	}
	if minimum, exists := data["agent_min_version"]; !exists || minimum != "" {
		t.Fatalf("agent minimum version = %#v, want the configured empty minimum", minimum)
	}
	wantURLs := []any{"http://request.example.test", "http://mail.example.test", "http://second.example.test"}
	if !reflect.DeepEqual(data["urls"], wantURLs) {
		t.Fatalf("discovery urls = %#v, want %#v", data["urls"], wantURLs)
	}

	trailing := httptest.NewRecorder()
	s.router.ServeHTTP(trailing, httptest.NewRequest(http.MethodGet, "http://request.example.test/api/v1/", nil))
	if trailing.Code != http.StatusMovedPermanently || trailing.Header().Get("Location") != "/api/v1" {
		t.Fatalf("trailing API root = %d location %q", trailing.Code, trailing.Header().Get("Location"))
	}
}

func TestClientReleaseVersionsRequireMatchingManifestChecksums(t *testing.T) {
	directory := t.TempDir()
	binary := []byte("release binary")
	checksum := sha256.Sum256(binary)
	filename := "postelyra-cli-linux-amd64"
	if err := os.WriteFile(filepath.Join(directory, filename), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := hex.EncodeToString(checksum[:]) + "  " + filename + "\n"
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	versions := readClientReleaseVersions(directory, "postelyra-cli-")
	if versions["linux-amd64"]["version"] != "1.2.3" || versions["linux-amd64"]["sha256"] != hex.EncodeToString(checksum[:]) {
		t.Fatalf("published client versions = %#v", versions)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(strings.Repeat("0", sha256.Size*2)+"  "+filename+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if mismatched := readClientReleaseVersions(directory, "postelyra-cli-"); len(mismatched) != 0 {
		t.Fatalf("checksum mismatch was published: %#v", mismatched)
	}
}

func TestGraphQLAPIRootFieldUsesDiscoveryResponse(t *testing.T) {
	s := testServer()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ apiRoot { name api { currentVersion } } }"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"postelyra"`) || !strings.Contains(response.Body.String(), `"currentVersion":"v1"`) {
		t.Fatalf("API root GraphQL field = %d %s", response.Code, response.Body.String())
	}
}
