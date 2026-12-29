package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestDeliveryViewRoundTripOnEveryConfiguredRemoteDriver(t *testing.T) {
	drivers := []struct {
		name     string
		env      string
		tokenEnv string
	}{
		{name: "libsql", env: "POSTELYRA_TEST_LIBSQL_DSN", tokenEnv: "POSTELYRA_TEST_LIBSQL_TOKEN"},
		{name: "pgx", env: "POSTELYRA_TEST_PGX_DSN"},
		{name: "mysql", env: "POSTELYRA_TEST_MYSQL_DSN"},
		{name: "sqlserver", env: "POSTELYRA_TEST_SQLSERVER_DSN"},
	}
	requireAll := os.Getenv("POSTELYRA_REQUIRE_REMOTE_DB_MATRIX") == "1"
	for _, item := range drivers {
		dsn := strings.TrimSpace(os.Getenv(item.env))
		if dsn == "" {
			if requireAll {
				t.Errorf("%s is required; set %s", item.name, item.env)
			} else {
				t.Logf("skipping %s delivery-view persistence; %s is unset", item.name, item.env)
			}
			continue
		}
		token := os.Getenv(item.tokenEnv)
		t.Run(item.name, func(t *testing.T) {
			assertRemoteDeliveryViewRoundTrip(t, item.name, dsn, token)
		})
	}
}

func assertRemoteDeliveryViewRoundTrip(t *testing.T, driver, dsn, token string) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Database.Driver = driver
	cfg.Server.Database.URL = dsn
	cfg.Server.Database.Token = token
	cfg.Server.Security.EncryptionKey = testServerEncryptionKey
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("connect to %s compatibility database: %v", driver, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("ensure %s compatibility schema: %v", driver, err)
	}

	firstServer := NewWithAuthenticator(cfg, db, panelTestAuth{})
	secondServer := NewWithAuthenticator(cfg, db, panelTestAuth{})
	pagePath := "/server/administration/database-compatibility/" + driver
	value := "delivery-view-compatibility-secret"
	ownerID := int64(731942)
	issued := httptest.NewRecorder()
	post := httptest.NewRequest(http.MethodPost, pagePath, nil)
	if !firstServer.storeDeliveryView(issued, post, "admin", ownerID, pagePath, value) {
		t.Fatalf("%s storeDeliveryView failed", driver)
	}
	cookies := issued.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("%s delivery cookie count = %d, want 1", driver, len(cookies))
	}
	cookie := cookies[0]
	var encrypted string
	if err := testServerStore(t, db).QueryRow(`SELECT value_enc FROM delivery_views WHERE owner_type=? AND owner_id=? AND page_path=?`, "admin", ownerID, pagePath).Scan(&encrypted); err != nil {
		t.Fatalf("%s read stored delivery view: %v", driver, err)
	}
	if !strings.HasPrefix(encrypted, "enc:v1:") || strings.Contains(encrypted, value) {
		t.Fatalf("%s delivery value is not encrypted at rest", driver)
	}

	get := func() *http.Request {
		request := httptest.NewRequest(http.MethodGet, pagePath, nil)
		request.AddCookie(cookie)
		return request
	}
	if _, ok := secondServer.consumeDeliveryView(httptest.NewRecorder(), get(), "admin", ownerID+1, pagePath); ok {
		t.Fatalf("%s delivery view was available to another owner", driver)
	}
	got, ok := secondServer.consumeDeliveryView(httptest.NewRecorder(), get(), "admin", ownerID, pagePath)
	if !ok || got != value {
		var remaining int
		if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM delivery_views WHERE owner_type=? AND owner_id=? AND page_path=?`, "admin", ownerID, pagePath).Scan(&remaining); err != nil {
			t.Fatalf("%s cross-server delivery consume = (%q, %t); inspect stored row: %v", driver, got, ok, err)
		}
		diagnosticErr := db.WriteServerWithOptions(context.Background(), &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
			var idHash string
			if err := tx.QueryRowContext(context.Background(), secondServer.profileQuery(`SELECT id_hash FROM delivery_views WHERE owner_type=? AND owner_id=? AND page_path=?`), "admin", ownerID, pagePath).Scan(&idHash); err != nil {
				return err
			}
			_, err := tx.ExecContext(context.Background(), secondServer.profileQuery(`DELETE FROM delivery_views WHERE id_hash=?`), idHash)
			return err
		})
		t.Fatalf("%s cross-server delivery consume = (%q, %t), remaining rows = %d, transaction diagnostic = %v", driver, got, ok, remaining, diagnosticErr)
	}
	if _, ok := firstServer.consumeDeliveryView(httptest.NewRecorder(), get(), "admin", ownerID, pagePath); ok {
		t.Fatalf("%s consumed delivery view could be replayed", driver)
	}
	if err := testServerStore(t, db).QueryRow(`SELECT value_enc FROM delivery_views WHERE owner_type=? AND owner_id=? AND page_path=?`, "admin", ownerID, pagePath).Scan(&encrypted); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("%s consumed delivery row remains or query failed: %v", driver, err)
	}
}

func TestAvatarMetadataAndServingOnEveryConfiguredRemoteDriver(t *testing.T) {
	drivers := []struct {
		name     string
		env      string
		tokenEnv string
	}{
		{name: "libsql", env: "POSTELYRA_TEST_LIBSQL_DSN", tokenEnv: "POSTELYRA_TEST_LIBSQL_TOKEN"},
		{name: "pgx", env: "POSTELYRA_TEST_PGX_DSN"},
		{name: "mysql", env: "POSTELYRA_TEST_MYSQL_DSN"},
		{name: "sqlserver", env: "POSTELYRA_TEST_SQLSERVER_DSN"},
	}
	for _, item := range drivers {
		dsn := strings.TrimSpace(os.Getenv(item.env))
		if dsn == "" {
			t.Logf("skipping %s avatar persistence; %s is unset", item.name, item.env)
			continue
		}
		token := os.Getenv(item.tokenEnv)
		t.Run(item.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.AdminPath = "administration"
			cfg.Server.APIVersion = "v1"
			cfg.Server.Users.Enabled = true
			cfg.Server.Security.EncryptionKey = testServerEncryptionKey
			cfg.Server.Database.DBDir = t.TempDir()
			cfg.Server.Database.Driver = item.name
			cfg.Server.Database.URL = dsn
			cfg.Server.Database.Token = token
			db, err := database.Connect(cfg)
			if err != nil {
				t.Fatalf("connect to %s compatibility database: %v", item.name, err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if err := db.EnsureSchema(); err != nil {
				t.Fatalf("ensure %s compatibility schema: %v", item.name, err)
			}
			if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO users (username,email,visibility) VALUES (?,?,?)`, "avatar-matrix-user", "avatar-matrix@example.test", "public"); err != nil {
				t.Fatalf("create %s avatar owner: %v", item.name, err)
			}
			var ownerID int64
			if err := db.ReadUsersRow(context.Background(), `SELECT id FROM users WHERE username=?`, []any{"avatar-matrix-user"}, &ownerID); err != nil {
				t.Fatalf("read %s avatar owner id: %v", item.name, err)
			}
			avatarURL := fmt.Sprintf("/uploads/avatars/user_%d_original.png", ownerID)
			if _, err := db.WriteUsersExec(context.Background(), `UPDATE users SET avatar_type='upload',avatar_url=? WHERE id=?`, avatarURL, ownerID); err != nil {
				t.Fatalf("persist %s avatar metadata: %v", item.name, err)
			}
			server := NewWithAuthenticator(cfg, db, panelTestAuth{})
			server.SetApplicationPaths(&paths.Paths{Data: t.TempDir()})
			if err := os.MkdirAll(server.avatarDirectory(), 0o700); err != nil {
				t.Fatalf("create %s avatar directory: %v", item.name, err)
			}
			variant := filepath.Join(server.avatarDirectory(), fmt.Sprintf("user_%d_64.png", ownerID))
			if err := os.WriteFile(variant, avatarTestPNG(t), 0o600); err != nil {
				t.Fatalf("write %s avatar variant: %v", item.name, err)
			}
			request := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/uploads/avatars/user_%d_64.png", ownerID), nil)
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" || response.Header().Get("Cache-Control") != "public, max-age=300" || response.Body.Len() == 0 {
				t.Fatalf("%s avatar serving: status=%d type=%q cache=%q bytes=%d", item.name, response.Code, response.Header().Get("Content-Type"), response.Header().Get("Cache-Control"), response.Body.Len())
			}
		})
	}
}
