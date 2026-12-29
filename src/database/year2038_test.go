package database

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	libsql "github.com/tursodatabase/libsql-client-go/libsql"
)

func TestYear2038RoundTripOnEveryConfiguredDriver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "year2038.db")
	drivers := []struct {
		name     string
		driver   string
		env      string
		tokenEnv string
		dsn      string
	}{
		{name: "sqlite", driver: "sqlite", dsn: path},
		{name: "libsql_local", driver: "libsql", dsn: (&url.URL{Scheme: "file", Path: path + ".libsql"}).String()},
		{name: "libsql_remote", driver: "libsql", env: "POSTELYRA_TEST_LIBSQL_DSN", tokenEnv: "POSTELYRA_TEST_LIBSQL_TOKEN"},
		{name: "pgx", driver: "pgx", env: "POSTELYRA_TEST_PGX_DSN"},
		{name: "mysql", driver: "mysql", env: "POSTELYRA_TEST_MYSQL_DSN"},
		{name: "sqlserver", driver: "sqlserver", env: "POSTELYRA_TEST_SQLSERVER_DSN"},
	}
	requireAll := os.Getenv("POSTELYRA_REQUIRE_REMOTE_DB_MATRIX") == "1"
	for _, item := range drivers {
		dsn := item.dsn
		if item.env != "" {
			dsn = strings.TrimSpace(os.Getenv(item.env))
			if dsn == "" {
				if requireAll {
					t.Errorf("%s is required; set %s", item.name, item.env)
				} else {
					t.Logf("skipping %s round-trip; %s is unset", item.name, item.env)
				}
				continue
			}
		}
		token := ""
		if item.tokenEnv != "" {
			token = os.Getenv(item.tokenEnv)
		}
		t.Run(item.name, func(t *testing.T) {
			roundTripYear2038Values(t, item.driver, dsn, token)
		})
	}
}

func roundTripYear2038Values(t *testing.T, driver, dsn, token string) {
	t.Helper()
	var conn *sql.DB
	var err error
	if driver == "libsql" {
		options := []libsql.Option{}
		if token != "" {
			options = append(options, libsql.WithAuthToken(token))
		}
		connector, connectorErr := libsql.NewConnector(dsn, options...)
		if connectorErr != nil {
			t.Fatal("invalid libSQL test connection")
		}
		conn = openMeasuredConnector(driver, connector)
	} else {
		if driver == "mysql" {
			mysqlConfig, parseErr := mysql.ParseDSN(dsn)
			if parseErr != nil {
				t.Fatal("invalid MySQL test DSN")
			}
			mysqlConfig.ParseTime = true
			mysqlConfig.Loc = time.UTC
			dsn = mysqlConfig.FormatDSN()
		}
		conn, err = openMeasuredDB(driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var pingErr error
	for attempt := 0; attempt < 5; attempt++ {
		pingCtx, pingCancel := context.WithTimeout(ctx, 2*time.Second)
		pingErr = conn.PingContext(pingCtx)
		pingCancel()
		if pingErr == nil {
			break
		}
		if attempt < 4 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if pingErr != nil {
		t.Fatalf("%s database is unavailable for the round-trip test", driver)
	}
	db := &DB{driver: driver}
	table := "postelyra_year2038_roundtrip"
	if _, err := conn.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = conn.Exec("DROP TABLE IF EXISTS " + table) })
	statement := fmt.Sprintf("CREATE TABLE %s (epoch_seconds INTEGER NOT NULL, happened_at TIMESTAMP NOT NULL, text_timestamp TEXT NOT NULL)", table)
	store := &Store{writeDB: conn, sqlite: driver == "sqlite"}
	if err := db.execSchema(store, statement); err != nil {
		t.Fatalf("create round-trip table: %v", err)
	}
	assertYear2038SchemaTypes(t, ctx, conn, db, driver, table)
	if os.Getenv("POSTELYRA_TEST_VERIFY_TABLE_PREFIX") == "1" {
		assertAppSecretsTableMapping(t, ctx, conn, db, driver)
		assertDeliveryViewsTableMapping(t, ctx, conn, db, driver)
	}
	values := []time.Time{
		time.Date(2038, time.January, 19, 3, 14, 7, 0, time.UTC),
		time.Date(2038, time.January, 19, 3, 14, 8, 0, time.UTC),
		time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
	}
	for _, expected := range values {
		t.Run(expected.Format("2006-01-02"), func(t *testing.T) {
			textValue := expected.Format(time.RFC3339)
			if _, err := conn.ExecContext(ctx, db.bind("INSERT INTO "+table+" (epoch_seconds,happened_at,text_timestamp) VALUES (?,?,?)"), expected.Unix(), expected, textValue); err != nil {
				t.Fatalf("insert %s: %v", expected, err)
			}
			var gotEpoch int64
			var gotTimestamp time.Time
			var gotTextTimestamp string
			if err := conn.QueryRowContext(ctx, db.bind("SELECT epoch_seconds,happened_at,text_timestamp FROM "+table+" WHERE epoch_seconds=?"), expected.Unix()).Scan(&gotEpoch, &gotTimestamp, &gotTextTimestamp); err != nil {
				t.Fatalf("read %s: %v", expected, err)
			}
			if gotEpoch != expected.Unix() || !gotTimestamp.UTC().Equal(expected) {
				t.Fatalf("round trip got epoch=%d timestamp=%s; want epoch=%d timestamp=%s", gotEpoch, gotTimestamp.UTC(), expected.Unix(), expected)
			}
			parsedText, err := time.Parse(time.RFC3339Nano, gotTextTimestamp)
			if err != nil || !parsedText.UTC().Equal(expected) || !strings.HasSuffix(gotTextTimestamp, "Z") {
				t.Fatalf("text timestamp round trip got %q, parse error %v, want %sZ", gotTextTimestamp, err, expected.Format("2006-01-02T15:04:05"))
			}
		})
	}
}

func assertAppSecretsTableMapping(t *testing.T, ctx context.Context, conn *sql.DB, db *DB, driver string) {
	t.Helper()
	table := "app_secrets"
	statement := "CREATE TABLE app_secrets (name VARCHAR(255) NOT NULL PRIMARY KEY, value TEXT NOT NULL)"
	if driver == "sqlserver" {
		statement = "CREATE TABLE app_secrets (name NVARCHAR(255) NOT NULL PRIMARY KEY, value NVARCHAR(MAX) NOT NULL)"
	}
	if _, err := conn.ExecContext(ctx, statement); err != nil {
		t.Fatalf("create mapped app_secrets table: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(cleanupCtx, "DROP TABLE IF EXISTS "+table); err != nil {
			t.Errorf("drop temporary mapped app_secrets table: %v", err)
		}
	})
	if _, err := conn.ExecContext(ctx, db.bind("INSERT INTO app_secrets(name,value) VALUES(?,?)"), "mapping-check", "stored"); err != nil {
		t.Fatalf("insert through the logical app_secrets name: %v", err)
	}
	var value string
	if err := conn.QueryRowContext(ctx, db.bind("SELECT value FROM app_secrets WHERE name=?"), "mapping-check").Scan(&value); err != nil {
		t.Fatalf("read through the logical app_secrets name: %v", err)
	}
	if value != "stored" {
		t.Fatalf("logical app_secrets read returned %q, want stored", value)
	}
	physical := remoteTableNames(driver)["app_secrets"]
	if physical == "" {
		physical = "app_secrets"
	}
	var count int
	var query string
	switch driver {
	case "sqlite", "libsql":
		query = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?"
	case "pgx":
		query = "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE schemaname=current_schema() AND tablename=?"
	case "sqlserver":
		query = "SELECT COUNT(*) FROM sys.tables WHERE name=?"
	case "mysql":
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?"
	}
	if err := conn.QueryRowContext(ctx, db.bind(query), physical).Scan(&count); err != nil {
		t.Fatalf("verify physical app_secrets table name: %v", err)
	}
	if count != 1 {
		t.Fatalf("physical app_secrets table count for %q = %d, want 1", physical, count)
	}
}

func assertDeliveryViewsTableMapping(t *testing.T, ctx context.Context, conn *sql.DB, db *DB, driver string) {
	t.Helper()
	statement := `CREATE TABLE delivery_views (
		id_hash VARCHAR(255) NOT NULL PRIMARY KEY,
		owner_type VARCHAR(255) NOT NULL,
		owner_id BIGINT NOT NULL,
		value_enc TEXT NOT NULL,
		page_path VARCHAR(255) NOT NULL,
		expires_at BIGINT NOT NULL
	)`
	if driver == "sqlserver" {
		statement = `CREATE TABLE delivery_views (
			id_hash NVARCHAR(255) NOT NULL PRIMARY KEY,
			owner_type NVARCHAR(255) NOT NULL,
			owner_id BIGINT NOT NULL,
			value_enc NVARCHAR(MAX) NOT NULL,
			page_path NVARCHAR(255) NOT NULL,
			expires_at BIGINT NOT NULL
		)`
	}
	if _, err := conn.ExecContext(ctx, statement); err != nil {
		t.Fatalf("create mapped delivery_views table: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(cleanupCtx, "DROP TABLE IF EXISTS delivery_views"); err != nil {
			t.Errorf("drop mapped delivery_views table: %v", err)
		}
	})
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin delivery_views persistence transaction: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, db.bind(`INSERT INTO delivery_views(id_hash,owner_type,owner_id,value_enc,page_path,expires_at) VALUES(?,?,?,?,?,?)`),
		"mapping-check", "admin", int64(7), "enc:v1:stored", "/admin/security/tokens", int64(253402300799))
	if err != nil {
		t.Fatalf("insert through the logical delivery_views name: %v", err)
	}
	var encrypted, pagePath string
	var ownerID, expiresAt int64
	err = tx.QueryRowContext(ctx, db.bind(`SELECT value_enc,page_path,owner_id,expires_at FROM delivery_views WHERE id_hash=? AND owner_type=?`), "mapping-check", "admin").Scan(&encrypted, &pagePath, &ownerID, &expiresAt)
	if err != nil {
		t.Fatalf("read through the logical delivery_views name: %v", err)
	}
	if encrypted != "enc:v1:stored" || pagePath != "/admin/security/tokens" || ownerID != 7 || expiresAt != 253402300799 {
		t.Fatalf("logical delivery_views read returned value=%q path=%q owner=%d expiry=%d", encrypted, pagePath, ownerID, expiresAt)
	}
	if _, err := tx.ExecContext(ctx, db.bind(`DELETE FROM delivery_views WHERE id_hash=? AND owner_type=? AND owner_id=? AND page_path=?`), "mapping-check", "admin", int64(7), "/admin/security/tokens"); err != nil {
		t.Fatalf("consume through the logical delivery_views name: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit delivery_views consume transaction: %v", err)
	}
	var count int
	if err := conn.QueryRowContext(ctx, db.bind("SELECT COUNT(*) FROM delivery_views WHERE id_hash=?"), "mapping-check").Scan(&count); err != nil {
		t.Fatalf("verify delivery_views consume: %v", err)
	}
	if count != 0 {
		t.Fatalf("delivery_views consume left %d rows, want 0", count)
	}
	physical := remoteTableNames(driver)["delivery_views"]
	if physical == "" {
		physical = "delivery_views"
	}
	var query string
	var queryArgs []any
	switch driver {
	case "sqlite":
		query = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?"
		queryArgs = []any{physical}
	case "libsql":
		query = "SELECT COUNT(*) FROM " + physical
	case "pgx":
		query = "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE schemaname=current_schema() AND tablename=?"
		queryArgs = []any{physical}
	case "sqlserver":
		query = "SELECT COUNT(*) FROM sys.tables WHERE name=?"
		queryArgs = []any{physical}
	case "mysql":
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?"
		queryArgs = []any{physical}
	}
	if err := conn.QueryRowContext(ctx, db.bind(query), queryArgs...).Scan(&count); err != nil {
		t.Fatalf("verify physical delivery_views table name: %v", err)
	}
	wantCount := 1
	if driver == "libsql" {
		wantCount = 0
	}
	if count != wantCount {
		t.Fatalf("physical delivery_views check for %q = %d, want %d", physical, count, wantCount)
	}
}

func assertYear2038SchemaTypes(t *testing.T, ctx context.Context, conn *sql.DB, db *DB, driver, table string) {
	t.Helper()
	wantEpoch, wantTimestamp, wantText := "INTEGER", "TIMESTAMP", "text"
	switch driver {
	case "pgx":
		wantEpoch, wantTimestamp = "bigint", "timestamp with time zone"
	case "mysql":
		wantEpoch, wantTimestamp = "bigint", "datetime"
	case "sqlserver":
		wantEpoch, wantTimestamp, wantText = "bigint", "datetime2", "nvarchar"
	}
	if driver == "sqlite" || driver == "libsql" {
		rows, err := conn.QueryContext(ctx, "PRAGMA table_info("+table+")")
		if err != nil {
			t.Fatalf("read schema types: %v", err)
		}
		defer func() {
			if err := rows.Close(); err != nil {
				t.Errorf("close schema type rows: %v", err)
			}
		}()
		columnTypes := make(map[string]string, 3)
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				t.Fatalf("scan schema type: %v", err)
			}
			columnTypes[name] = strings.ToUpper(dataType)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("read schema types: %v", err)
		}
		if columnTypes["epoch_seconds"] != wantEpoch || columnTypes["happened_at"] != wantTimestamp || columnTypes["text_timestamp"] != "TEXT" {
			t.Fatalf("unexpected SQLite-compatible schema types: %#v", columnTypes)
		}
		return
	}
	var epochType, timestampType string
	query := db.bind("SELECT column_name,data_type FROM information_schema.columns WHERE table_name=? AND column_name IN ('epoch_seconds','happened_at')")
	rows, err := conn.QueryContext(ctx, query, table)
	if err != nil {
		t.Fatalf("read schema types: %v", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close schema type rows: %v", err)
		}
	}()
	for rows.Next() {
		var name, dataType string
		if err := rows.Scan(&name, &dataType); err != nil {
			t.Fatalf("scan schema type: %v", err)
		}
		if name == "epoch_seconds" {
			epochType = strings.ToLower(dataType)
		}
		if name == "happened_at" {
			timestampType = strings.ToLower(dataType)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read schema types: %v", err)
	}
	var textType string
	textQuery := db.bind("SELECT data_type FROM information_schema.columns WHERE table_name=? AND column_name='text_timestamp'")
	if err := conn.QueryRowContext(ctx, textQuery, table).Scan(&textType); err != nil {
		t.Fatalf("read text timestamp type: %v", err)
	}
	if epochType != wantEpoch || timestampType != wantTimestamp || strings.ToLower(textType) != wantText {
		t.Fatalf("unexpected %s schema types: epoch=%q timestamp=%q text=%q, want %q, %q, and %q", driver, epochType, timestampType, textType, wantEpoch, wantTimestamp, wantText)
	}
}
