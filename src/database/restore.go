package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// StoreKind identifies one of the independently managed database namespaces.
type StoreKind string

const (
	StoreServer StoreKind = "server"
	StoreUsers  StoreKind = "users"
)

// ApplicationSecret is an encrypted application secret imported from a backup.
type ApplicationSecret struct {
	Name      string
	Value     string
	UpdatedAt string
}

// ErrRestoreTargetPopulated indicates that application data already exists.
var ErrRestoreTargetPopulated = errors.New("restore target database already contains rows")

// HasRows reports whether a store contains application data.
func (db *DB) HasRows(ctx context.Context, kind StoreKind) (bool, error) {
	read, driver, err := db.restoreReader(kind)
	if err != nil {
		return false, err
	}
	var result bool
	err = read(ctx, func(queryer ReadQuerier) error {
		tables, err := restoreTableNames(ctx, driver, queryer)
		if err != nil {
			return err
		}
		for _, table := range tables {
			if restoreMetadataTable(table) {
				continue
			}
			query := "SELECT COUNT(*) FROM " + quoteRestoreIdentifier(table, driver)
			if table == "server_roles" {
				query += " WHERE builtin=0"
			}
			var count int64
			if err := queryer.QueryRowContext(ctx, query).Scan(&count); err != nil {
				return fmt.Errorf("count rows in %q: %w", table, err)
			}
			if count > 0 {
				result = true
				return nil
			}
		}
		return nil
	})
	return result, err
}

func restoreMetadataTable(table string) bool {
	name := strings.TrimPrefix(strings.ToLower(table), "srv_")
	return name == "config_meta" || name == "app_secrets"
}

func (db *DB) resetRestoreConfigMetadata(ctx context.Context, tx *sql.Tx) error {
	if !db.ClusterConfigEnabled() {
		return nil
	}
	_, err := tx.ExecContext(ctx, db.Bind(`DELETE FROM config_meta`))
	return err
}

func (db *DB) restoreReader(kind StoreKind) (func(context.Context, func(ReadQuerier) error) error, string, error) {
	if db == nil {
		return nil, "", errors.New("database is unavailable")
	}
	switch kind {
	case StoreServer:
		return db.ReadServer, db.Driver(), nil
	case StoreUsers:
		return db.ReadUsers, db.Driver(), nil
	default:
		return nil, "", fmt.Errorf("unknown database store %q", kind)
	}
}

// SeedSQLiteBackupDatabases copies both namespaces from an opened SQLite
// backup into an empty target, preserving the target's initialized schema.
func (db *DB) SeedSQLiteBackupDatabases(ctx context.Context, source *DB) error {
	if db == nil || source == nil || !db.Ready() || !source.Ready() {
		return errors.New("source and target database stores are required")
	}
	if source.Driver() != "sqlite" {
		return errors.New("restore source must be SQLite")
	}
	populated, err := db.HasRows(ctx, StoreServer)
	if err != nil {
		return err
	}
	if populated {
		return ErrRestoreTargetPopulated
	}
	if db.Driver() == "sqlite" {
		populated, err = db.HasRows(ctx, StoreUsers)
		if err != nil {
			return err
		}
		if populated {
			return ErrRestoreTargetPopulated
		}
	}
	if err := db.EnsureSchema(); err != nil {
		return fmt.Errorf("initialize restore target schema: %w", err)
	}
	if db.Driver() == "sqlite" {
		if err := db.seedSQLiteStore(ctx, source, StoreServer); err != nil {
			return err
		}
		return db.seedSQLiteStore(ctx, source, StoreUsers)
	}
	return db.WriteServerWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if err := db.resetRestoreConfigMetadata(ctx, tx); err != nil {
			return err
		}
		populated, err := restoreHasRowsTx(ctx, tx, db.Driver())
		if err != nil {
			return err
		}
		if populated {
			return ErrRestoreTargetPopulated
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_roles WHERE builtin=1`); err != nil {
			return fmt.Errorf("clear initialized built-in roles: %w", err)
		}
		serverTables, err := copySQLiteStore(ctx, source.serverStore, tx, db.Driver(), true)
		if err != nil {
			return fmt.Errorf("seed server database tables: %w", err)
		}
		userTables, err := copySQLiteStore(ctx, source.usersStore, tx, db.Driver())
		if err != nil {
			return fmt.Errorf("seed users database tables: %w", err)
		}
		return resetRestoreSequences(ctx, tx, db.Driver(), append(serverTables, userTables...))
	})
}

func (db *DB) seedSQLiteStore(ctx context.Context, source *DB, kind StoreKind) error {
	var targetStore, sourceStore *Store
	if kind == StoreServer {
		targetStore, sourceStore = db.serverStore, source.serverStore
	} else {
		targetStore, sourceStore = db.usersStore, source.usersStore
	}
	return targetStore.WriteWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if kind == StoreServer {
			populated, err := restoreHasRowsTx(ctx, tx, db.Driver())
			if err != nil {
				return err
			}
			if populated {
				return ErrRestoreTargetPopulated
			}
		} else {
			populated, err := restoreHasRowsTx(ctx, tx, db.Driver())
			if err != nil {
				return err
			}
			if populated {
				return ErrRestoreTargetPopulated
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM server_roles`); err != nil {
				return err
			}
		}
		if _, err := copySQLiteStore(ctx, sourceStore, tx, db.Driver()); err != nil {
			return fmt.Errorf("seed %s database tables: %w", kind, err)
		}
		return nil
	})
}

func copySQLiteStore(ctx context.Context, source *Store, target *sql.Tx, driver string, excludeSecrets ...bool) ([]string, error) {
	var tables []string
	if err := source.Read(ctx, func(queryer ReadQuerier) error {
		var err error
		tables, err = restoreTableNames(ctx, "sqlite", queryer)
		if err == nil {
			tables, err = orderRestoreTables(ctx, queryer, tables)
		}
		return err
	}); err != nil {
		return nil, err
	}
	if len(excludeSecrets) > 0 && excludeSecrets[0] {
		filtered := tables[:0]
		for _, table := range tables {
			if table != "app_secrets" {
				filtered = append(filtered, table)
			}
		}
		tables = filtered
	}
	for _, table := range tables {
		var sourceColumns []string
		if err := source.Read(ctx, func(q ReadQuerier) error {
			var err error
			sourceColumns, err = restoreColumns(ctx, q, "sqlite", table)
			return err
		}); err != nil {
			return nil, err
		}
		targetColumns, err := restoreColumns(ctx, target, driver, table)
		if err != nil {
			return nil, err
		}
		available := make(map[string]bool, len(targetColumns))
		for _, col := range targetColumns {
			available[col] = true
		}
		columns := make([]string, 0, len(sourceColumns))
		for _, col := range sourceColumns {
			if available[col] {
				columns = append(columns, col)
			}
		}
		if len(columns) == 0 {
			var count int64
			if err := source.Read(ctx, func(q ReadQuerier) error {
				return q.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+quoteRestoreIdentifier(table, "sqlite")).Scan(&count)
			}); err != nil {
				return nil, err
			}
			if count > 0 {
				return nil, fmt.Errorf("target schema has no compatible columns for %q", table)
			}
			continue
		}
		if err := copyRestoreTable(ctx, source, target, driver, table, columns); err != nil {
			return nil, err
		}
	}
	return tables, nil
}

func copyRestoreTable(ctx context.Context, source *Store, target *sql.Tx, driver, table string, columns []string) error {
	quotedSource, quotedTarget := make([]string, len(columns)), make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for i, col := range columns {
		quotedSource[i] = quoteRestoreIdentifier(col, "sqlite")
		quotedTarget[i] = quoteRestoreIdentifier(col, driver)
		if isPostgres(driver) {
			placeholders[i] = fmt.Sprintf("$%d", i+1)
		} else {
			placeholders[i] = "?"
		}
	}
	statement := "INSERT INTO " + quoteRestoreIdentifier(table, driver) + " (" + strings.Join(quotedTarget, ",") + ") VALUES (" + strings.Join(placeholders, ",") + ")"
	return source.Read(ctx, func(q ReadQuerier) error {
		rows, err := q.QueryContext(ctx, "SELECT "+strings.Join(quotedSource, ",")+" FROM "+quoteRestoreIdentifier(table, "sqlite"))
		if err != nil {
			return err
		}
		for rows.Next() {
			values, dest := make([]any, len(columns)), make([]any, len(columns))
			for i := range values {
				dest[i] = &values[i]
			}
			if err := rows.Scan(dest...); err != nil {
				return errors.Join(err, rows.Close())
			}
			if _, err := target.ExecContext(ctx, statement, values...); err != nil {
				return errors.Join(fmt.Errorf("copy table %q: %w", table, err), rows.Close())
			}
		}
		return errors.Join(rows.Err(), rows.Close())
	})
}

// ImportAppSecrets imports encrypted app secrets only when the target table is empty.
func (db *DB) ImportAppSecrets(ctx context.Context, secrets []ApplicationSecret) error {
	if db == nil || !db.HasServerStore() || len(secrets) == 0 {
		return errors.New("database and application secrets are required")
	}
	if err := db.EnsureSchema(); err != nil {
		return fmt.Errorf("prepare application secret schema: %w", err)
	}
	return db.WriteServerWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var existing int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM app_secrets").Scan(&existing); err != nil {
			return err
		}
		if existing > 0 {
			return nil
		}
		query := "INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO NOTHING"
		switch db.Driver() {
		case "mysql":
			query = "INSERT IGNORE INTO app_secrets (name,value,updated_at) VALUES (?,?,?)"
		case "pgx", "postgres", "postgresql":
			query = "INSERT INTO app_secrets (name,value,updated_at) VALUES ($1,$2,$3) ON CONFLICT(name) DO NOTHING"
		}
		seen := make(map[string]struct{}, len(secrets))
		for _, secret := range secrets {
			if strings.TrimSpace(secret.Name) == "" || secret.Value == "" || secret.UpdatedAt == "" {
				return errors.New("backup contains an incomplete application secret")
			}
			if _, ok := seen[secret.Name]; ok {
				return errors.New("backup contains duplicate application secret names")
			}
			seen[secret.Name] = struct{}{}
			if _, err := tx.ExecContext(ctx, query, secret.Name, secret.Value, secret.UpdatedAt); err != nil {
				return fmt.Errorf("insert application secret %q: %w", secret.Name, err)
			}
		}
		return nil
	})
}

type restoreQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func restoreTableNames(ctx context.Context, driver string, q restoreQueryer) ([]string, error) {
	query := ""
	switch driver {
	case "sqlite":
		query = `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	case "mysql":
		query = "SHOW TABLES"
	case "pgx", "postgres", "postgresql":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE' ORDER BY table_name`
	default:
		return nil, fmt.Errorf("unsupported database driver %q", driver)
	}
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		names = append(names, name)
	}
	return names, errors.Join(rows.Err(), rows.Close())
}

func restoreColumns(ctx context.Context, q restoreQueryer, driver, table string) ([]string, error) {
	var query string
	switch driver {
	case "sqlite":
		query = "PRAGMA table_info(" + quoteRestoreIdentifier(table, driver) + ")"
	case "mysql":
		query = "SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? ORDER BY ordinal_position"
	case "pgx", "postgres", "postgresql":
		query = "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 ORDER BY ordinal_position"
	default:
		return nil, fmt.Errorf("unsupported database driver %q", driver)
	}
	rows, err := q.QueryContext(ctx, query, func() []any {
		if driver == "sqlite" {
			return nil
		}
		return []any{table}
	}()...)
	if err != nil {
		return nil, err
	}
	var columns []string
	for rows.Next() {
		if driver == "sqlite" {
			var seq, notNull, primary int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&seq, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				return nil, errors.Join(err, rows.Close())
			}
			columns = append(columns, name)
		} else {
			var name string
			if err := rows.Scan(&name); err != nil {
				return nil, errors.Join(err, rows.Close())
			}
			columns = append(columns, name)
		}
	}
	return columns, errors.Join(rows.Err(), rows.Close())
}

func orderRestoreTables(ctx context.Context, q restoreQueryer, tables []string) ([]string, error) {
	dependencies := make(map[string]map[string]bool, len(tables))
	known := make(map[string]bool, len(tables))
	for _, name := range tables {
		known[name] = true
		dependencies[name] = make(map[string]bool)
	}
	for _, table := range tables {
		rows, err := q.QueryContext(ctx, "PRAGMA foreign_key_list("+quoteRestoreIdentifier(table, "sqlite")+")")
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, seq int
			var referenced, from, to, onUpdate, onDelete, match string
			if err := rows.Scan(&id, &seq, &referenced, &from, &to, &onUpdate, &onDelete, &match); err != nil {
				return nil, errors.Join(err, rows.Close())
			}
			if known[referenced] && referenced != table {
				dependencies[table][referenced] = true
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
	}
	ordered := make([]string, 0, len(tables))
	pending := make(map[string]bool, len(tables))
	for _, name := range tables {
		pending[name] = true
	}
	for len(pending) > 0 {
		ready := make([]string, 0)
		for name := range pending {
			blocked := false
			for dep := range dependencies[name] {
				if pending[dep] {
					blocked = true
					break
				}
			}
			if !blocked {
				ready = append(ready, name)
			}
		}
		if len(ready) == 0 {
			return nil, errors.New("SQLite backup contains a cyclic foreign-key dependency")
		}
		sort.Strings(ready)
		for _, name := range ready {
			delete(pending, name)
			ordered = append(ordered, name)
		}
	}
	return ordered, nil
}

func restoreHasRowsTx(ctx context.Context, tx *sql.Tx, driver string) (bool, error) {
	tables, err := restoreTableNames(ctx, driver, tx)
	if err != nil {
		return false, err
	}
	for _, table := range tables {
		if restoreMetadataTable(table) {
			continue
		}
		query := "SELECT COUNT(*) FROM " + quoteRestoreIdentifier(table, driver)
		if table == "server_roles" {
			query += " WHERE builtin=0"
		}
		var count int64
		if err := tx.QueryRowContext(ctx, query).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return true, nil
		}
	}
	return false, nil
}

func quoteRestoreIdentifier(value, driver string) string {
	if driver == "mysql" {
		return "`" + strings.ReplaceAll(value, "`", "``") + "`"
	}
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}
func isPostgres(driver string) bool {
	return driver == "pgx" || driver == "postgres" || driver == "postgresql"
}

func resetRestoreSequences(ctx context.Context, tx *sql.Tx, driver string, tables []string) error {
	if !isPostgres(driver) {
		return nil
	}
	seen := make(map[string]bool)
	for _, table := range tables {
		if seen[table] {
			continue
		}
		seen[table] = true
		var sequence sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT pg_get_serial_sequence($1,'id')", table).Scan(&sequence); err != nil {
			return err
		}
		if !sequence.Valid || sequence.String == "" {
			continue
		}
		var ignored any
		query := `SELECT setval($1,COALESCE(MAX(id),1),COUNT(*)>0) FROM ` + quoteRestoreIdentifier(table, driver)
		if err := tx.QueryRowContext(ctx, query, sequence.String).Scan(&ignored); err != nil {
			return fmt.Errorf("reset sequence for %q: %w", table, err)
		}
	}
	return nil
}
