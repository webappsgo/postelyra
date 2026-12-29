package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var safeConstraintIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (db *DB) migrateCustomDomainAuditSchema() error {
	if db == nil || db.usersStore == nil {
		return errors.New("users database is unavailable")
	}
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	columns, err := db.customDomainAuditColumns(ctx)
	if err != nil {
		return fmt.Errorf("inspect custom-domain audit columns: %w", err)
	}
	if err := db.ensureCustomDomainAuditArchiveSubjectRef(ctx); err != nil {
		return fmt.Errorf("custom-domain audit archive subject reference: %w", err)
	}
	if db.driver == "sqlite" || db.driver == "libsql" || db.driver == "turso" {
		return db.migrateSQLiteCustomDomainAudit(ctx, columns)
	}
	return db.migrateRemoteCustomDomainAudit(ctx, columns)
}

func (db *DB) ensureCustomDomainAuditArchiveSubjectRef(ctx context.Context) error {
	columns := make(map[string]bool)
	if err := db.usersStore.Read(ctx, func(query ReadQuerier) (readErr error) {
		rows, err := query.QueryContext(ctx, `SELECT * FROM custom_domain_audit_archive WHERE 1=0`)
		if err != nil {
			return err
		}
		defer func() { readErr = errors.Join(readErr, rows.Close()) }()
		names, err := rows.Columns()
		if err != nil {
			return err
		}
		for _, name := range names {
			columns[strings.ToLower(name)] = true
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	if columns["subject_ref"] {
		return nil
	}
	columnType := "TEXT NULL"
	if db.driver == "sqlserver" || db.driver == "mssql" {
		columnType = "NVARCHAR(128) NULL"
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE custom_domain_audit_archive ADD subject_ref `+columnType); err != nil {
			return fmt.Errorf("add retained custom-domain audit subject reference: %w", err)
		}
		return nil
	})
}

func (db *DB) customDomainAuditColumns(ctx context.Context) (map[string]bool, error) {
	columns := make(map[string]bool)
	err := db.usersStore.Read(ctx, func(query ReadQuerier) (readErr error) {
		rows, err := query.QueryContext(ctx, `SELECT * FROM custom_domain_audit WHERE 1=0`)
		if err != nil {
			return err
		}
		defer func() { readErr = errors.Join(readErr, rows.Close()) }()
		names, err := rows.Columns()
		if err != nil {
			return err
		}
		for _, name := range names {
			columns[strings.ToLower(name)] = true
		}
		return rows.Err()
	})
	return columns, err
}

func (db *DB) migrateSQLiteCustomDomainAudit(ctx context.Context, columns map[string]bool) error {
	physical := "custom_domain_audit"
	domainTable := "custom_domains"
	if mapped := remoteTableNames(db.driver); mapped != nil {
		if mapped[physical] != "" {
			physical = mapped[physical]
		}
		if mapped[domainTable] != "" {
			domainTable = mapped[domainTable]
		}
	}
	var domainNullable, noAction bool
	err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `PRAGMA table_info("`+physical+`")`)
		if err != nil {
			return err
		}
		found := false
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				return errors.Join(err, rows.Close())
			}
			if strings.EqualFold(name, "domain_id") {
				domainNullable, found = notNull == 0, true
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if !found {
			return errors.New("custom_domain_audit.domain_id is missing")
		}
		foreignKeys, err := query.QueryContext(ctx, `PRAGMA foreign_key_list("`+physical+`")`)
		if err != nil {
			return err
		}
		for foreignKeys.Next() {
			var id, seq int
			var table, from, to, onUpdate, onDelete, match string
			if err := foreignKeys.Scan(&id, &seq, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
				return errors.Join(err, foreignKeys.Close())
			}
			if strings.EqualFold(from, "domain_id") && strings.EqualFold(table, domainTable) {
				noAction = strings.EqualFold(onDelete, "NO ACTION")
			}
		}
		return errors.Join(foreignKeys.Err(), foreignKeys.Close())
	})
	if err != nil {
		return fmt.Errorf("inspect custom-domain audit constraints: %w", err)
	}
	nameNotNull := false
	err = db.usersStore.Read(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `PRAGMA table_info("`+physical+`")`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				return err
			}
			if strings.EqualFold(name, "domain_name") {
				nameNotNull = notNull == 1
			}
		}
		return errors.Join(rows.Err(), rows.Close())
	})
	if err != nil {
		return fmt.Errorf("inspect custom-domain audit name snapshot: %w", err)
	}
	if columns["domain_name"] && columns["subject_ref"] && nameNotNull && domainNullable && noAction {
		return nil
	}
	if db.driver == "sqlite" {
		if _, err := db.usersStore.createSQLiteMigrationBackup(ctx); err != nil {
			return fmt.Errorf("snapshot database before custom-domain audit migration: %w", err)
		}
	} else {
		backupTable := fmt.Sprintf("custom_domain_audit_premigration_%s", time.Now().UTC().Format("20060102T150405Z"))
		if err := db.createRemoteAuditSnapshot(ctx, backupTable); err != nil {
			return err
		}
	}
	migrate := func(tx *sql.Tx) error {
		var before int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM custom_domain_audit`).Scan(&before); err != nil {
			return err
		}
		indexRows, err := tx.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE type IN ('index','trigger') AND tbl_name=? AND sql IS NOT NULL ORDER BY type,name`, physical)
		if err != nil {
			return err
		}
		var indexes []string
		for indexRows.Next() {
			var statement string
			if err := indexRows.Scan(&statement); err != nil {
				return errors.Join(err, indexRows.Close())
			}
			indexes = append(indexes, statement)
		}
		if err := errors.Join(indexRows.Err(), indexRows.Close()); err != nil {
			return err
		}
		tableName := "custom_domain_audit_replacement"
		if mapped := remoteTableNames(db.driver); mapped != nil && mapped["custom_domain_audit"] != "" {
			tableName = mapped["custom_domain_audit"] + "_replacement"
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE `+tableName+` (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain_id INTEGER REFERENCES `+domainTable+`(id) ON DELETE NO ACTION,
			domain_name TEXT NOT NULL,
			subject_ref TEXT,
			action TEXT NOT NULL,
			actor_type TEXT NOT NULL,
			actor_id INTEGER,
			details TEXT,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`); err != nil {
			return fmt.Errorf("create normalized custom-domain audit table: %w", err)
		}
		nameExpr := `COALESCE(NULLIF(a.domain_name,''),d.domain,'[domain name unavailable]')`
		if !columns["domain_name"] {
			nameExpr = `COALESCE(d.domain,'[domain name unavailable]')`
		}
		subjectExpr := `NULL`
		if columns["subject_ref"] {
			subjectExpr = `a.subject_ref`
		}
		statement := `INSERT INTO ` + tableName + `(id,domain_id,domain_name,subject_ref,action,actor_type,actor_id,details,created_at)
			SELECT a.id,a.domain_id,` + nameExpr + `,` + subjectExpr + `,a.action,a.actor_type,a.actor_id,a.details,a.created_at
			FROM custom_domain_audit a LEFT JOIN custom_domains d ON d.id=a.domain_id`
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("copy custom-domain audit rows: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE custom_domain_audit`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+tableName+` RENAME TO `+physical); err != nil {
			return err
		}
		for _, statement := range indexes {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("restore custom-domain audit index: %w", err)
			}
		}
		var after int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM custom_domain_audit`).Scan(&after); err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("custom-domain audit row count changed during migration: before=%d after=%d", before, after)
		}
		fkRows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check("`+physical+`")`)
		if err != nil {
			return err
		}
		if fkRows.Next() {
			return errors.Join(errors.New("custom-domain audit migration left a foreign-key violation"), fkRows.Close())
		}
		return errors.Join(fkRows.Err(), fkRows.Close())
	}
	if db.driver == "sqlite" {
		return db.usersStore.writeSQLiteSchemaTransaction(ctx, migrate)
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, migrate)
}

func (db *DB) createRemoteAuditSnapshot(ctx context.Context, table string) error {
	if !premigrationTableName.MatchString(table) {
		return errors.New("invalid custom-domain audit snapshot name")
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		var before, after int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM custom_domain_audit`).Scan(&before); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE `+table+` AS SELECT * FROM custom_domain_audit`); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&after); err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("custom-domain audit snapshot row count mismatch: before=%d after=%d", before, after)
		}
		return nil
	})
}

func (db *DB) migrateRemoteCustomDomainAudit(ctx context.Context, columns map[string]bool) error {
	canonical, err := db.remoteCustomDomainAuditCanonical(ctx)
	if err != nil {
		return fmt.Errorf("inspect remote custom-domain audit constraints: %w", err)
	}
	if canonical {
		return nil
	}
	if db.driver == "libsql" || db.driver == "turso" {
		name := fmt.Sprintf("custom_domain_audit_premigration_%s", time.Now().UTC().Format("20060102T150405Z"))
		if err := db.createRemoteAuditSnapshot(ctx, name); err != nil {
			return fmt.Errorf("snapshot custom-domain audit before migration: %w", err)
		}
	}
	auditTable := "custom_domain_audit"
	domainTable := "custom_domains"
	if mapped := remoteTableNames(db.driver); mapped != nil {
		if mapped[auditTable] != "" {
			auditTable = mapped[auditTable]
		}
		if mapped[domainTable] != "" {
			domainTable = mapped[domainTable]
		}
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		if !columns["domain_name"] {
			addType := "TEXT NULL"
			if db.driver == "sqlserver" || db.driver == "mssql" {
				addType = "NVARCHAR(MAX) NULL"
			}
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+auditTable+` ADD domain_name `+addType); err != nil {
				return fmt.Errorf("add custom-domain audit name snapshot: %w", err)
			}
		}
		if !columns["subject_ref"] {
			addType := "TEXT NULL"
			if db.driver == "sqlserver" || db.driver == "mssql" {
				addType = "NVARCHAR(128) NULL"
			}
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+auditTable+` ADD subject_ref `+addType); err != nil {
				return fmt.Errorf("add custom-domain audit subject reference: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE `+auditTable+` SET domain_name=COALESCE(NULLIF(domain_name,''),(SELECT d.domain FROM `+domainTable+` d WHERE d.id=`+auditTable+`.domain_id),'[domain name unavailable]') WHERE domain_name IS NULL OR domain_name=''`); err != nil {
			return fmt.Errorf("backfill custom-domain audit name snapshots: %w", err)
		}
		foreignKeys, err := db.remoteCustomDomainAuditForeignKeys(ctx, tx)
		if err != nil {
			return err
		}
		for _, name := range foreignKeys {
			if !safeConstraintIdentifier.MatchString(name) {
				return fmt.Errorf("unsafe custom-domain audit foreign-key name %q", name)
			}
			var statement string
			switch db.driver {
			case "mysql", "mariadb":
				statement = "ALTER TABLE " + auditTable + " DROP FOREIGN KEY `" + name + "`"
			case "sqlserver", "mssql":
				statement = `ALTER TABLE ` + auditTable + ` DROP CONSTRAINT [` + name + `]`
			default:
				statement = `ALTER TABLE ` + auditTable + ` DROP CONSTRAINT "` + name + `"`
			}
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("drop legacy custom-domain audit foreign key %s: %w", name, err)
			}
		}
		var alter string
		switch db.driver {
		case "mysql", "mariadb":
			alter = `ALTER TABLE ` + auditTable + ` MODIFY COLUMN domain_id BIGINT NULL, MODIFY COLUMN domain_name TEXT NOT NULL`
		case "sqlserver", "mssql":
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+auditTable+` ALTER COLUMN domain_id BIGINT NULL`); err != nil {
				return fmt.Errorf("allow detached custom-domain audit rows: %w", err)
			}
			alter = `ALTER TABLE ` + auditTable + ` ALTER COLUMN domain_name NVARCHAR(MAX) NOT NULL`
		default:
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+auditTable+` ALTER COLUMN domain_id DROP NOT NULL`); err != nil {
				return fmt.Errorf("allow detached custom-domain audit rows: %w", err)
			}
			alter = `ALTER TABLE ` + auditTable + ` ALTER COLUMN domain_name SET NOT NULL`
		}
		if _, err := tx.ExecContext(ctx, alter); err != nil {
			return fmt.Errorf("normalize custom-domain audit nullability: %w", err)
		}
		constraint := "fk_custom_domain_audit_domain"
		switch db.driver {
		case "mysql", "mariadb":
			alter = `ALTER TABLE ` + auditTable + ` ADD CONSTRAINT ` + constraint + ` FOREIGN KEY (domain_id) REFERENCES ` + domainTable + `(id) ON DELETE NO ACTION`
		case "sqlserver", "mssql":
			alter = `ALTER TABLE ` + auditTable + ` ADD CONSTRAINT [` + constraint + `] FOREIGN KEY (domain_id) REFERENCES ` + domainTable + `(id) ON DELETE NO ACTION`
		default:
			alter = `ALTER TABLE ` + auditTable + ` ADD CONSTRAINT "` + constraint + `" FOREIGN KEY (domain_id) REFERENCES ` + domainTable + `(id) ON DELETE NO ACTION`
		}
		if _, err := tx.ExecContext(ctx, alter); err != nil {
			return fmt.Errorf("create normalized custom-domain audit foreign key: %w", err)
		}
		return nil
	})
}

func (db *DB) remoteCustomDomainAuditCanonical(ctx context.Context) (bool, error) {
	table := "custom_domain_audit"
	if mapped := remoteTableNames(db.driver); mapped != nil && mapped[table] != "" {
		table = mapped[table]
	}
	var columnsQuery, actionQuery string
	switch db.driver {
	case "mysql", "mariadb":
		columnsQuery = `SELECT column_name,is_nullable FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='` + table + `' AND column_name IN ('domain_id','domain_name','subject_ref')`
		actionQuery = `SELECT delete_rule FROM information_schema.referential_constraints WHERE constraint_schema=DATABASE() AND table_name='` + table + `' AND constraint_name='fk_custom_domain_audit_domain'`
	case "sqlserver", "mssql":
		columnsQuery = `SELECT COLUMN_NAME,IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=SCHEMA_NAME() AND TABLE_NAME='` + table + `' AND COLUMN_NAME IN ('domain_id','domain_name','subject_ref')`
		actionQuery = `SELECT delete_referential_action_desc FROM sys.foreign_keys WHERE name='fk_custom_domain_audit_domain' AND parent_object_id=OBJECT_ID('` + table + `')`
	default:
		columnsQuery = `SELECT column_name,is_nullable FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='` + table + `' AND column_name IN ('domain_id','domain_name','subject_ref')`
		actionQuery = `SELECT delete_rule FROM information_schema.referential_constraints WHERE constraint_schema=current_schema() AND constraint_name='fk_custom_domain_audit_domain'`
	}
	nullable, nameRequired, subjectColumnPresent := false, false, false
	err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, columnsQuery)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name, isNullable string
			if err := rows.Scan(&name, &isNullable); err != nil {
				return errors.Join(err, rows.Close())
			}
			if strings.EqualFold(name, "domain_id") {
				nullable = strings.EqualFold(isNullable, "YES")
			}
			if strings.EqualFold(name, "domain_name") {
				nameRequired = strings.EqualFold(isNullable, "NO")
			}
			if strings.EqualFold(name, "subject_ref") {
				subjectColumnPresent = true
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		return nil
	})
	if err != nil || !nullable || !nameRequired {
		return false, err
	}
	var deleteRule string
	if err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, actionQuery).Scan(&deleteRule)
	}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return subjectColumnPresent && (strings.EqualFold(deleteRule, "NO ACTION") || strings.EqualFold(deleteRule, "NO_ACTION")), nil
}

func (db *DB) remoteCustomDomainAuditForeignKeys(ctx context.Context, tx *sql.Tx) (names []string, resultErr error) {
	auditTable := "custom_domain_audit"
	domainTable := "custom_domains"
	if mapped := remoteTableNames(db.driver); mapped != nil {
		if mapped[auditTable] != "" {
			auditTable = mapped[auditTable]
		}
		if mapped[domainTable] != "" {
			domainTable = mapped[domainTable]
		}
	}
	var query string
	switch db.driver {
	case "mysql", "mariadb":
		query = `SELECT DISTINCT k.constraint_name FROM information_schema.key_column_usage k WHERE k.table_schema=DATABASE() AND k.table_name='` + auditTable + `' AND k.column_name='domain_id' AND k.referenced_table_name='` + domainTable + `'`
	case "sqlserver", "mssql":
		query = `SELECT DISTINCT fk.name FROM sys.foreign_keys fk JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id=fk.object_id JOIN sys.tables src ON src.object_id=fk.parent_object_id JOIN sys.columns sc ON sc.object_id=src.object_id AND sc.column_id=fkc.parent_column_id JOIN sys.tables dst ON dst.object_id=fk.referenced_object_id WHERE src.name='` + auditTable + `' AND dst.name='` + domainTable + `' AND sc.name='domain_id'`
	default:
		query = `SELECT DISTINCT tc.constraint_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage k ON k.constraint_name=tc.constraint_name AND k.table_schema=tc.table_schema JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name=tc.constraint_name AND ccu.constraint_schema=tc.constraint_schema WHERE tc.table_schema=current_schema() AND tc.table_name='` + auditTable + `' AND tc.constraint_type='FOREIGN KEY' AND k.column_name='domain_id' AND ccu.table_name='` + domainTable + `'`
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("inspect custom-domain audit foreign keys: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
