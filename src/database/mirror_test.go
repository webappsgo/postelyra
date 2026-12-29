package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestRemoteMirrorEncryptsApplicationSecretsAndRejectsDegradedWrites(t *testing.T) {
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	logicalSecret := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	previousKey := base64.StdEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyzABCDEF"))
	wrappedPreviousKey, err := config.EncryptSecret(key, previousKey)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = remote.Close() })
	for _, statement := range []string{
		`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
		`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key','` + logicalSecret + `',1,'2026-01-01T00:00:00Z')`,
		`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous','` + wrappedPreviousKey + `',1,'2026-01-01T00:00:00Z')`,
		`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous_until','2035-01-01T00:00:00Z',1,'2026-01-01T00:00:00Z')`,
	} {
		if _, err := testStoreExec(remote, statement); err != nil {
			t.Fatal(err)
		}
	}
	mirror, err := openMirror(remote, "sqlite", filepath.Join(t.TempDir(), "db", "cache.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mirror.close() })
	if _, err := testStoreExec(mirror.local, `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := mirror.createJournalTriggers(ctx, "app_secrets"); err != nil {
		t.Fatal(err)
	}
	if err := mirror.syncAll(ctx); err != nil {
		t.Fatalf("initial encrypted mirror sync: %v", err)
	}
	var localValue string
	if err := testStoreQueryRow(mirror.local, `SELECT value FROM app_secrets WHERE name=?`, "cookie_signing_key").Scan(&localValue); err != nil {
		t.Fatal(err)
	}
	if len(localValue) < len("enc:v1:") || localValue[:len("enc:v1:")] != "enc:v1:" {
		t.Fatal("local mirror stored application secret without enc:v1: encryption")
	}
	plaintext, err := config.DecryptSecret(key, localValue)
	if err != nil || plaintext != logicalSecret {
		t.Fatalf("decrypt local mirror value = %q, err=%v", plaintext, err)
	}
	db := &DB{serverStore: remote, mirror: mirror, encryptionKey: key}
	mirror.mu.Lock()
	mirror.initialized = true
	mirror.mu.Unlock()
	updatedSecret := base64.StdEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyzABCDEF"))
	if err := db.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`, updatedSecret, time.Now().UTC().Format(time.RFC3339Nano), "cookie_signing_key")
		return err
	}); err != nil {
		t.Fatalf("write through application secret: %v", err)
	}
	if err := testStoreQueryRow(mirror.local, `SELECT value FROM app_secrets WHERE name=?`, "cookie_signing_key").Scan(&localValue); err != nil {
		t.Fatal(err)
	}
	plaintext, err = config.DecryptSecret(key, localValue)
	if err != nil || plaintext != updatedSecret {
		t.Fatalf("write-through mirror decrypt = %q, err=%v", plaintext, err)
	}
	logicalSecret = updatedSecret

	mirror.mu.Lock()
	mirror.degraded = true
	mirror.mu.Unlock()
	var logical string
	if err := db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{"cookie_signing_key"}, &logical); err != nil || logical != logicalSecret {
		t.Fatalf("degraded logical application secret = %q, err=%v", logical, err)
	}
	loaded, err := db.EnsureAppSecret("cookie_signing_key")
	if err != nil || base64.StdEncoding.EncodeToString(loaded) != logicalSecret {
		t.Fatalf("EnsureAppSecret on encrypted degraded mirror = %q, err=%v", loaded, err)
	}
	if _, err := db.EnsureAppSecret("missing_secret"); err == nil {
		t.Fatal("EnsureAppSecret generated a new secret while the database was degraded")
	}
	loadedPreviousKey, available, err := db.LoadPreviousEncryptionKey(ctx, key, time.Now().UTC())
	if err != nil || !available || loadedPreviousKey != previousKey {
		t.Fatalf("degraded previous encryption key = (%q, %t, %v)", loadedPreviousKey, available, err)
	}
	if err := db.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`, "new-plaintext", time.Now().UTC().Format(time.RFC3339Nano), "cookie_signing_key")
		return err
	}); err == nil {
		t.Fatal("degraded app_secrets write unexpectedly committed")
	}
	if err := testStoreQueryRow(mirror.local, `SELECT value FROM app_secrets WHERE name=?`, "cookie_signing_key").Scan(&localValue); err != nil {
		t.Fatal(err)
	}
	if _, err := config.DecryptSecret(key, localValue); err != nil {
		t.Fatal("rejected degraded write changed the local ciphertext")
	}
	var journalCount int
	if err := testStoreQueryRow(mirror.local, `SELECT COUNT(*) FROM mirror_journal WHERE table_name='app_secrets'`).Scan(&journalCount); err != nil || journalCount != 0 {
		t.Fatalf("degraded secret journal count = %d, err=%v", journalCount, err)
	}

	if _, err := testStoreExec(remote, `UPDATE app_secrets SET value='remote-next',version=version+1,updated_at='2026-01-02T00:00:00Z' WHERE name='cookie_signing_key'`); err != nil {
		t.Fatal(err)
	}
	if err := mirror.syncIncremental(ctx); err != nil {
		t.Fatalf("incremental encrypted mirror sync: %v", err)
	}
	if err := testStoreQueryRow(mirror.local, `SELECT value FROM app_secrets WHERE name=?`, "cookie_signing_key").Scan(&localValue); err != nil {
		t.Fatal(err)
	}
	plaintext, err = config.DecryptSecret(key, localValue)
	if err != nil || plaintext != "remote-next" {
		t.Fatalf("incremental mirror decrypt = %q, err=%v", plaintext, err)
	}

	journalSecret, err := config.EncryptSecret(key, "replayed-secret")
	if err != nil {
		t.Fatal(err)
	}
	rowData, _ := json.Marshal(map[string]any{"name": "replay", "value": journalSecret, "version": int64(1), "updated_at": "2026-01-03T00:00:00Z"})
	rowKey, _ := json.Marshal(map[string]any{"name": "replay"})
	if _, err := testStoreExec(mirror.local, `INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('app_secrets',?,'insert',?,NULL,NULL,?)`, string(rowKey), string(rowData), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mirror.replayJournal(ctx, nil); err != nil {
		t.Fatalf("encrypted app secret journal replay: %v", err)
	}
	if err := testStoreQueryRow(remote, `SELECT value FROM app_secrets WHERE name='replay'`).Scan(&localValue); err != nil || localValue != "replayed-secret" {
		t.Fatalf("remote replayed secret = %q, err=%v", localValue, err)
	}
}

func TestRemoteMirrorMigratesLegacySecretRowsAndJournal(t *testing.T) {
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	mirror, err := openMirror(nil, "sqlite", filepath.Join(t.TempDir(), "db", "cache.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mirror.close() })
	if err := mirror.ensureMetadata(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(mirror.local, `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(mirror.local, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('legacy','legacy-value',1,'2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	rowData, _ := json.Marshal(map[string]any{"name": "legacy-journal", "value": "legacy-journal-value", "version": int64(1), "updated_at": "2026-01-01T00:00:00Z"})
	rowKey, _ := json.Marshal(map[string]any{"name": "legacy-journal"})
	if _, err := testStoreExec(mirror.local, `INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('app_secrets',?,'insert',?,NULL,NULL,?)`, string(rowKey), string(rowData), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := mirror.migrateAppSecretsMirror(ctx); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := testStoreQueryRow(mirror.local, `SELECT value FROM app_secrets WHERE name='legacy'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if _, err := config.DecryptSecret(key, stored); err != nil {
		t.Fatal("legacy local app_secrets value was not encrypted")
	}
	if err := testStoreQueryRow(mirror.local, `SELECT row_data FROM mirror_journal WHERE table_name='app_secrets'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	journal, err := decodeMirrorJSON(stored)
	if err != nil {
		t.Fatal(err)
	}
	value, ok := journal["value"].(string)
	if !ok {
		t.Fatal("migrated secret journal has no value")
	}
	plaintext, err := config.DecryptSecret(key, value)
	if err != nil || plaintext != "legacy-journal-value" {
		t.Fatalf("migrated secret journal decrypt = %q, err=%v", plaintext, err)
	}
}

func TestRemoteMirrorSyncJournalsReplaysAndKeepsRemoteConflicts(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close remote store: %v", err)
		}
	})
	if _, err := testStoreExec(remote, `CREATE TABLE mirror_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(remote, `CREATE TABLE audit_log (id INTEGER PRIMARY KEY, level TEXT, category TEXT, action TEXT, actor_type TEXT, target_type TEXT, target_id TEXT, details TEXT, success INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(remote, `INSERT INTO mirror_records(id,value,updated_at) VALUES(1,'initial',10)`); err != nil {
		t.Fatal(err)
	}
	mirror, err := openMirror(remote, "sqlite", filepath.Join(t.TempDir(), "db", "cache.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mirror.close(); err != nil {
			t.Errorf("close mirror: %v", err)
		}
	})
	if _, err := testStoreExec(mirror.local, `CREATE TABLE mirror_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := mirror.createJournalTriggers(ctx, "mirror_records"); err != nil {
		t.Fatal(err)
	}
	if err := mirror.syncAll(ctx); err != nil {
		t.Fatalf("initial full mirror sync: %v", err)
	}
	if !mirror.isUsable(ctx) {
		t.Fatal("a completed initial sync did not make the mirror usable")
	}
	var mirrored string
	if err := testStoreQueryRow(mirror.local, `SELECT value FROM mirror_records WHERE id=1`).Scan(&mirrored); err != nil || mirrored != "initial" {
		t.Fatalf("initial local row = %q, err=%v", mirrored, err)
	}

	mirror.mu.Lock()
	mirror.degraded = true
	mirror.mu.Unlock()
	if err := mirror.local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE mirror_records SET value='local change',updated_at=11 WHERE id=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var journalCount int
	if err := testStoreQueryRow(mirror.local, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil || journalCount != 1 {
		t.Fatalf("degraded write journal count = %d, err=%v", journalCount, err)
	}
	entry, err := mirror.nextJournalEntry(ctx)
	if err != nil || entry == nil {
		t.Fatalf("load journal entry for replay: entry=%v err=%v", entry, err)
	}
	conflict, _, _, err := mirror.applyJournalEntry(ctx, *entry, nil)
	if err != nil || conflict {
		t.Fatalf("first journal apply conflict=%v err=%v", conflict, err)
	}
	conflict, _, _, err = mirror.applyJournalEntry(ctx, *entry, nil)
	if err != nil || conflict {
		t.Fatalf("idempotent journal retry conflict=%v err=%v", conflict, err)
	}
	if _, err := testStoreExec(mirror.local, `DELETE FROM mirror_journal WHERE seq=?`, entry.seq); err != nil {
		t.Fatalf("finalize committed journal entry: %v", err)
	}
	if _, _, err := mirror.replayJournal(ctx, nil); err != nil {
		t.Fatalf("replay empty journal: %v", err)
	}
	var remoteValue string
	if err := testStoreQueryRow(remote, `SELECT value FROM mirror_records WHERE id=1`).Scan(&remoteValue); err != nil || remoteValue != "local change" {
		t.Fatalf("replayed remote row = %q, err=%v", remoteValue, err)
	}
	if err := testStoreQueryRow(mirror.local, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil || journalCount != 0 {
		t.Fatalf("replayed journal count = %d, err=%v", journalCount, err)
	}

	if err := mirror.local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE mirror_records SET value='losing local value',updated_at=12 WHERE id=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(remote, `UPDATE mirror_records SET value='remote wins',updated_at=20 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mirror.replayJournal(ctx, nil); err != nil {
		t.Fatalf("replay conflicting remote row: %v", err)
	}
	if err := testStoreQueryRow(remote, `SELECT value FROM mirror_records WHERE id=1`).Scan(&remoteValue); err != nil || remoteValue != "remote wins" {
		t.Fatalf("conflicting replay replaced remote row with %q, err=%v", remoteValue, err)
	}
	if err := testStoreQueryRow(mirror.local, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil || journalCount != 0 {
		t.Fatalf("conflicting journal count = %d, err=%v", journalCount, err)
	}
}

func TestRemoteMirrorReplayDetectsUnversionedConflict(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close remote store: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE mirror_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`,
		`CREATE TABLE audit_log (id INTEGER PRIMARY KEY, level TEXT, category TEXT, action TEXT, actor_type TEXT, target_type TEXT, target_id TEXT, details TEXT, success INTEGER)`,
		`INSERT INTO mirror_records(id,value) VALUES(1,'initial')`,
	} {
		if _, err := testStoreExec(remote, statement); err != nil {
			t.Fatal(err)
		}
	}
	mirror, err := openMirror(remote, "sqlite", filepath.Join(t.TempDir(), "db", "cache.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mirror.close(); err != nil {
			t.Errorf("close mirror: %v", err)
		}
	})
	if _, err := testStoreExec(mirror.local, `CREATE TABLE mirror_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := mirror.createJournalTriggers(ctx, "mirror_records"); err != nil {
		t.Fatal(err)
	}
	if err := mirror.syncAll(ctx); err != nil {
		t.Fatalf("initial mirror sync: %v", err)
	}
	mirror.mu.Lock()
	mirror.degraded = true
	mirror.mu.Unlock()
	if _, err := testStoreExec(mirror.local, `UPDATE mirror_records SET value='local value' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(remote, `UPDATE mirror_records SET value='remote value' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mirror.replayJournal(ctx, nil); err != nil {
		t.Fatalf("replay unversioned conflict: %v", err)
	}
	var value string
	if err := testStoreQueryRow(remote, `SELECT value FROM mirror_records WHERE id=1`).Scan(&value); err != nil || value != "remote value" {
		t.Fatalf("remote conflict winner = %q, err=%v", value, err)
	}
}

func TestRemoteMirrorWriteThroughDoesNotCreateOfflineJournalEntry(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close remote store: %v", err)
		}
	})
	if _, err := testStoreExec(remote, `CREATE TABLE mirror_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(remote, `INSERT INTO mirror_records(id,value,updated_at) VALUES(1,'initial',10)`); err != nil {
		t.Fatal(err)
	}
	mirror, err := openMirror(remote, "sqlite", filepath.Join(t.TempDir(), "db", "cache.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mirror.close(); err != nil {
			t.Errorf("close mirror: %v", err)
		}
	})
	if _, err := testStoreExec(mirror.local, `CREATE TABLE mirror_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := mirror.createJournalTriggers(ctx, "mirror_records"); err != nil {
		t.Fatal(err)
	}
	if err := mirror.syncAll(ctx); err != nil {
		t.Fatalf("initial full mirror sync: %v", err)
	}
	if err := mirror.write(ctx, nil, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE mirror_records SET value='remote change',updated_at=11 WHERE id=1`)
		return err
	}, nil); err != nil {
		t.Fatalf("write through to remote: %v", err)
	}
	var remoteValue, mirrorValue string
	if err := testStoreQueryRow(remote, `SELECT value FROM mirror_records WHERE id=1`).Scan(&remoteValue); err != nil || remoteValue != "remote change" {
		t.Fatalf("remote write = %q, err=%v", remoteValue, err)
	}
	if err := testStoreQueryRow(mirror.local, `SELECT value FROM mirror_records WHERE id=1`).Scan(&mirrorValue); err != nil || mirrorValue != "remote change" {
		t.Fatalf("mirrored write = %q, err=%v", mirrorValue, err)
	}
	var journalCount int
	if err := testStoreQueryRow(mirror.local, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil || journalCount != 0 {
		t.Fatalf("write-through journal count = %d, err=%v", journalCount, err)
	}
}
