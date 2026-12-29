package database

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const clusterPrimaryStateKey = "cluster.primary"

var ErrClusterPrimaryChanged = errors.New("cluster primary changed during the operation")

type ClusterPrimary struct {
	NodeID string `json:"node_id"`
	Epoch  int64  `json:"epoch"`
}

func (db *DB) ReadClusterState(ctx context.Context, key string) (string, error) {
	if db == nil || !db.HasServerStore() || strings.TrimSpace(key) == "" {
		return "", sql.ErrConnDone
	}
	var value string
	err := db.ReadServerRow(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, []any{key}, &value)
	return value, err
}

func (db *DB) InitializeClusterState(ctx context.Context, clusterID, clusterName, apiKeyHash, nodeID string) (string, bool, error) {
	if db == nil || !db.HasServerStore() || !validClusterID(clusterID) || strings.TrimSpace(clusterName) == "" || strings.TrimSpace(nodeID) == "" {
		return "", false, errors.New("cluster state initialization is invalid")
	}
	if apiKeyHash != "" {
		decoded, err := hex.DecodeString(apiKeyHash)
		if err != nil || len(decoded) != 32 {
			return "", false, errors.New("cluster API key hash is invalid")
		}
	}
	primaryValue, err := json.Marshal(ClusterPrimary{NodeID: nodeID, Epoch: 1})
	if err != nil {
		return "", false, err
	}
	now := time.Now().UTC()
	actualID := ""
	initialized := false
	err = db.WriteServer(ctx, func(tx *sql.Tx) error {
		lookupErr := tx.QueryRowContext(ctx, db.Bind(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`), "cluster.id").Scan(&actualID)
		if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
			return lookupErr
		}
		if errors.Is(lookupErr, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?)`), "cluster.id", "", clusterID, now); err != nil {
				return err
			}
			actualID = clusterID
			initialized = true
		}
		for key, value := range map[string]string{"cluster.name": clusterName, "cluster.primary": string(primaryValue)} {
			if err := insertClusterStateIfMissing(ctx, tx, db, key, value, now); err != nil {
				return err
			}
		}
		if apiKeyHash != "" {
			if err := insertClusterStateIfMissing(ctx, tx, db, "cluster.api_key_hash", apiKeyHash, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`DELETE FROM app_secrets WHERE name=?`), "cluster_id"); err != nil {
			return fmt.Errorf("remove legacy cluster ID: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return actualID, initialized, nil
}

func insertClusterStateIfMissing(ctx context.Context, tx *sql.Tx, db *DB, key, value string, now time.Time) error {
	var existing string
	err := tx.QueryRowContext(ctx, db.Bind(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`), key).Scan(&existing)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.ExecContext(ctx, db.Bind(`INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?)`), key, "", value, now)
	return err
}

func validClusterID(value string) bool {
	if !strings.HasPrefix(value, "cluster_") || len(value) != len("cluster_")+12 {
		return false
	}
	for _, character := range value[len("cluster_"):] {
		if character < '0' || character > '9' {
			if character < 'a' || character > 'f' {
				return false
			}
		}
	}
	return true
}

func (db *DB) ReadClusterPrimary(ctx context.Context) (ClusterPrimary, error) {
	var primary ClusterPrimary
	if db == nil || !db.HasServerStore() {
		return primary, sql.ErrConnDone
	}
	var value string
	if err := db.ReadServerRow(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, []any{clusterPrimaryStateKey}, &value); err != nil {
		return primary, err
	}
	if err := json.Unmarshal([]byte(value), &primary); err != nil {
		return ClusterPrimary{}, fmt.Errorf("decode cluster primary state: %w", err)
	}
	if strings.TrimSpace(primary.NodeID) == "" || primary.Epoch < 1 {
		return ClusterPrimary{}, errors.New("cluster primary state is invalid")
	}
	return primary, nil
}

func (db *DB) CreateClusterPrimary(ctx context.Context, nodeID string) (ClusterPrimary, bool, error) {
	if db == nil || !db.HasServerStore() || strings.TrimSpace(nodeID) == "" {
		return ClusterPrimary{}, false, errors.New("cluster primary initialization is invalid")
	}
	primary := ClusterPrimary{NodeID: nodeID, Epoch: 1}
	value, err := json.Marshal(primary)
	if err != nil {
		return ClusterPrimary{}, false, err
	}
	created := false
	err = db.WriteServer(ctx, func(tx *sql.Tx) error {
		result, insertErr := tx.ExecContext(ctx, db.Bind(`INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?)`), clusterPrimaryStateKey, "", string(value), time.Now().UTC())
		if insertErr != nil {
			return insertErr
		}
		rows, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		created = rows == 1
		return nil
	})
	if err != nil {
		current, readErr := db.ReadClusterPrimary(ctx)
		if readErr == nil {
			return current, false, nil
		}
		return ClusterPrimary{}, false, errors.Join(err, readErr)
	}
	if !created {
		current, readErr := db.ReadClusterPrimary(ctx)
		return current, false, readErr
	}
	return primary, true, nil
}

func (db *DB) CompareAndSwapClusterPrimary(ctx context.Context, expected, next ClusterPrimary) (bool, error) {
	if db == nil || !db.HasServerStore() || strings.TrimSpace(expected.NodeID) == "" ||
		strings.TrimSpace(next.NodeID) == "" || expected.Epoch < 1 || next.Epoch != expected.Epoch+1 {
		return false, errors.New("cluster primary transition is invalid")
	}
	expectedValue, err := json.Marshal(expected)
	if err != nil {
		return false, err
	}
	nextValue, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	changed := false
	err = db.WriteServer(ctx, func(tx *sql.Tx) error {
		result, updateErr := tx.ExecContext(ctx, db.Bind(`UPDATE srv_cluster_state SET value=?,updated_at=? WHERE key=? AND node_id='' AND value=?`), string(nextValue), time.Now().UTC(), clusterPrimaryStateKey, string(expectedValue))
		if updateErr != nil {
			return updateErr
		}
		rows, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		changed = rows == 1
		return nil
	})
	return changed, err
}

func (db *DB) verifyClusterPrimaryFenceTx(ctx context.Context, tx *sql.Tx, expected *ClusterPrimary) error {
	if expected == nil {
		return nil
	}
	if tx == nil || strings.TrimSpace(expected.NodeID) == "" || expected.Epoch < 1 {
		return errors.New("cluster primary fence is invalid")
	}
	query := `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`
	switch db.Driver() {
	case "pgx", "mysql":
		query += ` FOR UPDATE`
	case "sqlserver":
		query = `SELECT value FROM srv_cluster_state WITH (UPDLOCK,HOLDLOCK) WHERE key=? AND node_id=''`
	}
	var value string
	if err := tx.QueryRowContext(ctx, db.Bind(query), clusterPrimaryStateKey).Scan(&value); err != nil {
		return fmt.Errorf("read cluster primary fence: %w", err)
	}
	var current ClusterPrimary
	if err := json.Unmarshal([]byte(value), &current); err != nil {
		return fmt.Errorf("decode cluster primary fence: %w", err)
	}
	if current != *expected {
		return ErrClusterPrimaryChanged
	}
	return nil
}
