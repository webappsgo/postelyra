package database

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestUserPrivacyOwnershipCoversSubjectKeyedTables(t *testing.T) {
	db := newPrivacyTestDB(t)
	registered := make(map[string]PrivacyOwnership, len(UserPrivacyOwnership))
	for _, entry := range UserPrivacyOwnership {
		if entry.Table == "" || entry.Store != "users" || entry.OwnerColumn == "" || entry.OwnerPredicate == "" {
			t.Errorf("invalid user privacy ownership entry: %+v", entry)
		}
		if _, exists := registered[entry.Table]; exists {
			t.Errorf("duplicate user privacy ownership entry for %s", entry.Table)
		}
		if !entry.Export && strings.TrimSpace(entry.ExemptionReason) == "" {
			t.Errorf("%s is excluded from export without a written reason", entry.Table)
		}
		if entry.Export && entry.Table != "users" && entry.Table != "user_consents" && entry.Table != "user_preferences" && (entry.ExportQuery == "" || len(entry.ExportFields) == 0) {
			t.Errorf("%s is marked for export without a query and field inventory", entry.Table)
		}
		if !entry.Delete && len(entry.DeleteStatements) == 0 && strings.TrimSpace(entry.DeletionAction) == "" {
			t.Errorf("%s has no deletion action in UserPrivacyOwnership", entry.Table)
		}
		if entry.ExportQuery != "" {
			argumentCount := entry.ExportArgCount
			if argumentCount == 0 {
				argumentCount = 1
			}
			if strings.Count(entry.ExportQuery, "?") != argumentCount {
				t.Errorf("%s export query has %d placeholders, registry declares %d", entry.Table, strings.Count(entry.ExportQuery, "?"), argumentCount)
			}
		}
		registered[entry.Table] = entry
	}

	ctx := context.Background()
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		tables, err := query.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			return err
		}
		defer func() { _ = tables.Close() }()
		for tables.Next() {
			var table string
			if err := tables.Scan(&table); err != nil {
				return err
			}
			columns, err := query.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info("%s")`, strings.ReplaceAll(table, `"`, `""`)))
			if err != nil {
				return err
			}
			hasUserID := false
			for columns.Next() {
				var cid, notNull, primary int
				var name, columnType string
				var defaultValue any
				if err := columns.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
					_ = columns.Close()
					return err
				}
				if strings.EqualFold(name, "user_id") {
					hasUserID = true
				}
			}
			if err := columns.Err(); err != nil {
				_ = columns.Close()
				return err
			}
			_ = columns.Close()
			foreignKeys, err := query.QueryContext(ctx, fmt.Sprintf(`PRAGMA foreign_key_list("%s")`, strings.ReplaceAll(table, `"`, `""`)))
			if err != nil {
				return err
			}
			hasUserForeignKey := false
			for foreignKeys.Next() {
				var sequence, keySequence int
				var referencedTable, fromColumn, toColumn, onUpdate, onDelete, match string
				if err := foreignKeys.Scan(&sequence, &keySequence, &referencedTable, &fromColumn, &toColumn, &onUpdate, &onDelete, &match); err != nil {
					_ = foreignKeys.Close()
					return err
				}
				if strings.EqualFold(referencedTable, "users") {
					hasUserForeignKey = true
				}
			}
			if err := foreignKeys.Err(); err != nil {
				_ = foreignKeys.Close()
				return err
			}
			_ = foreignKeys.Close()
			if hasUserID || hasUserForeignKey {
				if _, ok := registered[table]; !ok {
					t.Errorf("table %s has a user_id or a foreign key to users but is missing from UserPrivacyOwnership", table)
				}
			}
		}
		return tables.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUserPrivacyOwnershipCoversIndirectOwnerRelationships(t *testing.T) {
	db := newPrivacyTestDB(t)
	registered := make(map[string]struct{}, len(UserPrivacyOwnership))
	for _, entry := range UserPrivacyOwnership {
		registered[entry.Table] = struct{}{}
	}
	type tableRelations struct {
		hasUserID bool
		refs      []string
	}
	graph := make(map[string]tableRelations)
	ctx := context.Background()
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		tables, err := query.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			return err
		}
		defer func() { _ = tables.Close() }()
		for tables.Next() {
			var table string
			if err := tables.Scan(&table); err != nil {
				return err
			}
			quoted := strings.ReplaceAll(table, `"`, `""`)
			relations := tableRelations{}
			columns, err := query.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info("%s")`, quoted))
			if err != nil {
				return err
			}
			for columns.Next() {
				var cid, notNull, primary int
				var name, columnType string
				var defaultValue any
				if err := columns.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
					_ = columns.Close()
					return err
				}
				if strings.EqualFold(name, "user_id") {
					relations.hasUserID = true
				}
			}
			if err := columns.Err(); err != nil {
				_ = columns.Close()
				return err
			}
			_ = columns.Close()
			foreignKeys, err := query.QueryContext(ctx, fmt.Sprintf(`PRAGMA foreign_key_list("%s")`, quoted))
			if err != nil {
				return err
			}
			for foreignKeys.Next() {
				var sequence, keySequence int
				var referencedTable, fromColumn, toColumn, onUpdate, onDelete, match string
				if err := foreignKeys.Scan(&sequence, &keySequence, &referencedTable, &fromColumn, &toColumn, &onUpdate, &onDelete, &match); err != nil {
					_ = foreignKeys.Close()
					return err
				}
				relations.refs = append(relations.refs, referencedTable)
			}
			if err := foreignKeys.Err(); err != nil {
				_ = foreignKeys.Close()
				return err
			}
			_ = foreignKeys.Close()
			graph[table] = relations
		}
		return tables.Err()
	}); err != nil {
		t.Fatal(err)
	}

	owned := make(map[string]struct{})
	for table, relations := range graph {
		for _, referencedTable := range relations.refs {
			if strings.EqualFold(referencedTable, "users") {
				relations.hasUserID = true
				break
			}
		}
		if relations.hasUserID {
			owned[table] = struct{}{}
		}
	}
	reported := make(map[string]struct{})
	for changed := true; changed; {
		changed = false
		for table, relations := range graph {
			if _, alreadyOwned := owned[table]; alreadyOwned {
				continue
			}
			for _, referencedTable := range relations.refs {
				if _, relatedToOwner := owned[referencedTable]; !relatedToOwner {
					continue
				}
				if _, ok := registered[table]; !ok {
					if _, alreadyReported := reported[table]; !alreadyReported {
						t.Errorf("table %s references user-owned table %s but is missing from UserPrivacyOwnership", table, referencedTable)
						reported[table] = struct{}{}
					}
				}
				owned[table] = struct{}{}
				changed = true
				break
			}
		}
	}
}
