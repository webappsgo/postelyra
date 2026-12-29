package database

import (
	"sort"
	"strings"
)

var sharedTableNames = buildSharedTableNames()

func buildSharedTableNames() map[string]string {
	names := map[string]string{
		"config":                    "srv_config",
		"config_meta":               "srv_config_meta",
		"admin_sessions":            "srv_admin_sessions",
		"rate_limits":               "srv_rate_limits",
		"audit_log":                 "srv_audit_log",
		"scheduler_tasks":           "srv_scheduler_tasks",
		"scheduler_history":         "srv_scheduler_history",
		"backups":                   "srv_backups",
		"cluster_state":             "srv_cluster_state",
		"delivery_views":            "srv_delivery_views",
		"security_allowlist":        "srv_security_allowlist",
		"app_secrets":               "srv_app_secrets",
		"app_secret_revocations":    "srv_app_secret_revocations",
		"learned_origins":           "srv_learned_origins",
		"update_check_state":        "srv_update_check_state",
		"security_reports":          "srv_security_reports",
		"security_thanks":           "srv_security_thanks",
		"security_key_metadata":     "srv_security_pgp_key_metadata",
		"compliance_breaches":       "srv_compliance_breaches",
		"compliance_breach_events":  "srv_compliance_breach_events",
		"compliance_reports":        "srv_compliance_reports",
		"captcha_challenges":        "srv_captcha_challenges",
		"agents":                    "srv_agents",
		"agent_metrics":             "srv_agent_metrics",
		"agent_instructions":        "srv_agent_instructions",
		"nodes":                     "srv_nodes",
		"cluster_join_tokens":       "srv_cluster_join_tokens",
		"outbox":                    "srv_outbox",
		"replica_acks":              "srv_replica_acks",
		"admins":                    "usr_admins",
		"users":                     "usr_users",
		"tokens":                    "usr_tokens",
		"invites":                   "usr_invites",
		"password_resets":           "usr_password_resets",
		"password_history":          "usr_password_history",
		"email_verifications":       "usr_email_verifications",
		"totp_secrets":              "usr_totp_secrets",
		"passkeys":                  "usr_passkeys",
		"webauthn_users":            "usr_webauthn_users",
		"webauthn_challenges":       "usr_webauthn_challenges",
		"reauth_proofs":             "usr_reauth_proofs",
		"partial_sessions":          "usr_partial_sessions",
		"recovery_keys":             "usr_recovery_keys",
		"recovery_acknowledgements": "usr_recovery_acknowledgements",
		"trusted_devices":           "usr_trusted_devices",
		"user_sessions":             "usr_user_sessions",
	}
	for _, statement := range append(append([]string{}, serverCreateStatements...), securityServerCreateStatements...) {
		name := schemaStatementTable(statement)
		if name == "" || name == "maintenance_probe" || strings.HasPrefix(name, "srv_") {
			continue
		}
		if _, exists := names[name]; !exists {
			names[name] = "srv_" + name
		}
	}
	userStatements := [][]string{usersCreateStatements, mailCreateStatements, caldavCreateStatements, carddavCreateStatements, mailingListCreateStatements, securityUsersCreateStatements}
	for _, statements := range userStatements {
		for _, statement := range statements {
			name := schemaStatementTable(statement)
			if name == "" || name == "maintenance_probe" || strings.HasPrefix(name, "usr_") || strings.HasPrefix(name, "srv_") {
				continue
			}
			if _, exists := names[name]; !exists {
				names[name] = "usr_" + name
			}
		}
	}
	return names
}

type sqlIdentifier struct {
	start   int
	end     int
	value   string
	quoted  byte
	keyword bool
}

func remoteTableNames(driver string) map[string]string {
	switch strings.ToLower(driver) {
	case "pgx", "postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql":
	case "libsql", "turso":
		result := make(map[string]string, len(sharedTableNames))
		for logical, physical := range sharedTableNames {
			if clusterOnlyServerTable(logical) {
				continue
			}
			result[logical] = physical
		}
		return result
	default:
		return nil
	}
	result := make(map[string]string, len(sharedTableNames))
	for logical, physical := range sharedTableNames {
		result[logical] = physical
	}
	return result
}

func clusterDatabaseDriver(driver string) bool {
	switch strings.ToLower(driver) {
	case "pgx", "postgres", "postgresql", "mysql", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

func clusterOnlyServerTable(name string) bool {
	switch strings.ToLower(name) {
	case "config", "config_meta", "nodes", "cluster_join_tokens", "cluster_state", "outbox", "replica_acks":
		return true
	default:
		return false
	}
}

func rewriteTableNames(query string, mapping map[string]string) string {
	if len(mapping) == 0 || query == "" {
		return query
	}
	tokens := sqlIdentifiers(query)
	replacements := make([]sqlIdentifier, 0)
	aliases := make(map[string]struct{})
	for index, token := range tokens {
		if !token.keyword {
			continue
		}
		next := index + 1
		switch token.value {
		case "CREATE", "ALTER", "DROP":
			if next >= len(tokens) || tokens[next].value != "TABLE" {
				continue
			}
			next++
			if next < len(tokens) && tokens[next].value == "IF" {
				next++
				if next < len(tokens) && tokens[next].value == "NOT" {
					next++
				}
				if next < len(tokens) && tokens[next].value == "EXISTS" {
					next++
				}
			}
		case "TRUNCATE":
			if next < len(tokens) && tokens[next].value == "TABLE" {
				next++
			}
		case "FROM", "JOIN", "UPDATE", "INTO", "REFERENCES":
		case "ON":
			if !isCreateIndexOn(tokens, index) {
				continue
			}
		default:
			continue
		}
		if next >= len(tokens) || !tokens[next].keyword {
			continue
		}
		physical, ok := mapping[strings.ToLower(tokens[next].value)]
		if !ok || tokens[next].quoted != 0 {
			continue
		}
		replacements = append(replacements, sqlIdentifier{start: tokens[next].start, end: tokens[next].end, value: physical})
		if alias := sqlTableAlias(tokens, next); alias != "" {
			aliases[alias] = struct{}{}
		}
	}
	for index, token := range tokens {
		if !token.keyword || token.quoted != 0 || index+1 >= len(tokens) || tokens[index+1].value != "." {
			continue
		}
		logical := strings.ToLower(token.value)
		if _, ok := aliases[logical]; ok {
			continue
		}
		physical, ok := mapping[logical]
		if !ok {
			continue
		}
		replacements = append(replacements, sqlIdentifier{start: token.start, end: token.end, value: physical})
	}
	sort.Slice(replacements, func(left, right int) bool {
		return replacements[left].start < replacements[right].start
	})
	if len(replacements) == 0 {
		return query
	}
	var result strings.Builder
	result.Grow(len(query) + len(replacements)*4)
	position := 0
	for _, replacement := range replacements {
		if replacement.start < position {
			continue
		}
		result.WriteString(query[position:replacement.start])
		result.WriteString(replacement.value)
		position = replacement.end
	}
	result.WriteString(query[position:])
	return result.String()
}

func sqlTableAlias(tokens []sqlIdentifier, tableIndex int) string {
	aliasIndex := tableIndex + 1
	if aliasIndex >= len(tokens) {
		return ""
	}
	if tokens[aliasIndex].value == "AS" {
		aliasIndex++
	} else if isSQLClauseKeyword(tokens[aliasIndex].value) {
		return ""
	}
	if aliasIndex >= len(tokens) || (!tokens[aliasIndex].keyword && tokens[aliasIndex].quoted == 0) {
		return ""
	}
	return strings.ToLower(tokens[aliasIndex].value)
}

func isSQLClauseKeyword(value string) bool {
	switch value {
	case "WHERE", "SET", "VALUES", "ON", "JOIN", "LEFT", "RIGHT", "INNER", "OUTER", "CROSS", "FULL", "GROUP", "ORDER", "LIMIT", "OFFSET", "RETURNING", "UNION", "EXCEPT", "INTERSECT", "HAVING", "WHEN", "THEN", "ELSE", "END", "FOR", "INDEXED", "NOT":
		return true
	default:
		return false
	}
}

func isCreateIndexOn(tokens []sqlIdentifier, index int) bool {
	for previous := index - 1; previous >= 0 && index-previous <= 12; previous-- {
		if tokens[previous].value == ";" {
			return false
		}
		if tokens[previous].value == "INDEX" {
			for create := previous - 1; create >= 0 && previous-create <= 4; create-- {
				if tokens[create].value == "CREATE" {
					return true
				}
				if tokens[create].value == ";" {
					return false
				}
			}
			return false
		}
	}
	return false
}

func sqlIdentifiers(query string) []sqlIdentifier {
	tokens := make([]sqlIdentifier, 0, len(query)/6)
	for index := 0; index < len(query); {
		if isSQLSpace(query[index]) {
			index++
			continue
		}
		if query[index] == '-' && index+1 < len(query) && query[index+1] == '-' {
			index += 2
			for index < len(query) && query[index] != '\n' {
				index++
			}
			continue
		}
		if query[index] == '/' && index+1 < len(query) && query[index+1] == '*' {
			index += 2
			for index+1 < len(query) && (query[index] != '*' || query[index+1] != '/') {
				index++
			}
			if index+1 < len(query) {
				index += 2
			}
			continue
		}
		if query[index] == '\'' {
			index = skipSQLString(query, index, '\'')
			continue
		}
		start := index
		if query[index] == '"' || query[index] == '`' || query[index] == '[' {
			closing := query[index]
			if closing == '[' {
				closing = ']'
			}
			index++
			valueStart := index
			for index < len(query) {
				if query[index] == closing {
					value := query[valueStart:index]
					index++
					if index < len(query) && query[index] == closing && closing != ']' {
						index++
						continue
					}
					tokens = append(tokens, sqlIdentifier{start: start, end: index, value: value, quoted: query[start]})
					break
				}
				index++
			}
			if index >= len(query) && (len(tokens) == 0 || tokens[len(tokens)-1].start != start) {
				tokens = append(tokens, sqlIdentifier{start: start, end: len(query), value: query[start+1:], quoted: query[start]})
			}
			continue
		}
		if isSQLWord(query[index]) {
			index++
			for index < len(query) && isSQLWord(query[index]) {
				index++
			}
			value := query[start:index]
			tokens = append(tokens, sqlIdentifier{start: start, end: index, value: strings.ToUpper(value), keyword: true})
			continue
		}
		tokens = append(tokens, sqlIdentifier{start: start, end: start + 1, value: string(query[start])})
		index++
	}
	return tokens
}

func skipSQLString(query string, index int, quote byte) int {
	for index++; index < len(query); index++ {
		if query[index] == quote {
			if index+1 < len(query) && query[index+1] == quote {
				index++
				continue
			}
			return index + 1
		}
	}
	return len(query)
}

func isSQLSpace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\n' || value == '\r'
}

func isSQLWord(value byte) bool {
	return value == '_' || value == '$' || value >= '0' && value <= '9' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}
