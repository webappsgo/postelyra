package database

// serverCreateStatements contains all CREATE TABLE statements for server.db
// Per AI.md PART 10: All tables use CREATE TABLE IF NOT EXISTS (idempotent)
var serverCreateStatements = []string{
	`CREATE TABLE IF NOT EXISTS maintenance_probe (
		id VARCHAR(64) PRIMARY KEY
	)`,
	`CREATE TABLE IF NOT EXISTS nodes (
		id TEXT PRIMARY KEY,
		hostname TEXT NOT NULL,
		display_name VARCHAR(80) NOT NULL DEFAULT '',
		ip_address VARCHAR(255) NOT NULL DEFAULT '',
		public_url VARCHAR(2048) NOT NULL DEFAULT '',
		version VARCHAR(128) NOT NULL DEFAULT '',
		commit_hash VARCHAR(128) NOT NULL DEFAULT '',
		status VARCHAR(16) NOT NULL DEFAULT 'degraded',
		last_heartbeat TIMESTAMP,
		joined_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		system_info TEXT,
		database_info TEXT,
		tor_info TEXT,
		installation_secret_version BIGINT NOT NULL DEFAULT 0,
		server_security_encryption_key_version BIGINT NOT NULL DEFAULT 0,
		cookie_signing_key_version BIGINT NOT NULL DEFAULT 0,
		csrf_token_secret_version BIGINT NOT NULL DEFAULT 0,
		learned_origins_version TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS cluster_join_tokens (
		id TEXT PRIMARY KEY,
		token_hash VARCHAR(64) NOT NULL UNIQUE,
		hostname VARCHAR(253) NOT NULL,
		label VARCHAR(80) NOT NULL DEFAULT '',
		created_by VARCHAR(255) NOT NULL,
		created_on VARCHAR(63) NOT NULL,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP,
		used_by TEXT,
		lockout_until TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS cluster_state (
		key VARCHAR(255) NOT NULL,
		node_id VARCHAR(255) NOT NULL DEFAULT '',
		value TEXT NOT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (key, node_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_cluster_join_tokens_expiry ON cluster_join_tokens(expires_at, used_at)`,
	`CREATE TABLE IF NOT EXISTS update_check_state (
		id TEXT PRIMARY KEY,
		channel TEXT NOT NULL,
		current_version TEXT NOT NULL,
		latest_version TEXT NOT NULL,
		available INTEGER NOT NULL,
		checked_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS app_secrets (
		name       TEXT PRIMARY KEY,
		value      TEXT NOT NULL,
		version    INTEGER NOT NULL DEFAULT 1,
		updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS app_secret_revocations (
		name VARCHAR(128) NOT NULL,
		version INTEGER NOT NULL,
		node_id VARCHAR(63) NOT NULL,
		revoked_at VARCHAR(64) NOT NULL,
		PRIMARY KEY (name, version, node_id)
	)`,
	`CREATE TABLE IF NOT EXISTS reverse_proxy_routes (
		id VARCHAR(64) PRIMARY KEY,
		domain_id BIGINT NOT NULL UNIQUE,
		hostname VARCHAR(253) NOT NULL UNIQUE,
		upstream_url VARCHAR(2048) NOT NULL,
		enabled BOOLEAN NOT NULL DEFAULT TRUE,
		created_by VARCHAR(255) NOT NULL,
		created_at BIGINT NOT NULL,
		updated_at BIGINT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_reverse_proxy_routes_enabled ON reverse_proxy_routes(enabled, hostname)`,
	`CREATE TABLE IF NOT EXISTS captcha_challenges (
		id          VARCHAR(32) PRIMARY KEY,
		answer_hash VARCHAR(64) NOT NULL,
		expires_at  INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS delivery_views (
		id_hash TEXT PRIMARY KEY,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		value_enc TEXT NOT NULL,
		page_path TEXT NOT NULL,
		expires_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_delivery_views_expiry ON delivery_views(expires_at)`,
	`CREATE TABLE IF NOT EXISTS security_reports (
		tracking_id VARCHAR(32) PRIMARY KEY,
		id_window BIGINT NOT NULL,
		severity VARCHAR(16) NOT NULL,
		component VARCHAR(255) NOT NULL,
		status VARCHAR(16) NOT NULL DEFAULT 'received',
		body_enc BLOB NOT NULL,
		body_alg VARCHAR(16) NOT NULL,
		contact_enc BLOB,
		researcher_language VARCHAR(255) NOT NULL DEFAULT 'en',
		credit_pref VARCHAR(8) NOT NULL DEFAULT 'no',
		credit_name VARCHAR(100),
		cve_id VARCHAR(32),
		researcher_comment TEXT NOT NULL DEFAULT '',
		disclosure_date DATE,
		cve_requested BOOLEAN NOT NULL DEFAULT FALSE,
		token_hash VARCHAR(64) NOT NULL,
		token_last_used DATE,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		closed_at TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
	`CREATE TABLE IF NOT EXISTS security_thanks (
		tracking_id VARCHAR(32) PRIMARY KEY,
		credit VARCHAR(120) NOT NULL,
		handle VARCHAR(120),
		severity VARCHAR(16) NOT NULL,
		disclosed_on DATE NOT NULL,
		visible BOOLEAN NOT NULL DEFAULT TRUE,
		sort_order INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS security_allowlist (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		cidr TEXT NOT NULL,
		description TEXT NOT NULL,
		added_by TEXT NOT NULL,
		added_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_security_allowlist_added ON security_allowlist(added_at,id)`,
	`CREATE TABLE IF NOT EXISTS security_key_metadata (
		id INTEGER PRIMARY KEY,
		fingerprint VARCHAR(40) NOT NULL,
		created_at TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		last_rotated_at TEXT,
		keyservers_published TEXT NOT NULL DEFAULT '[]',
		revoked BOOLEAN NOT NULL DEFAULT FALSE
	)`,

	// Config table - key-value configuration storage
	`CREATE TABLE IF NOT EXISTS config (
		key         TEXT PRIMARY KEY,
		value       TEXT NOT NULL,
		type        TEXT NOT NULL DEFAULT 'string',
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	// Config metadata - version tracking for change detection
	`CREATE TABLE IF NOT EXISTS config_meta (
		id          INTEGER PRIMARY KEY CHECK (id = 1),
		version     INTEGER NOT NULL DEFAULT 1,
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	// Initialize config_meta with single row
	`INSERT OR IGNORE INTO config_meta (id, version) VALUES (1, 1)`,

	// Trigger to auto-increment version on config change
	`CREATE TRIGGER IF NOT EXISTS config_version_bump_insert
	AFTER INSERT ON config
	BEGIN
		UPDATE config_meta SET
			version = version + 1,
			updated_at = strftime('%s', 'now')
		WHERE id = 1;
	END`,
	`CREATE TRIGGER IF NOT EXISTS config_version_bump_update
	AFTER UPDATE ON config
	BEGIN
		UPDATE config_meta SET
			version = version + 1,
			updated_at = strftime('%s', 'now')
		WHERE id = 1;
	END`,
	`CREATE TRIGGER IF NOT EXISTS config_version_bump_delete
	AFTER DELETE ON config
	BEGIN
		UPDATE config_meta SET
			version = version + 1,
			updated_at = strftime('%s', 'now')
		WHERE id = 1;
	END`,

	// Index for fast config key lookups
	`CREATE INDEX IF NOT EXISTS idx_config_key_prefix ON config(key)`,

	// Admin sessions - admin WebUI login sessions
	// NOTE: admin_id is logical FK to users.db admins table (cross-DB, not enforced)
	`CREATE TABLE IF NOT EXISTS admin_sessions (
		id          TEXT PRIMARY KEY,
		admin_id    INTEGER NOT NULL,
		ip_address  TEXT NOT NULL,
		user_agent  TEXT,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at  INTEGER NOT NULL,
		last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
		source      TEXT NOT NULL DEFAULT 'local',
		auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')),
		saml_name_id TEXT NOT NULL DEFAULT '',
		saml_session_index TEXT NOT NULL DEFAULT ''
	)`,

	`CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at)`,

	// Rate limiting - sliding window counters
	`CREATE TABLE IF NOT EXISTS rate_limits (
		key         TEXT PRIMARY KEY,
		count       INTEGER NOT NULL DEFAULT 1,
		prev_count  INTEGER NOT NULL DEFAULT 0,
		window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,

	`CREATE TABLE IF NOT EXISTS request_stats (
		id SMALLINT PRIMARY KEY,
		total_count BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS request_stats_hourly (
		hour_timestamp BIGINT PRIMARY KEY,
		request_count BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS request_errors_hourly (
		hour_timestamp BIGINT PRIMARY KEY,
		error_count BIGINT NOT NULL DEFAULT 0
	)`,

	// Audit log - admin actions, config changes, security events
	`CREATE TABLE IF NOT EXISTS audit_log (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp   INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		level       TEXT NOT NULL DEFAULT 'info',
		category    TEXT NOT NULL,
		action      TEXT NOT NULL,
		actor_type  TEXT,
		actor_id    TEXT,
		actor_ip    TEXT,
		target_type TEXT,
		target_id   TEXT,
		details     TEXT,
		success     INTEGER NOT NULL DEFAULT 1
	)`,

	`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
	`CREATE TABLE IF NOT EXISTS learned_origins (
		host TEXT PRIMARY KEY,
		scheme TEXT CHECK (scheme IS NULL OR scheme IN ('http', 'https')),
		first_seen BIGINT NOT NULL,
		observed_at BIGINT NOT NULL,
		sample_count INTEGER NOT NULL DEFAULT 1,
		sampled_at BIGINT NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT 'trusted_proxy'
	)`,
	`CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)`,
	`CREATE TABLE IF NOT EXISTS compliance_reports (
		id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		standard TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMP NOT NULL,
		snapshot TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_compliance_reports_created ON compliance_reports(created_at)`,
	`CREATE TABLE IF NOT EXISTS compliance_breaches (
		id TEXT PRIMARY KEY,
		occurred_at TEXT NOT NULL,
		discovered_at TEXT NOT NULL,
		categories TEXT NOT NULL,
		affected_count BIGINT NOT NULL,
		description TEXT NOT NULL,
		containment TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL,
		updated_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_compliance_breaches_status ON compliance_breaches(status, created_at)`,

	// Scheduler tasks - background task definitions
	`CREATE TABLE IF NOT EXISTS scheduler_tasks (
		id          TEXT PRIMARY KEY,
		name        TEXT NOT NULL,
		task_type   TEXT NOT NULL DEFAULT 'global',
		enabled     INTEGER NOT NULL DEFAULT 1,
		schedule    TEXT NOT NULL,
		last_run    INTEGER,
		next_run    INTEGER,
		last_status TEXT,
		last_error  TEXT,
		run_count   INTEGER NOT NULL DEFAULT 0,
		fail_count  INTEGER NOT NULL DEFAULT 0,
		locked_by   TEXT,
		locked_at   INTEGER
	)`,

	// Scheduler history - task execution history
	`CREATE TABLE IF NOT EXISTS scheduler_history (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		task_id     TEXT NOT NULL,
		started_at  INTEGER NOT NULL,
		finished_at INTEGER,
		status      TEXT NOT NULL,
		error       TEXT,
		duration_ms INTEGER
	)`,

	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,

	// Backups - backup history and metadata
	`CREATE TABLE IF NOT EXISTS backups (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		filename    TEXT NOT NULL UNIQUE,
		filepath    TEXT NOT NULL,
		size_bytes  INTEGER NOT NULL,
		type        TEXT NOT NULL DEFAULT 'auto',
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		checksum    TEXT,
		notes       TEXT
	)`,

	`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,
}

// serverSchemaUpdates contains idempotent schema updates for server.db
// Per AI.md PART 10: Add new columns/indexes here, safe to run multiple times
var serverSchemaUpdates = []string{
	`ALTER TABLE app_secrets ADD COLUMN version INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE security_thanks ADD COLUMN visible BOOLEAN NOT NULL DEFAULT TRUE`,
	`ALTER TABLE security_thanks ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE security_reports ADD COLUMN cve_id VARCHAR(32)`,
	`ALTER TABLE security_reports ADD COLUMN researcher_language VARCHAR(255) NOT NULL DEFAULT 'en'`,
	`ALTER TABLE security_thanks ADD COLUMN handle VARCHAR(120)`,
	`ALTER TABLE admin_sessions ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE`,
	`ALTER TABLE admin_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE admin_sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password'`,
	`ALTER TABLE admin_sessions ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_sessions ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE learned_origins ADD COLUMN scheme TEXT`,
	`ALTER TABLE learned_origins ADD COLUMN sample_count INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE learned_origins ADD COLUMN sampled_at BIGINT NOT NULL DEFAULT 0`,
	`CREATE INDEX IF NOT EXISTS idx_admin_sessions_source ON admin_sessions(source)`,
}
