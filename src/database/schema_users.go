package database

// usersCreateStatements contains all CREATE TABLE statements for users.db
// Per AI.md PART 10: All tables use CREATE TABLE IF NOT EXISTS (idempotent)
var usersCreateStatements = []string{
	`CREATE TABLE IF NOT EXISTS maintenance_probe (
		id VARCHAR(64) PRIMARY KEY
	)`,
	// Admins - server admin accounts
	`CREATE TABLE IF NOT EXISTS admins (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		username    TEXT NOT NULL UNIQUE,
		password    TEXT NOT NULL,
		password_changed_at INTEGER,
		temporary_password INTEGER NOT NULL DEFAULT 0,
		email       TEXT,
		notification_email TEXT,
		notification_email_verified INTEGER NOT NULL DEFAULT 0,
		email_verified INTEGER NOT NULL DEFAULT 1,
		role        TEXT NOT NULL DEFAULT 'admin',
		is_primary  INTEGER NOT NULL DEFAULT 0,
		enabled     INTEGER NOT NULL DEFAULT 1,
		api_token_hash TEXT,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_login  INTEGER,
		failed_attempts INTEGER NOT NULL DEFAULT 0,
		locked_until INTEGER,
		source      TEXT NOT NULL DEFAULT 'local',
		external_id TEXT,
		groups      TEXT,
		last_sync   INTEGER
	)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_username ON admins(username)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_source_external_id ON admins(source,external_id)`,
	`CREATE TABLE IF NOT EXISTS tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		token_prefix TEXT NOT NULL,
		token_last4 TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT 'global',
		must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
		expires_at INTEGER,
		last_used_at INTEGER,
		agent_id TEXT,
		source TEXT NOT NULL DEFAULT 'local',
		saml_name_id TEXT NOT NULL DEFAULT '',
		saml_session_index TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id)`,
	`CREATE TABLE IF NOT EXISTS password_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		account_kind TEXT NOT NULL CHECK(account_kind IN ('admin','user')),
		account_id INTEGER NOT NULL,
		hash TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_password_history_account ON password_history(account_kind,account_id,created_at DESC,id DESC)`,

	// Admin preferences
	`CREATE TABLE IF NOT EXISTS admin_preferences (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		admin_id    INTEGER NOT NULL UNIQUE,
		theme           TEXT NOT NULL DEFAULT 'dark',
		font_size       TEXT NOT NULL DEFAULT 'medium',
		reduce_motion   INTEGER NOT NULL DEFAULT 0,
		date_format     TEXT NOT NULL DEFAULT 'auto',
		time_format     TEXT NOT NULL DEFAULT 'auto',
		notifications   TEXT NOT NULL DEFAULT '{}',
		update_dismissed_version TEXT NOT NULL DEFAULT '',
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_preferences_admin ON admin_preferences(admin_id)`,
	`CREATE TABLE IF NOT EXISTS admin_notifications (
		id TEXT PRIMARY KEY,
		admin_id INTEGER NOT NULL,
		type TEXT NOT NULL,
		title TEXT NOT NULL,
		message TEXT NOT NULL,
		link TEXT NOT NULL DEFAULT '',
		is_read BOOLEAN NOT NULL DEFAULT FALSE,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id,created_at DESC)`,
	`CREATE TABLE IF NOT EXISTS security_private_key_exports (
		admin_id INTEGER PRIMARY KEY,
		last_export_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS admin_security_keys (
		admin_id INTEGER PRIMARY KEY,
		public_key TEXT NOT NULL,
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	// Regular users (if project has user accounts)
	`CREATE TABLE IF NOT EXISTS server_roles (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		permissions_json TEXT NOT NULL DEFAULT '[]',
		builtin INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`INSERT INTO server_roles (name,permissions_json,builtin) SELECT 'admin','["read","write","delete","moderate"]',1 WHERE NOT EXISTS (SELECT 1 FROM server_roles WHERE name='admin')`,
	`INSERT INTO server_roles (name,permissions_json,builtin) SELECT 'moderator','["read","write","moderate"]',1 WHERE NOT EXISTS (SELECT 1 FROM server_roles WHERE name='moderator')`,
	`INSERT INTO server_roles (name,permissions_json,builtin) SELECT 'user','["read"]',1 WHERE NOT EXISTS (SELECT 1 FROM server_roles WHERE name='user')`,
	`CREATE TABLE IF NOT EXISTS users (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		username    TEXT NOT NULL UNIQUE,
		email       TEXT UNIQUE,
		notification_email TEXT,
		notification_email_verified INTEGER NOT NULL DEFAULT 0,
		password    TEXT,
		password_changed_at INTEGER,
		account_status TEXT NOT NULL DEFAULT 'active',
		temporary_password INTEGER NOT NULL DEFAULT 0,
		display_name TEXT,
		bio         TEXT,
		location    TEXT,
		website     TEXT,
		avatar_type TEXT NOT NULL DEFAULT 'gravatar',
		avatar_url  TEXT,
		visibility  TEXT NOT NULL DEFAULT 'public',
		org_visibility INTEGER NOT NULL DEFAULT 1,
		timezone    TEXT,
		role        TEXT NOT NULL DEFAULT 'user',
		role_id     INTEGER NOT NULL DEFAULT 3 REFERENCES server_roles(id),
		enabled     INTEGER NOT NULL DEFAULT 1,
		source      TEXT NOT NULL DEFAULT 'local',
		external_id TEXT,
		groups      TEXT,
		last_sync   INTEGER,
		verified    INTEGER NOT NULL DEFAULT 0,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_login  INTEGER,
		failed_attempts INTEGER NOT NULL DEFAULT 0,
		locked_until INTEGER,
		metadata    TEXT,
		moderation_disabled INTEGER NOT NULL DEFAULT 0,
		moderation_purge_at INTEGER
	)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_source_external_id ON users(source,external_id)`,
	`CREATE TABLE IF NOT EXISTS user_activity (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		event_type TEXT NOT NULL,
		result TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS user_activations (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash  TEXT NOT NULL UNIQUE,
		user_id     INTEGER NOT NULL,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at  INTEGER NOT NULL,
		used_at     INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_user_activations_user ON user_activations(user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_user_activations_expires ON user_activations(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_user_activity_user_created ON user_activity(user_id,created_at DESC)`,
	`CREATE TABLE IF NOT EXISTS user_api_daily (
		user_id INTEGER NOT NULL,
		day TEXT NOT NULL,
		request_count INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY(user_id,day)
	)`,

	// User preferences
	`CREATE TABLE IF NOT EXISTS user_preferences (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id     INTEGER NOT NULL UNIQUE,
		show_email      INTEGER NOT NULL DEFAULT 0,
		show_activity   INTEGER NOT NULL DEFAULT 1,
		show_orgs       INTEGER NOT NULL DEFAULT 1,
		searchable      INTEGER NOT NULL DEFAULT 1,
		email_security  INTEGER NOT NULL DEFAULT 1,
		email_mentions  INTEGER NOT NULL DEFAULT 1,
		email_updates   INTEGER NOT NULL DEFAULT 1,
		email_digest    TEXT NOT NULL DEFAULT 'weekly',
		push_enabled    INTEGER NOT NULL DEFAULT 0,
		push_mentions   INTEGER NOT NULL DEFAULT 1,
		theme           TEXT NOT NULL DEFAULT 'dark',
		font_size       TEXT NOT NULL DEFAULT 'medium',
		reduce_motion   INTEGER NOT NULL DEFAULT 0,
		date_format     TEXT NOT NULL DEFAULT 'auto',
		time_format     TEXT NOT NULL DEFAULT 'auto',
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_preferences_user ON user_preferences(user_id)`,
	`CREATE TABLE IF NOT EXISTS user_notifications (
		id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		type TEXT NOT NULL,
		title TEXT NOT NULL,
		message TEXT NOT NULL,
		link TEXT NOT NULL DEFAULT '',
		is_read BOOLEAN NOT NULL DEFAULT FALSE,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON user_notifications(user_id,created_at DESC)`,
	`CREATE TABLE IF NOT EXISTS user_consents (
		id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE NO ACTION,
		category TEXT NOT NULL CHECK (category IN ('essential','preferences','analytics')),
		granted INTEGER NOT NULL CHECK (granted IN (0,1)),
		policy_version TEXT NOT NULL,
		source TEXT NOT NULL CHECK (source IN ('account_update','user_import','web_consent')),
		occurred_at TEXT NOT NULL,
		CHECK (category <> 'essential' OR (source = 'user_import' AND granted = 1))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_user_consents_user_time ON user_consents(user_id,occurred_at)`,
	`CREATE TABLE IF NOT EXISTS privacy_subjects (
		subject_ref TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL UNIQUE,
		created_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS privacy_requests (
		id TEXT PRIMARY KEY,
		user_id INTEGER,
		subject_id TEXT NOT NULL,
		kind TEXT NOT NULL CHECK(kind IN ('export','delete')),
		state TEXT NOT NULL CHECK(state IN ('queued','processing','ready','failed','completed','cancelled','expired')),
		active_key TEXT UNIQUE,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		available_at INTEGER NOT NULL,
		claimed_at INTEGER,
		claimed_by TEXT,
		attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
		error_code TEXT NOT NULL DEFAULT '',
		export_path TEXT NOT NULL DEFAULT '',
		file_size INTEGER NOT NULL DEFAULT 0 CHECK(file_size >= 0),
		ready_at INTEGER,
		terminal_at INTEGER,
		status_capability_hash TEXT NOT NULL DEFAULT '',
		capability_expires_at INTEGER,
		capability_consumed_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_requests_queue ON privacy_requests(state,available_at,created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_requests_user ON privacy_requests(user_id,state,created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_requests_terminal ON privacy_requests(state,terminal_at)`,
	`CREATE TABLE IF NOT EXISTS privacy_cleanup_outbox (
		id TEXT PRIMARY KEY,
		request_id TEXT NOT NULL,
		subject_ref TEXT NOT NULL,
		target_kind TEXT NOT NULL CHECK(target_kind IN ('database','file','provider')),
		target TEXT NOT NULL CHECK(length(target)<=255),
		action TEXT NOT NULL,
		reference_enc TEXT NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
		next_attempt_at INTEGER NOT NULL,
		last_error_code TEXT,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_due ON privacy_cleanup_outbox(next_attempt_at)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_request ON privacy_cleanup_outbox(request_id)`,
	// Organizations
	`CREATE TABLE IF NOT EXISTS orgs (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		slug        TEXT NOT NULL UNIQUE,
		name        TEXT NOT NULL,
		description TEXT,
		website     TEXT,
		location    TEXT,
		avatar_type TEXT NOT NULL DEFAULT 'gravatar',
		avatar_url  TEXT,
		visibility  TEXT NOT NULL DEFAULT 'public',
		owner_id    INTEGER NOT NULL,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		metadata    TEXT
	)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_orgs_slug ON orgs(slug)`,
	`CREATE TABLE IF NOT EXISTS org_invites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		email TEXT NOT NULL,
		pending_email TEXT,
		role TEXT NOT NULL DEFAULT 'member',
		token_hash TEXT NOT NULL UNIQUE,
		created_by INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		accepted_at INTEGER,
		revoked_at INTEGER
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_org_invites_pending_email ON org_invites(org_id,pending_email)`,
	`CREATE INDEX IF NOT EXISTS idx_org_invites_expiry ON org_invites(org_id,expires_at)`,
	`CREATE TABLE IF NOT EXISTS org_creation_invites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash TEXT NOT NULL UNIQUE,
		created_by INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		label TEXT NOT NULL DEFAULT '',
		expires_at INTEGER,
		consumed_at INTEGER,
		consumed_by INTEGER,
		revoked_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_org_creation_invites_available ON org_creation_invites(revoked_at,consumed_at,created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_orgs_owner ON orgs(owner_id)`,
	`CREATE TABLE IF NOT EXISTS user_org_names (
		name VARCHAR(255) PRIMARY KEY,
		identity_type TEXT NOT NULL CHECK(identity_type IN ('user','org'))
	)`,

	// Organization members
	`CREATE TABLE IF NOT EXISTS org_members (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id      INTEGER NOT NULL,
		user_id     INTEGER NOT NULL,
		role        TEXT NOT NULL DEFAULT 'member',
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(org_id, user_id)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_org_members_org ON org_members(org_id)`,
	`CREATE INDEX IF NOT EXISTS idx_org_members_user ON org_members(user_id)`,

	// Organization preferences
	`CREATE TABLE IF NOT EXISTS org_preferences (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id      INTEGER NOT NULL UNIQUE,
		default_member_role TEXT NOT NULL DEFAULT 'member',
		require_2fa     INTEGER NOT NULL DEFAULT 0,
		allow_invites   INTEGER NOT NULL DEFAULT 1,
		show_members    INTEGER NOT NULL DEFAULT 1,
		show_activity   INTEGER NOT NULL DEFAULT 1,
		notify_new_member   INTEGER NOT NULL DEFAULT 1,
		notify_member_leave INTEGER NOT NULL DEFAULT 1,
		notify_role_change  INTEGER NOT NULL DEFAULT 1,
		notify_token_activity INTEGER NOT NULL DEFAULT 1,
		notify_activity_summary INTEGER NOT NULL DEFAULT 0,
		notify_billing INTEGER NOT NULL DEFAULT 1,
		use_owner_email INTEGER NOT NULL DEFAULT 0,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_org_preferences_org ON org_preferences(org_id)`,
	`CREATE TABLE IF NOT EXISTS org_email_settings (
		org_id INTEGER PRIMARY KEY,
		email TEXT NOT NULL DEFAULT '',
		pending_email TEXT NOT NULL DEFAULT '',
		email_verified INTEGER NOT NULL DEFAULT 0,
		notify_security INTEGER NOT NULL DEFAULT 1,
		notify_member_joined INTEGER NOT NULL DEFAULT 1,
		notify_member_left INTEGER NOT NULL DEFAULT 1,
		notify_role_changed INTEGER NOT NULL DEFAULT 1,
		notify_token_activity INTEGER NOT NULL DEFAULT 1,
		notify_activity_summary INTEGER NOT NULL DEFAULT 0,
		notify_billing INTEGER NOT NULL DEFAULT 1,
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE TABLE IF NOT EXISTS org_email_verifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash TEXT NOT NULL UNIQUE,
		org_id INTEGER NOT NULL,
		email TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		verified_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_org_email_verifications_org ON org_email_verifications(org_id,expires_at)`,
	`CREATE TABLE IF NOT EXISTS org_audit_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		org_slug TEXT NOT NULL,
		event_type TEXT NOT NULL,
		actor_type TEXT NOT NULL,
		actor_id INTEGER,
		target_type TEXT NOT NULL DEFAULT '',
		target_id TEXT NOT NULL DEFAULT '',
		details TEXT NOT NULL DEFAULT '{}',
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_org_audit_events_org_created ON org_audit_events(org_id,created_at DESC,id DESC)`,
	`CREATE TABLE IF NOT EXISTS org_audit_settings (
		org_id INTEGER PRIMARY KEY,
		retention_days INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS org_notification_digests (
		org_id INTEGER NOT NULL,
		period_start INTEGER NOT NULL,
		status TEXT NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY(org_id,period_start)
	)`,

	// Password reset tokens
	`CREATE TABLE IF NOT EXISTS password_resets (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash  TEXT NOT NULL UNIQUE,
		user_type   TEXT NOT NULL,
		user_id     INTEGER NOT NULL,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at  INTEGER NOT NULL,
		used_at     INTEGER
	)`,

	`CREATE INDEX IF NOT EXISTS idx_password_resets_expires ON password_resets(expires_at)`,

	// Email verification tokens
	`CREATE TABLE IF NOT EXISTS email_verifications (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash  TEXT NOT NULL UNIQUE,
		user_type   TEXT NOT NULL,
		user_id     INTEGER NOT NULL,
		email       TEXT NOT NULL,
		purpose     TEXT NOT NULL DEFAULT 'account',
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at  INTEGER NOT NULL,
		verified_at INTEGER
	)`,

	`CREATE INDEX IF NOT EXISTS idx_email_verifications_expires ON email_verifications(expires_at)`,

	// TOTP credentials use explicit enrollment states; recovery keys are shared with passkeys.
	`CREATE TABLE IF NOT EXISTS totp_secrets (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		user_type   TEXT NOT NULL,
		user_id     INTEGER NOT NULL,
		secret      TEXT NOT NULL,
		state       TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
		pending_expires_at INTEGER,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_used   INTEGER
	)`,

	`CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_user ON totp_secrets(user_type, user_id)`,

	// User sessions (for regular users)
	`CREATE TABLE IF NOT EXISTS user_sessions (
		id          TEXT PRIMARY KEY,
		user_id     INTEGER NOT NULL,
		ip_address  TEXT NOT NULL,
		user_agent  TEXT,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at  INTEGER NOT NULL,
		last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
		source      TEXT NOT NULL DEFAULT 'local',
		saml_name_id TEXT NOT NULL DEFAULT '',
		saml_session_index TEXT NOT NULL DEFAULT ''
	)`,

	`CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS invites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		code TEXT NOT NULL UNIQUE,
		username TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'user',
		max_uses INTEGER NOT NULL DEFAULT 1,
		use_count INTEGER NOT NULL DEFAULT 0,
		expires_at INTEGER NOT NULL,
		created_by INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		revoked_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_invites_active ON invites(expires_at, revoked_at, use_count, max_uses)`,
	`CREATE TABLE IF NOT EXISTS partial_sessions (
		token_hash TEXT PRIMARY KEY,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		source TEXT NOT NULL DEFAULT 'local',
		auth_method TEXT NOT NULL DEFAULT 'password',
		saml_name_id TEXT NOT NULL DEFAULT '',
		saml_session_index TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_partial_sessions_expires ON partial_sessions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS external_auth_transactions (
		state_hash TEXT PRIMARY KEY,
		provider TEXT NOT NULL,
		nonce TEXT NOT NULL,
		code_verifier TEXT NOT NULL,
		api_request_hash TEXT NOT NULL DEFAULT '',
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_transactions_expires ON external_auth_transactions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS external_auth_api_exchanges (
		request_id_hash TEXT PRIMARY KEY,
		provider TEXT NOT NULL,
		status TEXT NOT NULL CHECK(status IN ('pending','complete','consuming','failed')),
		code_hash TEXT NOT NULL DEFAULT '',
		account_kind TEXT NOT NULL DEFAULT '',
		account_id INTEGER NOT NULL DEFAULT 0,
		saml_name_id TEXT NOT NULL DEFAULT '',
		saml_session_index TEXT NOT NULL DEFAULT '',
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_api_exchanges_expires ON external_auth_api_exchanges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS saml_assertion_replays (
		assertion_id TEXT PRIMARY KEY,
		expires_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_saml_assertion_replays_expires ON saml_assertion_replays(expires_at)`,
	`CREATE TABLE IF NOT EXISTS saml_slo_transactions (
		relay_state_hash TEXT PRIMARY KEY,
		provider TEXT NOT NULL,
		request_id TEXT NOT NULL UNIQUE,
		account_kind TEXT NOT NULL CHECK(account_kind IN ('admin','user')),
		account_id INTEGER NOT NULL,
		name_id TEXT NOT NULL,
		session_index TEXT NOT NULL DEFAULT '',
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_saml_slo_transactions_expires ON saml_slo_transactions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS saml_slo_replays (
		request_id TEXT PRIMARY KEY,
		expires_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_saml_slo_replays_expires ON saml_slo_replays(expires_at)`,
	`CREATE TABLE IF NOT EXISTS external_auth_pre_sessions (
		token_hash TEXT PRIMARY KEY,
		provider TEXT NOT NULL,
		external_id TEXT NOT NULL,
		account_kind TEXT NOT NULL CHECK(account_kind IN ('admin','user')),
		username_candidate TEXT NOT NULL,
		email TEXT NOT NULL DEFAULT '',
		display_name TEXT NOT NULL DEFAULT '',
		groups TEXT NOT NULL DEFAULT '[]',
		role TEXT NOT NULL DEFAULT 'user',
		api_request_hash TEXT NOT NULL DEFAULT '',
		saml_name_id TEXT NOT NULL DEFAULT '',
		saml_session_index TEXT NOT NULL DEFAULT '',
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_pre_sessions_expires ON external_auth_pre_sessions(expires_at)`,

	// Passkeys (WebAuthn/FIDO2)
	`CREATE TABLE IF NOT EXISTS passkeys (
		id              TEXT PRIMARY KEY,
		credential_id   TEXT NOT NULL UNIQUE,
		user_type       TEXT NOT NULL,
		user_id         INTEGER NOT NULL,
		name            TEXT NOT NULL,
		public_key      TEXT NOT NULL,
		sign_count      INTEGER NOT NULL DEFAULT 0,
		transports      TEXT,
		aaguid          TEXT,
		rp_id           TEXT NOT NULL,
		credential_json TEXT NOT NULL,
		state           TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active', 'unreadable')),
		pending_expires_at INTEGER,
		created_at      INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_used       INTEGER
	)`,

	`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id)`,
	`CREATE TABLE IF NOT EXISTS webauthn_users (
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		rp_id TEXT NOT NULL,
		user_handle TEXT NOT NULL UNIQUE,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		PRIMARY KEY (user_type, user_id, rp_id)
	)`,
	// WebAuthn challenges are account-bound, short-lived, and consumed once.
	`CREATE TABLE IF NOT EXISTS webauthn_challenges (
		id TEXT PRIMARY KEY,
		purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
		user_type TEXT,
		user_id INTEGER,
		binding TEXT,
		challenge TEXT NOT NULL,
		rp_id TEXT NOT NULL,
		origin TEXT NOT NULL,
		session_data TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS reauth_proofs (
		id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		binding TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_reauth_proofs_user ON reauth_proofs(user_id)`,
	// Recovery hashes form the account's single shared set for TOTP and passkeys.
	`CREATE TABLE IF NOT EXISTS recovery_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		set_id TEXT NOT NULL,
		key_hash TEXT NOT NULL UNIQUE,
		state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')),
		used_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type, user_id, set_id)`,
	`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (
		id_hash TEXT PRIMARY KEY,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')),
		credential_id TEXT NOT NULL,
		set_id TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`,

	// Trusted devices (skip 2FA)
	`CREATE TABLE IF NOT EXISTS trusted_devices (
		id          TEXT PRIMARY KEY,
		user_type   TEXT NOT NULL,
		user_id     INTEGER NOT NULL,
		device_hash TEXT NOT NULL,
		name        TEXT,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at  INTEGER NOT NULL,
		last_used   INTEGER
	)`,

	`CREATE INDEX IF NOT EXISTS idx_trusted_devices_user ON trusted_devices(user_type, user_id)`,

	// Custom domains are Org-owned panel hostnames with persisted verification and certificate state.
	`CREATE TABLE IF NOT EXISTS custom_domains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		domain TEXT NOT NULL UNIQUE,
		is_apex INTEGER NOT NULL DEFAULT 0,
		is_wildcard INTEGER NOT NULL DEFAULT 0,
		verification_status TEXT NOT NULL DEFAULT 'pending',
		verification_token TEXT NOT NULL,
		verified_at INTEGER,
		last_check_at INTEGER,
		check_count INTEGER NOT NULL DEFAULT 0,
		ssl_enabled INTEGER NOT NULL DEFAULT 0,
		ssl_status TEXT NOT NULL DEFAULT 'none',
		ssl_challenge TEXT,
		ssl_provider TEXT,
		ssl_credentials TEXT,
		ssl_cert_pem TEXT,
		ssl_key_pem TEXT,
		ssl_issued_at INTEGER,
		ssl_expires_at INTEGER,
		ssl_last_error TEXT,
		status TEXT NOT NULL DEFAULT 'pending',
		suspended_reason TEXT,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_owner ON custom_domains(owner_type, owner_id)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_status ON custom_domains(status)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_ssl_expires ON custom_domains(ssl_expires_at)`,
	`CREATE TABLE IF NOT EXISTS custom_domain_audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER REFERENCES custom_domains(id) ON DELETE NO ACTION,
		domain_name TEXT NOT NULL,
		subject_ref TEXT,
		action TEXT NOT NULL,
		actor_type TEXT NOT NULL,
		actor_id INTEGER,
		details TEXT,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_domain_audit_domain ON custom_domain_audit(domain_id)`,
	`CREATE TABLE IF NOT EXISTS custom_domain_audit_archive (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER NOT NULL,
		domain_name TEXT NOT NULL,
		action TEXT NOT NULL,
		actor_type TEXT NOT NULL,
		actor_id INTEGER,
		subject_ref TEXT,
		details TEXT,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_domain_audit_archive_domain ON custom_domain_audit_archive(domain_id)`,
	`CREATE TABLE IF NOT EXISTS agents (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		scope TEXT NOT NULL,
		owner_id TEXT,
		token_id INTEGER NOT NULL REFERENCES tokens(id) ON DELETE NO ACTION,
		hostname TEXT,
		os TEXT,
		arch TEXT,
		version TEXT,
		tags TEXT,
		status TEXT NOT NULL DEFAULT 'pending',
		uptime_seconds INTEGER,
		interval_seconds INTEGER NOT NULL DEFAULT 60,
		update_available TEXT,
		update_required TEXT,
		policy_state TEXT NOT NULL DEFAULT 'ok',
		instruction_seq INTEGER NOT NULL DEFAULT 0,
		ip_address TEXT,
		connected_at INTEGER,
		last_seen_at INTEGER,
		registered_at INTEGER,
		config_json TEXT NOT NULL DEFAULT '{}',
		report_json TEXT NOT NULL DEFAULT '{}',
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(scope,owner_id,name)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_agents_scope_owner ON agents(scope,owner_id)`,
	`CREATE TABLE IF NOT EXISTS agent_metrics (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE NO ACTION,
		cpu_percent REAL,
		memory_percent REAL,
		memory_used_bytes INTEGER,
		memory_total_bytes INTEGER,
		disk_percent REAL,
		disk_used_bytes INTEGER,
		disk_total_bytes INTEGER,
		network_rx_bytes INTEGER,
		network_tx_bytes INTEGER,
		load_1 REAL,
		load_5 REAL,
		load_15 REAL,
		custom_metrics TEXT,
		recorded_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_metrics_agent_time ON agent_metrics(agent_id,recorded_at)`,
	`CREATE TABLE IF NOT EXISTS agent_instructions (
		agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE NO ACTION,
		seq INTEGER NOT NULL,
		envelope TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		PRIMARY KEY(agent_id,seq)
	)`,
}

// Combine all users.db table creation statements
func init() {
	// Append mail-specific tables
	usersCreateStatements = append(usersCreateStatements, mailCreateStatements...)
	// Append CalDAV tables
	usersCreateStatements = append(usersCreateStatements, caldavCreateStatements...)
	// Append CardDAV tables
	usersCreateStatements = append(usersCreateStatements, carddavCreateStatements...)
	// Append mailing list tables
	usersCreateStatements = append(usersCreateStatements, mailingListCreateStatements...)

	// Combine schema updates
	usersSchemaUpdates = append(usersSchemaUpdates, mailSchemaUpdates...)
}

// usersSchemaUpdates contains idempotent schema updates for users.db
// Per AI.md PART 10: Add new columns/indexes here, safe to run multiple times
var usersSchemaUpdates = []string{
	`ALTER TABLE org_preferences ADD COLUMN notify_role_change INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE org_preferences ADD COLUMN notify_token_activity INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE org_preferences ADD COLUMN notify_activity_summary INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE org_preferences ADD COLUMN notify_billing INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE org_preferences ADD COLUMN use_owner_email INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE partial_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE orgs ADD COLUMN website TEXT`,
	`ALTER TABLE orgs ADD COLUMN location TEXT`,
	`ALTER TABLE orgs ADD COLUMN status TEXT NOT NULL DEFAULT 'active'`,
	`ALTER TABLE orgs ADD COLUMN disabled_at INTEGER`,
	`ALTER TABLE orgs ADD COLUMN disabled_by INTEGER`,
	`ALTER TABLE orgs ADD COLUMN deleted_at INTEGER`,
	`ALTER TABLE org_creation_invites ADD COLUMN label TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE org_creation_invites ADD COLUMN expires_at INTEGER`,
	`UPDATE org_creation_invites SET expires_at=created_at+604800 WHERE expires_at IS NULL`,
	`ALTER TABLE admins ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE admins ADD COLUMN notification_email TEXT`,
	`ALTER TABLE admins ADD COLUMN notification_email_verified INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE admins ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE admins ADD COLUMN password_changed_at INTEGER`,
	`ALTER TABLE admins ADD COLUMN temporary_password INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE tokens ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE`,
	`ALTER TABLE tokens ADD COLUMN agent_id TEXT`,
	`ALTER TABLE tokens ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE tokens ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE tokens ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE tokens ADD COLUMN token_last4 TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN notification_email TEXT`,
	`ALTER TABLE users ADD COLUMN role_id INTEGER REFERENCES server_roles(id)`,
	`ALTER TABLE users ADD COLUMN password_changed_at INTEGER`,
	`ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'active'`,
	`ALTER TABLE users ADD COLUMN temporary_password INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE user_sessions ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE`,
	`ALTER TABLE user_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE user_sessions ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE user_sessions ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE partial_sessions ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE partial_sessions ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE partial_sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password'`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_source ON user_sessions(source)`,
	`ALTER TABLE users ADD COLUMN notification_email_verified INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN moderation_disabled INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN moderation_purge_at INTEGER`,
	`ALTER TABLE users ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE users ADD COLUMN external_id TEXT`,
	`ALTER TABLE users ADD COLUMN groups TEXT`,
	`ALTER TABLE users ADD COLUMN last_sync INTEGER`,
	`ALTER TABLE external_auth_transactions ADD COLUMN api_request_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_api_exchanges ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_api_exchanges ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_pre_sessions ADD COLUMN api_request_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_pre_sessions ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_pre_sessions ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE email_verifications ADD COLUMN purpose TEXT NOT NULL DEFAULT 'account'`,
	`ALTER TABLE admin_preferences ADD COLUMN notifications TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE admin_preferences ADD COLUMN update_dismissed_version TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE user_preferences ADD COLUMN notifications TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE passkeys ADD COLUMN state TEXT NOT NULL DEFAULT 'active'`,
	`ALTER TABLE passkeys ADD COLUMN pending_expires_at INTEGER`,
	`ALTER TABLE passkeys ADD COLUMN credential_id TEXT`,
	`ALTER TABLE passkeys ADD COLUMN rp_id TEXT`,
	`ALTER TABLE passkeys ADD COLUMN credential_json TEXT`,
	`ALTER TABLE totp_secrets ADD COLUMN state TEXT NOT NULL DEFAULT 'pending_setup'`,
	`ALTER TABLE totp_secrets ADD COLUMN pending_expires_at INTEGER`,
	// Future schema updates go here
	// Example (commented):
	// `ALTER TABLE users ADD COLUMN verified_at INTEGER`,
}
