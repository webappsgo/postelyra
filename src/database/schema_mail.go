package database

// schema_mail.go contains mail-specific database tables for users.db
// These tables support the mail infrastructure management features

// Mail infrastructure tables for users.db
var mailCreateStatements = []string{
	// Mail servers - multi-server mail infrastructure inventory (see IDEA.md, Business logic)
	`CREATE TABLE IF NOT EXISTS srv_mail_servers (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		hostname TEXT NOT NULL UNIQUE,
		ip_address TEXT,
		server_role TEXT NOT NULL,
		agent_token TEXT NOT NULL,
		agent_port INTEGER DEFAULT 64100,
		primary_for_domains TEXT,
		relay_domains TEXT,
		relay_to_host TEXT,
		smarthost TEXT,
		postfix_running INTEGER DEFAULT 0,
		dovecot_running INTEGER DEFAULT 0,
		amavisd_running INTEGER DEFAULT 0,
		clamav_running INTEGER DEFAULT 0,
		spam_filter_running INTEGER DEFAULT 0,
		last_seen INTEGER,
		status TEXT DEFAULT 'unknown',
		load_average TEXT,
		disk_usage_percent INTEGER,
		queue_size INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		enabled INTEGER DEFAULT 1
	)`,

	// Mail domains - virtual domains hosted
	`CREATE TABLE IF NOT EXISTS mail_domains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		domain TEXT NOT NULL UNIQUE,
		description TEXT,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		max_mailboxes INTEGER DEFAULT 0,
		max_aliases INTEGER DEFAULT 0,
		max_quota_mb INTEGER DEFAULT 0,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE TABLE IF NOT EXISTS org_trusted_relay_ips (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		domain_id INTEGER NOT NULL REFERENCES mail_domains(id) ON DELETE CASCADE,
		ip_address TEXT NOT NULL,
		created_by INTEGER NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(org_id,ip_address)
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_org_trusted_relay_ips_org_ip ON org_trusted_relay_ips(org_id,ip_address)`,
	`CREATE INDEX IF NOT EXISTS idx_org_trusted_relay_ips_org ON org_trusted_relay_ips(org_id,created_at)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_domains_owner ON mail_domains(owner_type, owner_id)`,

	// Mail mailboxes - virtual mailboxes
	`CREATE TABLE IF NOT EXISTS mail_mailboxes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		domain_id INTEGER NOT NULL,
		local_part TEXT NOT NULL,
		password TEXT NOT NULL,
		name TEXT,
		quota_mb INTEGER DEFAULT 0,
		vacation_message TEXT NOT NULL DEFAULT '',
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(domain_id, local_part)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_mailboxes_domain ON mail_mailboxes(domain_id)`,

	// Mail aliases - email aliases
	`CREATE TABLE IF NOT EXISTS mail_aliases (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		domain_id INTEGER NOT NULL,
		source TEXT NOT NULL,
		destination TEXT NOT NULL,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_aliases_domain ON mail_aliases(domain_id)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_aliases_source ON mail_aliases(source)`,

	// Mail forwards - forwarding rules
	`CREATE TABLE IF NOT EXISTS mail_forwards (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		mailbox_id INTEGER NOT NULL,
		forward_to TEXT NOT NULL,
		keep_local INTEGER DEFAULT 1,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_forwards_mailbox ON mail_forwards(mailbox_id)`,

	`CREATE TABLE IF NOT EXISTS mail_transports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		domain TEXT NOT NULL,
		transport TEXT NOT NULL,
		next_hop TEXT NOT NULL,
		username TEXT NOT NULL DEFAULT '',
		password TEXT NOT NULL DEFAULT '',
		active INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(org_id, domain)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_transports_org ON mail_transports(org_id)`,

	// DKIM keys - per-domain DKIM signing keys
	`CREATE TABLE IF NOT EXISTS mail_dkim_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER NOT NULL,
		selector TEXT NOT NULL,
		private_key TEXT NOT NULL,
		public_key TEXT NOT NULL,
		key_size INTEGER DEFAULT 2048,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at INTEGER,
		UNIQUE(domain_id, selector)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_dkim_domain ON mail_dkim_keys(domain_id)`,

	// SPF records
	`CREATE TABLE IF NOT EXISTS mail_spf_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER NOT NULL UNIQUE,
		policy TEXT NOT NULL,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	// DMARC policies
	`CREATE TABLE IF NOT EXISTS mail_dmarc_policies (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER NOT NULL UNIQUE,
		policy TEXT NOT NULL DEFAULT 'none',
		subdomain_policy TEXT,
		percentage INTEGER DEFAULT 100,
		rua_email TEXT,
		ruf_email TEXT,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	// PGP/GPG keys
	`CREATE TABLE IF NOT EXISTS mail_pgp_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		mailbox_id INTEGER NOT NULL,
		fingerprint TEXT NOT NULL UNIQUE,
		public_key TEXT NOT NULL,
		private_key TEXT,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at INTEGER
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_pgp_mailbox ON mail_pgp_keys(mailbox_id)`,

	// Mail queue log
	`CREATE TABLE IF NOT EXISTS mail_queue_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		queue_id TEXT NOT NULL,
		mail_server_id INTEGER,
		sender TEXT NOT NULL,
		recipient TEXT NOT NULL,
		size_bytes INTEGER,
		status TEXT NOT NULL,
		timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_queue_timestamp ON mail_queue_log(timestamp)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_queue_server ON mail_queue_log(mail_server_id)`,

	// Mail delivery log
	`CREATE TABLE IF NOT EXISTS mail_delivery_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		queue_id TEXT,
		mail_server_id INTEGER,
		sender TEXT NOT NULL,
		recipient TEXT NOT NULL,
		size_bytes INTEGER,
		status TEXT NOT NULL,
		delay_seconds INTEGER,
		dsn TEXT,
		timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_delivery_timestamp ON mail_delivery_log(timestamp)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_delivery_recipient ON mail_delivery_log(recipient)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_delivery_server ON mail_delivery_log(mail_server_id)`,

	// Mail stats hourly
	`CREATE TABLE IF NOT EXISTS mail_stats_hourly (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		mail_server_id INTEGER NOT NULL,
		hour_timestamp INTEGER NOT NULL,
		sent_count INTEGER DEFAULT 0,
		delivered_count INTEGER DEFAULT 0,
		rejected_count INTEGER DEFAULT 0,
		received_count INTEGER DEFAULT 0,
		bounced_count INTEGER DEFAULT 0,
		deferred_count INTEGER DEFAULT 0,
		spam_count INTEGER DEFAULT 0,
		virus_count INTEGER DEFAULT 0,
		total_size_bytes INTEGER DEFAULT 0,
		UNIQUE(mail_server_id, hour_timestamp)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_stats_hourly_server ON mail_stats_hourly(mail_server_id)`,
	`CREATE INDEX IF NOT EXISTS idx_stats_hourly_time ON mail_stats_hourly(hour_timestamp)`,

	// Mail stats daily
	`CREATE TABLE IF NOT EXISTS mail_stats_daily (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		mail_server_id INTEGER NOT NULL,
		day_timestamp INTEGER NOT NULL,
		sent_count INTEGER DEFAULT 0,
		delivered_count INTEGER DEFAULT 0,
		rejected_count INTEGER DEFAULT 0,
		received_count INTEGER DEFAULT 0,
		bounced_count INTEGER DEFAULT 0,
		deferred_count INTEGER DEFAULT 0,
		spam_count INTEGER DEFAULT 0,
		virus_count INTEGER DEFAULT 0,
		total_size_bytes INTEGER DEFAULT 0,
		UNIQUE(mail_server_id, day_timestamp)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_stats_daily_server ON mail_stats_daily(mail_server_id)`,
	`CREATE INDEX IF NOT EXISTS idx_stats_daily_time ON mail_stats_daily(day_timestamp)`,
	`CREATE TABLE IF NOT EXISTS mail_queue_samples (
		sampled_at BIGINT PRIMARY KEY,
		queue_depth BIGINT NOT NULL,
		queued_bytes BIGINT NOT NULL,
		oldest_age_seconds BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS mail_service_health_samples (
		node_id VARCHAR(128) NOT NULL,
		sampled_at BIGINT NOT NULL,
		database_status VARCHAR(16) NOT NULL,
		cache_status VARCHAR(16) NOT NULL,
		disk_status VARCHAR(16) NOT NULL,
		scheduler_status VARCHAR(16) NOT NULL,
		PRIMARY KEY(node_id,sampled_at)
	)`,
	`CREATE TABLE IF NOT EXISTS mail_daily_reports (
		report_date TEXT PRIMARY KEY,
		timezone TEXT NOT NULL,
		day_timestamp INTEGER NOT NULL,
		stats_json TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS mail_daily_report_deliveries (
		report_date TEXT NOT NULL REFERENCES mail_daily_reports(report_date) ON DELETE CASCADE,
		recipient TEXT NOT NULL,
		status TEXT NOT NULL,
		sent_at INTEGER,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY(report_date,recipient)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_daily_reports_day ON mail_daily_reports(day_timestamp)`,

	// Sieve scripts - mail filtering
	`CREATE TABLE IF NOT EXISTS mail_sieve_scripts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		mailbox_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		script_content TEXT NOT NULL,
		priority INTEGER DEFAULT 0,
		active INTEGER DEFAULT 0,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_sieve_mailbox ON mail_sieve_scripts(mailbox_id)`,

	// Archive policies
	`CREATE TABLE IF NOT EXISTS mail_archive_policies (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER,
		mailbox_id INTEGER,
		archive_after_days INTEGER DEFAULT 365,
		delete_after_days INTEGER DEFAULT 0,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_archive_domain ON mail_archive_policies(domain_id)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_archive_mailbox ON mail_archive_policies(mailbox_id)`,

	// Archived messages
	`CREATE TABLE IF NOT EXISTS mail_archived_messages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		mailbox_id INTEGER NOT NULL,
		message_id TEXT NOT NULL,
		subject TEXT,
		sender TEXT,
		recipient TEXT,
		size_bytes INTEGER,
		archived_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		delete_at INTEGER,
		storage_path TEXT
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_archived_mailbox ON mail_archived_messages(mailbox_id)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_archived_delete ON mail_archived_messages(delete_at)`,

	`CREATE TABLE IF NOT EXISTS mail_messages (
		id TEXT PRIMARY KEY,
		org_id INTEGER NOT NULL,
		token_owner_type TEXT NOT NULL,
		token_owner_id INTEGER NOT NULL,
		idempotency_hash TEXT,
		request_hash TEXT NOT NULL,
		sender TEXT NOT NULL,
		recipient TEXT NOT NULL,
		state TEXT NOT NULL,
		queue_id TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE(org_id, idempotency_hash)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_messages_org_created ON mail_messages(org_id, created_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_messages_queue ON mail_messages(queue_id)`,

	`CREATE TABLE IF NOT EXISTS mail_native_queue (
		id TEXT PRIMARY KEY,
		org_id INTEGER NOT NULL,
		envelope_from TEXT NOT NULL,
		envelope_to TEXT NOT NULL,
		encrypted_message TEXT NOT NULL,
		message_size INTEGER NOT NULL,
		encryption_key_version INTEGER NOT NULL,
		status TEXT NOT NULL DEFAULT 'queued',
		attempts INTEGER NOT NULL DEFAULT 0,
		next_attempt_at INTEGER NOT NULL,
		held INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_native_queue_ready ON mail_native_queue(status, held, next_attempt_at, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_native_queue_org_created ON mail_native_queue(org_id, created_at DESC)`,
	`CREATE TABLE IF NOT EXISTS mail_native_recipient_deliveries (
		recipient_id TEXT PRIMARY KEY,
		queue_id TEXT NOT NULL,
		org_id INTEGER NOT NULL,
		recipient_index INTEGER NOT NULL,
		recipient TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'queued',
		attempts INTEGER NOT NULL DEFAULT 0,
		next_attempt_at INTEGER NOT NULL,
		claim_generation INTEGER NOT NULL DEFAULT 0,
		lease_until INTEGER NOT NULL DEFAULT 0,
		last_response TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE(queue_id,recipient_index)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_native_recipient_deliveries_ready ON mail_native_recipient_deliveries(status,next_attempt_at,lease_until,queue_id,recipient_index)`,
	`CREATE TABLE IF NOT EXISTS mail_native_recipient_attempts (
		attempt_id VARCHAR(128) PRIMARY KEY,
		recipient_id VARCHAR(128) NOT NULL,
		queue_id VARCHAR(128) NOT NULL,
		org_id INTEGER NOT NULL,
		recipient VARCHAR(320) NOT NULL,
		attempt_number INTEGER NOT NULL,
		claim_generation INTEGER NOT NULL,
		outcome VARCHAR(16) NOT NULL,
		response TEXT NOT NULL DEFAULT '',
		occurred_at INTEGER NOT NULL,
		next_attempt_at INTEGER NOT NULL DEFAULT 0,
		UNIQUE(recipient_id,attempt_number)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_native_recipient_attempts_queue ON mail_native_recipient_attempts(org_id,queue_id,occurred_at,recipient_id)`,
	`CREATE TABLE IF NOT EXISTS mail_native_queue_events (
		event_id TEXT PRIMARY KEY,
		queue_id TEXT NOT NULL,
		action TEXT NOT NULL,
		occurred_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_native_queue_events_queue ON mail_native_queue_events(queue_id, occurred_at)`,

	`CREATE TABLE IF NOT EXISTS mail_delivery_events (
		event_id TEXT PRIMARY KEY,
		message_id TEXT NOT NULL,
		org_id INTEGER NOT NULL,
		type TEXT NOT NULL,
		recipient TEXT NOT NULL,
		envelope_from TEXT NOT NULL DEFAULT '',
		response TEXT NOT NULL DEFAULT '',
		byte_count INTEGER NOT NULL DEFAULT 0,
		occurred_at INTEGER NOT NULL
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_delivery_events_message ON mail_delivery_events(org_id, message_id, occurred_at)`,

	`CREATE TABLE IF NOT EXISTS mail_agent_handoffs (
		agent_id TEXT NOT NULL,
		queue_id TEXT NOT NULL,
		request_hash TEXT NOT NULL,
		disposition TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		PRIMARY KEY(agent_id,queue_id)
	)`,
	`CREATE TABLE IF NOT EXISTS mail_agent_dsn_jobs (
		agent_id TEXT NOT NULL,
		queue_id TEXT NOT NULL,
		encrypted_message TEXT NOT NULL,
		encrypted_failures TEXT NOT NULL,
		message_size INTEGER NOT NULL,
		encryption_key_version INTEGER NOT NULL,
		recipient TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'queued',
		attempts INTEGER NOT NULL DEFAULT 0,
		next_attempt_at INTEGER NOT NULL,
		lease_until INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY(agent_id,queue_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_agent_dsn_jobs_ready ON mail_agent_dsn_jobs(status,next_attempt_at,created_at)`,

	`CREATE TABLE IF NOT EXISTS mail_event_webhooks (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		event_types TEXT NOT NULL,
		signing_secret TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_event_webhooks_org ON mail_event_webhooks(org_id, enabled)`,

	`CREATE TABLE IF NOT EXISTS mail_webhook_deliveries (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		webhook_id INTEGER NOT NULL,
		event_id TEXT NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0,
		next_attempt_at INTEGER NOT NULL,
		last_status INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		delivered_at INTEGER,
		UNIQUE(webhook_id, event_id)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_mail_webhook_deliveries_due ON mail_webhook_deliveries(next_attempt_at, delivered_at)`,

	`CREATE TABLE IF NOT EXISTS mail_suppressions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		recipient TEXT NOT NULL,
		reason TEXT NOT NULL,
		event_id TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		UNIQUE(org_id, recipient)
	)`,

	`CREATE TABLE IF NOT EXISTS privacy_relay_domains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT NOT NULL UNIQUE,
		verified INTEGER NOT NULL DEFAULT 0,
		enabled INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,

	`CREATE TABLE IF NOT EXISTS privacy_aliases (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_user_id INTEGER NOT NULL,
		org_id INTEGER NOT NULL,
		mailbox_id INTEGER NOT NULL,
		relay_domain_id INTEGER NOT NULL,
		address TEXT NOT NULL UNIQUE,
		label TEXT NOT NULL DEFAULT '',
		trackers_removed INTEGER NOT NULL DEFAULT 1,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,

	`CREATE INDEX IF NOT EXISTS idx_privacy_aliases_owner ON privacy_aliases(owner_user_id, enabled)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_aliases_org ON privacy_aliases(org_id, enabled)`,

	`CREATE TABLE IF NOT EXISTS privacy_alias_reply_routes (
		token_hash TEXT PRIMARY KEY,
		alias_id INTEGER NOT NULL,
		original_sender TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	)`,

	`CREATE INDEX IF NOT EXISTS idx_privacy_alias_reply_expiry ON privacy_alias_reply_routes(expires_at)`,
}

// CalDAV tables for users.db
var caldavCreateStatements = []string{
	// Calendars
	`CREATE TABLE IF NOT EXISTS cal_calendars (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		description TEXT,
		color TEXT DEFAULT '#3b82f6',
		timezone TEXT DEFAULT 'UTC',
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_cal_calendars_owner ON cal_calendars(owner_type, owner_id)`,

	// Calendar events
	`CREATE TABLE IF NOT EXISTS cal_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		calendar_id INTEGER NOT NULL,
		uid TEXT NOT NULL UNIQUE,
		summary TEXT NOT NULL,
		description TEXT,
		location TEXT,
		start_time INTEGER NOT NULL,
		end_time INTEGER NOT NULL,
		all_day INTEGER DEFAULT 0,
		recurring INTEGER DEFAULT 0,
		recurrence_rule TEXT,
		ical_data TEXT NOT NULL,
		etag TEXT NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_cal_events_calendar ON cal_events(calendar_id)`,
	`CREATE INDEX IF NOT EXISTS idx_cal_events_start ON cal_events(start_time)`,

	// Event attendees
	`CREATE TABLE IF NOT EXISTS cal_attendees (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		event_id INTEGER NOT NULL,
		email TEXT NOT NULL,
		name TEXT,
		role TEXT DEFAULT 'REQ-PARTICIPANT',
		status TEXT DEFAULT 'NEEDS-ACTION',
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_cal_attendees_event ON cal_attendees(event_id)`,

	// Calendar shares
	`CREATE TABLE IF NOT EXISTS cal_shares (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		calendar_id INTEGER NOT NULL,
		shared_with_type TEXT NOT NULL,
		shared_with_id INTEGER NOT NULL,
		permission TEXT NOT NULL DEFAULT 'read',
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(calendar_id, shared_with_type, shared_with_id)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_cal_shares_calendar ON cal_shares(calendar_id)`,
}

// CardDAV tables for users.db
var carddavCreateStatements = []string{
	// Address books
	`CREATE TABLE IF NOT EXISTS card_addressbooks (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		description TEXT,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_card_addressbooks_owner ON card_addressbooks(owner_type, owner_id)`,

	// Contacts
	`CREATE TABLE IF NOT EXISTS card_contacts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		addressbook_id INTEGER NOT NULL,
		uid TEXT NOT NULL UNIQUE,
		full_name TEXT NOT NULL,
		given_name TEXT,
		family_name TEXT,
		email TEXT,
		phone TEXT,
		organization TEXT,
		vcard_data TEXT NOT NULL,
		etag TEXT NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_card_contacts_addressbook ON card_contacts(addressbook_id)`,
	`CREATE INDEX IF NOT EXISTS idx_card_contacts_name ON card_contacts(full_name)`,
	`CREATE INDEX IF NOT EXISTS idx_card_contacts_email ON card_contacts(email)`,

	// Address book shares
	`CREATE TABLE IF NOT EXISTS card_shares (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		addressbook_id INTEGER NOT NULL,
		shared_with_type TEXT NOT NULL,
		shared_with_id INTEGER NOT NULL,
		permission TEXT NOT NULL DEFAULT 'read',
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(addressbook_id, shared_with_type, shared_with_id)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_card_shares_addressbook ON card_shares(addressbook_id)`,
}

// Mailing list tables for users.db
var mailingListCreateStatements = []string{
	// Mailing lists
	`CREATE TABLE IF NOT EXISTS list_lists (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		name TEXT NOT NULL UNIQUE,
		email TEXT NOT NULL UNIQUE,
		description TEXT,
		list_type TEXT NOT NULL DEFAULT 'discussion',
		moderated INTEGER DEFAULT 0,
		public_archive INTEGER DEFAULT 1,
		subscribe_policy TEXT DEFAULT 'open',
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_list_lists_owner ON list_lists(owner_type, owner_id)`,

	// List members
	`CREATE TABLE IF NOT EXISTS list_members (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		list_id INTEGER NOT NULL,
		email TEXT NOT NULL,
		name TEXT,
		delivery_mode TEXT DEFAULT 'enabled',
		moderator INTEGER DEFAULT 0,
		subscribed_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE(list_id, email)
	)`,

	`CREATE INDEX IF NOT EXISTS idx_list_members_list ON list_members(list_id)`,

	// List archives
	`CREATE TABLE IF NOT EXISTS list_archives (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		list_id INTEGER NOT NULL,
		message_id TEXT NOT NULL,
		sender TEXT NOT NULL,
		subject TEXT NOT NULL,
		body TEXT NOT NULL,
		posted_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,

	`CREATE INDEX IF NOT EXISTS idx_list_archives_list ON list_archives(list_id)`,
	`CREATE INDEX IF NOT EXISTS idx_list_archives_posted ON list_archives(posted_at)`,
}

// mailSchemaUpdates contains idempotent schema updates for mail tables
var mailSchemaUpdates = []string{
	`CREATE TABLE IF NOT EXISTS mail_queue_samples (
		sampled_at BIGINT PRIMARY KEY,
		queue_depth BIGINT NOT NULL,
		queued_bytes BIGINT NOT NULL,
		oldest_age_seconds BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS mail_service_health_samples (
		node_id VARCHAR(128) NOT NULL,
		sampled_at BIGINT NOT NULL,
		database_status VARCHAR(16) NOT NULL,
		cache_status VARCHAR(16) NOT NULL,
		disk_status VARCHAR(16) NOT NULL,
		scheduler_status VARCHAR(16) NOT NULL,
		PRIMARY KEY(node_id,sampled_at)
	)`,
	`CREATE TABLE IF NOT EXISTS mail_native_recipient_attempts (
		attempt_id VARCHAR(128) PRIMARY KEY,
		recipient_id VARCHAR(128) NOT NULL,
		queue_id VARCHAR(128) NOT NULL,
		org_id INTEGER NOT NULL,
		recipient VARCHAR(320) NOT NULL,
		attempt_number INTEGER NOT NULL,
		claim_generation INTEGER NOT NULL,
		outcome VARCHAR(16) NOT NULL,
		response TEXT NOT NULL DEFAULT '',
		occurred_at INTEGER NOT NULL,
		next_attempt_at INTEGER NOT NULL DEFAULT 0,
		UNIQUE(recipient_id,attempt_number)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_native_recipient_attempts_queue ON mail_native_recipient_attempts(org_id,queue_id,occurred_at,recipient_id)`,
	`CREATE TABLE IF NOT EXISTS mail_daily_reports (
		report_date TEXT PRIMARY KEY,
		timezone TEXT NOT NULL,
		day_timestamp INTEGER NOT NULL,
		stats_json TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS mail_daily_report_deliveries (
		report_date TEXT NOT NULL REFERENCES mail_daily_reports(report_date) ON DELETE CASCADE,
		recipient TEXT NOT NULL,
		status TEXT NOT NULL,
		sent_at INTEGER,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY(report_date,recipient)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_daily_reports_day ON mail_daily_reports(day_timestamp)`,
	`ALTER TABLE mail_stats_hourly ADD COLUMN delivered_count INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_stats_hourly ADD COLUMN rejected_count INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_stats_daily ADD COLUMN delivered_count INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_stats_daily ADD COLUMN rejected_count INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_delivery_events ADD COLUMN byte_count INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_delivery_events ADD COLUMN envelope_from TEXT NOT NULL DEFAULT ''`,
	`UPDATE mail_delivery_events SET envelope_from=COALESCE(NULLIF((SELECT sender FROM mail_messages WHERE mail_messages.id=mail_delivery_events.message_id AND mail_messages.org_id=mail_delivery_events.org_id),''),NULLIF((SELECT envelope_from FROM mail_native_queue WHERE mail_native_queue.id=mail_delivery_events.message_id AND mail_native_queue.org_id=mail_delivery_events.org_id),''),'') WHERE envelope_from=''`,
	`UPDATE mail_delivery_events SET byte_count=(SELECT message_size FROM mail_native_queue WHERE mail_native_queue.id=mail_delivery_events.message_id AND mail_native_queue.org_id=mail_delivery_events.org_id) WHERE type='accepted' AND byte_count=0 AND EXISTS (SELECT 1 FROM mail_native_queue WHERE mail_native_queue.id=mail_delivery_events.message_id AND mail_native_queue.org_id=mail_delivery_events.org_id)`,
	`ALTER TABLE mail_domains ADD COLUMN org_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_domains ADD COLUMN verification_status TEXT NOT NULL DEFAULT 'pending'`,
	`ALTER TABLE mail_domains ADD COLUMN verification_token_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE mail_domains ADD COLUMN verification_expires_at INTEGER`,
	`ALTER TABLE mail_domains ADD COLUMN verified_at INTEGER`,
	`ALTER TABLE mail_mailboxes ADD COLUMN org_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_mailboxes ADD COLUMN vacation_message TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE mail_aliases ADD COLUMN org_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE mail_forwards ADD COLUMN org_id INTEGER NOT NULL DEFAULT 0`,
	`UPDATE mail_domains SET org_id = owner_id WHERE org_id = 0 AND owner_type = 'org' AND EXISTS (SELECT 1 FROM orgs WHERE orgs.id = mail_domains.owner_id)`,
	`UPDATE mail_domains SET org_id = (SELECT MIN(org_id) FROM org_members WHERE org_members.user_id = mail_domains.owner_id GROUP BY user_id HAVING COUNT(*) = 1) WHERE org_id = 0 AND owner_type = 'user'`,
	`UPDATE mail_mailboxes SET org_id = (SELECT org_id FROM mail_domains WHERE mail_domains.id = mail_mailboxes.domain_id) WHERE org_id = 0 AND EXISTS (SELECT 1 FROM mail_domains WHERE mail_domains.id = mail_mailboxes.domain_id AND mail_domains.org_id > 0)`,
	`UPDATE mail_aliases SET org_id = (SELECT org_id FROM mail_domains WHERE mail_domains.id = mail_aliases.domain_id) WHERE org_id = 0 AND EXISTS (SELECT 1 FROM mail_domains WHERE mail_domains.id = mail_aliases.domain_id AND mail_domains.org_id > 0)`,
	`UPDATE mail_forwards SET org_id = (SELECT org_id FROM mail_mailboxes WHERE mail_mailboxes.id = mail_forwards.mailbox_id) WHERE org_id = 0 AND EXISTS (SELECT 1 FROM mail_mailboxes WHERE mail_mailboxes.id = mail_forwards.mailbox_id AND mail_mailboxes.org_id > 0)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_domains_org ON mail_domains(org_id)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_mailboxes_org ON mail_mailboxes(org_id)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_aliases_org ON mail_aliases(org_id)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_forwards_org ON mail_forwards(org_id)`,
	`CREATE INDEX IF NOT EXISTS idx_mail_transports_org ON mail_transports(org_id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_org_trusted_relay_ips_org_ip ON org_trusted_relay_ips(org_id,ip_address)`,
}
