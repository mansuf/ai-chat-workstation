/** Ordered, append-only schema migrations for `ai_chat_workstation`. */
export interface Migration {
  id: string;
  statements: string[];
}

const CHARSET = "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci";

export const migrations: Migration[] = [
  {
    id: "001_core_schema",
    statements: [
      `CREATE TABLE IF NOT EXISTS admin_users (
        id CHAR(36) NOT NULL PRIMARY KEY,
        username VARCHAR(64) NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(32) NOT NULL DEFAULT 'admin',
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uq_admin_users_username (username)
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS admin_sessions (
        id CHAR(36) NOT NULL PRIMARY KEY,
        user_id CHAR(36) NOT NULL,
        token_hash CHAR(64) NOT NULL,
        csrf_token CHAR(64) NOT NULL,
        expires_at DATETIME NOT NULL,
        ip_address VARCHAR(64) NULL,
        user_agent VARCHAR(512) NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_admin_sessions_token (token_hash),
        KEY idx_admin_sessions_user (user_id),
        KEY idx_admin_sessions_expires (expires_at)
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS oauth_clients (
        id CHAR(36) NOT NULL PRIMARY KEY,
        client_id VARCHAR(128) NOT NULL,
        client_secret_hash VARCHAR(255) NOT NULL,
        name VARCHAR(128) NOT NULL,
        description VARCHAR(512) NULL,
        redirect_uris JSON NOT NULL,
        grant_types JSON NOT NULL,
        scopes JSON NOT NULL,
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uq_oauth_clients_client_id (client_id)
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS oauth_auth_codes (
        id CHAR(36) NOT NULL PRIMARY KEY,
        code_hash CHAR(64) NOT NULL,
        client_id VARCHAR(128) NOT NULL,
        user_id CHAR(36) NULL,
        redirect_uri VARCHAR(512) NOT NULL,
        scope VARCHAR(512) NOT NULL,
        resource VARCHAR(255) NULL,
        code_challenge VARCHAR(128) NOT NULL,
        code_challenge_method VARCHAR(16) NOT NULL DEFAULT 'S256',
        expires_at DATETIME NOT NULL,
        used_at DATETIME NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_oauth_auth_codes_hash (code_hash),
        KEY idx_oauth_auth_codes_client (client_id),
        CONSTRAINT fk_auth_codes_client FOREIGN KEY (client_id) REFERENCES oauth_clients (client_id) ON DELETE CASCADE
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS oauth_tokens (
        id CHAR(36) NOT NULL PRIMARY KEY,
        token_hash CHAR(64) NOT NULL,
        token_type ENUM('access','refresh') NOT NULL,
        client_id VARCHAR(128) NOT NULL,
        user_id CHAR(36) NULL,
        scope VARCHAR(512) NOT NULL,
        resource VARCHAR(255) NULL,
        expires_at DATETIME NOT NULL,
        revoked_at DATETIME NULL,
        parent_token_id CHAR(36) NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_oauth_tokens_hash (token_hash),
        KEY idx_oauth_tokens_client (client_id),
        KEY idx_oauth_tokens_parent (parent_token_id),
        CONSTRAINT fk_tokens_client FOREIGN KEY (client_id) REFERENCES oauth_clients (client_id) ON DELETE CASCADE
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS workstations (
        id CHAR(36) NOT NULL PRIMARY KEY,
        name VARCHAR(128) NOT NULL,
        hostname VARCHAR(255) NOT NULL,
        os_platform VARCHAR(64) NOT NULL,
        arch VARCHAR(32) NOT NULL,
        agent_version VARCHAR(32) NULL,
        agent_token_hash VARCHAR(255) NOT NULL,
        status ENUM('online','offline') NOT NULL DEFAULT 'offline',
        last_seen_at DATETIME NULL,
        active_folder VARCHAR(1024) NULL,
        allowed_directories JSON NOT NULL,
        blocked_commands JSON NOT NULL,
        shell_preference JSON NOT NULL,
        permission_mode ENUM('request_review','auto','full_access') NOT NULL DEFAULT 'request_review',
        full_access_acknowledged_at DATETIME NULL,
        is_default TINYINT(1) NOT NULL DEFAULT 0,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        KEY idx_workstations_status (status)
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS approval_requests (
        id CHAR(36) NOT NULL PRIMARY KEY,
        execution_id CHAR(36) NOT NULL,
        workstation_id CHAR(36) NOT NULL,
        oauth_client_id VARCHAR(128) NULL,
        tool_name VARCHAR(64) NOT NULL,
        code_snippet LONGTEXT NOT NULL,
        active_folder VARCHAR(1024) NOT NULL,
        status ENUM('pending','approved','rejected','expired') NOT NULL DEFAULT 'pending',
        decided_by VARCHAR(128) NULL,
        decided_via ENUM('admin_web','local_pc') NULL,
        decision_reason VARCHAR(1024) NULL,
        expires_at DATETIME NOT NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        decided_at DATETIME NULL,
        KEY idx_approval_requests_status (status, expires_at),
        KEY idx_approval_requests_execution (execution_id)
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS command_history (
        id CHAR(36) NOT NULL PRIMARY KEY,
        workstation_id CHAR(36) NOT NULL,
        oauth_client_id VARCHAR(128) NULL,
        mcp_session_id VARCHAR(128) NULL,
        tool_name VARCHAR(64) NOT NULL,
        code_snippet LONGTEXT NOT NULL,
        tool_calls_json LONGTEXT NULL,
        active_folder VARCHAR(1024) NULL,
        permission_mode ENUM('request_review','auto','full_access') NULL,
        review_status ENUM('approved','rejected','auto_approved','auto_rejected','full_access','expired','blocked') NOT NULL,
        ai_review_verdict VARCHAR(32) NULL,
        ai_review_reason TEXT NULL,
        human_decision_by VARCHAR(128) NULL,
        human_decision_via ENUM('admin_web','local_pc') NULL,
        exit_status ENUM('ok','error','timeout','blocked') NULL,
        stdout_text LONGTEXT NULL,
        stderr_text LONGTEXT NULL,
        duration_ms INT NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        KEY idx_command_history_created (created_at),
        KEY idx_command_history_ws (workstation_id, created_at),
        KEY idx_command_history_status (review_status)
      ) ${CHARSET}`,

      `CREATE TABLE IF NOT EXISTS system_settings (
        \`key\` VARCHAR(128) NOT NULL PRIMARY KEY,
        value_json JSON NOT NULL,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
      ) ${CHARSET}`,
    ],
  },
  // One statement per entry from here on: the runner records an id only after every statement of an
  // entry succeeds, so a half-applied entry can never be retried (the second ALTER fails with
  // ER_DUP_FIELDNAME and the id is never written). One DDL change, one entry.
  {
    // AUD-M04: the caller's description travels to both reviewer popups.
    id: "002_approval_requests_description",
    statements: ["ALTER TABLE approval_requests ADD COLUMN description TEXT NULL AFTER code_snippet"],
  },
  {
    // AUD-C03: the sandbox's top-level return value is echoed back to the MCP caller and kept.
    id: "003_command_history_result_json",
    statements: ["ALTER TABLE command_history ADD COLUMN result_json MEDIUMTEXT NULL AFTER stdout_text"],
  },
  {
    // Per-workstation toggle for blocked-command enforcement; defaults to enabled (1) while keeping presets intact.
    id: "004_workstations_blocked_commands_enabled",
    statements: [
      "ALTER TABLE workstations ADD COLUMN blocked_commands_enabled TINYINT(1) NOT NULL DEFAULT 1 AFTER blocked_commands",
    ],
  },
  {
    // Skills directories are configured per workstation; NULL means "none configured" and the repo mapper normalizes it to [].
    id: "005_workstations_local_skills_dirs",
    statements: ["ALTER TABLE workstations ADD COLUMN local_skills_dirs JSON NULL AFTER allowed_directories"],
  },
  // AUD-V15-M15: indexes for OAuth expiry pruning, active client token lookup, history filters, default workstation lookup, and FKs.
  {
    id: "006_idx_oauth_tokens_expires",
    statements: ["ALTER TABLE oauth_tokens ADD INDEX idx_oauth_tokens_expires (expires_at)"],
  },
  {
    id: "007_idx_oauth_tokens_client_revoked",
    statements: ["ALTER TABLE oauth_tokens ADD INDEX idx_oauth_tokens_client_revoked (client_id, revoked_at)"],
  },
  {
    id: "008_idx_oauth_auth_codes_expires",
    statements: ["ALTER TABLE oauth_auth_codes ADD INDEX idx_oauth_auth_codes_expires (expires_at)"],
  },
  {
    // Added before fk_approval_requests_workstation so InnoDB binds the FK to this named index.
    id: "009_idx_approval_requests_ws",
    statements: ["ALTER TABLE approval_requests ADD INDEX idx_approval_requests_ws (workstation_id)"],
  },
  {
    id: "010_idx_command_history_permission_mode",
    statements: ["ALTER TABLE command_history ADD INDEX idx_command_history_permission_mode (permission_mode)"],
  },
  {
    id: "011_idx_command_history_oauth_client",
    statements: ["ALTER TABLE command_history ADD INDEX idx_command_history_oauth_client (oauth_client_id)"],
  },
  {
    id: "012_idx_workstations_default",
    statements: ["ALTER TABLE workstations ADD INDEX idx_workstations_default (is_default)"],
  },
  {
    // Remove orphan sessions before adding the FK so upgrades on existing databases cannot fail with ER_NO_REFERENCED_ROW_2.
    id: "013_prune_orphan_admin_sessions",
    statements: [
      "DELETE FROM admin_sessions WHERE NOT EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = admin_sessions.user_id)",
    ],
  },
  {
    id: "014_fk_admin_sessions_user",
    statements: [
      "ALTER TABLE admin_sessions ADD CONSTRAINT fk_admin_sessions_user FOREIGN KEY (user_id) REFERENCES admin_users (id) ON DELETE CASCADE",
    ],
  },
  {
    // Remove orphan approval rows before adding the FK so upgrades on existing databases cannot fail.
    id: "015_prune_orphan_approval_requests",
    statements: [
      "DELETE FROM approval_requests WHERE NOT EXISTS (SELECT 1 FROM workstations WHERE workstations.id = approval_requests.workstation_id)",
    ],
  },
  {
    id: "016_fk_approval_requests_workstation",
    statements: [
      "ALTER TABLE approval_requests ADD CONSTRAINT fk_approval_requests_workstation FOREIGN KEY (workstation_id) REFERENCES workstations (id) ON DELETE CASCADE",
    ],
  },
  // v2.0.0 multi-user tenant isolation, per-user settings, and local MCP directories.
  // One statement per entry so every migration remains safely retryable.
  {
    id: "017_admin_users_is_active",
    statements: ["ALTER TABLE admin_users ADD COLUMN is_active TINYINT(1) NOT NULL DEFAULT 1 AFTER role"],
  },
  {
    // Nullable in DDL so fresh installs never fail before bootstrapAdmin() creates the first user.
    id: "018_workstations_owner_user_id",
    statements: ["ALTER TABLE workstations ADD COLUMN owner_user_id CHAR(36) NULL AFTER id"],
  },
  {
    id: "019_backfill_workstations_owner",
    statements: [
      "UPDATE workstations SET owner_user_id = (SELECT id FROM admin_users ORDER BY (role = 'admin') DESC, created_at ASC LIMIT 1) WHERE owner_user_id IS NULL",
    ],
  },
  {
    // Leading column is owner_user_id so InnoDB binds fk_workstations_owner to this named index.
    id: "020_idx_workstations_owner_default",
    statements: ["ALTER TABLE workstations ADD INDEX idx_workstations_owner_default (owner_user_id, is_default)"],
  },
  {
    id: "021_fk_workstations_owner",
    statements: [
      "ALTER TABLE workstations ADD CONSTRAINT fk_workstations_owner FOREIGN KEY (owner_user_id) REFERENCES admin_users (id) ON DELETE CASCADE",
    ],
  },
  {
    id: "022_workstations_local_mcps_dirs",
    statements: ["ALTER TABLE workstations ADD COLUMN local_mcps_dirs JSON NULL AFTER local_skills_dirs"],
  },
  {
    id: "023_oauth_clients_owner_user_id",
    statements: ["ALTER TABLE oauth_clients ADD COLUMN owner_user_id CHAR(36) NULL AFTER id"],
  },
  {
    id: "024_backfill_oauth_clients_owner",
    statements: [
      "UPDATE oauth_clients SET owner_user_id = (SELECT id FROM admin_users ORDER BY (role = 'admin') DESC, created_at ASC LIMIT 1) WHERE owner_user_id IS NULL",
    ],
  },
  {
    // Added before fk_oauth_clients_owner so InnoDB binds the FK to this named index.
    id: "025_idx_oauth_clients_owner",
    statements: ["ALTER TABLE oauth_clients ADD INDEX idx_oauth_clients_owner (owner_user_id)"],
  },
  {
    id: "026_fk_oauth_clients_owner",
    statements: [
      "ALTER TABLE oauth_clients ADD CONSTRAINT fk_oauth_clients_owner FOREIGN KEY (owner_user_id) REFERENCES admin_users (id) ON DELETE CASCADE",
    ],
  },
  {
    id: "027_approval_requests_owner_user_id",
    statements: ["ALTER TABLE approval_requests ADD COLUMN owner_user_id CHAR(36) NULL AFTER workstation_id"],
  },
  {
    id: "028_backfill_approval_requests_owner",
    statements: [
      "UPDATE approval_requests ar INNER JOIN workstations w ON w.id = ar.workstation_id SET ar.owner_user_id = w.owner_user_id WHERE ar.owner_user_id IS NULL AND w.owner_user_id IS NOT NULL",
    ],
  },
  {
    id: "029_idx_approval_requests_owner_status",
    statements: [
      "ALTER TABLE approval_requests ADD INDEX idx_approval_requests_owner_status (owner_user_id, status, expires_at)",
    ],
  },
  {
    id: "030_command_history_owner_user_id",
    statements: ["ALTER TABLE command_history ADD COLUMN owner_user_id CHAR(36) NULL AFTER workstation_id"],
  },
  {
    id: "031_backfill_command_history_owner",
    statements: [
      "UPDATE command_history ch LEFT JOIN workstations w ON w.id = ch.workstation_id SET ch.owner_user_id = COALESCE(w.owner_user_id, (SELECT id FROM admin_users ORDER BY (role = 'admin') DESC, created_at ASC LIMIT 1)) WHERE ch.owner_user_id IS NULL",
    ],
  },
  {
    id: "032_idx_command_history_owner_created",
    statements: [
      "ALTER TABLE command_history ADD INDEX idx_command_history_owner_created (owner_user_id, created_at)",
    ],
  },
  {
    id: "033_user_settings_table",
    statements: [
      `CREATE TABLE IF NOT EXISTS user_settings (
        user_id CHAR(36) NOT NULL,
        ai_review_policy_json JSON NULL,
        approval_timeout_ms INT NULL,
        max_output_bytes INT NULL,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (user_id),
        CONSTRAINT fk_user_settings_user FOREIGN KEY (user_id) REFERENCES admin_users (id) ON DELETE CASCADE
      ) ${CHARSET}`,
    ],
  },
  {
    // Copy existing system_settings ai_review.policy / approval_timeout_ms / max_output_bytes into the primary admin's user_settings row.
    id: "034_backfill_user_settings_policy",
    statements: [
      `INSERT IGNORE INTO user_settings (user_id, ai_review_policy_json, approval_timeout_ms, max_output_bytes, updated_at)
       SELECT
         u.id,
         CASE
           WHEN JSON_TYPE(JSON_EXTRACT(ai.value_json, '$.policy')) = 'OBJECT'
           THEN JSON_EXTRACT(ai.value_json, '$.policy')
           ELSE NULL
         END,
         CASE
           WHEN JSON_UNQUOTE(at_s.value_json) REGEXP '^[0-9]{1,9}$'
           THEN CAST(JSON_UNQUOTE(at_s.value_json) AS SIGNED)
           ELSE NULL
         END,
         CASE
           WHEN JSON_UNQUOTE(mo_s.value_json) REGEXP '^[0-9]{1,9}$'
           THEN CAST(JSON_UNQUOTE(mo_s.value_json) AS SIGNED)
           ELSE NULL
         END,
         CURRENT_TIMESTAMP
       FROM (SELECT id FROM admin_users ORDER BY (role = 'admin') DESC, created_at ASC LIMIT 1) u
       LEFT JOIN system_settings ai ON ai.\`key\` = 'ai_review'
       LEFT JOIN system_settings at_s ON at_s.\`key\` = 'approval_timeout_ms'
       LEFT JOIN system_settings mo_s ON mo_s.\`key\` = 'max_output_bytes'
       WHERE ai.value_json IS NOT NULL OR at_s.value_json IS NOT NULL OR mo_s.value_json IS NOT NULL`,
    ],
  },
  // AUD-V20-L07 / AUD-V20-M07: user_id indexes on OAuth tables, token family_id for bounded family
  // revocation, and cascading owner_user_id FKs on approval_requests & command_history (1 statement each).
  {
    id: "035_idx_oauth_tokens_user",
    statements: ["ALTER TABLE oauth_tokens ADD INDEX idx_oauth_tokens_user (user_id)"],
  },
  {
    id: "036_idx_oauth_auth_codes_user",
    statements: ["ALTER TABLE oauth_auth_codes ADD INDEX idx_oauth_auth_codes_user (user_id)"],
  },
  {
    id: "037_oauth_tokens_family_id",
    statements: [
      "ALTER TABLE oauth_tokens ADD COLUMN family_id CHAR(36) NULL AFTER parent_token_id, ADD INDEX idx_oauth_tokens_client_family (client_id, family_id)",
    ],
  },
  {
    // Binds to idx_approval_requests_owner_status (029), whose leading column is owner_user_id.
    id: "038_fk_approval_requests_owner",
    statements: [
      "ALTER TABLE approval_requests ADD CONSTRAINT fk_approval_requests_owner FOREIGN KEY (owner_user_id) REFERENCES admin_users (id) ON DELETE CASCADE",
    ],
  },
  {
    // Binds to idx_command_history_owner_created (032), whose leading column is owner_user_id.
    id: "039_fk_command_history_owner",
    statements: [
      "ALTER TABLE command_history ADD CONSTRAINT fk_command_history_owner FOREIGN KEY (owner_user_id) REFERENCES admin_users (id) ON DELETE CASCADE",
    ],
  },
  // v2.2.0 flat equal user accounts, email self-registration, and per-user isolated AI reviewer settings.
  // One statement per entry so every migration remains safely retryable.
  {
    id: "040_admin_users_email",
    statements: [
      "ALTER TABLE admin_users ADD COLUMN email VARCHAR(255) NULL AFTER username, ADD UNIQUE KEY uq_admin_users_email (email)",
    ],
  },
  {
    id: "041_normalize_user_roles",
    statements: ["UPDATE admin_users SET role = 'user' WHERE role <> 'user'"],
  },
  {
    id: "042_admin_users_role_default",
    statements: ["ALTER TABLE admin_users MODIFY COLUMN role VARCHAR(32) NOT NULL DEFAULT 'user'"],
  },
  {
    id: "043_user_settings_ai_review",
    statements: ["ALTER TABLE user_settings ADD COLUMN ai_review_json JSON NULL AFTER user_id"],
  },
  {
    id: "044_user_settings_storage_limits",
    statements: ["ALTER TABLE user_settings ADD COLUMN storage_limits_json JSON NULL"],
  },
  // Per-workstation toggleable security built-ins (default 1 = enabled / fail-closed).
  // One statement per entry so every migration remains safely retryable.
  {
    id: "045_workstations_directory_scope_enabled",
    statements: [
      "ALTER TABLE workstations ADD COLUMN directory_scope_enabled TINYINT(1) NOT NULL DEFAULT 1 AFTER blocked_commands_enabled",
    ],
  },
  {
    id: "046_workstations_symlink_guard_enabled",
    statements: [
      "ALTER TABLE workstations ADD COLUMN symlink_guard_enabled TINYINT(1) NOT NULL DEFAULT 1 AFTER directory_scope_enabled",
    ],
  },
  {
    id: "047_workstations_secret_file_filter_enabled",
    statements: [
      "ALTER TABLE workstations ADD COLUMN secret_file_filter_enabled TINYINT(1) NOT NULL DEFAULT 1 AFTER symlink_guard_enabled",
    ],
  },
  {
    id: "048_workstations_child_env_sanitization_enabled",
    statements: [
      "ALTER TABLE workstations ADD COLUMN child_env_sanitization_enabled TINYINT(1) NOT NULL DEFAULT 1 AFTER secret_file_filter_enabled",
    ],
  },
];
