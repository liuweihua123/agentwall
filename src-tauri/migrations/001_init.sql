CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  executable_path TEXT,
  version TEXT,
  status TEXT,
  protected INTEGER NOT NULL DEFAULT 0,
  last_seen_at TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  path TEXT NOT NULL,
  policy_id TEXT,
  security_score INTEGER NOT NULL DEFAULT 0,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  agent_id TEXT,
  agent_name TEXT,
  project_id TEXT,
  project_name TEXT,
  event_type TEXT NOT NULL,
  target TEXT,
  command TEXT,
  risk_level TEXT NOT NULL,
  action TEXT,
  result TEXT NOT NULL,
  explanation TEXT,
  recommendation TEXT,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  mode TEXT NOT NULL,
  description TEXT,
  config_json TEXT NOT NULL,
  is_builtin INTEGER NOT NULL DEFAULT 0,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS allowlist (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocklist (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  project_id TEXT,
  finding_type TEXT NOT NULL,
  file_path TEXT,
  line INTEGER,
  risk_level TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  recommendation TEXT,
  created_at TEXT
);

CREATE TABLE IF NOT EXISTS app_meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS agent_sessions (
  id TEXT PRIMARY KEY,
  agent_id TEXT,
  agent_name TEXT,
  project_id TEXT,
  project_name TEXT,
  policy_id TEXT,
  policy_name TEXT,
  process_id INTEGER,
  status TEXT NOT NULL,
  shim_dir TEXT,
  proxy_port INTEGER,
  control_port INTEGER,
  started_at TEXT,
  stopped_at TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS pending_approvals (
  id TEXT PRIMARY KEY,
  session_id TEXT,
  event_id TEXT,
  approval_type TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  risk_level TEXT NOT NULL,
  payload_json TEXT,
  status TEXT NOT NULL,
  decision TEXT,
  created_at TEXT,
  decided_at TEXT,
  expires_at TEXT
);

CREATE TABLE IF NOT EXISTS network_events (
  id TEXT PRIMARY KEY,
  session_id TEXT,
  agent_id TEXT,
  project_id TEXT,
  timestamp TEXT,
  method TEXT,
  scheme TEXT,
  host TEXT,
  port INTEGER,
  path_preview TEXT,
  risk_level TEXT,
  action TEXT,
  result TEXT,
  explanation TEXT,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS command_events (
  id TEXT PRIMARY KEY,
  session_id TEXT,
  agent_id TEXT,
  project_id TEXT,
  timestamp TEXT,
  command_name TEXT,
  argv_json TEXT,
  cwd TEXT,
  risk_level TEXT,
  action TEXT,
  result TEXT,
  explanation TEXT,
  recommendation TEXT,
  real_executable TEXT,
  exit_code INTEGER,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_json TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS service_status (
  id TEXT PRIMARY KEY,
  service_name TEXT NOT NULL,
  installed INTEGER DEFAULT 0,
  running INTEGER DEFAULT 0,
  version TEXT,
  last_heartbeat_at TEXT,
  last_error TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS process_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  session_id TEXT,
  agent_id TEXT,
  project_id TEXT,
  pid INTEGER,
  parent_pid INTEGER,
  process_name TEXT,
  executable_path TEXT,
  command_line_preview TEXT,
  cwd TEXT,
  event_kind TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  result TEXT NOT NULL,
  explanation TEXT,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS file_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  session_id TEXT,
  agent_id TEXT,
  project_id TEXT,
  pid INTEGER,
  process_name TEXT,
  operation TEXT NOT NULL,
  file_path_preview TEXT,
  file_category TEXT,
  risk_level TEXT NOT NULL,
  result TEXT NOT NULL,
  explanation TEXT,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS firewall_rules (
  id TEXT PRIMARY KEY,
  session_id TEXT,
  project_id TEXT,
  rule_name TEXT NOT NULL,
  direction TEXT NOT NULL,
  action TEXT NOT NULL,
  program_path TEXT,
  remote_host TEXT,
  remote_port TEXT,
  protocol TEXT,
  enabled INTEGER DEFAULT 1,
  created_by TEXT,
  created_at TEXT,
  removed_at TEXT,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS etw_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  provider TEXT NOT NULL,
  event_name TEXT,
  session_id TEXT,
  pid INTEGER,
  process_name TEXT,
  risk_level TEXT,
  summary TEXT,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS protection_capabilities (
  key TEXT PRIMARY KEY,
  available INTEGER DEFAULT 0,
  enabled INTEGER DEFAULT 0,
  requires_admin INTEGER DEFAULT 0,
  mode TEXT,
  last_checked_at TEXT,
  error TEXT
);
