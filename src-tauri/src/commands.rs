use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Command, Stdio},
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::{
    agents::{detect_builtin_agents, manual_agent, AgentRecord},
    audit::{AuditEvent, AuditEventFilter},
    command_guard,
    db::{connect, get_meta, set_meta, AppState},
    diff_review,
    firewall_control::{self, CreateFirewallRuleRequest, FirewallRuleRecord},
    network_guard,
    policy::{PolicyConfig, PolicyRecord},
    process_guard::{
        self, AdvancedProtectionSnapshot, ProcessEventRecord, ProcessTreeNode, ProtectedProcessSummary,
        ProtectionCapability,
    },
    scanner::{self, FindingRecord},
    secret_shield,
    service_control::{self, AgentWallServiceStatus},
    session::{self, AgentSessionRecord, GuardRuntimeInfo, GuardStatus},
    utils::{configure_hidden_command, now_string, simple_id},
};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProjectRecord {
    pub id: String,
    pub name: String,
    pub path: String,
    pub policy_id: Option<String>,
    pub security_score: i64,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSummary {
    pub protection_enabled: bool,
    pub blocked_today: i64,
    pub protected_secrets: i64,
    pub audited_commands: i64,
    pub network_requests: i64,
    pub active_agents: i64,
    pub active_sessions: i64,
    pub guard_running: bool,
    pub latest_events: Vec<AuditEvent>,
    pub current_project: Option<ProjectRecord>,
    pub current_policy: Option<PolicyRecord>,
    pub security_score: i64,
    pub modules: Vec<ModuleStatus>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ModuleStatus {
    pub key: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzeCommandResponse {
    pub risk_level: String,
    pub action: String,
    pub explanation: String,
    pub recommendation: String,
    pub matched_rules: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzeNetworkResponse {
    pub risk_level: String,
    pub action: String,
    pub explanation: String,
    pub recommendation: String,
    pub matched_rules: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsRecord {
    pub language: String,
    pub theme: String,
    pub auto_launch: bool,
    pub retention_days: i64,
    pub storage_path: String,
    pub local_proxy: bool,
    pub command_shim: bool,
    pub high_risk_dialog: bool,
    pub redact_logs: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovalRecord {
    pub id: String,
    pub approval_type: String,
    pub title: String,
    pub description: String,
    pub risk_level: String,
    pub target: String,
    pub command: Option<String>,
    pub method: Option<String>,
    pub host: Option<String>,
    pub action: String,
    pub explanation: String,
    pub recommendation: String,
    pub matched_rules: Vec<String>,
    pub status: String,
    pub decision: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CommandEventRecord {
    pub id: String,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub project_id: Option<String>,
    pub timestamp: String,
    pub command_name: Option<String>,
    pub argv_json: Option<String>,
    pub cwd: Option<String>,
    pub risk_level: Option<String>,
    pub action: Option<String>,
    pub result: Option<String>,
    pub explanation: Option<String>,
    pub recommendation: Option<String>,
    pub real_executable: Option<String>,
    pub exit_code: Option<i64>,
    pub metadata_json: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct NetworkEventRecord {
    pub id: String,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub project_id: Option<String>,
    pub timestamp: String,
    pub method: Option<String>,
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<i64>,
    pub path_preview: Option<String>,
    pub risk_level: Option<String>,
    pub action: Option<String>,
    pub result: Option<String>,
    pub explanation: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Deserialize)]
struct ApprovalListResponse {
    items: Vec<PendingApprovalRecord>,
}

#[derive(Deserialize)]
struct GuardOkResponse {
    ok: bool,
}

#[tauri::command]
pub fn check_admin_privileges() -> Result<bool, String> {
    service_control::check_admin_privileges()
}

#[tauri::command]
pub fn exit_app(app: AppHandle) -> bool {
    app.exit(0);
    true
}

#[tauri::command]
pub fn minimize_to_tray(app: AppHandle) -> Result<bool, String> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "未找到主窗口。".to_string())?;

    window
        .set_skip_taskbar(true)
        .map_err(|e| format!("隐藏任务栏入口失败：{e}"))?;
    window
        .hide()
        .map_err(|e| format!("隐藏主窗口失败：{e}"))?;

    Ok(true)
}

#[tauri::command]
pub fn install_agentwall_service(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    service_control::install_service()?;
    get_agentwall_service_status(state)
}

#[tauri::command]
pub fn uninstall_agentwall_service(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    service_control::uninstall_service()?;
    get_agentwall_service_status(state)
}

#[tauri::command]
pub fn start_agentwall_service(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    service_control::start_service()?;
    get_agentwall_service_status(state)
}

#[tauri::command]
pub fn stop_agentwall_service(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    service_control::stop_service()?;
    get_agentwall_service_status(state)
}

#[tauri::command]
pub fn restart_agentwall_service(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    service_control::restart_service()?;
    get_agentwall_service_status(state)
}

#[tauri::command]
pub fn enable_service_autostart(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    service_control::enable_autostart()?;
    get_agentwall_service_status(state)
}

#[tauri::command]
pub fn disable_service_autostart(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    service_control::disable_autostart()?;
    get_agentwall_service_status(state)
}

#[tauri::command]
pub fn get_agentwall_service_status(state: State<AppState>) -> Result<AgentWallServiceStatus, String> {
    let conn = connect(&state)?;
    let status = service_control::query_status()?;
    service_control::sync_status(&conn, &status)?;
    Ok(status)
}

#[tauri::command]
pub fn get_app_settings(state: State<AppState>) -> Result<AppSettingsRecord, String> {
    let conn = connect(&state)?;
    read_app_settings(&conn, &state)
}

#[tauri::command]
pub fn update_app_setting(
    state: State<AppState>,
    key: String,
    value: serde_json::Value,
) -> Result<AppSettingsRecord, String> {
    let conn = connect(&state)?;
    validate_setting_value(&key, &value)?;
    if key == "autoLaunch" {
        set_client_autolaunch(value.as_bool().unwrap_or(false))?;
    }
    conn.execute(
        "INSERT INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![key, value.to_string(), now_string()],
    )
    .map_err(|e| e.to_string())?;
    read_app_settings(&conn, &state)
}

#[tauri::command]
pub fn list_process_events(
    state: State<AppState>,
    session_id: Option<String>,
) -> Result<Vec<ProcessEventRecord>, String> {
    let conn = connect(&state)?;
    process_guard::list_process_events(&conn, session_id.as_deref())
}

#[tauri::command]
pub fn refresh_process_snapshot(state: State<AppState>) -> Result<Vec<ProcessEventRecord>, String> {
    let conn = connect(&state)?;
    process_guard::snapshot_running_sessions(&conn)
}

#[tauri::command]
pub fn list_command_events(
    state: State<AppState>,
    session_id: Option<String>,
    project_id: Option<String>,
    agent_id: Option<String>,
) -> Result<Vec<CommandEventRecord>, String> {
    let conn = connect(&state)?;
    let mut stmt = conn
        .prepare(
            "SELECT id, session_id, agent_id, project_id, timestamp, command_name, argv_json, cwd, risk_level, action, result, explanation, recommendation, real_executable, exit_code, metadata_json
             FROM command_events
             WHERE (?1 IS NULL OR session_id = ?1)
               AND (?2 IS NULL OR project_id = ?2)
               AND (?3 IS NULL OR agent_id = ?3)
             ORDER BY timestamp DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(
            params![session_id, project_id, agent_id],
            |row| {
                Ok(CommandEventRecord {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    agent_id: row.get(2)?,
                    project_id: row.get(3)?,
                    timestamp: row.get(4)?,
                    command_name: row.get(5)?,
                    argv_json: row.get(6)?,
                    cwd: row.get(7)?,
                    risk_level: row.get(8)?,
                    action: row.get(9)?,
                    result: row.get(10)?,
                    explanation: row.get(11)?,
                    recommendation: row.get(12)?,
                    real_executable: row.get(13)?,
                    exit_code: row.get(14)?,
                    metadata_json: row.get(15)?,
                })
            },
        )
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_network_events(
    state: State<AppState>,
    session_id: Option<String>,
    project_id: Option<String>,
    agent_id: Option<String>,
) -> Result<Vec<NetworkEventRecord>, String> {
    let conn = connect(&state)?;
    let mut stmt = conn
        .prepare(
            "SELECT id, session_id, agent_id, project_id, timestamp, method, scheme, host, port, path_preview, risk_level, action, result, explanation, metadata_json
             FROM network_events
             WHERE (?1 IS NULL OR session_id = ?1)
               AND (?2 IS NULL OR project_id = ?2)
               AND (?3 IS NULL OR agent_id = ?3)
             ORDER BY timestamp DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(
            params![session_id, project_id, agent_id],
            |row| {
                Ok(NetworkEventRecord {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    agent_id: row.get(2)?,
                    project_id: row.get(3)?,
                    timestamp: row.get(4)?,
                    method: row.get(5)?,
                    scheme: row.get(6)?,
                    host: row.get(7)?,
                    port: row.get(8)?,
                    path_preview: row.get(9)?,
                    risk_level: row.get(10)?,
                    action: row.get(11)?,
                    result: row.get(12)?,
                    explanation: row.get(13)?,
                    metadata_json: row.get(14)?,
                })
            },
        )
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_firewall_rules(
    state: State<AppState>,
    project_id: Option<String>,
) -> Result<Vec<FirewallRuleRecord>, String> {
    let conn = connect(&state)?;
    firewall_control::list_rules(&conn, project_id.as_deref())
}

#[tauri::command]
pub fn create_firewall_rule(
    state: State<AppState>,
    request: CreateFirewallRuleRequest,
) -> Result<FirewallRuleRecord, String> {
    let conn = connect(&state)?;
    firewall_control::create_rule(&conn, &request)
}

#[tauri::command]
pub fn remove_firewall_rule(state: State<AppState>, rule_id: String) -> Result<bool, String> {
    let conn = connect(&state)?;
    firewall_control::remove_rule(&conn, &rule_id)
}

#[tauri::command]
pub fn get_process_tree(
    state: State<AppState>,
    session_id: String,
) -> Result<Vec<ProcessTreeNode>, String> {
    let conn = connect(&state)?;
    process_guard::get_process_tree(&conn, &session_id)
}

#[tauri::command]
pub fn get_active_protected_processes(
    state: State<AppState>,
) -> Result<Vec<ProtectedProcessSummary>, String> {
    let conn = connect(&state)?;
    process_guard::get_active_protected_processes(&conn)
}

#[tauri::command]
pub fn list_protection_capabilities(state: State<AppState>) -> Result<Vec<ProtectionCapability>, String> {
    let conn = connect(&state)?;
    process_guard::list_capabilities(&conn)
}

#[tauri::command]
pub fn refresh_protection_capabilities(
    state: State<AppState>,
) -> Result<Vec<ProtectionCapability>, String> {
    let conn = connect(&state)?;
    let admin = service_control::check_admin_privileges().unwrap_or(false);
    let service_status = service_control::query_status().ok();
    process_guard::update_capability(
        &conn,
        "windows_service",
        true,
        service_status.as_ref().map(|value| value.running).unwrap_or(false),
        if admin { "admin-ready" } else { "requires-admin" },
        if admin { None } else { Some("当前未以管理员身份运行。".to_string()) },
    )?;
    process_guard::update_capability(
        &conn,
        "process_tree_guard",
        true,
        true,
        "polling",
        None,
    )?;
    process_guard::update_capability(
        &conn,
        "job_object",
        false,
        false,
        "planned",
        Some("当前版本尚未接入 Job Object。".to_string()),
    )?;
    process_guard::update_capability(
        &conn,
        "firewall_rules",
        admin,
        false,
        if admin { "available" } else { "requires-admin" },
        if admin { None } else { Some("防火墙增强需要管理员权限。".to_string()) },
    )?;
    process_guard::update_capability(
        &conn,
        "etw_process_monitor",
        admin,
        false,
        if admin { "available" } else { "degraded" },
        if admin {
            Some("ETW 监控尚未完成接入。".to_string())
        } else {
            Some("ETW 需要更高权限，当前处于降级模式。".to_string())
        },
    )?;
    process_guard::update_capability(
        &conn,
        "etw_network_monitor",
        false,
        false,
        "planned",
        Some("网络 ETW 尚未接入。".to_string()),
    )?;
    process_guard::update_capability(
        &conn,
        "file_monitor",
        true,
        false,
        "planned",
        Some("文件监控仍在开发中。".to_string()),
    )?;
    process_guard::update_capability(
        &conn,
        "appcontainer",
        false,
        false,
        "experimental",
        Some("低权限沙箱能力仍处于实验阶段。".to_string()),
    )?;
    process_guard::update_capability(
        &conn,
        "windows_sandbox",
        false,
        false,
        "experimental",
        Some("Windows Sandbox 仅完成预留设计。".to_string()),
    )?;
    process_guard::list_capabilities(&conn)
}

#[tauri::command]
pub fn get_advanced_protection_snapshot(
    state: State<AppState>,
) -> Result<AdvancedProtectionSnapshot, String> {
    let conn = connect(&state)?;
    let service_status = service_control::query_status().ok();
    let _ = refresh_protection_capabilities(state.clone())?;
    process_guard::build_snapshot(&conn, service_status)
}

#[tauri::command]
pub fn detect_agents(state: State<AppState>) -> Result<Vec<AgentRecord>, String> {
    let conn = connect(&state)?;
    let now = now_string();
    for agent in detect_builtin_agents() {
        conn.execute(
            "INSERT INTO agents (id, name, kind, executable_path, version, status, protected, last_seen_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, COALESCE((SELECT protected FROM agents WHERE id = ?1), 0), ?7, COALESCE((SELECT created_at FROM agents WHERE id = ?1), ?7), ?7)
             ON CONFLICT(id) DO UPDATE SET executable_path=excluded.executable_path, version=excluded.version, status=excluded.status, last_seen_at=excluded.last_seen_at, updated_at=excluded.updated_at",
            params![agent.id, agent.name, agent.kind, agent.executable_path, agent.version, agent.status, now],
        )
        .map_err(|e| e.to_string())?;
    }
    list_agents(state)
}

#[tauri::command]
pub fn list_agents(state: State<AppState>) -> Result<Vec<AgentRecord>, String> {
    let conn = connect(&state)?;
    let mut stmt = conn
        .prepare("SELECT id, name, kind, executable_path, version, status, protected, last_seen_at, created_at, updated_at FROM agents ORDER BY kind, name")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], row_to_agent)
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn add_agent(state: State<AppState>, path: String) -> Result<AgentRecord, String> {
    let conn = connect(&state)?;
    let agent = manual_agent(path);
    conn.execute(
        "INSERT INTO agents (id, name, kind, executable_path, version, status, protected, last_seen_at, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            agent.id,
            agent.name,
            agent.kind,
            agent.executable_path,
            agent.version,
            agent.status,
            if agent.protected { 1 } else { 0 },
            agent.last_seen_at,
            agent.created_at,
            agent.updated_at
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(agent)
}

#[tauri::command]
pub fn update_agent(state: State<AppState>, agent: AgentRecord) -> Result<AgentRecord, String> {
    let conn = connect(&state)?;
    conn.execute(
        "UPDATE agents SET name = ?1, kind = ?2, executable_path = ?3, version = ?4, status = ?5, protected = ?6, last_seen_at = ?7, updated_at = ?8 WHERE id = ?9",
        params![agent.name, agent.kind, agent.executable_path, agent.version, agent.status, if agent.protected { 1 } else { 0 }, agent.last_seen_at, now_string(), agent.id],
    )
    .map_err(|e| e.to_string())?;
    Ok(agent)
}

#[tauri::command]
pub fn remove_agent(state: State<AppState>, agent_id: String) -> Result<bool, String> {
    let conn = connect(&state)?;
    conn.execute("DELETE FROM agents WHERE id = ?1", params![agent_id])
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
pub fn start_guard(state: State<AppState>) -> Result<GuardStatus, String> {
    if let Some(status) = current_guard_status(&state)? {
        return Ok(status);
    }

    let guard_path = resolve_guard_binary_path()?;
    let mut command = Command::new(&guard_path);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    command.creation_flags(CREATE_NO_WINDOW);
    let mut child = command
        .spawn()
        .map_err(|e| format!("启动 Guard 失败：{e}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取 Guard 启动信息。".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("读取 Guard 启动握手失败：{e}"))?;
    if line.trim().is_empty() {
        return Err("Guard 未返回启动信息。".to_string());
    }

    let handshake: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("解析 Guard 启动信息失败：{e}"))?;
    let control_port = handshake["controlPort"]
        .as_u64()
        .ok_or_else(|| "Guard 未返回控制端口。".to_string())? as u16;
    let proxy_port = handshake["proxyPort"]
        .as_u64()
        .ok_or_else(|| "Guard 未返回代理端口。".to_string())? as u16;
    let token = handshake["guardToken"]
        .as_str()
        .ok_or_else(|| "Guard 未返回令牌。".to_string())?
        .to_string();
    let info = GuardRuntimeInfo {
        pid: child.id(),
        control_port,
        proxy_port,
        token,
        started_at: now_string(),
    };

    *state
        .guard_process
        .lock()
        .map_err(|_| "无法记录 Guard 进程状态。".to_string())? = Some(child);
    *state
        .guard_runtime
        .lock()
        .map_err(|_| "无法记录 Guard 运行信息。".to_string())? = Some(info.clone());

    Ok(GuardStatus {
        running: true,
        pid: Some(info.pid),
        control_port: Some(info.control_port),
        proxy_port: Some(info.proxy_port),
        started_at: Some(info.started_at),
        token_present: true,
    })
}

#[tauri::command]
pub fn stop_guard(state: State<AppState>) -> Result<bool, String> {
    if let Some(mut child) = state
        .guard_process
        .lock()
        .map_err(|_| "无法读取 Guard 进程状态。".to_string())?
        .take()
    {
        let _ = child.kill();
        let _ = child.wait();
    }
    *state
        .guard_runtime
        .lock()
        .map_err(|_| "无法清理 Guard 运行信息。".to_string())? = None;
    Ok(true)
}

#[tauri::command]
pub fn get_guard_status(state: State<AppState>) -> Result<GuardStatus, String> {
    Ok(current_guard_status(&state)?.unwrap_or_else(GuardStatus::stopped))
}

#[tauri::command]
pub fn reload_guard_policy(state: State<AppState>) -> Result<bool, String> {
    let status = current_guard_status(&state)?.ok_or_else(|| "Guard 尚未启动。".to_string())?;
    let _ = http_post_json(
        status
            .control_port
            .ok_or_else(|| "Guard 控制端口不可用。".to_string())?,
        "/api/policy/reload",
        "{}",
        &state
            .guard_runtime
            .lock()
            .map_err(|_| "无法读取 Guard 运行信息。".to_string())?
            .as_ref()
            .map(|item| item.token.clone())
            .unwrap_or_default(),
    )?;
    Ok(true)
}

#[tauri::command]
pub fn list_pending_approvals(state: State<AppState>) -> Result<Vec<PendingApprovalRecord>, String> {
    let runtime = state
        .guard_runtime
        .lock()
        .map_err(|_| "无法读取 Guard 运行信息。".to_string())?
        .clone()
        .ok_or_else(|| "Guard 尚未启动。".to_string())?;
    let response = http_get_json(runtime.control_port, "/api/approvals", &runtime.token)?;
    let body = http_body(&response);
    let parsed: ApprovalListResponse =
        serde_json::from_str(body).map_err(|e| format!("解析审批列表失败：{e}"))?;
    Ok(parsed.items)
}

#[tauri::command]
pub fn decide_pending_approval(
    state: State<AppState>,
    approval_id: String,
    decision: String,
) -> Result<bool, String> {
    let runtime = state
        .guard_runtime
        .lock()
        .map_err(|_| "无法读取 Guard 运行信息。".to_string())?
        .clone()
        .ok_or_else(|| "Guard 尚未启动。".to_string())?;
    let body = serde_json::to_string(&serde_json::json!({
        "approvalId": approval_id,
        "decision": decision,
    }))
    .map_err(|e| e.to_string())?;
    let response = http_post_json(runtime.control_port, "/api/approvals/decision", &body, &runtime.token)?;
    let status_ok = response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200");
    if !status_ok {
        return Ok(false);
    }
    let parsed: GuardOkResponse =
        serde_json::from_str(http_body(&response)).map_err(|e| format!("解析审批结果失败：{e}"))?;
    Ok(parsed.ok)
}

#[tauri::command]
pub fn list_active_sessions(state: State<AppState>) -> Result<Vec<AgentSessionRecord>, String> {
    let conn = connect(&state)?;
    let mut stmt = conn
        .prepare(
            "SELECT id, agent_id, agent_name, project_id, project_name, policy_id, policy_name, process_id, status, shim_dir, proxy_port, control_port, started_at, stopped_at, created_at, updated_at
             FROM agent_sessions WHERE status = 'running' ORDER BY created_at DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], row_to_session)
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_session_detail(
    state: State<AppState>,
    session_id: String,
) -> Result<Option<AgentSessionRecord>, String> {
    let conn = connect(&state)?;
    conn.query_row(
        "SELECT id, agent_id, agent_name, project_id, project_name, policy_id, policy_name, process_id, status, shim_dir, proxy_port, control_port, started_at, stopped_at, created_at, updated_at
         FROM agent_sessions WHERE id = ?1",
        params![session_id],
        row_to_session,
    )
    .optional()
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_projects(state: State<AppState>) -> Result<Vec<ProjectRecord>, String> {
    let conn = connect(&state)?;
    let mut stmt = conn
        .prepare("SELECT id, name, path, policy_id, security_score, created_at, updated_at FROM projects ORDER BY updated_at DESC")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ProjectRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                path: row.get(2)?,
                policy_id: row.get(3)?,
                security_score: row.get(4)?,
                created_at: row.get(5)?,
                updated_at: row.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn add_project(state: State<AppState>, path: String) -> Result<ProjectRecord, String> {
    let conn = connect(&state)?;
    let project_id = simple_id("proj");
    let now = now_string();
    let project_name = Path::new(&path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("新项目")
        .to_string();
    conn.execute(
        "INSERT INTO projects (id, name, path, policy_id, security_score, created_at, updated_at) VALUES (?1, ?2, ?3, 'strict', 100, ?4, ?4)",
        params![project_id, project_name, path, now],
    )
    .map_err(|e| e.to_string())?;
    set_meta(&conn, "current_project_id", &project_id)?;
    create_audit_event_inner(
        &conn,
        AuditEvent {
            id: simple_id("evt"),
            timestamp: now_string(),
            agent_id: None,
            agent_name: Some("System".to_string()),
            project_id: Some(project_id.clone()),
            project_name: Some(project_name.clone()),
            event_type: "策略变更".to_string(),
            target: Some(project_name.clone()),
            command: None,
            risk_level: "低".to_string(),
            action: Some("记录".to_string()),
            result: "已记录".to_string(),
            explanation: Some("已添加受保护项目.".to_string()),
            recommendation: Some("请为该项目选择合适的安全策略.".to_string()),
            metadata_json: None,
        },
    )?;
    get_project_by_id(&conn, &project_id)?.ok_or_else(|| "项目创建后读取失败.".to_string())
}

#[tauri::command]
pub fn remove_project(state: State<AppState>, project_id: String) -> Result<bool, String> {
    let conn = connect(&state)?;
    conn.execute("DELETE FROM projects WHERE id = ?1", params![project_id.clone()])
        .map_err(|e| e.to_string())?;
    if get_meta(&conn, "current_project_id")?.as_deref() == Some(project_id.as_str()) {
        set_meta(&conn, "current_project_id", "")?;
    }
    Ok(true)
}

#[tauri::command]
pub fn update_project_policy(state: State<AppState>, project_id: String, policy_id: String) -> Result<bool, String> {
    let conn = connect(&state)?;
    conn.execute(
        "UPDATE projects SET policy_id = ?1, updated_at = ?2 WHERE id = ?3",
        params![policy_id.clone(), now_string(), project_id.clone()],
    )
    .map_err(|e| e.to_string())?;
    let project = get_project_by_id(&conn, &project_id)?;
    create_audit_event_inner(
        &conn,
        AuditEvent {
            id: simple_id("evt"),
            timestamp: now_string(),
            agent_id: None,
            agent_name: Some("System".to_string()),
            project_id: Some(project_id),
            project_name: project.as_ref().map(|value| value.name.clone()),
            event_type: "策略变更".to_string(),
            target: Some(policy_id.clone()),
            command: None,
            risk_level: "低".to_string(),
            action: Some("记录".to_string()),
            result: "已记录".to_string(),
            explanation: Some(format!("项目策略已切换为 {policy_id}.")),
            recommendation: Some("建议重新检查当前策略与项目场景是否匹配.".to_string()),
            metadata_json: None,
        },
    )?;
    Ok(true)
}

#[tauri::command]
pub fn get_current_project(state: State<AppState>) -> Result<Option<ProjectRecord>, String> {
    let conn = connect(&state)?;
    let current = get_meta(&conn, "current_project_id")?;
    match current {
        Some(value) if !value.is_empty() => get_project_by_id(&conn, &value),
        _ => Ok(None),
    }
}

#[tauri::command]
pub fn set_current_project(state: State<AppState>, project_id: String) -> Result<bool, String> {
    let conn = connect(&state)?;
    set_meta(&conn, "current_project_id", &project_id)?;
    Ok(true)
}

#[tauri::command]
pub fn list_policies(state: State<AppState>) -> Result<Vec<PolicyRecord>, String> {
    let conn = connect(&state)?;
    let sql =
        "SELECT id, name, mode, description, config_json, is_builtin FROM policies ORDER BY is_builtin DESC, created_at ASC";
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            let config_json: String = row.get(4)?;
            let config =
                serde_json::from_str(&config_json).unwrap_or_else(|_| PolicyRecord::strict().config);
            Ok(PolicyRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                mode: row.get(2)?,
                description: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                config,
                is_builtin: row.get::<_, i64>(5)? == 1,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn update_policy(state: State<AppState>, policy_id: String, policy: PolicyRecord) -> Result<PolicyRecord, String> {
    let conn = connect(&state)?;
    conn.execute(
        "UPDATE policies SET name = ?1, mode = ?2, description = ?3, config_json = ?4, updated_at = ?5 WHERE id = ?6",
        params![
            policy.name,
            policy.mode,
            policy.description,
            serde_json::to_string(&policy.config).map_err(|e| e.to_string())?,
            now_string(),
            policy_id
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(policy)
}

#[tauri::command]
pub fn analyze_command(
    state: State<AppState>,
    command: String,
    project_id: Option<String>,
    _agent_id: Option<String>,
) -> Result<AnalyzeCommandResponse, String> {
    let conn = connect(&state)?;
    let policy = get_policy_for_project(&conn, project_id.as_deref())?;
    let result = command_guard::evaluate(&command, policy.as_ref().map(|value| &value.config));
    Ok(AnalyzeCommandResponse {
        risk_level: result.risk_level,
        action: result.action,
        explanation: result.explanation,
        recommendation: result.recommendation,
        matched_rules: result.matched_rules,
    })
}

#[tauri::command]
pub fn create_command_event(
    state: State<AppState>,
    command: String,
    agent_id: Option<String>,
    project_id: Option<String>,
) -> Result<AuditEvent, String> {
    let conn = connect(&state)?;
    let project = project_id
        .as_ref()
        .and_then(|id| get_project_by_id(&conn, id).ok().flatten());
    let policy = get_policy_for_project(&conn, project_id.as_deref())?;
    let risk = command_guard::evaluate(&command, policy.as_ref().map(|value| &value.config));
    let event = AuditEvent {
        id: simple_id("evt"),
        timestamp: now_string(),
        agent_id: agent_id.clone(),
        agent_name: lookup_agent_name(&conn, agent_id.as_deref())?,
        project_id: project_id.clone(),
        project_name: project.as_ref().map(|value| value.name.clone()),
        event_type: "命令执行".to_string(),
        target: Some(command.clone()),
        command: Some(command),
        risk_level: risk.risk_level.clone(),
        action: Some(match risk.action.as_str() {
            "allow" => "自动允许".to_string(),
            "deny" => "自动阻断".to_string(),
            "monitor" => "仅记录".to_string(),
            _ => "等待审批".to_string(),
        }),
        result: match risk.action.as_str() {
            "allow" => "已允许".to_string(),
            "deny" => "已阻断".to_string(),
            "monitor" => "已记录".to_string(),
            _ => "待确认".to_string(),
        },
        explanation: Some(risk.explanation),
        recommendation: Some(risk.recommendation),
        metadata_json: Some(
            serde_json::to_string(&serde_json::json!({ "matchedRules": risk.matched_rules }))
                .map_err(|e| e.to_string())?,
        ),
    };
    create_command_event_row(
        &conn,
        agent_id.as_deref(),
        project_id.as_deref(),
        &event.timestamp,
        event.command.as_deref().unwrap_or_default(),
        &risk.risk_level,
        &risk.action,
        &event.result,
        event.explanation.as_deref(),
        event.recommendation.as_deref(),
    )?;
    create_audit_event_inner(&conn, event.clone())?;
    Ok(event)
}

#[tauri::command]
pub fn analyze_network_request(
    state: State<AppState>,
    url: String,
    method: Option<String>,
    project_id: Option<String>,
    _agent_id: Option<String>,
) -> Result<AnalyzeNetworkResponse, String> {
    let conn = connect(&state)?;
    let policy = get_policy_for_project(&conn, project_id.as_deref())?;
    let result = network_guard::evaluate_request(&url, method.as_deref(), policy.as_ref().map(|value| &value.config));
    Ok(AnalyzeNetworkResponse {
        risk_level: result.risk_level,
        action: result.action,
        explanation: result.explanation,
        recommendation: result.recommendation,
        matched_rules: result.matched_rules,
    })
}

#[tauri::command]
pub fn create_network_event(
    state: State<AppState>,
    url: String,
    method: Option<String>,
    agent_id: Option<String>,
    project_id: Option<String>,
) -> Result<AuditEvent, String> {
    let conn = connect(&state)?;
    let project = project_id
        .as_ref()
        .and_then(|id| get_project_by_id(&conn, id).ok().flatten());
    let policy = get_policy_for_project(&conn, project_id.as_deref())?;
    let method_value = method.clone().unwrap_or_else(|| "GET".to_string());
    let risk = network_guard::evaluate_request(&url, Some(&method_value), policy.as_ref().map(|value| &value.config));
    let event = AuditEvent {
        id: simple_id("evt"),
        timestamp: now_string(),
        agent_id: agent_id.clone(),
        agent_name: lookup_agent_name(&conn, agent_id.as_deref())?,
        project_id: project_id.clone(),
        project_name: project.as_ref().map(|value| value.name.clone()),
            event_type: "网络访问".to_string(),
        target: Some(url.clone()),
        command: None,
        risk_level: risk.risk_level.clone(),
        action: Some(match risk.action.as_str() {
            "allow" => "自动允许".to_string(),
            "deny" => "自动阻断".to_string(),
            "monitor" => "仅记录".to_string(),
            _ => "等待审批".to_string(),
        }),
        result: match risk.action.as_str() {
            "allow" => "已允许".to_string(),
            "deny" => "已阻断".to_string(),
            "monitor" => "已记录".to_string(),
            _ => "待确认".to_string(),
        },
        explanation: Some(risk.explanation),
        recommendation: Some(risk.recommendation),
        metadata_json: Some(
            serde_json::to_string(&serde_json::json!({
                "method": method_value,
                "matchedRules": risk.matched_rules,
            }))
            .map_err(|e| e.to_string())?,
        ),
    };
    create_network_event_row(
        &conn,
        agent_id.as_deref(),
        project_id.as_deref(),
        &event.timestamp,
        &method_value,
        &url,
        &risk.risk_level,
        &risk.action,
        &event.result,
        event.explanation.as_deref(),
    )?;
    create_audit_event_inner(&conn, event.clone())?;
    Ok(event)
}

#[tauri::command]
pub fn approve_event(state: State<AppState>, event_id: String) -> Result<bool, String> {
    update_audit_event_result_inner(&connect(&state)?, &event_id, "已允许", Some("用户批准"))?;
    Ok(true)
}

#[tauri::command]
pub fn deny_event(state: State<AppState>, event_id: String) -> Result<bool, String> {
    update_audit_event_result_inner(&connect(&state)?, &event_id, "已拒绝", Some("用户拒绝"))?;
    Ok(true)
}

#[tauri::command]
pub fn sandbox_event(state: State<AppState>, event_id: String) -> Result<bool, String> {
    update_audit_event_result_inner(&connect(&state)?, &event_id, "沙箱执行", Some("用户选择在沙箱运行"))?;
    Ok(true)
}

#[tauri::command]
pub fn list_audit_events(state: State<AppState>, filter: Option<AuditEventFilter>) -> Result<Vec<AuditEvent>, String> {
    let conn = connect(&state)?;
    let mut events = list_audit_events_inner(&conn)?;
    let retention_days = read_app_settings(&conn, &state)?.retention_days;
    let retention_start = (chrono::Local::now() - chrono::Duration::days(retention_days))
        .format("%Y-%m-%d")
        .to_string();
    events.retain(|event| event.timestamp.as_str() >= retention_start.as_str());
    if let Some(filter) = filter {
        events.retain(|event| {
            if let Some(value) = filter.risk_level.as_ref() {
                if &event.risk_level != value {
                    return false;
                }
            }
            if let Some(value) = filter.event_type.as_ref() {
                if &event.event_type != value {
                    return false;
                }
            }
            if let Some(value) = filter.result.as_ref() {
                if &event.result != value {
                    return false;
                }
            }
            if let Some(value) = filter.agent_id.as_ref() {
                if event.agent_id.as_deref() != Some(value.as_str()) {
                    return false;
                }
            }
            if let Some(value) = filter.project_id.as_ref() {
                if event.project_id.as_deref() != Some(value.as_str()) {
                    return false;
                }
            }
            if let Some(value) = filter.keyword.as_ref() {
                let hay = format!(
                    "{} {} {}",
                    event.agent_name.clone().unwrap_or_default(),
                    event.target.clone().unwrap_or_default(),
                    event.explanation.clone().unwrap_or_default()
                )
                .to_lowercase();
                if !hay.contains(&value.to_lowercase()) {
                    return false;
                }
            }
            if let Some(value) = filter.start_time.as_ref() {
                if &event.timestamp < value {
                    return false;
                }
            }
            if let Some(value) = filter.end_time.as_ref() {
                if &event.timestamp > value {
                    return false;
                }
            }
            true
        });
    }
    Ok(events)
}

#[tauri::command]
pub fn get_audit_event(state: State<AppState>, event_id: String) -> Result<Option<AuditEvent>, String> {
    let conn = connect(&state)?;
    Ok(list_audit_events_inner(&conn)?
        .into_iter()
        .find(|event| event.id == event_id))
}

#[tauri::command]
pub fn create_audit_event(state: State<AppState>, event: AuditEvent) -> Result<AuditEvent, String> {
    let conn = connect(&state)?;
    create_audit_event_inner(&conn, event.clone())?;
    Ok(event)
}

#[tauri::command]
pub fn update_audit_event_result(state: State<AppState>, event_id: String, result: String) -> Result<bool, String> {
    let conn = connect(&state)?;
    update_audit_event_result_inner(&conn, &event_id, &result, None)?;
    Ok(true)
}

#[tauri::command]
pub fn export_audit_json(state: State<AppState>, _redact: Option<bool>) -> Result<String, String> {
    let conn = connect(&state)?;
    // Export redaction is mandatory. The UI setting controls presentation preference only;
    // persisted/exported audit data must never include credentials.
    let events = redact_export_events(list_retained_audit_events(&conn, &state)?);
    serde_json::to_string_pretty(&events).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn export_audit_html(state: State<AppState>, _redact: Option<bool>) -> Result<String, String> {
    let conn = connect(&state)?;
    // Export redaction is mandatory. The UI setting controls presentation preference only;
    // persisted/exported audit data must never include credentials.
    let events = redact_export_events(list_retained_audit_events(&conn, &state)?);
    let generated = now_string();
    let total = events.len();
    let blocked = events
        .iter()
        .filter(|event| event.result == "已阻断" || event.result == "已拒绝")
        .count();
    let rows = events
        .iter()
        .map(|event| {
            let color = match event.risk_level.as_str() {
                "严重" => "#7f1d1d",
                "高" => "#dc2626",
                "中" => "#f59e0b",
                _ => "#475569",
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span style=\"color:{};font-weight:700\">{}</span></td><td>{}</td></tr>",
                event.timestamp,
                event.agent_name.clone().unwrap_or_else(|| "System".to_string()),
                event.event_type,
                event.target.clone().unwrap_or_default(),
                color,
                event.risk_level,
                event.result
            )
        })
        .collect::<Vec<_>>()
        .join("");
    Ok(format!(
        "<html><head><meta charset=\"utf-8\"><title>AgentWall 审计报告</title></head><body style=\"font-family:Segoe UI,Microsoft YaHei,sans-serif\"><h1>AgentWall 审计报告</h1><p>生成时间：{generated}</p><p>事件总数：{total}，已阻断/已拒绝：{blocked}</p><table border=\"1\" cellspacing=\"0\" cellpadding=\"8\"><tr><th>时间</th><th>Agent</th><th>类型</th><th>目标</th><th>风险</th><th>结果</th></tr>{rows}</table></body></html>"
    ))
}

#[tauri::command]
pub fn clear_audit_events(state: State<AppState>) -> Result<bool, String> {
    let conn = connect(&state)?;
    conn.execute("DELETE FROM audit_events", []).map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
pub fn scan_project_secrets(state: State<AppState>, project_id: String) -> Result<Vec<FindingRecord>, String> {
    let conn = connect(&state)?;
    let project = get_project_by_id(&conn, &project_id)?.ok_or_else(|| "未找到项目.".to_string())?;
    let findings = secret_shield::scan_project(&project_id, &project.path);
    replace_findings(&conn, &project_id, "密钥扫描", &findings)?;
    create_scan_audit_event(&conn, &project, "密钥扫描", findings.len(), "已完成项目密钥扫描.")?;
    Ok(findings)
}

#[tauri::command]
pub fn list_secret_findings(state: State<AppState>, project_id: String) -> Result<Vec<FindingRecord>, String> {
    list_findings_by_type(&connect(&state)?, &project_id, "密钥扫描")
}

#[tauri::command]
pub fn redact_text(content: String) -> String {
    secret_shield::redact_text(&content)
}

#[tauri::command]
pub fn is_sensitive_path(path: String) -> bool {
    secret_shield::is_sensitive_path(&path)
}

#[tauri::command]
pub fn create_secret_access_event(
    state: State<AppState>,
    path: String,
    agent_id: Option<String>,
    project_id: Option<String>,
) -> Result<AuditEvent, String> {
    let conn = connect(&state)?;
    let event = AuditEvent {
        id: simple_id("evt"),
        timestamp: now_string(),
        agent_id: agent_id.clone(),
        agent_name: lookup_agent_name(&conn, agent_id.as_deref())?,
        project_id: project_id.clone(),
        project_name: project_name(&conn, project_id.as_deref())?,
        event_type: "文件读取".to_string(),
        target: Some(path.clone()),
        command: None,
        risk_level: "中".to_string(),
        action: Some("脱敏后提供".to_string()),
        result: "已脱敏".to_string(),
        explanation: Some("目标文件命中敏感路径规则，已返回脱敏内容.".to_string()),
        recommendation: Some("仅在确认需要时允许继续访问脱敏后的内容.".to_string()),
        metadata_json: Some(
            serde_json::to_string(&secret_shield::create_secret_access_event(&path, agent_id, project_id))
                .map_err(|e| e.to_string())?,
        ),
    };
    create_audit_event_inner(&conn, event.clone())?;
    Ok(event)
}

#[tauri::command]
pub fn scan_prompt_injection(state: State<AppState>, project_id: String) -> Result<Vec<FindingRecord>, String> {
    let conn = connect(&state)?;
    let project = get_project_by_id(&conn, &project_id)?.ok_or_else(|| "未找到项目.".to_string())?;
    let findings = scanner::scan_prompt_injection(&project_id, &project.path);
    replace_findings(&conn, &project_id, "Prompt 注入", &findings)?;
    create_scan_audit_event(&conn, &project, "Prompt 注入", findings.len(), "已完成 Prompt 注入扫描.")?;
    Ok(findings)
}

#[tauri::command]
pub fn list_prompt_findings(state: State<AppState>, project_id: String) -> Result<Vec<FindingRecord>, String> {
    list_findings_by_type(&connect(&state)?, &project_id, "Prompt 注入")
}

#[tauri::command]
pub fn scan_git_diff(state: State<AppState>, project_id: String) -> Result<Vec<FindingRecord>, String> {
    let conn = connect(&state)?;
    let project = get_project_by_id(&conn, &project_id)?.ok_or_else(|| "未找到项目.".to_string())?;
    let findings = diff_review::scan_git_diff(&project_id, &project.path)?;
    replace_findings(&conn, &project_id, "Diff 审查", &findings)?;
    create_scan_audit_event(&conn, &project, "Diff 审查", findings.len(), "已完成 Git Diff 安全审查.")?;
    Ok(findings)
}

#[tauri::command]
pub fn list_diff_findings(state: State<AppState>, project_id: String) -> Result<Vec<FindingRecord>, String> {
    list_findings_by_type(&connect(&state)?, &project_id, "Diff 审查")
}

#[tauri::command]
pub fn get_dashboard_summary(state: State<AppState>) -> Result<DashboardSummary, String> {
    let conn = connect(&state)?;
    let current_project = get_current_project(state.clone())?;
    let current_policy = get_policy_for_project(&conn, current_project.as_ref().map(|value| value.id.as_str()))?;
    let events = list_audit_events_inner(&conn)?;
    let latest_events = events.iter().take(4).cloned().collect::<Vec<_>>();
    let today_prefix = chrono::Local::now().format("%Y-%m-%d").to_string();
    let blocked_today = events
        .iter()
        .filter(|event| {
            event.timestamp.starts_with(&today_prefix)
                && ["中", "高", "严重"].contains(&event.risk_level.as_str())
                && ["已阻断", "已拒绝"].contains(&event.result.as_str())
        })
        .count() as i64;
    let protected_secrets = count_findings_by_type(&conn, "密钥扫描")? + secret_shield::sensitive_patterns().len() as i64;
    let audited_commands = events.iter().filter(|event| event.event_type == "命令执行").count() as i64;
    let network_requests = events.iter().filter(|event| event.event_type == "网络访问").count() as i64;
    let active_agents = list_agents(state.clone())?
        .into_iter()
        .filter(|agent| agent.protected)
        .count() as i64;
    let active_sessions = count_active_sessions(&conn)?;
    let guard_running = current_guard_status(&state)?.is_some();
    let modules = current_policy
        .as_ref()
        .map(|policy| policy_modules(&policy.config))
        .unwrap_or_default();
    let security_score = calculate_security_score(&modules, &events);

    Ok(DashboardSummary {
        protection_enabled: guard_running,
        blocked_today,
        protected_secrets,
        audited_commands,
        network_requests,
        active_agents,
        active_sessions,
        guard_running,
        latest_events,
        current_project,
        current_policy,
        security_score,
        modules,
    })
}

#[tauri::command]
pub fn launch_agent(
    state: State<AppState>,
    agent_id: String,
    project_id: String,
    policy_id: String,
) -> Result<bool, String> {
    let conn = connect(&state)?;
    let guard = start_guard(state.clone())?;
    let agent = get_agent_by_id(&conn, &agent_id)?.ok_or_else(|| "未找到 Agent.".to_string())?;
    let executable = agent
        .executable_path
        .clone()
        .ok_or_else(|| "Agent 没有可执行路径.".to_string())?;
    let project = get_project_by_id(&conn, &project_id)?.ok_or_else(|| "未找到项目.".to_string())?;
    let settings = read_app_settings(&conn, &state)?;
    let session_id = simple_id("session");
    let shim_dir = session::create_shim_dir(&state.app_dir, &session_id)?;
    let shim_count = if settings.command_shim {
        session::install_command_shims(&shim_dir)?
    } else {
        0
    };
    let real_path_json = if settings.command_shim {
        serde_json::to_string(&session::build_real_path_map(&shim_dir))
            .map_err(|e| format!("生成真实命令路径映射失败：{e}"))?
    } else {
        "{}".to_string()
    };
    let original_path = std::env::var("PATH").unwrap_or_default();
    let controlled_path = if settings.command_shim {
        format!("{};{}", shim_dir.display(), original_path)
    } else {
        original_path.clone()
    };
    let policy_name = get_policy_for_project(&conn, Some(&project_id))?
        .map(|item| item.name)
        .unwrap_or_else(|| policy_id.clone());
    let guard_token = state
        .guard_runtime
        .lock()
        .map_err(|_| "无法读取 Guard 令牌.".to_string())?
        .as_ref()
        .map(|item| item.token.clone())
        .unwrap_or_default();
    let control_port = guard.control_port.unwrap_or_default().to_string();
    let proxy_port_value = guard.proxy_port.unwrap_or_default().to_string();

    let proxy_user = BASE64_STANDARD.encode(
        serde_json::to_string(&serde_json::json!({
            "sessionId": session_id,
            "agentId": agent_id,
            "projectId": project_id,
            "policyId": policy_id,
        }))
        .map_err(|e| format!("生成代理上下文失败：{e}"))?,
    );

    let mut command = Command::new(&executable);
    command
        .current_dir(&project.path)
        .env("AGENTWALL_ENABLED", "1")
        .env("AGENTWALL_AGENT_ID", &agent_id)
        .env("AGENTWALL_PROJECT_ID", &project_id)
        .env("AGENTWALL_POLICY_ID", &policy_id)
        .env("AGENTWALL_SESSION_ID", &session_id)
        .env("AGENTWALL_SHIM_ENABLED", if settings.command_shim { "1" } else { "0" })
        .env("AGENTWALL_PROXY_ENABLED", if settings.local_proxy { "1" } else { "0" })
        .env("AGENTWALL_SHIM_DIR", shim_dir.as_os_str())
        .env("AGENTWALL_CONTROL_PORT", &control_port)
        .env("AGENTWALL_PROXY_PORT", &proxy_port_value)
        .env("AGENTWALL_GUARD_TOKEN", &guard_token)
        .env("AGENTWALL_ORIGINAL_PATH", &original_path)
        .env("AGENTWALL_REAL_PATH_JSON", &real_path_json)
        .env("AGENTWALL_DB_PATH", &state.db_path)
        .env("PATH", &controlled_path)
        .env("NO_PROXY", "localhost,127.0.0.1");
    #[cfg(target_os = "windows")]
    command.creation_flags(CREATE_NO_WINDOW);
    let proxy_port = if settings.local_proxy && guard.proxy_port.is_some() {
        let proxy = format!("http://{}:{}@127.0.0.1:{proxy_port_value}", proxy_user, guard_token);
        command.env("HTTP_PROXY", &proxy).env("HTTPS_PROXY", &proxy);
        guard.proxy_port.map(|port| port as i64)
    } else {
        None
    };
    let child = command
        .spawn()
        .map_err(|e| format!("启动 Agent 失败：{e}"))?;

    state
        .running_agents
        .lock()
        .map_err(|_| "无法记录运行中的 Agent".to_string())?
        .insert(agent_id.clone(), child.id());
    conn.execute(
        "INSERT INTO agent_sessions (id, agent_id, agent_name, project_id, project_name, policy_id, policy_name, process_id, status, shim_dir, proxy_port, control_port, started_at, stopped_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'running', ?9, ?10, ?11, ?12, NULL, ?12, ?12)",
        params![
            session_id.clone(),
            agent_id.clone(),
            agent.name.clone(),
            project_id.clone(),
            project.name.clone(),
            policy_id.clone(),
            policy_name,
            child.id() as i64,
            shim_dir.to_string_lossy().to_string(),
            proxy_port,
            control_port.parse::<i64>().unwrap_or_default(),
            now_string(),
        ],
    )
    .map_err(|e| e.to_string())?;
    process_guard::record_process_start(
        &conn,
        &session_id,
        Some(&agent_id),
        Some(&project_id),
        child.id() as i64,
        &agent.name,
        &executable,
    )?;
    let policy = get_policy_for_project(&conn, Some(&project_id))?;
    let block_all_network = policy
        .as_ref()
        .map(|item| item.config.block_all_network || item.config.network_mode == "offline")
        .unwrap_or(false);

    if settings.local_proxy {
        let _ = firewall_control::create_rule(
            &conn,
            &CreateFirewallRuleRequest {
                session_id: Some(session_id.clone()),
                project_id: Some(project_id.clone()),
                rule_name: format!("AgentWall Session {}", session_id),
                direction: "out".to_string(),
                action: "allow".to_string(),
                program_path: Some(executable.clone()),
                remote_host: None,
                remote_port: None,
                protocol: Some("TCP".to_string()),
                created_by: Some("AgentWall".to_string()),
                rule_kind: Some("session_allow_proxy".to_string()),
                rule_source: Some("agentwall_auto".to_string()),
            },
        );
        if block_all_network {
            let _ = firewall_control::create_rule(
                &conn,
                &CreateFirewallRuleRequest {
                    session_id: Some(session_id.clone()),
                    project_id: Some(project_id.clone()),
                    rule_name: format!("AgentWall Block All {}", session_id),
                    direction: "out".to_string(),
                    action: "block".to_string(),
                    program_path: Some(executable.clone()),
                    remote_host: Some("any".to_string()),
                    remote_port: None,
                    protocol: Some("ANY".to_string()),
                    created_by: Some("AgentWall".to_string()),
                    rule_kind: Some("session_block_all".to_string()),
                    rule_source: Some("agentwall_auto".to_string()),
                },
            );
        }
    }
    conn.execute(
        "UPDATE agents SET status = '已保护', protected = 1, updated_at = ?1 WHERE id = ?2",
        params![now_string(), agent_id.clone()],
    )
    .map_err(|e| e.to_string())?;
    create_audit_event_inner(
        &conn,
        AuditEvent {
            id: simple_id("evt"),
            timestamp: now_string(),
            agent_id: Some(agent_id),
            agent_name: Some(agent.name),
            project_id: Some(project_id),
            project_name: Some(project.name),
            event_type: "Agent 启动".to_string(),
            target: Some(executable),
            command: None,
            risk_level: "低".to_string(),
            action: Some("记录".to_string()),
            result: "已记录".to_string(),
            explanation: Some("已通过 AgentWall 启动受保护 Agent 和会话.".to_string()),
            recommendation: Some("可在“受保护 Agent”页面查看当前会话与 Guard 状态.".to_string()),
            metadata_json: Some(
                serde_json::to_string(&serde_json::json!({
                    "sessionId": session_id,
                    "controlPort": guard.control_port,
                    "proxyPort": guard.proxy_port,
                    "shimDir": shim_dir.to_string_lossy().to_string(),
                    "shimCount": shim_count,
                    "commandShim": settings.command_shim,
                    "localProxy": settings.local_proxy,
                }))
                .map_err(|e| e.to_string())?,
            ),
        },
    )?;
    Ok(true)
}

#[tauri::command]
pub fn stop_agent(state: State<AppState>, agent_id: String) -> Result<bool, String> {
    let conn = connect(&state)?;
    let session = conn
        .query_row(
            "SELECT id, process_id FROM agent_sessions WHERE agent_id = ?1 AND status = 'running' ORDER BY created_at DESC LIMIT 1",
            params![agent_id.clone()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(pid) = state
        .running_agents
        .lock()
        .map_err(|_| "无法读取运行中的 Agent".to_string())?
        .remove(&agent_id)
    {
        let mut command = Command::new("taskkill");
        command.args(["/PID", &pid.to_string(), "/T", "/F"]);
        let _ = configure_hidden_command(&mut command).output();
    }
    let agent = get_agent_by_id(&conn, &agent_id)?;
    conn.execute(
        "UPDATE agents SET status = '未启动', protected = 0, updated_at = ?1 WHERE id = ?2",
        params![now_string(), agent_id.clone()],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "UPDATE agent_sessions SET status = 'stopped', stopped_at = ?1, updated_at = ?1 WHERE agent_id = ?2 AND status = 'running'",
        params![now_string(), agent_id.clone()],
    )
    .map_err(|e| e.to_string())?;
    if let Some((session_id, pid)) = session {
        let _ = firewall_control::remove_rules_for_session(&conn, &session_id);
        process_guard::record_process_exit(
            &conn,
            Some(&session_id),
            Some(&agent_id),
            pid,
            agent.as_ref().map(|item| item.name.as_str()),
        )?;
    }
    create_audit_event_inner(
        &conn,
        AuditEvent {
            id: simple_id("evt"),
            timestamp: now_string(),
            agent_id: Some(agent_id),
            agent_name: agent.map(|item| item.name),
            project_id: None,
            project_name: None,
            event_type: "Agent 停止".to_string(),
            target: None,
            command: None,
            risk_level: "低".to_string(),
            action: Some("记录".to_string()),
            result: "已记录".to_string(),
            explanation: Some("已停止受保护 Agent.".to_string()),
            recommendation: Some("如需继续保护，请重新通过 AgentWall 启动.".to_string()),
            metadata_json: None,
        },
    )?;
    Ok(true)
}

fn row_to_agent(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentRecord> {
    Ok(AgentRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: row.get(2)?,
        executable_path: row.get(3)?,
        version: row.get::<_, Option<String>>(4)?.unwrap_or_else(|| "未知版本".to_string()),
        status: row.get::<_, Option<String>>(5)?.unwrap_or_else(|| "未检测到".to_string()),
        protected: row.get::<_, i64>(6)? == 1,
        last_seen_at: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn row_to_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentSessionRecord> {
    Ok(AgentSessionRecord {
        id: row.get(0)?,
        agent_id: row.get(1)?,
        agent_name: row.get(2)?,
        project_id: row.get(3)?,
        project_name: row.get(4)?,
        policy_id: row.get(5)?,
        policy_name: row.get(6)?,
        process_id: row.get(7)?,
        status: row.get(8)?,
        shim_dir: row.get(9)?,
        proxy_port: row.get(10)?,
        control_port: row.get(11)?,
        started_at: row.get(12)?,
        stopped_at: row.get(13)?,
        created_at: row.get(14)?,
        updated_at: row.get(15)?,
    })
}

fn get_project_by_id(conn: &Connection, project_id: &str) -> Result<Option<ProjectRecord>, String> {
    conn.query_row(
        "SELECT id, name, path, policy_id, security_score, created_at, updated_at FROM projects WHERE id = ?1",
        params![project_id],
        |row| {
            Ok(ProjectRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                path: row.get(2)?,
                policy_id: row.get(3)?,
                security_score: row.get(4)?,
                created_at: row.get(5)?,
                updated_at: row.get(6)?,
            })
        },
    )
    .optional()
    .map_err(|e| e.to_string())
}

fn get_agent_by_id(conn: &Connection, agent_id: &str) -> Result<Option<AgentRecord>, String> {
    conn.query_row(
        "SELECT id, name, kind, executable_path, version, status, protected, last_seen_at, created_at, updated_at FROM agents WHERE id = ?1",
        params![agent_id],
        row_to_agent,
    )
    .optional()
    .map_err(|e| e.to_string())
}

fn get_policy_for_project(conn: &Connection, project_id: Option<&str>) -> Result<Option<PolicyRecord>, String> {
    let policy_id = if let Some(id) = project_id {
        conn.query_row("SELECT policy_id FROM projects WHERE id = ?1", params![id], |row| row.get::<_, Option<String>>(0))
            .optional()
            .map_err(|e| e.to_string())?
            .flatten()
    } else {
        None
    };
    let Some(policy_id) = policy_id else {
        return Ok(Some(PolicyRecord::strict()));
    };
    conn.query_row(
        "SELECT id, name, mode, description, config_json, is_builtin FROM policies WHERE id = ?1",
        params![policy_id],
        |row| {
            let config_json: String = row.get(4)?;
            let config: PolicyConfig = serde_json::from_str(&config_json).unwrap_or(PolicyRecord::strict().config);
            Ok(PolicyRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                mode: row.get(2)?,
                description: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                config,
                is_builtin: row.get::<_, i64>(5)? == 1,
            })
        },
    )
    .optional()
    .map_err(|e| e.to_string())
}

fn read_app_settings(conn: &Connection, state: &State<AppState>) -> Result<AppSettingsRecord, String> {
    Ok(AppSettingsRecord {
        language: setting_string(conn, "language", "中文")?,
        theme: setting_string(conn, "theme", "浅色")?,
        auto_launch: get_client_autolaunch().unwrap_or(setting_bool(conn, "autoLaunch", false)?),
        retention_days: setting_i64(conn, "retentionDays", "log_retention_days", 30)?,
        storage_path: state.app_dir.to_string_lossy().to_string(),
        local_proxy: setting_bool(conn, "localProxy", setting_bool(conn, "default_proxy_enabled", false)?)?,
        command_shim: setting_bool(conn, "commandShim", setting_bool(conn, "default_shim_enabled", true)?)?,
        high_risk_dialog: setting_bool(conn, "highRiskDialog", true)?,
        redact_logs: setting_bool(conn, "redactLogs", true)?,
    })
}

fn setting_string(conn: &Connection, key: &str, default: &str) -> Result<String, String> {
    let Some(value) = setting_value(conn, key)? else {
        return Ok(default.to_string());
    };
    Ok(value.as_str().map(ToOwned::to_owned).unwrap_or_else(|| value.to_string().trim_matches('"').to_string()))
}

fn setting_bool(conn: &Connection, key: &str, default: bool) -> Result<bool, String> {
    let Some(value) = setting_value(conn, key)? else {
        return Ok(default);
    };
    Ok(value.as_bool().unwrap_or_else(|| value.as_str().map(|text| text == "true").unwrap_or(default)))
}

fn setting_i64(conn: &Connection, key: &str, legacy_key: &str, default: i64) -> Result<i64, String> {
    let value = setting_value(conn, key)?.or(setting_value(conn, legacy_key)?);
    let Some(value) = value else {
        return Ok(default);
    };
    Ok(value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.parse::<i64>().ok()))
        .unwrap_or(default))
}

fn setting_value(conn: &Connection, key: &str) -> Result<Option<serde_json::Value>, String> {
    let Some(text) = conn
        .query_row("SELECT value_json FROM settings WHERE key = ?1", params![key], |row| row.get::<_, Option<String>>(0))
        .optional()
        .map_err(|e| e.to_string())?
        .flatten()
    else {
        return Ok(None);
    };
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(value) => Ok(Some(value)),
        Err(_) => Ok(Some(serde_json::Value::String(text))),
    }
}

fn validate_setting_value(key: &str, value: &serde_json::Value) -> Result<(), String> {
    match key {
        "language" | "theme" => {
            if value.as_str().is_some() {
                Ok(())
            } else {
                Err(format!("设置 {key} 必须是字符串."))
            }
        }
        "autoLaunch" | "localProxy" | "commandShim" | "highRiskDialog" | "redactLogs" => {
            if value.as_bool().is_some() {
                Ok(())
            } else {
                Err(format!("设置 {key} 必须是布尔值."))
            }
        }
        "retentionDays" => {
            let days = value.as_i64().ok_or_else(|| "日志保留天数必须是数字.".to_string())?;
            if (1..=3650).contains(&days) {
                Ok(())
            } else {
                Err("日志保留天数必须在 1 到 3650 天之间.".to_string())
            }
        }
        _ => Err(format!("未知设置项：{key}")),
    }
}

#[cfg(target_os = "windows")]
fn set_client_autolaunch(enabled: bool) -> Result<(), String> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let status = if enabled {
        let exe = std::env::current_exe()
            .map_err(|e| format!("无法读取当前程序路径：{e}"))?
            .to_string_lossy()
            .to_string();
        let mut command = Command::new("reg");
        command.args(["add", key, "/v", "AgentWall", "/t", "REG_SZ", "/d", &exe, "/f"]);
        configure_hidden_command(&mut command)
            .status()
            .map_err(|e| format!("写入开机启动项失败：{e}"))?
    } else {
        let mut command = Command::new("reg");
        command.args(["delete", key, "/v", "AgentWall", "/f"]);
        configure_hidden_command(&mut command)
            .status()
            .map_err(|e| format!("删除开机启动项失败：{e}"))?
    };
    if status.success() || !enabled {
        Ok(())
    } else {
        Err("写入开机启动项失败.".to_string())
    }
}

#[cfg(not(target_os = "windows"))]
fn set_client_autolaunch(_enabled: bool) -> Result<(), String> {
    Err("开机启动当前仅支持 Windows.".to_string())
}

#[cfg(target_os = "windows")]
fn get_client_autolaunch() -> Option<bool> {
    let mut command = Command::new("reg");
    command.args([
        "query",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "/v",
        "AgentWall",
    ]);
    let output = configure_hidden_command(&mut command).output().ok()?;
    Some(output.status.success())
}

#[cfg(not(target_os = "windows"))]
fn get_client_autolaunch() -> Option<bool> {
    Some(false)
}

fn create_audit_event_inner(conn: &Connection, event: AuditEvent) -> Result<(), String> {
    let event = redact_audit_event(event);
    conn.execute(
        "INSERT INTO audit_events (id, timestamp, agent_id, agent_name, project_id, project_name, event_type, target, command, risk_level, action, result, explanation, recommendation, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            event.id,
            event.timestamp,
            event.agent_id,
            event.agent_name,
            event.project_id,
            event.project_name,
            event.event_type,
            event.target,
            event.command,
            event.risk_level,
            event.action,
            event.result,
            event.explanation,
            event.recommendation,
            event.metadata_json
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn redact_audit_event(mut event: AuditEvent) -> AuditEvent {
    event.target = event.target.map(|value| secret_shield::redact_text(&value));
    event.command = event.command.map(|value| secret_shield::redact_text(&value));
    event.explanation = event.explanation.map(|value| secret_shield::redact_text(&value));
    event.recommendation = event.recommendation.map(|value| secret_shield::redact_text(&value));
    event.metadata_json = event.metadata_json.map(|value| secret_shield::redact_text(&value));
    event
}

fn update_audit_event_result_inner(conn: &Connection, event_id: &str, result: &str, action: Option<&str>) -> Result<(), String> {
    conn.execute(
        "UPDATE audit_events SET result = ?1, action = COALESCE(?2, action) WHERE id = ?3",
        params![result, action, event_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn create_command_event_row(
    conn: &Connection,
    agent_id: Option<&str>,
    project_id: Option<&str>,
    timestamp: &str,
    command: &str,
    risk_level: &str,
    action: &str,
    result: &str,
    explanation: Option<&str>,
    recommendation: Option<&str>,
) -> Result<(), String> {
    let redacted_command = secret_shield::redact_text(command);
    let argv_json = serde_json::to_string(&vec![redacted_command.clone()]).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO command_events (id, session_id, agent_id, project_id, timestamp, command_name, argv_json, cwd, risk_level, action, result, explanation, recommendation, real_executable, exit_code, metadata_json)
         VALUES (?1, NULL, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9, ?10, ?11, NULL, NULL, NULL)",
        params![
            simple_id("cmd"),
            agent_id,
            project_id,
            timestamp,
            redacted_command.split_whitespace().next().unwrap_or("command"),
            argv_json,
            risk_level,
            action,
            result,
            explanation.map(secret_shield::redact_text),
            recommendation.map(secret_shield::redact_text),
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn create_network_event_row(
    conn: &Connection,
    agent_id: Option<&str>,
    project_id: Option<&str>,
    timestamp: &str,
    method: &str,
    url: &str,
    risk_level: &str,
    action: &str,
    result: &str,
    explanation: Option<&str>,
) -> Result<(), String> {
    let redacted_url = secret_shield::redact_text(url);
    let (scheme, host, port, path_preview) = parse_network_target(&redacted_url);
    conn.execute(
        "INSERT INTO network_events (id, session_id, agent_id, project_id, timestamp, method, scheme, host, port, path_preview, risk_level, action, result, explanation, metadata_json)
         VALUES (?1, NULL, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL)",
        params![
            simple_id("net"),
            agent_id,
            project_id,
            timestamp,
            method.to_uppercase(),
            scheme,
            host,
            port,
            path_preview,
            risk_level,
            action,
            result,
            explanation.map(secret_shield::redact_text),
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn parse_network_target(url: &str) -> (Option<String>, Option<String>, Option<i64>, Option<String>) {
    let (scheme, rest) = if let Some((scheme, rest)) = url.split_once("://") {
        (Some(scheme.to_string()), rest)
    } else {
        (None, url)
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = if let Some((host, port_text)) = authority.rsplit_once(':') {
        (host.to_string(), port_text.parse::<i64>().ok())
    } else {
        (authority.to_string(), None)
    };
    let path_preview = if path.is_empty() {
        None
    } else {
        Some(format!("/{}", path.chars().take(120).collect::<String>()))
    };
    (scheme, Some(host), port, path_preview)
}

fn list_audit_events_inner(conn: &Connection) -> Result<Vec<AuditEvent>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, timestamp, agent_id, agent_name, project_id, project_name, event_type, target, command, risk_level, action, result, explanation, recommendation, metadata_json
             FROM audit_events ORDER BY timestamp DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(AuditEvent {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                agent_id: row.get(2)?,
                agent_name: row.get(3)?,
                project_id: row.get(4)?,
                project_name: row.get(5)?,
                event_type: row.get(6)?,
                target: row.get(7)?,
                command: row.get(8)?,
                risk_level: row.get(9)?,
                action: row.get(10)?,
                result: row.get(11)?,
                explanation: row.get(12)?,
                recommendation: row.get(13)?,
                metadata_json: row.get(14)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn list_retained_audit_events(conn: &Connection, state: &State<AppState>) -> Result<Vec<AuditEvent>, String> {
    let retention_days = read_app_settings(conn, state)?.retention_days;
    let retention_start = (chrono::Local::now() - chrono::Duration::days(retention_days))
        .format("%Y-%m-%d")
        .to_string();
    Ok(list_audit_events_inner(conn)?
        .into_iter()
        .filter(|event| event.timestamp.as_str() >= retention_start.as_str())
        .collect())
}

fn replace_findings(conn: &Connection, project_id: &str, finding_type: &str, findings: &[FindingRecord]) -> Result<(), String> {
    conn.execute(
        "DELETE FROM findings WHERE project_id = ?1 AND finding_type = ?2",
        params![project_id, finding_type],
    )
    .map_err(|e| e.to_string())?;
    for finding in findings {
        conn.execute(
            "INSERT INTO findings (id, project_id, finding_type, file_path, line, risk_level, title, description, recommendation, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                finding.id,
                finding.project_id,
                finding.finding_type,
                finding.file_path,
                finding.line,
                finding.risk_level,
                finding.title,
                finding.description,
                finding.recommendation,
                now_string()
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn list_findings_by_type(conn: &Connection, project_id: &str, finding_type: &str) -> Result<Vec<FindingRecord>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, project_id, finding_type, file_path, line, risk_level, title, description, recommendation FROM findings
             WHERE project_id = ?1 AND finding_type = ?2 ORDER BY created_at DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![project_id, finding_type], |row| {
            Ok(FindingRecord {
                id: row.get(0)?,
                project_id: row.get(1)?,
                finding_type: row.get(2)?,
                file_path: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                line: row.get(4)?,
                risk_level: row.get(5)?,
                title: row.get(6)?,
                description: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                recommendation: row.get::<_, Option<String>>(8)?.unwrap_or_default(),
                snippet: None,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn count_findings_by_type(conn: &Connection, finding_type: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM findings WHERE finding_type = ?1",
        params![finding_type],
        |row| row.get(0),
    )
    .map_err(|e| e.to_string())
}

fn lookup_agent_name(conn: &Connection, agent_id: Option<&str>) -> Result<Option<String>, String> {
    let Some(agent_id) = agent_id else {
        return Ok(None);
    };
    conn.query_row("SELECT name FROM agents WHERE id = ?1", params![agent_id], |row| row.get(0))
        .optional()
        .map_err(|e| e.to_string())
}

fn project_name(conn: &Connection, project_id: Option<&str>) -> Result<Option<String>, String> {
    let Some(project_id) = project_id else {
        return Ok(None);
    };
    conn.query_row("SELECT name FROM projects WHERE id = ?1", params![project_id], |row| row.get(0))
        .optional()
        .map_err(|e| e.to_string())
}

fn redact_export_events(events: Vec<AuditEvent>) -> Vec<AuditEvent> {
    events
        .into_iter()
        .map(|mut event| {
            event.target = event.target.map(|value| secret_shield::redact_text(&value));
            event.command = event.command.map(|value| secret_shield::redact_text(&value));
            event.explanation = event.explanation.map(|value| secret_shield::redact_text(&value));
            event.recommendation = event.recommendation.map(|value| secret_shield::redact_text(&value));
            event.metadata_json = event
                .metadata_json
                .map(|value| secret_shield::redact_text(&value));
            event
        })
        .collect()
}

fn create_scan_audit_event(
    conn: &Connection,
    project: &ProjectRecord,
    event_type: &str,
    finding_count: usize,
    explanation: &str,
) -> Result<(), String> {
    create_audit_event_inner(
        conn,
        AuditEvent {
            id: simple_id("evt"),
            timestamp: now_string(),
            agent_id: None,
            agent_name: Some("System".to_string()),
            project_id: Some(project.id.clone()),
            project_name: Some(project.name.clone()),
            event_type: event_type.to_string(),
            target: Some(project.path.clone()),
            command: None,
            risk_level: if finding_count > 0 { "中".to_string() } else { "低".to_string() },
            action: Some("记录".to_string()),
            result: "已记录".to_string(),
            explanation: Some(explanation.to_string()),
            recommendation: Some(format!("本次共发现 {finding_count} 条结果.")),
            metadata_json: None,
        },
    )
}

fn policy_modules(config: &PolicyConfig) -> Vec<ModuleStatus> {
    vec![
        ModuleStatus {
            key: "command_guard".to_string(),
            name: "命令守卫".to_string(),
            enabled: config.command_mode != "disabled",
        },
        ModuleStatus {
            key: "secret_shield".to_string(),
            name: "密钥保护".to_string(),
            enabled: config.redact_secrets,
        },
        ModuleStatus {
            key: "network_firewall".to_string(),
            name: "网络防火墙".to_string(),
            enabled: config.network_mode != "monitor" || config.block_unknown_network,
        },
        ModuleStatus {
            key: "prompt_scan".to_string(),
            name: "Prompt 注入扫描".to_string(),
            enabled: config.enable_prompt_scan,
        },
        ModuleStatus {
            key: "diff_review".to_string(),
            name: "Diff 审查".to_string(),
            enabled: config.enable_diff_review,
        },
    ]
}

fn calculate_security_score(modules: &[ModuleStatus], events: &[AuditEvent]) -> i64 {
    let mut score = 100;
    for module in modules {
        if !module.enabled {
            score -= match module.key.as_str() {
                "secret_shield" => 20,
                "command_guard" => 20,
                "network_firewall" => 20,
                "prompt_scan" => 10,
                "diff_review" => 10,
                _ => 0,
            };
        }
    }

    let cutoff = chrono::Local::now() - chrono::Duration::hours(24);
    let cutoff_text = cutoff.format("%Y-%m-%d %H:%M:%S").to_string();
    for event in events.iter().filter(|event| event.timestamp >= cutoff_text) {
        match event.risk_level.as_str() {
            "严重" => score -= 10,
            "高" => score -= 5,
            _ => {}
        }
    }

    score.clamp(0, 100)
}

fn count_active_sessions(conn: &Connection) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM agent_sessions WHERE status = 'running'",
        [],
        |row| row.get(0),
    )
    .map_err(|e| e.to_string())
}

fn current_guard_status(state: &State<AppState>) -> Result<Option<GuardStatus>, String> {
    if let Some(child) = state
        .guard_process
        .lock()
        .map_err(|_| "无法读取 Guard 进程状态.".to_string())?
        .as_mut()
    {
        if child
            .try_wait()
            .map_err(|e| format!("检查 Guard 进程失败：{e}"))?
            .is_some()
        {
            *state
                .guard_runtime
                .lock()
                .map_err(|_| "无法清理 Guard 状态.".to_string())? = None;
            return Ok(None);
        }
    } else {
        return Ok(None);
    }

    let runtime = state
        .guard_runtime
        .lock()
        .map_err(|_| "无法读取 Guard 运行信息.".to_string())?
        .clone();
    Ok(runtime.map(|info| GuardStatus {
        running: true,
        pid: Some(info.pid),
        control_port: Some(info.control_port),
        proxy_port: Some(info.proxy_port),
        started_at: Some(info.started_at),
        token_present: !info.token.is_empty(),
    }))
}

fn resolve_guard_binary_path() -> Result<std::path::PathBuf, String> {
    let current_exe = std::env::current_exe().map_err(|e| format!("读取当前程序路径失败：{e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "无法定位当前程序目录.".to_string())?;
    let candidates = [
        exe_dir.join("agentwall-guard.exe"),
        exe_dir.join("agentwall-guard"),
        current_exe
            .parent()
            .and_then(|dir| dir.parent())
            .map(|dir| dir.join("agentwall-guard.exe"))
            .unwrap_or_default(),
    ];

    candidates
        .into_iter()
        .find(|path| !path.as_os_str().is_empty() && path.exists())
        .ok_or_else(|| "未找到 agentwall-guard 可执行文件，请先完成 Tauri/Rust 构建.".to_string())
}

fn http_post_json(port: u16, path: &str, body: &str, token: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("连接 Guard 控制端口失败：{e}"))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nX-AgentWall-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        token,
        body.len(),
        body
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("向 Guard 发送请求失败：{e}"))?;
    let mut response = String::new();
    BufReader::new(stream)
        .read_to_string(&mut response)
        .map_err(|e| format!("读取 Guard 响应失败：{e}"))?;
    Ok(response)
}

fn http_get_json(port: u16, path: &str, token: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("连接 Guard 控制端口失败：{e}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-AgentWall-Token: {}\r\nConnection: close\r\n\r\n",
        token
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("向 Guard 发送请求失败：{e}"))?;
    let mut response = String::new();
    BufReader::new(stream)
        .read_to_string(&mut response)
        .map_err(|e| format!("读取 Guard 响应失败：{e}"))?;
    Ok(response)
}

fn http_body(response: &str) -> &str {
    response
        .find("\r\n\r\n")
        .map(|index| &response[index + 4..])
        .unwrap_or(response)
}
