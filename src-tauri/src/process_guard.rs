use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessesToUpdate, System};

use crate::{
    service_control::AgentWallServiceStatus,
    utils::{now_string, simple_id},
};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProcessEventRecord {
    pub id: String,
    pub timestamp: String,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub project_id: Option<String>,
    pub pid: Option<i64>,
    pub parent_pid: Option<i64>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub command_line_preview: Option<String>,
    pub cwd: Option<String>,
    pub event_kind: String,
    pub risk_level: String,
    pub result: String,
    pub explanation: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTreeNode {
    pub pid: i64,
    pub parent_pid: Option<i64>,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub command_line_preview: Option<String>,
    pub running: bool,
    pub children: Vec<ProcessTreeNode>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedProcessSummary {
    pub session_id: String,
    pub agent_name: Option<String>,
    pub project_name: Option<String>,
    pub pid: Option<i64>,
    pub process_name: Option<String>,
    pub running: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionCapability {
    pub key: String,
    pub available: bool,
    pub enabled: bool,
    pub requires_admin: bool,
    pub mode: String,
    pub last_checked_at: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdvancedProtectionSnapshot {
    pub service_status: Option<AgentWallServiceStatus>,
    pub capabilities: Vec<ProtectionCapability>,
    pub protected_processes: Vec<ProtectedProcessSummary>,
    pub process_events_count: i64,
    pub active_sessions: i64,
}

#[derive(Clone, Debug)]
struct RunningSession {
    session_id: String,
    agent_id: Option<String>,
    project_id: Option<String>,
    process_id: Option<i64>,
}

pub fn record_process_start(
    conn: &Connection,
    session_id: &str,
    agent_id: Option<&str>,
    project_id: Option<&str>,
    pid: i64,
    process_name: &str,
    executable_path: &str,
) -> Result<(), String> {
    insert_process_event(
        conn,
        ProcessEventRecord {
            id: simple_id("proc"),
            timestamp: now_string(),
            session_id: Some(session_id.to_string()),
            agent_id: agent_id.map(ToOwned::to_owned),
            project_id: project_id.map(ToOwned::to_owned),
            pid: Some(pid),
            parent_pid: None,
            process_name: Some(process_name.to_string()),
            executable_path: Some(redact_home_path(executable_path)),
            command_line_preview: Some(process_name.to_string()),
            cwd: None,
            event_kind: "process_start".to_string(),
            risk_level: "低".to_string(),
            result: "已记录".to_string(),
            explanation: Some("受保护 Agent 主进程已启动。".to_string()),
            metadata_json: None,
        },
    )
}

pub fn record_process_exit(
    conn: &Connection,
    session_id: Option<&str>,
    agent_id: Option<&str>,
    pid: Option<i64>,
    process_name: Option<&str>,
) -> Result<(), String> {
    insert_process_event(
        conn,
        ProcessEventRecord {
            id: simple_id("proc"),
            timestamp: now_string(),
            session_id: session_id.map(ToOwned::to_owned),
            agent_id: agent_id.map(ToOwned::to_owned),
            project_id: None,
            pid,
            parent_pid: None,
            process_name: process_name.map(ToOwned::to_owned),
            executable_path: None,
            command_line_preview: process_name.map(ToOwned::to_owned),
            cwd: None,
            event_kind: "process_exit".to_string(),
            risk_level: "低".to_string(),
            result: "已记录".to_string(),
            explanation: Some("受保护 Agent 进程已退出。".to_string()),
            metadata_json: None,
        },
    )
}

pub fn insert_process_event(conn: &Connection, event: ProcessEventRecord) -> Result<(), String> {
    conn.execute(
        "INSERT INTO process_events (id, timestamp, session_id, agent_id, project_id, pid, parent_pid, process_name, executable_path, command_line_preview, cwd, event_kind, risk_level, result, explanation, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            event.id,
            event.timestamp,
            event.session_id,
            event.agent_id,
            event.project_id,
            event.pid,
            event.parent_pid,
            event.process_name,
            event.executable_path,
            event.command_line_preview,
            event.cwd,
            event.event_kind,
            event.risk_level,
            event.result,
            event.explanation,
            event.metadata_json
        ],
    )
    .map_err(|e| format!("写入进程事件失败：{e}"))?;
    Ok(())
}

pub fn list_process_events(conn: &Connection, session_id: Option<&str>) -> Result<Vec<ProcessEventRecord>, String> {
    let sql = if session_id.is_some() {
        "SELECT id, timestamp, session_id, agent_id, project_id, pid, parent_pid, process_name, executable_path, command_line_preview, cwd, event_kind, risk_level, result, explanation, metadata_json
         FROM process_events WHERE session_id = ?1 ORDER BY timestamp DESC"
    } else {
        "SELECT id, timestamp, session_id, agent_id, project_id, pid, parent_pid, process_name, executable_path, command_line_preview, cwd, event_kind, risk_level, result, explanation, metadata_json
         FROM process_events ORDER BY timestamp DESC"
    };

    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = if let Some(value) = session_id {
        stmt.query_map(params![value], row_to_process_event)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    } else {
        stmt.query_map([], row_to_process_event)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    Ok(rows)
}

pub fn get_active_protected_processes(conn: &Connection) -> Result<Vec<ProtectedProcessSummary>, String> {
    let mut system = System::new_all();
    system.refresh_processes(ProcessesToUpdate::All, true);

    let mut stmt = conn
        .prepare(
            "SELECT id, agent_name, project_name, process_id FROM agent_sessions WHERE status = 'running' ORDER BY created_at DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            let session_id: String = row.get(0)?;
            let pid: Option<i64> = row.get(3)?;
            let running = pid
                .and_then(|value| system.process(Pid::from_u32(value as u32)).map(|_| true))
                .unwrap_or(false);
            let process_name = pid.and_then(|value| {
                system
                    .process(Pid::from_u32(value as u32))
                    .map(|p| p.name().to_string_lossy().to_string())
            });
            Ok(ProtectedProcessSummary {
                session_id,
                agent_name: row.get(1)?,
                project_name: row.get(2)?,
                pid,
                process_name,
                running,
            })
        })
        .map_err(|e| e.to_string())?;

    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

pub fn get_process_tree(conn: &Connection, session_id: &str) -> Result<Vec<ProcessTreeNode>, String> {
    let process_id: Option<i64> = conn
        .query_row(
            "SELECT process_id FROM agent_sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .flatten();
    let Some(root_pid) = process_id else {
        return Ok(vec![]);
    };

    let mut system = System::new_all();
    system.refresh_processes(ProcessesToUpdate::All, true);
    Ok(build_tree(&system, root_pid as u32))
}

pub fn list_capabilities(conn: &Connection) -> Result<Vec<ProtectionCapability>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT key, available, enabled, requires_admin, mode, last_checked_at, error
             FROM protection_capabilities ORDER BY key ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ProtectionCapability {
                key: row.get(0)?,
                available: row.get::<_, i64>(1)? == 1,
                enabled: row.get::<_, i64>(2)? == 1,
                requires_admin: row.get::<_, i64>(3)? == 1,
                mode: row.get::<_, Option<String>>(4)?.unwrap_or_else(|| "unknown".to_string()),
                last_checked_at: row.get(5)?,
                error: row.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;

    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

pub fn update_capability(
    conn: &Connection,
    key: &str,
    available: bool,
    enabled: bool,
    mode: &str,
    error: Option<String>,
) -> Result<(), String> {
    conn.execute(
        "UPDATE protection_capabilities SET available = ?1, enabled = ?2, mode = ?3, last_checked_at = ?4, error = ?5 WHERE key = ?6",
        params![
            if available { 1 } else { 0 },
            if enabled { 1 } else { 0 },
            mode,
            now_string(),
            error,
            key
        ],
    )
    .map_err(|e| format!("更新防护能力状态失败：{e}"))?;
    Ok(())
}

pub fn build_snapshot(
    conn: &Connection,
    service_status: Option<AgentWallServiceStatus>,
) -> Result<AdvancedProtectionSnapshot, String> {
    let capabilities = list_capabilities(conn)?;
    let protected_processes = get_active_protected_processes(conn)?;
    let process_events_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM process_events", [], |row| row.get(0))
        .map_err(|e| e.to_string())?;
    let active_sessions: i64 = conn
        .query_row("SELECT COUNT(*) FROM agent_sessions WHERE status = 'running'", [], |row| row.get(0))
        .map_err(|e| e.to_string())?;

    Ok(AdvancedProtectionSnapshot {
        service_status,
        capabilities,
        protected_processes,
        process_events_count,
        active_sessions,
    })
}

pub fn snapshot_running_sessions(conn: &Connection) -> Result<Vec<ProcessEventRecord>, String> {
    let sessions = list_running_sessions(conn)?;
    if sessions.is_empty() {
        return Ok(vec![]);
    }

    let mut system = System::new_all();
    system.refresh_processes(ProcessesToUpdate::All, true);

    let mut inserted = Vec::new();
    for session in sessions {
        inserted.extend(snapshot_single_session(conn, &system, &session)?);
    }
    Ok(inserted)
}

fn snapshot_single_session(
    conn: &Connection,
    system: &System,
    session: &RunningSession,
) -> Result<Vec<ProcessEventRecord>, String> {
    let Some(root_pid) = session.process_id else {
        return Ok(vec![]);
    };

    let root_running = system.process(Pid::from_u32(root_pid as u32)).is_some();
    let live_pids = if root_running {
        collect_subtree_pids(system, root_pid as u32)
            .into_iter()
            .map(|pid| pid as i64)
            .collect::<HashSet<_>>()
    } else {
        HashSet::new()
    };

    let mut inserted = Vec::new();
    let latest_by_pid = latest_process_state_by_pid(conn, &session.session_id)?;

    if root_running {
        for pid in live_pids.iter().copied() {
            if latest_by_pid.contains_key(&pid) {
                continue;
            }

            let Some(process) = system.process(Pid::from_u32(pid as u32)) else {
                continue;
            };
            let is_root = pid == root_pid;
            let process_name = process.name().to_string_lossy().to_string();
            let event = ProcessEventRecord {
                id: simple_id("proc"),
                timestamp: now_string(),
                session_id: Some(session.session_id.clone()),
                agent_id: session.agent_id.clone(),
                project_id: session.project_id.clone(),
                pid: Some(pid),
                parent_pid: process.parent().map(|value| value.as_u32() as i64),
                process_name: Some(process_name.clone()),
                executable_path: process
                    .exe()
                    .map(|value| redact_home_path(&value.to_string_lossy())),
                command_line_preview: Some(truncate_preview(
                    &process
                        .cmd()
                        .iter()
                        .map(|value| value.to_string_lossy().to_string())
                        .collect::<Vec<_>>()
                        .join(" "),
                )),
                cwd: process
                    .cwd()
                    .map(|value| redact_home_path(&value.to_string_lossy())),
                event_kind: if is_root {
                    "process_start".to_string()
                } else {
                    "process_observed".to_string()
                },
                risk_level: "低".to_string(),
                result: "已记录".to_string(),
                explanation: Some(if is_root {
                    "已重新确认受保护 Agent 主进程仍在运行。".to_string()
                } else {
                    "检测到受保护会话中的子进程。".to_string()
                }),
                metadata_json: Some(
                    serde_json::to_string(&serde_json::json!({
                        "rootPid": root_pid,
                        "running": true,
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            };
            insert_process_event(conn, event.clone())?;
            inserted.push(event);
        }
    }

    for (pid, latest) in latest_by_pid {
        if live_pids.contains(&pid) {
            continue;
        }
        if latest.event_kind == "process_exit" {
            continue;
        }

        let event = ProcessEventRecord {
            id: simple_id("proc"),
            timestamp: now_string(),
            session_id: Some(session.session_id.clone()),
            agent_id: session.agent_id.clone(),
            project_id: session.project_id.clone(),
            pid: Some(pid),
            parent_pid: latest.parent_pid,
            process_name: latest.process_name.clone(),
            executable_path: latest.executable_path.clone(),
            command_line_preview: latest.command_line_preview.clone(),
            cwd: latest.cwd.clone(),
            event_kind: "process_exit".to_string(),
            risk_level: "低".to_string(),
            result: "已记录".to_string(),
            explanation: Some("检测到该受保护进程已退出。".to_string()),
            metadata_json: Some(
                serde_json::to_string(&serde_json::json!({
                    "rootPid": root_pid,
                    "running": false,
                }))
                .map_err(|e| e.to_string())?,
            ),
        };
        insert_process_event(conn, event.clone())?;
        inserted.push(event);
    }

    if !root_running {
        let now = now_string();
        conn.execute(
            "UPDATE agent_sessions SET status = 'stopped', stopped_at = ?1, updated_at = ?1 WHERE id = ?2 AND status = 'running'",
            params![now, session.session_id],
        )
        .map_err(|e| e.to_string())?;
        if let Some(agent_id) = session.agent_id.as_deref() {
            conn.execute(
                "UPDATE agents SET status = '未启动', protected = 0, updated_at = ?1 WHERE id = ?2",
                params![now_string(), agent_id],
            )
            .map_err(|e| e.to_string())?;
        }
    }

    Ok(inserted)
}

fn list_running_sessions(conn: &Connection) -> Result<Vec<RunningSession>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, agent_id, project_id, process_id
             FROM agent_sessions
             WHERE status = 'running'
             ORDER BY created_at DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(RunningSession {
                session_id: row.get(0)?,
                agent_id: row.get(1)?,
                project_id: row.get(2)?,
                process_id: row.get(3)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn latest_process_state_by_pid(
    conn: &Connection,
    session_id: &str,
) -> Result<HashMap<i64, ProcessEventRecord>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, timestamp, session_id, agent_id, project_id, pid, parent_pid, process_name, executable_path, command_line_preview, cwd, event_kind, risk_level, result, explanation, metadata_json
             FROM process_events
             WHERE session_id = ?1 AND pid IS NOT NULL
             ORDER BY timestamp DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![session_id], row_to_process_event)
        .map_err(|e| e.to_string())?;

    let mut latest = HashMap::new();
    for row in rows {
        let event = row.map_err(|e| e.to_string())?;
        let Some(pid) = event.pid else {
            continue;
        };
        latest.entry(pid).or_insert(event);
    }
    Ok(latest)
}

fn collect_subtree_pids(system: &System, root_pid: u32) -> Vec<u32> {
    let mut result = Vec::new();
    let mut queue = vec![root_pid];
    let mut seen = HashSet::new();

    while let Some(pid) = queue.pop() {
        if !seen.insert(pid) {
            continue;
        }
        if system.process(Pid::from_u32(pid)).is_none() {
            continue;
        }
        result.push(pid);
        for process in system.processes().values() {
            if process.parent().map(|parent| parent.as_u32()) == Some(pid) {
                queue.push(process.pid().as_u32());
            }
        }
    }

    result
}

fn build_tree(system: &System, root_pid: u32) -> Vec<ProcessTreeNode> {
    system
        .process(Pid::from_u32(root_pid))
        .map(|process| vec![build_node(system, process.pid().as_u32())])
        .unwrap_or_default()
}

fn build_node(system: &System, pid: u32) -> ProcessTreeNode {
    let process = system.process(Pid::from_u32(pid));
    let children = system
        .processes()
        .values()
        .filter(|candidate| candidate.parent().map(|parent| parent.as_u32()) == Some(pid))
        .map(|candidate| build_node(system, candidate.pid().as_u32()))
        .collect::<Vec<_>>();

    ProcessTreeNode {
        pid: pid as i64,
        parent_pid: process.and_then(|item| item.parent().map(|value| value.as_u32() as i64)),
        process_name: process
            .map(|item| item.name().to_string_lossy().to_string())
            .unwrap_or_else(|| "未知进程".to_string()),
        executable_path: process
            .and_then(|item| item.exe().map(|value| redact_home_path(&value.to_string_lossy()))),
        command_line_preview: process.map(|item| {
            let command_line = item
                .cmd()
                .iter()
                .map(|value| value.to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join(" ");
            truncate_preview(&command_line)
        }),
        running: process.is_some(),
        children,
    }
}

fn row_to_process_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessEventRecord> {
    Ok(ProcessEventRecord {
        id: row.get(0)?,
        timestamp: row.get(1)?,
        session_id: row.get(2)?,
        agent_id: row.get(3)?,
        project_id: row.get(4)?,
        pid: row.get(5)?,
        parent_pid: row.get(6)?,
        process_name: row.get(7)?,
        executable_path: row.get(8)?,
        command_line_preview: row.get(9)?,
        cwd: row.get(10)?,
        event_kind: row.get(11)?,
        risk_level: row.get(12)?,
        result: row.get(13)?,
        explanation: row.get(14)?,
        metadata_json: row.get(15)?,
    })
}

fn redact_home_path(input: &str) -> String {
    if let Ok(home) = std::env::var("USERPROFILE") {
        input.replace(&home, "%USERPROFILE%")
    } else {
        input.to_string()
    }
}

fn truncate_preview(input: &str) -> String {
    let redacted = redact_home_path(input);
    let chars = redacted.chars().collect::<Vec<_>>();
    if chars.len() > 240 {
        format!("{}...", chars.into_iter().take(240).collect::<String>())
    } else {
        redacted
    }
}
