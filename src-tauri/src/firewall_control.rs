use std::process::Command;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::utils::{configure_hidden_command, now_string, simple_id};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
struct FirewallRuleMetadata {
    pub rule_kind: Option<String>,
    pub rule_source: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRuleRecord {
    pub id: String,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    pub rule_name: String,
    pub direction: String,
    pub action: String,
    pub program_path: Option<String>,
    pub remote_host: Option<String>,
    pub remote_port: Option<String>,
    pub protocol: Option<String>,
    pub enabled: bool,
    pub created_by: Option<String>,
    pub created_at: Option<String>,
    pub removed_at: Option<String>,
    pub metadata_json: Option<String>,
    pub rule_kind: Option<String>,
    pub rule_source: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CreateFirewallRuleRequest {
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    pub rule_name: String,
    pub direction: String,
    pub action: String,
    pub program_path: Option<String>,
    pub remote_host: Option<String>,
    pub remote_port: Option<String>,
    pub protocol: Option<String>,
    pub created_by: Option<String>,
    pub rule_kind: Option<String>,
    pub rule_source: Option<String>,
}

pub fn list_rules(conn: &Connection, project_id: Option<&str>) -> Result<Vec<FirewallRuleRecord>, String> {
    let sql = if project_id.is_some() {
        "SELECT id, session_id, project_id, rule_name, direction, action, program_path, remote_host, remote_port, protocol, enabled, created_by, created_at, removed_at, metadata_json
         FROM firewall_rules
         WHERE removed_at IS NULL AND project_id = ?1
         ORDER BY created_at DESC"
    } else {
        "SELECT id, session_id, project_id, rule_name, direction, action, program_path, remote_host, remote_port, protocol, enabled, created_by, created_at, removed_at, metadata_json
         FROM firewall_rules
         WHERE removed_at IS NULL
         ORDER BY created_at DESC"
    };

    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = if let Some(project_id) = project_id {
        stmt.query_map(params![project_id], row_to_firewall_rule)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    } else {
        stmt.query_map([], row_to_firewall_rule)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    Ok(rows)
}

pub fn create_rule(conn: &Connection, request: &CreateFirewallRuleRequest) -> Result<FirewallRuleRecord, String> {
    let rule_name = request.rule_name.trim();
    if rule_name.is_empty() {
        return Err("防火墙规则名称不能为空。".to_string());
    }

    run_netsh_add(request)?;

    let metadata = FirewallRuleMetadata {
        rule_kind: normalize_rule_kind(request.rule_kind.as_deref(), request.rule_name.as_str(), request.created_by.as_deref()),
        rule_source: normalize_rule_source(request.rule_source.as_deref(), request.created_by.as_deref()),
    };
    let metadata_json = serde_json::to_string(&metadata).map_err(|e| e.to_string())?;

    let record = FirewallRuleRecord {
        id: simple_id("fw"),
        session_id: request.session_id.clone(),
        project_id: request.project_id.clone(),
        rule_name: rule_name.to_string(),
        direction: request.direction.clone(),
        action: request.action.clone(),
        program_path: request.program_path.clone(),
        remote_host: request.remote_host.clone(),
        remote_port: request.remote_port.clone(),
        protocol: request.protocol.clone(),
        enabled: true,
        created_by: request.created_by.clone(),
        created_at: Some(now_string()),
        removed_at: None,
        metadata_json: Some(metadata_json),
        rule_kind: metadata.rule_kind,
        rule_source: metadata.rule_source,
    };

    conn.execute(
        "INSERT INTO firewall_rules (id, session_id, project_id, rule_name, direction, action, program_path, remote_host, remote_port, protocol, enabled, created_by, created_at, removed_at, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, ?14)",
        params![
            record.id,
            record.session_id,
            record.project_id,
            record.rule_name,
            record.direction,
            record.action,
            record.program_path,
            record.remote_host,
            record.remote_port,
            record.protocol,
            if record.enabled { 1 } else { 0 },
            record.created_by,
            record.created_at,
            record.metadata_json,
        ],
    )
    .map_err(|e| e.to_string())?;

    Ok(record)
}

pub fn remove_rule(conn: &Connection, rule_id: &str) -> Result<bool, String> {
    let record = conn
        .query_row(
            "SELECT id, session_id, project_id, rule_name, direction, action, program_path, remote_host, remote_port, protocol, enabled, created_by, created_at, removed_at, metadata_json
             FROM firewall_rules WHERE id = ?1",
            params![rule_id],
            row_to_firewall_rule,
        )
        .map_err(|e| e.to_string())?;

    run_netsh_delete(&record.rule_name)?;

    conn.execute(
        "UPDATE firewall_rules SET removed_at = ?1, enabled = 0 WHERE id = ?2",
        params![now_string(), rule_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn remove_rules_for_session(conn: &Connection, session_id: &str) -> Result<usize, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id FROM firewall_rules
             WHERE session_id = ?1 AND removed_at IS NULL",
        )
        .map_err(|e| e.to_string())?;
    let rule_ids = stmt
        .query_map(params![session_id], |row| row.get::<_, String>(0))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;

    let mut removed = 0usize;
    for rule_id in rule_ids {
        if remove_rule(conn, &rule_id)? {
            removed += 1;
        }
    }
    Ok(removed)
}

fn run_netsh_add(request: &CreateFirewallRuleRequest) -> Result<(), String> {
    let mut command = Command::new("netsh");
    command.args([
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={}", request.rule_name),
        &format!("dir={}", request.direction),
        &format!("action={}", request.action),
        "enable=yes",
    ]);
    if let Some(program_path) = request.program_path.as_deref().filter(|value| !value.trim().is_empty()) {
        command.arg(format!("program={program_path}"));
    }
    if let Some(remote_host) = request.remote_host.as_deref().filter(|value| !value.trim().is_empty()) {
        command.arg(format!("remoteip={remote_host}"));
    }
    if let Some(remote_port) = request.remote_port.as_deref().filter(|value| !value.trim().is_empty()) {
        command.arg(format!("remoteport={remote_port}"));
    }
    if let Some(protocol) = request.protocol.as_deref().filter(|value| !value.trim().is_empty()) {
        command.arg(format!("protocol={protocol}"));
    }

    let output = configure_hidden_command(&mut command)
        .output()
        .map_err(|e| format!("调用 netsh 添加防火墙规则失败：{e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "创建防火墙规则失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn run_netsh_delete(rule_name: &str) -> Result<(), String> {
    let mut command = Command::new("netsh");
    command.args([
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={rule_name}"),
    ]);
    let output = configure_hidden_command(&mut command)
        .output()
        .map_err(|e| format!("调用 netsh 删除防火墙规则失败：{e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "删除防火墙规则失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn row_to_firewall_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<FirewallRuleRecord> {
    let metadata_json = row.get::<_, Option<String>>(14)?;
    let parsed = metadata_json
        .as_deref()
        .and_then(|value| serde_json::from_str::<FirewallRuleMetadata>(value).ok())
        .unwrap_or_default();
    let rule_name = row.get::<_, String>(3)?;
    let created_by = row.get::<_, Option<String>>(11)?;

    let rule_kind = parsed
        .rule_kind
        .or_else(|| normalize_rule_kind(None, &rule_name, created_by.as_deref()));
    let rule_source = parsed
        .rule_source
        .or_else(|| normalize_rule_source(None, created_by.as_deref()));

    Ok(FirewallRuleRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        project_id: row.get(2)?,
        rule_name,
        direction: row.get(4)?,
        action: row.get(5)?,
        program_path: row.get(6)?,
        remote_host: row.get(7)?,
        remote_port: row.get(8)?,
        protocol: row.get(9)?,
        enabled: row.get::<_, i64>(10)? == 1,
        created_by,
        created_at: row.get(12)?,
        removed_at: row.get(13)?,
        metadata_json,
        rule_kind,
        rule_source,
    })
}

fn normalize_rule_kind(raw: Option<&str>, rule_name: &str, created_by: Option<&str>) -> Option<String> {
    if let Some(value) = raw.filter(|value| !value.trim().is_empty()) {
        return Some(value.trim().to_string());
    }
    if created_by == Some("AgentWall") && rule_name.starts_with("AgentWall Block All ") {
        return Some("session_block_all".to_string());
    }
    if created_by == Some("AgentWall") && rule_name.starts_with("AgentWall Session ") {
        return Some("session_allow_proxy".to_string());
    }
    if created_by.is_some() {
        return Some("manual".to_string());
    }
    Some("unknown".to_string())
}

fn normalize_rule_source(raw: Option<&str>, created_by: Option<&str>) -> Option<String> {
    if let Some(value) = raw.filter(|value| !value.trim().is_empty()) {
        return Some(value.trim().to_string());
    }
    match created_by {
        Some("AgentWall") => Some("agentwall_auto".to_string()),
        Some(_) => Some("user".to_string()),
        None => Some("unknown".to_string()),
    }
}
