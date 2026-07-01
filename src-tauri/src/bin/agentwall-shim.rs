#![cfg_attr(windows, windows_subsystem = "windows")]

use std::{
    collections::BTreeMap,
    env,
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::Command,
};

use rusqlite::{params, Connection};

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let current_exe = env::current_exe().map_err(|e| format!("读取 Shim 路径失败：{e}"))?;
    let command_name = env::var("AGENTWALL_SHIM_COMMAND").unwrap_or_else(|_| {
        current_exe
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("agentwall-shim.exe")
            .to_string()
    });
    let args = env::args().skip(1).collect::<Vec<_>>();
    let shim_dir = current_exe.parent().map(Path::to_path_buf);
    let real_executable = resolve_real_executable(&command_name, shim_dir.as_deref())
        .ok_or_else(|| format!("AgentWall Shim 未找到真实命令：{command_name}"))?;
    let command_line = format_command_line(&command_name, &args);
    let guard_response = request_guard_decision(&command_name, &args, &command_line);
    let decision = guard_response
        .as_ref()
        .and_then(|value| value["decision"].as_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| local_fallback_decision(&command_line));
    let risk_level = guard_response
        .as_ref()
        .and_then(|value| value["riskLevel"].as_str())
        .unwrap_or("低")
        .to_string();
    let explanation = guard_response
        .as_ref()
        .and_then(|value| value["explanation"].as_str())
        .map(ToOwned::to_owned);
    let recommendation = guard_response
        .as_ref()
        .and_then(|value| value["recommendation"].as_str())
        .map(ToOwned::to_owned);
    let matched_rules = guard_response
        .as_ref()
        .and_then(|value| value["matchedRules"].as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(ToOwned::to_owned))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    if decision != "allow" && decision != "monitor" {
        record_command_and_audit(
            &command_name,
            &args,
            &command_line,
            &real_executable,
            &risk_level,
            &decision,
            "已阻断",
            explanation.as_deref(),
            recommendation.as_deref(),
            matched_rules,
            Some(126),
        );
        eprintln!("AgentWall 已拦截命令：{command_line}");
        eprintln!("决策：{decision}");
        std::process::exit(126);
    }

    let status = Command::new(&real_executable)
        .args(&args)
        .status()
        .map_err(|e| format!("执行真实命令失败：{e}"))?;

    let exit_code = status.code().unwrap_or(1);
    record_command_and_audit(
        &command_name,
        &args,
        &command_line,
        &real_executable,
        &risk_level,
        &decision,
        if exit_code == 0 { "已记录" } else { "执行失败" },
        explanation.as_deref(),
        recommendation.as_deref(),
        matched_rules,
        Some(exit_code),
    );

    std::process::exit(exit_code);
}

fn request_guard_decision(command_name: &str, args: &[String], command_line: &str) -> Option<serde_json::Value> {
    let port = env::var("AGENTWALL_CONTROL_PORT").ok()?.parse::<u16>().ok()?;
    let body = serde_json::json!({
        "commandName": command_name,
        "argv": args,
        "commandLine": command_line,
        "agentId": env::var("AGENTWALL_AGENT_ID").ok(),
        "projectId": env::var("AGENTWALL_PROJECT_ID").ok(),
        "policyId": env::var("AGENTWALL_POLICY_ID").ok(),
        "sessionId": env::var("AGENTWALL_SESSION_ID").ok(),
    })
    .to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    let request = format!(
        "POST /api/shim/command HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nX-AgentWall-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        env::var("AGENTWALL_GUARD_TOKEN").ok()?,
        body.len(),
        body
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let json_start = response.find("\r\n\r\n").map(|index| index + 4).unwrap_or(0);
    serde_json::from_str::<serde_json::Value>(&response[json_start..]).ok()
}

fn local_fallback_decision(command_line: &str) -> String {
    let normalized = command_line.to_lowercase();
    let high_risk = [
        "curl ",
        "| bash",
        "wget ",
        "| sh",
        "powershell -enc",
        "pwsh -enc",
        "invoke-expression",
        "rm -rf",
        "del /s /q",
        "rmdir /s /q",
        "git push --force",
        ".env",
        ".ssh",
        ".aws",
    ];
    if env::var("AGENTWALL_POLICY_ID").ok().as_deref() == Some("offline")
        && (normalized.contains("http://") || normalized.contains("https://"))
    {
        return "deny".to_string();
    }
    if high_risk.iter().any(|rule| normalized.contains(rule)) {
        "ask".to_string()
    } else {
        "allow".to_string()
    }
}

fn format_command_line(command_name: &str, args: &[String]) -> String {
    std::iter::once(command_name.to_string())
        .chain(args.iter().map(|arg| {
            if arg.contains(' ') {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg.clone()
            }
        }))
        .collect::<Vec<_>>()
        .join(" ")
}

fn resolve_real_executable(command_name: &str, shim_dir: Option<&Path>) -> Option<PathBuf> {
    if let Ok(json_text) = env::var("AGENTWALL_REAL_PATH_JSON") {
        if let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(&json_text) {
            if let Some(path) = map.get(command_name) {
                let candidate = PathBuf::from(path);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }

    let original_path = env::var("AGENTWALL_ORIGINAL_PATH")
        .or_else(|_| env::var("PATH"))
        .unwrap_or_default();
    env::split_paths(&original_path).find_map(|dir| {
        if shim_dir.is_some_and(|value| value == dir) {
            return None;
        }
        let candidate = dir.join(command_name);
        if candidate.exists() {
            Some(candidate)
        } else {
            None
        }
    })
}

fn record_command_and_audit(
    command_name: &str,
    args: &[String],
    command_line: &str,
    real_executable: &Path,
    risk_level: &str,
    action: &str,
    result: &str,
    explanation: Option<&str>,
    recommendation: Option<&str>,
    matched_rules: Vec<String>,
    exit_code: Option<i32>,
) {
    let Some(db_path) = env::var_os("AGENTWALL_DB_PATH") else {
        return;
    };
    let Ok(conn) = Connection::open(db_path) else {
        return;
    };
    let _ = conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");

    let timestamp = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let session_id = env::var("AGENTWALL_SESSION_ID").ok();
    let agent_id = env::var("AGENTWALL_AGENT_ID").ok();
    let project_id = env::var("AGENTWALL_PROJECT_ID").ok();
    let cwd = env::current_dir().ok().map(|value| value.to_string_lossy().to_string());
    let argv_json = serde_json::to_string(args).unwrap_or_else(|_| "[]".to_string());
    let metadata_json = serde_json::to_string(&serde_json::json!({
        "commandLine": command_line,
        "matchedRules": matched_rules,
        "shimCommand": command_name,
    }))
    .ok();
    let command_event_id = format!("cmd-{}", chrono::Utc::now().timestamp_millis());
    let _ = conn.execute(
        "INSERT INTO command_events (id, session_id, agent_id, project_id, timestamp, command_name, argv_json, cwd, risk_level, action, result, explanation, recommendation, real_executable, exit_code, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            command_event_id,
            session_id,
            agent_id,
            project_id,
            timestamp,
            command_name,
            argv_json,
            cwd,
            risk_level,
            action,
            result,
            explanation,
            recommendation,
            real_executable.to_string_lossy().to_string(),
            exit_code,
            metadata_json,
        ],
    );

    let agent_name = agent_id
        .as_deref()
        .and_then(|id| conn.query_row("SELECT name FROM agents WHERE id = ?1", params![id], |row| row.get::<_, String>(0)).ok());
    let project_name = project_id
        .as_deref()
        .and_then(|id| conn.query_row("SELECT name FROM projects WHERE id = ?1", params![id], |row| row.get::<_, String>(0)).ok());
    let audit_event_id = format!("evt-{}", chrono::Utc::now().timestamp_millis() + 1);
    let _ = conn.execute(
        "INSERT INTO audit_events (id, timestamp, agent_id, agent_name, project_id, project_name, event_type, target, command, risk_level, action, result, explanation, recommendation, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            audit_event_id,
            timestamp,
            agent_id,
            agent_name,
            project_id,
            project_name,
            "命令执行",
            Some(real_executable.to_string_lossy().to_string()),
            Some(command_line.to_string()),
            risk_level,
            Some(action.to_string()),
            result,
            explanation,
            recommendation,
            metadata_json,
        ],
    );
}
