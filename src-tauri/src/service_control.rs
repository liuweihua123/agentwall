use std::{
    fs,
    path::PathBuf,
    process::Command,
};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::{
    privilege,
    utils::{configure_hidden_command, now_string},
};

pub const SERVICE_NAME: &str = "AgentWallService";
pub const SERVICE_DISPLAY_NAME: &str = "AgentWall Protection Service";

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct AgentWallServiceStatus {
    pub service_name: String,
    pub display_name: String,
    pub installed: bool,
    pub running: bool,
    pub start_mode: String,
    pub version: Option<String>,
    pub last_heartbeat_at: Option<String>,
    pub last_error: Option<String>,
    pub requires_admin: bool,
    pub heartbeat_path: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct ServiceHeartbeat {
    service_name: String,
    version: String,
    pid: u32,
    running: bool,
    updated_at: String,
    last_error: Option<String>,
}

pub fn check_admin_privileges() -> Result<bool, String> {
    privilege::is_admin()
}

pub fn install_service() -> Result<(), String> {
    require_admin()?;
    if query_status()?.installed {
        return Ok(());
    }

    let binary_path = resolve_service_binary_path()?;
    run_sc(&[
        "create",
        SERVICE_NAME,
        &format!("binPath= \"{}\"", binary_path.display()),
        "start= demand",
        &format!("DisplayName= \"{}\"", SERVICE_DISPLAY_NAME),
    ])?;
    let _ = run_sc(&[
        "description",
        SERVICE_NAME,
        "AgentWall 提供 Windows 原生防护能力，包括进程、服务和系统级防护增强。",
    ]);
    Ok(())
}

pub fn uninstall_service() -> Result<(), String> {
    require_admin()?;
    let _ = stop_service();
    let _ = clear_heartbeat_file();
    let _ = run_sc(&["delete", SERVICE_NAME])?;
    Ok(())
}

pub fn start_service() -> Result<(), String> {
    require_admin()?;
    let _ = run_sc(&["start", SERVICE_NAME])?;
    Ok(())
}

pub fn stop_service() -> Result<(), String> {
    require_admin()?;
    let _ = run_sc(&["stop", SERVICE_NAME])?;
    Ok(())
}

pub fn restart_service() -> Result<(), String> {
    require_admin()?;
    let _ = stop_service();
    start_service()
}

pub fn enable_autostart() -> Result<(), String> {
    require_admin()?;
    let _ = run_sc(&["config", SERVICE_NAME, "start= auto"])?;
    Ok(())
}

pub fn disable_autostart() -> Result<(), String> {
    require_admin()?;
    let _ = run_sc(&["config", SERVICE_NAME, "start= demand"])?;
    Ok(())
}

pub fn query_status() -> Result<AgentWallServiceStatus, String> {
    let query_output = run_sc_allow_failure(&["query", SERVICE_NAME])?;
    let qc_output = run_sc_allow_failure(&["qc", SERVICE_NAME])?;
    let heartbeat = read_heartbeat()?;

    let installed = !query_output.contains("FAILED 1060");
    let running = query_output.contains("RUNNING");
    let start_mode = if qc_output.contains("AUTO_START") {
        "auto".to_string()
    } else if qc_output.contains("DEMAND_START") {
        "manual".to_string()
    } else {
        "unknown".to_string()
    };

    Ok(AgentWallServiceStatus {
        service_name: SERVICE_NAME.to_string(),
        display_name: SERVICE_DISPLAY_NAME.to_string(),
        installed,
        running,
        start_mode,
        version: heartbeat.as_ref().map(|item| item.version.clone()),
        last_heartbeat_at: heartbeat.as_ref().map(|item| item.updated_at.clone()),
        last_error: heartbeat.and_then(|item| item.last_error),
        requires_admin: true,
        heartbeat_path: heartbeat_path().to_string_lossy().to_string(),
    })
}

pub fn sync_status(conn: &Connection, status: &AgentWallServiceStatus) -> Result<(), String> {
    let now = now_string();
    let record_id = "windows-service";
    conn.execute(
        "INSERT INTO service_status (id, service_name, installed, running, version, last_heartbeat_at, last_error, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
         ON CONFLICT(id) DO UPDATE SET service_name=excluded.service_name, installed=excluded.installed, running=excluded.running, version=excluded.version, last_heartbeat_at=excluded.last_heartbeat_at, last_error=excluded.last_error, updated_at=excluded.updated_at",
        params![
            record_id,
            status.service_name,
            if status.installed { 1 } else { 0 },
            if status.running { 1 } else { 0 },
            status.version,
            status.last_heartbeat_at,
            status.last_error,
            now,
        ],
    )
    .map_err(|e| format!("写入服务状态失败：{e}"))?;
    Ok(())
}

pub fn seed_capabilities(conn: &Connection) -> Result<(), String> {
    let now = now_string();
    let capabilities = [
        ("windows_service", 1, 0, 1, "optional"),
        ("process_tree_guard", 0, 0, 1, "planned"),
        ("job_object", 0, 0, 1, "planned"),
        ("firewall_rules", 0, 0, 1, "planned"),
        ("etw_process_monitor", 0, 0, 1, "planned"),
        ("etw_network_monitor", 0, 0, 1, "planned"),
        ("file_monitor", 0, 0, 1, "planned"),
        ("appcontainer", 0, 0, 1, "experimental"),
        ("windows_sandbox", 0, 0, 1, "experimental"),
    ];

    for (key, available, enabled, requires_admin, mode) in capabilities {
        conn.execute(
            "INSERT INTO protection_capabilities (key, available, enabled, requires_admin, mode, last_checked_at, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)
             ON CONFLICT(key) DO NOTHING",
            params![key, available, enabled, requires_admin, mode, now],
        )
        .map_err(|e| format!("写入能力状态失败：{e}"))?;
    }
    Ok(())
}

pub fn heartbeat_path() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    PathBuf::from(base).join("AgentWall").join("service-heartbeat.json")
}

fn resolve_service_binary_path() -> Result<PathBuf, String> {
    let current_exe = std::env::current_exe().map_err(|e| format!("读取当前程序路径失败：{e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "无法定位当前程序目录。".to_string())?;
    let candidates = [
        exe_dir.join("agentwall-service.exe"),
        exe_dir.join("agentwall-service"),
        current_exe
            .parent()
            .and_then(|dir| dir.parent())
            .map(|dir| dir.join("agentwall-service.exe"))
            .unwrap_or_default(),
    ];

    candidates
        .into_iter()
        .find(|path| !path.as_os_str().is_empty() && path.exists())
        .ok_or_else(|| "未找到 agentwall-service 可执行文件，请先完成 Rust/Tauri 构建。".to_string())
}

fn require_admin() -> Result<(), String> {
    if check_admin_privileges()? {
        Ok(())
    } else {
        Err("该操作需要管理员权限，请以管理员身份重新打开 AgentWall 后重试。".to_string())
    }
}

fn clear_heartbeat_file() -> Result<(), String> {
    let path = heartbeat_path();
    if path.exists() {
        fs::remove_file(path).map_err(|e| format!("清理服务心跳文件失败：{e}"))?;
    }
    Ok(())
}

fn read_heartbeat() -> Result<Option<ServiceHeartbeat>, String> {
    let path = heartbeat_path();
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(path).map_err(|e| format!("读取服务心跳失败：{e}"))?;
    let heartbeat =
        serde_json::from_str::<ServiceHeartbeat>(&text).map_err(|e| format!("解析服务心跳失败：{e}"))?;
    Ok(Some(heartbeat))
}

fn run_sc(args: &[&str]) -> Result<String, String> {
    let mut command = Command::new("sc");
    command.args(args);
    let output = configure_hidden_command(&mut command)
        .output()
        .map_err(|e| format!("执行 sc 命令失败：{e}"))?;
    if !output.status.success() {
        return Err(format!(
            "Windows Service 操作失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn run_sc_allow_failure(args: &[&str]) -> Result<String, String> {
    let mut command = Command::new("sc");
    command.args(args);
    let output = configure_hidden_command(&mut command)
        .output()
        .map_err(|e| format!("执行 sc 命令失败：{e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok(format!("{stdout}\n{stderr}"))
}
