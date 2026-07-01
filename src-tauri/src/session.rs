use std::{
    collections::BTreeMap,
    env,
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AgentSessionRecord {
    pub id: String,
    pub agent_id: Option<String>,
    pub agent_name: Option<String>,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub policy_id: Option<String>,
    pub policy_name: Option<String>,
    pub process_id: Option<i64>,
    pub status: String,
    pub shim_dir: Option<String>,
    pub proxy_port: Option<i64>,
    pub control_port: Option<i64>,
    pub started_at: Option<String>,
    pub stopped_at: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct GuardStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub control_port: Option<u16>,
    pub proxy_port: Option<u16>,
    pub started_at: Option<String>,
    pub token_present: bool,
}

#[derive(Clone, Debug)]
pub struct GuardRuntimeInfo {
    pub pid: u32,
    pub control_port: u16,
    pub proxy_port: u16,
    pub token: String,
    pub started_at: String,
}

impl GuardStatus {
    pub fn stopped() -> Self {
        Self::default()
    }
}

pub fn create_shim_dir(app_dir: &Path, session_id: &str) -> Result<PathBuf, String> {
    let shim_root = app_dir.join("shims");
    let shim_dir = shim_root.join(session_id);
    fs::create_dir_all(&shim_dir).map_err(|e| format!("创建 Shim 目录失败：{e}"))?;
    let manifest = shim_dir.join("README.txt");
    if !manifest.exists() {
        fs::write(
            manifest,
            "AgentWall Shim 目录已创建。\r\n当前版本已接入受控 PATH、命令记录和审批联动能力。\r\n如需排查会话命令链路，可保留此目录用于诊断。\r\n",
        )
        .map_err(|e| format!("写入 Shim 说明文件失败：{e}"))?;
    }
    Ok(shim_dir)
}

pub fn install_command_shims(shim_dir: &Path) -> Result<usize, String> {
    let shim_binary = resolve_shim_binary_path()?;
    let canonical_shim = shim_dir.join("agentwall-shim.exe");
    fs::copy(&shim_binary, &canonical_shim).map_err(|e| {
        format!(
            "复制 Shim 主程序失败：{} -> {}：{e}",
            shim_binary.display(),
            canonical_shim.display()
        )
    })?;

    let commands = shim_commands();
    let mut installed = 0;
    for command in commands {
        let target = shim_dir.join(command);
        if command.ends_with(".cmd") || command.ends_with(".bat") {
            let wrapper = format!(
                "@echo off\r\nset AGENTWALL_SHIM_COMMAND={command}\r\n\"%~dp0agentwall-shim.exe\" %*\r\nexit /b %ERRORLEVEL%\r\n"
            );
            fs::write(&target, wrapper)
                .map_err(|e| format!("创建命令 Shim 脚本失败：{}：{e}", target.display()))?;
        } else {
            fs::copy(&shim_binary, &target).map_err(|e| {
                format!(
                    "创建命令 Shim 失败：{} -> {}：{e}",
                    shim_binary.display(),
                    target.display()
                )
            })?;
        }
        installed += 1;
    }
    Ok(installed)
}

pub fn shim_commands() -> &'static [&'static str] {
    &[
        "curl.exe",
        "wget.exe",
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "bash.exe",
        "sh.exe",
        "python.exe",
        "python3.exe",
        "node.exe",
        "npm.cmd",
        "npx.cmd",
        "pnpm.cmd",
        "yarn.cmd",
        "pip.exe",
        "pip3.exe",
        "git.exe",
        "ssh.exe",
        "scp.exe",
        "tar.exe",
        "unzip.exe",
        "docker.exe",
    ]
}

pub fn build_real_path_map(shim_dir: &Path) -> BTreeMap<String, String> {
    let original_path = env::var("PATH").unwrap_or_default();
    shim_commands()
        .iter()
        .filter_map(|command| {
            find_executable(command, &original_path, Some(shim_dir))
                .map(|path| ((*command).to_string(), path.to_string_lossy().to_string()))
        })
        .collect()
}

fn resolve_shim_binary_path() -> Result<PathBuf, String> {
    let current_exe = env::current_exe().map_err(|e| format!("读取当前程序路径失败：{e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "无法定位当前程序目录。".to_string())?;
    let candidates = [
        exe_dir.join("agentwall-shim.exe"),
        exe_dir.join("agentwall-shim"),
        exe_dir
            .parent()
            .map(|dir| dir.join("agentwall-shim.exe"))
            .unwrap_or_default(),
        exe_dir
            .parent()
            .map(|dir| dir.join("agentwall-shim"))
            .unwrap_or_default(),
    ];

    candidates
        .into_iter()
        .find(|path| !path.as_os_str().is_empty() && path.exists())
        .ok_or_else(|| "未找到 agentwall-shim 可执行文件，请先完成 Rust/Tauri 构建。".to_string())
}

fn find_executable(command: &str, path_value: &str, exclude_dir: Option<&Path>) -> Option<PathBuf> {
    env::split_paths(path_value).find_map(|dir| {
        if exclude_dir.is_some_and(|exclude| exclude == dir) {
            return None;
        }
        let candidate = dir.join(command);
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    })
}
