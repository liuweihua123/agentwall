use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};
use sysinfo::{ProcessesToUpdate, System};

use crate::utils::{configure_hidden_command, now_string, simple_id};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AgentRecord {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub executable_path: Option<String>,
    pub version: String,
    pub status: String,
    pub protected: bool,
    pub last_seen_at: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AgentCandidate {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: &'static str,
    pub commands: &'static [&'static str],
}

pub fn builtin_candidates() -> Vec<AgentCandidate> {
    vec![
        AgentCandidate {
            id: "claude",
            name: "Claude Code",
            kind: "claude",
            commands: &["claude.cmd", "claude.exe", "claude"],
        },
        AgentCandidate {
            id: "codex",
            name: "Codex CLI",
            kind: "codex",
            commands: &["codex.cmd", "codex.exe", "codex"],
        },
        AgentCandidate {
            id: "gemini",
            name: "Gemini CLI",
            kind: "gemini",
            commands: &["gemini.cmd", "gemini.exe", "gemini"],
        },
        AgentCandidate {
            id: "opencode",
            name: "OpenCode",
            kind: "opencode",
            commands: &["opencode.cmd", "opencode.exe", "opencode"],
        },
    ]
}

pub fn detect_builtin_agents() -> Vec<AgentRecord> {
    let mut system = System::new_all();
    system.refresh_processes(ProcessesToUpdate::All, true);

    builtin_candidates()
        .into_iter()
        .map(|candidate| {
            let path = detect_candidate_path(&candidate);
            let version = path
                .as_ref()
                .and_then(|value| read_version(value))
                .unwrap_or_else(|| "未知版本".to_string());
            let running = is_candidate_running(&system, &candidate, path.as_deref());
            let status = if path.is_none() {
                "未检测到"
            } else if running {
                "运行中"
            } else {
                "未启动"
            };
            let now = now_string();
            AgentRecord {
                id: candidate.id.to_string(),
                name: candidate.name.to_string(),
                kind: candidate.kind.to_string(),
                executable_path: path,
                version,
                status: status.to_string(),
                protected: false,
                last_seen_at: Some(now.clone()),
                created_at: Some(now.clone()),
                updated_at: Some(now),
            }
        })
        .collect()
}

pub fn manual_agent(path: String) -> AgentRecord {
    let now = now_string();
    let name = Path::new(&path)
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("自定义 Agent")
        .to_string();
    let running = is_path_running(&path);
    AgentRecord {
        id: simple_id("agent"),
        name,
        kind: "custom".to_string(),
        executable_path: Some(path.clone()),
        version: read_version(&path).unwrap_or_else(|| "未知版本".to_string()),
        status: if running { "运行中" } else { "未启动" }.to_string(),
        protected: false,
        last_seen_at: Some(now.clone()),
        created_at: Some(now.clone()),
        updated_at: Some(now),
    }
}

fn detect_candidate_path(candidate: &AgentCandidate) -> Option<String> {
    candidate
        .commands
        .iter()
        .find_map(|file_name| find_in_path(file_name).or_else(|| find_in_common_dirs(file_name)))
}

fn find_in_path(file_name: &str) -> Option<String> {
    let paths = env::var_os("PATH")?;
    env::split_paths(&paths)
        .map(|path| path.join(file_name))
        .find(|candidate| candidate.exists())
        .map(|path| path.display().to_string())
}

fn find_in_common_dirs(file_name: &str) -> Option<String> {
    let mut roots = Vec::<PathBuf>::new();
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join("AppData").join("Roaming").join("npm"));
        roots.push(home.join("AppData").join("Local").join("Programs"));
        roots.push(home.join("bin"));
        roots.push(home.join(".local").join("bin"));
    }
    if let Some(program_files) = env::var_os("ProgramFiles") {
        roots.push(PathBuf::from(program_files));
    }
    if let Some(program_files_x86) = env::var_os("ProgramFiles(x86)") {
        roots.push(PathBuf::from(program_files_x86));
    }

    roots
        .into_iter()
        .map(|root| root.join(file_name))
        .find(|candidate| candidate.exists())
        .map(|path| path.display().to_string())
}

fn read_version(path: &str) -> Option<String> {
    let mut command = Command::new(path);
    command.arg("--version");
    let output = configure_hidden_command(&mut command).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !text.is_empty() {
        return Some(text.lines().next()?.trim().to_string());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !stderr.is_empty() {
        return Some(stderr.lines().next()?.trim().to_string());
    }
    None
}

fn is_candidate_running(system: &System, candidate: &AgentCandidate, executable_path: Option<&str>) -> bool {
    let expected_file_names = candidate
        .commands
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<Vec<_>>();

    system.processes().values().any(|process| {
        let process_name = process.name().to_string_lossy().to_ascii_lowercase();
        let exe_name = process
            .exe()
            .and_then(|value| value.file_name())
            .and_then(|value| value.to_str())
            .map(|value| value.to_ascii_lowercase());

        let name_match = expected_file_names.iter().any(|expected| {
            process_name == *expected
                || process_name == expected.trim_end_matches(".exe")
                || exe_name.as_deref() == Some(expected.as_str())
        });

        let path_match = executable_path.is_some_and(|path| {
            process
                .exe()
                .map(|value| same_path(value, path))
                .unwrap_or(false)
        });

        name_match || path_match
    })
}

fn is_path_running(path: &str) -> bool {
    let mut system = System::new_all();
    system.refresh_processes(ProcessesToUpdate::All, true);
    system
        .processes()
        .values()
        .any(|process| process.exe().map(|value| same_path(value, path)).unwrap_or(false))
}

fn same_path(left: &Path, right: &str) -> bool {
    left.to_string_lossy().eq_ignore_ascii_case(right)
}
