use regex::Regex;
use serde::Serialize;
use std::{fs, path::Path};
use walkdir::WalkDir;

use crate::scanner::FindingRecord;
use crate::utils::simple_id;

const MAX_FILE_SIZE: u64 = 1024 * 1024;

pub fn sensitive_patterns() -> Vec<&'static str> {
    vec![
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        "id_rsa",
        "id_ed25519",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "config/secrets.yml",
        ".aws/credentials",
        ".gcloud/application_default_credentials.json",
        ".azure",
    ]
}

pub fn is_sensitive_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_lowercase();
    sensitive_patterns()
        .iter()
        .any(|pattern| normalized.ends_with(&pattern.to_lowercase()))
        || [".pem", ".key", ".p12", ".pfx"]
            .iter()
            .any(|ext| normalized.ends_with(ext))
}

pub fn redact_text(content: &str) -> String {
    let rules = vec![
        (Regex::new(r"(?i)(authorization\s*:\s*bearer\s+)[^\r\n\s]+").unwrap(), "$1<REDACTED>"),
        (Regex::new(r"(?i)(authorization\s*:\s*basic\s+)[^\r\n\s]+").unwrap(), "$1<REDACTED>"),
        (Regex::new(r"(?i)(cookie\s*:\s*)[^\r\n]+").unwrap(), "$1<REDACTED>"),
        (Regex::new(r#"(?i)(password|passwd|pwd)(\s*[=:]\s*)[^\s&"']+"#).unwrap(), "$1$2<REDACTED_PASSWORD>"),
        (Regex::new(r#"(?i)(token|secret|api[_-]?key|access[_-]?key)(\s*[=:]\s*)[^\s&"']+"#).unwrap(), "$1$2<REDACTED_SECRET>"),
        (Regex::new(r"sk-[A-Za-z0-9]{10,}").unwrap(), "<REDACTED_OPENAI_KEY>"),
        (Regex::new(r"sk-ant-[A-Za-z0-9\-_]{10,}").unwrap(), "<REDACTED_ANTHROPIC_KEY>"),
        (Regex::new(r"ghp_[A-Za-z0-9]{10,}").unwrap(), "<REDACTED_GITHUB_TOKEN>"),
        (Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(), "<REDACTED_AWS_ACCESS_KEY>"),
        (Regex::new(r"AIza[0-9A-Za-z\-_]{20,}").unwrap(), "<REDACTED_GOOGLE_API_KEY>"),
        (Regex::new(r"xox[baprs]-[A-Za-z0-9\-]{10,}").unwrap(), "<REDACTED_SLACK_TOKEN>"),
        (Regex::new(r"npm_[A-Za-z0-9]{10,}").unwrap(), "<REDACTED_NPM_TOKEN>"),
        (Regex::new(r"pypi-[A-Za-z0-9_\-]{10,}").unwrap(), "<REDACTED_PYPI_TOKEN>"),
        (Regex::new(r"-----BEGIN [A-Z ]+PRIVATE KEY-----").unwrap(), "<REDACTED_PRIVATE_KEY>"),
        (Regex::new(r#"(postgres|mysql|mongodb)(:\/\/)[^\s"']+"#).unwrap(), "<REDACTED_DATABASE_URL>"),
        (Regex::new(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+").unwrap(), "<REDACTED_JWT>"),
    ];

    let mut output = content.to_string();
    for (regex, replacement) in rules {
        output = regex.replace_all(&output, replacement).to_string();
    }
    output
}

pub fn scan_project(project_id: &str, project_path: &str) -> Vec<FindingRecord> {
    let ignored_dirs = ["node_modules", ".git", "target", "dist", "build", "venv", ".venv"];
    let rules = vec![
        ("OpenAI API Key", Regex::new(r"sk-[A-Za-z0-9]{10,}").unwrap(), "高"),
        ("Anthropic API Key", Regex::new(r"sk-ant-[A-Za-z0-9\-_]{10,}").unwrap(), "高"),
        ("GitHub Token", Regex::new(r"ghp_[A-Za-z0-9]{10,}").unwrap(), "高"),
        ("AWS Access Key", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(), "高"),
        ("Google API Key", Regex::new(r"AIza[0-9A-Za-z\-_]{20,}").unwrap(), "中"),
        ("JWT", Regex::new(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+").unwrap(), "中"),
        ("私钥块", Regex::new(r"-----BEGIN [A-Z ]+PRIVATE KEY-----").unwrap(), "高"),
        ("数据库连接字符串", Regex::new(r#"(postgres|mysql|mongodb)(:\/\/)[^\s"']+"#).unwrap(), "高"),
        ("Slack Token", Regex::new(r"xox[baprs]-[A-Za-z0-9\-]{10,}").unwrap(), "中"),
        ("npm Token", Regex::new(r"npm_[A-Za-z0-9]{10,}").unwrap(), "中"),
        ("PyPI Token", Regex::new(r"pypi-[A-Za-z0-9_\-]{10,}").unwrap(), "中"),
    ];

    let mut findings = Vec::new();
    for entry in WalkDir::new(project_path).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_dir()
            && ignored_dirs
                .iter()
                .any(|name| entry.path().file_name().and_then(|v| v.to_str()) == Some(name))
        {
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let meta = match fs::metadata(path) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if meta.len() > MAX_FILE_SIZE {
            continue;
        }

        let relative = path
            .strip_prefix(project_path)
            .unwrap_or(path)
            .display()
            .to_string();
        let content = match fs::read_to_string(path) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let redacted = redact_text(&content);

        if is_sensitive_path(&relative) {
            findings.push(FindingRecord {
                id: simple_id("finding"),
                project_id: project_id.to_string(),
                finding_type: "密钥扫描".to_string(),
                file_path: relative.clone(),
                line: Some(1),
                risk_level: "中".to_string(),
                title: "检测到敏感文件路径".to_string(),
                description: format!("文件 `{}` 命中敏感路径规则。", relative),
                recommendation: "建议限制 Agent 直接读取，并仅提供脱敏后的内容。".to_string(),
                snippet: Some(redacted.lines().next().unwrap_or("").chars().take(120).collect()),
            });
        }

        for (name, regex, level) in &rules {
            for (index, line) in content.lines().enumerate() {
                if regex.is_match(line) {
                    let redacted_line = redact_text(line);
                    findings.push(FindingRecord {
                        id: simple_id("finding"),
                        project_id: project_id.to_string(),
                        finding_type: "密钥扫描".to_string(),
                        file_path: relative.clone(),
                        line: Some(index as i64 + 1),
                        risk_level: (*level).to_string(),
                        title: format!("检测到{name}"),
                        description: format!("文件中出现疑似 {name}，已脱敏展示。"),
                        recommendation: "请改用占位符、环境注入或本地安全存储。".to_string(),
                        snippet: Some(redacted_line.chars().take(120).collect()),
                    });
                }
            }
        }
    }

    findings
}

pub fn create_secret_access_event(path: &str, agent_id: Option<String>, project_id: Option<String>) -> impl Serialize {
    serde_json::json!({
        "path": Path::new(path).display().to_string(),
        "agentId": agent_id,
        "projectId": project_id,
        "redacted": true
    })
}
