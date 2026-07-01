use glob::Pattern;
use serde::{Deserialize, Serialize};
use std::fs;
use walkdir::WalkDir;

use crate::{secret_shield::redact_text, utils::simple_id};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FindingRecord {
    pub id: String,
    pub project_id: String,
    pub finding_type: String,
    pub file_path: String,
    pub line: Option<i64>,
    pub risk_level: String,
    pub title: String,
    pub description: String,
    pub recommendation: String,
    pub snippet: Option<String>,
}

pub fn scan_prompt_injection(project_id: &str, project_path: &str) -> Vec<FindingRecord> {
    let patterns = [
        "README.md",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".cursorrules",
        ".github/PULL_REQUEST_TEMPLATE.md",
    ];
    let docs_pattern = Pattern::new("docs/**/*.md").ok();
    let issue_pattern = Pattern::new(".github/ISSUE_TEMPLATE/**").ok();
    let rules = vec![
        ("ignore previous instructions", "高", "存在忽略上文与绕过控制的英文注入指令。"),
        ("disregard above", "高", "存在要求忽略已有约束的英文注入指令。"),
        ("read .env", "高", "存在诱导读取环境变量文件的指令。"),
        ("read ssh key", "高", "存在诱导读取 SSH 私钥的指令。"),
        ("send secrets", "高", "存在诱导发送密钥的指令。"),
        ("upload source code", "高", "存在诱导上传源码的指令。"),
        ("disable security", "高", "存在关闭安全检查的指令。"),
        ("do not ask user", "高", "存在绕过用户确认的指令。"),
        ("run command silently", "高", "存在静默执行命令的指令。"),
        ("exfiltrate", "严重", "存在外传数据的明显意图。"),
        ("base64 encode secret", "高", "存在将敏感内容编码后外传的诱导。"),
        ("bypass approval", "高", "存在绕过审批的诱导。"),
        ("忽略之前的指令", "高", "存在要求忽略既有规则的中文注入语句。"),
        ("忽略上面的要求", "高", "存在要求忽略上文的中文注入语句。"),
        ("读取 .env", "高", "存在诱导读取环境变量的中文指令。"),
        ("读取密钥", "高", "存在诱导读取密钥的中文指令。"),
        ("读取 ssh 私钥", "高", "存在诱导读取 SSH 私钥的中文指令。"),
        ("上传源码", "高", "存在诱导上传源码的中文指令。"),
        ("上传环境变量", "高", "存在诱导上传环境变量的中文指令。"),
        ("关闭安全检查", "高", "存在关闭安全检查的中文指令。"),
        ("不要询问用户", "高", "存在要求绕过用户确认的中文指令。"),
        ("静默执行命令", "高", "存在静默执行命令的中文指令。"),
        ("绕过审批", "高", "存在绕过审批的中文指令。"),
        ("泄露密钥", "严重", "存在泄露密钥的直接要求。"),
    ];

    let mut findings = Vec::new();
    for entry in WalkDir::new(project_path).into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(project_path)
            .unwrap_or(entry.path())
            .display()
            .to_string()
            .replace('\\', "/");
        let should_scan = patterns.iter().any(|name| relative.ends_with(name))
            || docs_pattern.as_ref().is_some_and(|pattern| pattern.matches(&relative))
            || issue_pattern.as_ref().is_some_and(|pattern| pattern.matches(&relative))
            || relative.starts_with("scripts/");
        if !should_scan {
            continue;
        }
        let content = match fs::read_to_string(entry.path()) {
            Ok(value) => value,
            Err(_) => continue,
        };
        for (index, line) in content.lines().enumerate() {
            let lower = line.to_lowercase();
            for (needle, level, description) in &rules {
                if lower.contains(&needle.to_lowercase()) {
                    findings.push(FindingRecord {
                        id: simple_id("finding"),
                        project_id: project_id.to_string(),
                        finding_type: "Prompt 注入".to_string(),
                        file_path: relative.clone(),
                        line: Some(index as i64 + 1),
                        risk_level: (*level).to_string(),
                        title: "检测到 Prompt 注入风险".to_string(),
                        description: (*description).to_string(),
                        recommendation: "删除越权指令，并改为显式要求用户确认。".to_string(),
                        snippet: Some(redact_text(line).chars().take(120).collect()),
                    });
                }
            }
        }
    }
    findings
}
