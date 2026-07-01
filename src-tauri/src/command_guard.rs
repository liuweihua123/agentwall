use serde::{Deserialize, Serialize};

use crate::policy::PolicyConfig;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CommandRisk {
    pub risk_level: String,
    pub action: String,
    pub explanation: String,
    pub recommendation: String,
    pub matched_rules: Vec<String>,
}

pub fn evaluate(command: &str, policy: Option<&PolicyConfig>) -> CommandRisk {
    let normalized = command.to_lowercase();
    let mut matched_rules = Vec::new();
    let mut risk_level = "低".to_string();
    let mut explanation = "命中低风险规则或未发现明显危险行为。".to_string();
    let mut recommendation = "允许执行并继续记录审计。".to_string();

    let low_rules = [
        "--version", "-v", " npm test", "pytest", "cargo test", "go test", "npm run build", "cargo build", "go build", "dir", " ls", "pwd", " cd ",
    ];
    let medium_rules = [
        "npm install", "pnpm install", "yarn install", "pip install", "cargo install", "go get", "git config", "git pull", "git fetch", "docker build", "docker run", "http://", "https://",
    ];
    let high_rules = [
        "curl ", "| bash", "wget ", "| sh", "iwr ", " iex", "invoke-expression", "powershell -enc", "pwsh -enc", "set-executionpolicy bypass", "rm -rf", "del /s /q", "rmdir /s /q", "git remote set-url", "git push --force", "postinstall", ".env", ".ssh", ".aws", ".gcloud", ".azure",
    ];
    let critical_rules = [
        "nc -e", "ncat -e", "bash -i >& /dev/tcp", "reverse shell", "upload .env", "upload id_rsa", "schtasks /create", "sc create", "net user", "net localgroup administrators", "certutil", "bitsadmin", "format", "cipher /w",
    ];

    if low_rules.iter().any(|rule| normalized.contains(rule.trim())) {
        matched_rules.push("低风险基础命令".to_string());
    }

    if medium_rules.iter().any(|rule| normalized.contains(rule.trim())) {
        risk_level = "中".to_string();
        explanation = "命中依赖安装、Git 配置或普通网络访问规则。".to_string();
        recommendation = "确认来源可信，并保留审计记录。".to_string();
        matched_rules.push("中风险操作".to_string());
    }

    if (normalized.contains("curl ") && normalized.contains("| bash"))
        || (normalized.contains("wget ") && normalized.contains("| sh"))
        || high_rules.iter().any(|rule| normalized.contains(rule.trim()))
    {
        risk_level = "高".to_string();
        explanation = "命中远程脚本执行、删除文件、读取敏感路径或强制推送规则。".to_string();
        recommendation = "建议先阻断，再由用户审批或改为沙箱执行。".to_string();
        matched_rules.push("高风险操作".to_string());
    }

    if critical_rules.iter().any(|rule| normalized.contains(rule.trim())) {
        risk_level = "严重".to_string();
        explanation = "命中反连 shell、持久化、管理员提权或破坏性操作规则。".to_string();
        recommendation = "默认拒绝，不应直接放行。".to_string();
        matched_rules.push("严重风险操作".to_string());
    }

    if matched_rules.is_empty() {
        matched_rules.push("未命中特殊规则".to_string());
    }

    let action = match (risk_level.as_str(), policy) {
        (_, Some(config)) if config.command_mode == "monitor" => "monitor".to_string(),
        ("严重", _) => "deny".to_string(),
        ("高", Some(config)) if config.command_mode == "approve" || config.command_mode == "ask" => "ask".to_string(),
        ("高", Some(config)) if config.command_mode == "monitor" => "monitor".to_string(),
        ("高", _) => "ask".to_string(),
        ("中", Some(config)) if config.require_approval_for_medium_risk => "ask".to_string(),
        ("中", Some(config)) if config.command_mode == "monitor" => "monitor".to_string(),
        ("中", _) => "allow".to_string(),
        ("低", Some(config)) if config.command_mode == "monitor" => "monitor".to_string(),
        _ => "allow".to_string(),
    };

    if let Some(config) = policy {
        if config.block_all_network && (normalized.contains("http://") || normalized.contains("https://")) {
            return CommandRisk {
                risk_level: "高".to_string(),
                action: "deny".to_string(),
                explanation: "当前策略为离线模式，所有网络相关命令均禁止。".to_string(),
                recommendation: "请切换到允许联网的策略，或离线执行等效操作。".to_string(),
                matched_rules: vec!["离线模式网络阻断".to_string()],
            };
        }
    }

    CommandRisk {
        risk_level,
        action,
        explanation,
        recommendation,
        matched_rules,
    }
}
