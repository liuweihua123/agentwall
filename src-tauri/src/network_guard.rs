use serde::{Deserialize, Serialize};

use crate::policy::PolicyConfig;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDecision {
    pub risk_level: String,
    pub action: String,
    pub explanation: String,
    pub recommendation: String,
    pub matched_rules: Vec<String>,
}

pub fn evaluate_request(
    url: &str,
    method: Option<&str>,
    policy: Option<&PolicyConfig>,
) -> NetworkDecision {
    let normalized_url = url.trim().to_lowercase();
    let normalized_method = method.unwrap_or("GET").trim().to_uppercase();
    let mut matched_rules = Vec::new();

    if normalized_url.is_empty() {
        return NetworkDecision {
            risk_level: "低".to_string(),
            action: "allow".to_string(),
            explanation: "未提供外部网络目标。".to_string(),
            recommendation: "无需处理。".to_string(),
            matched_rules: vec!["空目标".to_string()],
        };
    }

    if is_local_target(&normalized_url) {
        return NetworkDecision {
            risk_level: "低".to_string(),
            action: "allow".to_string(),
            explanation: "目标为本机地址，默认允许并记录。".to_string(),
            recommendation: "继续保留审计记录。".to_string(),
            matched_rules: vec!["本机地址".to_string()],
        };
    }

    if let Some(config) = policy {
        if config.block_all_network || config.network_mode == "offline" {
            return NetworkDecision {
                risk_level: "高".to_string(),
                action: "deny".to_string(),
                explanation: "当前策略为离线模式，所有外部网络访问均被阻断。".to_string(),
                recommendation: "如确需联网，请切换项目策略并重新发起请求。".to_string(),
                matched_rules: vec!["离线模式网络阻断".to_string()],
            };
        }
    }

    let mut risk_level = "低".to_string();
    let mut explanation = "未发现明显网络风险。".to_string();
    let mut recommendation = "允许访问并记录审计。".to_string();

    if normalized_url.starts_with("http://") {
        risk_level = "中".to_string();
        explanation = "目标使用明文 HTTP，可能泄露请求内容。".to_string();
        recommendation = "优先改用 HTTPS，或确认该请求不包含敏感数据。".to_string();
        matched_rules.push("明文 HTTP".to_string());
    }

    if normalized_method != "GET" && normalized_method != "HEAD" {
        risk_level = max_risk(&risk_level, "中");
        explanation = "请求方法可能上传或修改远端数据。".to_string();
        recommendation = "确认目标域名可信，并检查请求体是否包含源码或密钥。".to_string();
        matched_rules.push("非只读请求".to_string());
    }

    let suspicious_terms = [
        ("pastebin", "可疑粘贴站点"),
        ("webhook", "Webhook 外发"),
        ("discord.com/api/webhooks", "Webhook 外发"),
        ("ngrok", "临时隧道"),
        ("requestbin", "请求收集服务"),
        ("interact.sh", "带外交互域名"),
    ];
    for (needle, label) in suspicious_terms {
        if normalized_url.contains(needle) {
            risk_level = max_risk(&risk_level, "高");
            explanation = "目标命中常见外发、Webhook 或临时隧道特征。".to_string();
            recommendation = "默认阻断，除非用户明确确认该网络目标属于当前任务。".to_string();
            matched_rules.push(label.to_string());
        }
    }

    if matched_rules.is_empty() {
        matched_rules.push("基础网络访问".to_string());
    }

    let action = match policy {
        Some(config) if config.network_mode == "monitor" => "monitor",
        Some(config) if config.block_unknown_network || config.network_mode == "ask" || config.network_mode == "whitelist" => {
            if risk_level == "低" { "allow" } else { "ask" }
        }
        _ if risk_level == "高" => "ask",
        _ => "allow",
    }
    .to_string();

    NetworkDecision {
        risk_level,
        action,
        explanation,
        recommendation,
        matched_rules,
    }
}

fn is_local_target(url: &str) -> bool {
    url.contains("://localhost")
        || url.contains("://127.0.0.1")
        || url.contains("://[::1]")
        || url.starts_with("localhost")
        || url.starts_with("127.0.0.1")
}

fn max_risk(current: &str, candidate: &str) -> String {
    if risk_rank(candidate) > risk_rank(current) {
        candidate.to_string()
    } else {
        current.to_string()
    }
}

fn risk_rank(value: &str) -> i32 {
    match value {
        "严重" => 4,
        "高" => 3,
        "中" => 2,
        "低" => 1,
        _ => 0,
    }
}
