use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PolicyConfig {
    pub block_unknown_network: bool,
    pub block_all_network: bool,
    pub require_approval_for_medium_risk: bool,
    pub require_approval_for_high_risk: bool,
    pub redact_secrets: bool,
    pub allow_secret_read: bool,
    pub enable_diff_review: bool,
    pub enable_prompt_scan: bool,
    pub network_mode: String,
    pub command_mode: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRecord {
    pub id: String,
    pub name: String,
    pub mode: String,
    pub description: String,
    pub config: PolicyConfig,
    pub is_builtin: bool,
}

impl PolicyRecord {
    pub fn strict() -> Self {
        Self {
            id: "strict".to_string(),
            name: "严格模式".to_string(),
            mode: "企业级".to_string(),
            description: "适合公司项目，默认阻断未知网络，敏感文件不可读，高中风险命令需要审批。".to_string(),
            config: PolicyConfig {
                block_unknown_network: true,
                block_all_network: false,
                require_approval_for_medium_risk: true,
                require_approval_for_high_risk: true,
                redact_secrets: true,
                allow_secret_read: false,
                enable_diff_review: true,
                enable_prompt_scan: true,
                network_mode: "whitelist".to_string(),
                command_mode: "approve".to_string(),
            },
            is_builtin: true,
        }
    }

    pub fn opensource() -> Self {
        Self {
            id: "opensource".to_string(),
            name: "开源分析".to_string(),
            mode: "陌生仓库".to_string(),
            description: "适合分析外部仓库，安装依赖和外联访问默认进入审查，避免误读本地私钥和敏感目录。".to_string(),
            config: PolicyConfig {
                block_unknown_network: true,
                block_all_network: false,
                require_approval_for_medium_risk: true,
                require_approval_for_high_risk: true,
                redact_secrets: true,
                allow_secret_read: false,
                enable_diff_review: true,
                enable_prompt_scan: true,
                network_mode: "ask".to_string(),
                command_mode: "ask".to_string(),
            },
            is_builtin: true,
        }
    }

    pub fn learning() -> Self {
        Self {
            id: "learning".to_string(),
            name: "学习模式".to_string(),
            mode: "观察".to_string(),
            description: "只记录不阻断，适合先观察 Agent 的真实行为，再逐步收紧策略。".to_string(),
            config: PolicyConfig {
                block_unknown_network: false,
                block_all_network: false,
                require_approval_for_medium_risk: false,
                require_approval_for_high_risk: false,
                redact_secrets: true,
                allow_secret_read: true,
                enable_diff_review: false,
                enable_prompt_scan: true,
                network_mode: "monitor".to_string(),
                command_mode: "monitor".to_string(),
            },
            is_builtin: true,
        }
    }

    pub fn offline() -> Self {
        Self {
            id: "offline".to_string(),
            name: "离线模式".to_string(),
            mode: "敏感项目".to_string(),
            description: "完全禁止网络访问，适合处理敏感代码、离线审计和受限环境。".to_string(),
            config: PolicyConfig {
                block_unknown_network: true,
                block_all_network: true,
                require_approval_for_medium_risk: true,
                require_approval_for_high_risk: true,
                redact_secrets: true,
                allow_secret_read: false,
                enable_diff_review: true,
                enable_prompt_scan: true,
                network_mode: "offline".to_string(),
                command_mode: "approve".to_string(),
            },
            is_builtin: true,
        }
    }

    pub fn builtin() -> Vec<Self> {
        vec![Self::strict(), Self::opensource(), Self::learning(), Self::offline()]
    }
}
