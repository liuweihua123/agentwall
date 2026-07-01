use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: String,
    pub timestamp: String,
    pub agent_id: Option<String>,
    pub agent_name: Option<String>,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub event_type: String,
    pub target: Option<String>,
    pub command: Option<String>,
    pub risk_level: String,
    pub action: Option<String>,
    pub result: String,
    pub explanation: Option<String>,
    pub recommendation: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventFilter {
    pub risk_level: Option<String>,
    pub event_type: Option<String>,
    pub result: Option<String>,
    pub agent_id: Option<String>,
    pub project_id: Option<String>,
    pub keyword: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
}
