import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { emptySummary, fallbackPolicies } from "./mockData";
import type {
  AdvancedProtectionSnapshot,
  AgentRecord,
  AgentSessionRecord,
  AgentWallServiceStatus,
  AnalyzeCommandResponse,
  AnalyzeNetworkResponse,
  AppSettings,
  AuditEvent,
  AuditEventFilter,
  CommandEventRecord,
  CreateFirewallRuleRequest,
  DashboardSummary,
  FirewallRuleRecord,
  FindingRecord,
  GuardStatus,
  NetworkEventRecord,
  PendingApproval,
  PolicyRecord,
  ProcessEventRecord,
  ProcessTreeNode,
  ProtectedProcessSummary,
  ProtectionCapability,
  ProjectRecord,
} from "./types";

async function safeInvoke<T>(command: string, payload?: Record<string, unknown>, fallback?: T): Promise<T> {
  try {
    return await invoke<T>(command, payload);
  } catch (error) {
    if (fallback !== undefined) {
      return fallback;
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`调用 ${command} 失败：${message}`);
  }
}

export const api = {
  pickProjectDirectory: async () => {
    const selected = await open({
      directory: true,
      multiple: false,
      title: "选择项目目录",
    });
    return typeof selected === "string" ? selected : null;
  },
  pickAgentExecutable: async () => {
    const selected = await open({
      directory: false,
      multiple: false,
      title: "选择 Agent 可执行文件",
      filters: [
        {
          name: "Executable",
          extensions: ["exe", "cmd", "bat"],
        },
      ],
    });
    return typeof selected === "string" ? selected : null;
  },
  detectAgents: () => safeInvoke<AgentRecord[]>("detect_agents", {}, []),
  listAgents: () => safeInvoke<AgentRecord[]>("list_agents", {}, []),
  addAgent: (path: string) => safeInvoke<AgentRecord>("add_agent", { path }),
  updateAgent: (agent: AgentRecord) => safeInvoke<AgentRecord>("update_agent", { agent }),
  removeAgent: (agentId: string) => safeInvoke<boolean>("remove_agent", { agentId }, true),
  launchAgent: (agentId: string, projectId: string, policyId: string) =>
    safeInvoke<boolean>("launch_agent", { agentId, projectId, policyId }),
  stopAgent: (agentId: string) => safeInvoke<boolean>("stop_agent", { agentId }),

  startGuard: () => safeInvoke<GuardStatus>("start_guard"),
  stopGuard: () => safeInvoke<boolean>("stop_guard", {}, true),
  getGuardStatus: () => safeInvoke<GuardStatus>("get_guard_status", {}, { running: false, tokenPresent: false }),
  reloadGuardPolicy: () => safeInvoke<boolean>("reload_guard_policy", {}, true),
  listPendingApprovals: () => safeInvoke<PendingApproval[]>("list_pending_approvals", {}, []),
  decidePendingApproval: (approvalId: string, decision: "allow" | "deny") =>
    safeInvoke<boolean>("decide_pending_approval", { approvalId, decision }, true),

  listActiveSessions: () => safeInvoke<AgentSessionRecord[]>("list_active_sessions", {}, []),
  getSessionDetail: (sessionId: string) =>
    safeInvoke<AgentSessionRecord | null>("get_session_detail", { sessionId }, null),

  checkAdminPrivileges: () => safeInvoke<boolean>("check_admin_privileges", {}, false),
  installAgentWallService: () => safeInvoke<AgentWallServiceStatus>("install_agentwall_service"),
  uninstallAgentWallService: () => safeInvoke<AgentWallServiceStatus>("uninstall_agentwall_service"),
  startAgentWallService: () => safeInvoke<AgentWallServiceStatus>("start_agentwall_service"),
  stopAgentWallService: () => safeInvoke<AgentWallServiceStatus>("stop_agentwall_service"),
  restartAgentWallService: () => safeInvoke<AgentWallServiceStatus>("restart_agentwall_service"),
  enableServiceAutostart: () => safeInvoke<AgentWallServiceStatus>("enable_service_autostart"),
  disableServiceAutostart: () => safeInvoke<AgentWallServiceStatus>("disable_service_autostart"),
  getAgentWallServiceStatus: () =>
    safeInvoke<AgentWallServiceStatus>("get_agentwall_service_status", {}, {
      serviceName: "AgentWallService",
      displayName: "AgentWall Protection Service",
      installed: false,
      running: false,
      startMode: "unknown",
      requiresAdmin: true,
      heartbeatPath: "",
    }),
  getAppSettings: () => safeInvoke<AppSettings>("get_app_settings"),
  updateAppSetting: <K extends keyof AppSettings>(key: K, value: AppSettings[K]) =>
    safeInvoke<AppSettings>("update_app_setting", { key, value }),
  minimizeToTray: () => safeInvoke<boolean>("minimize_to_tray", {}, true),
  exitApp: () => safeInvoke<boolean>("exit_app", {}, true),

  listProcessEvents: (sessionId?: string) =>
    safeInvoke<ProcessEventRecord[]>("list_process_events", { sessionId }, []),
  refreshProcessSnapshot: () => safeInvoke<ProcessEventRecord[]>("refresh_process_snapshot", {}, []),
  getProcessTree: (sessionId: string) => safeInvoke<ProcessTreeNode[]>("get_process_tree", { sessionId }, []),
  getActiveProtectedProcesses: () =>
    safeInvoke<ProtectedProcessSummary[]>("get_active_protected_processes", {}, []),
  listProtectionCapabilities: () => safeInvoke<ProtectionCapability[]>("list_protection_capabilities", {}, []),
  refreshProtectionCapabilities: () =>
    safeInvoke<ProtectionCapability[]>("refresh_protection_capabilities", {}, []),
  getAdvancedProtectionSnapshot: () =>
    safeInvoke<AdvancedProtectionSnapshot>("get_advanced_protection_snapshot", {}, {
      serviceStatus: null,
      capabilities: [],
      protectedProcesses: [],
      processEventsCount: 0,
      activeSessions: 0,
    }),
  listCommandEvents: (filters?: { sessionId?: string; projectId?: string; agentId?: string }) =>
    safeInvoke<CommandEventRecord[]>(
      "list_command_events",
      {
        sessionId: filters?.sessionId,
        projectId: filters?.projectId,
        agentId: filters?.agentId,
      },
      [],
    ),
  listNetworkEvents: (filters?: { sessionId?: string; projectId?: string; agentId?: string }) =>
    safeInvoke<NetworkEventRecord[]>(
      "list_network_events",
      {
        sessionId: filters?.sessionId,
        projectId: filters?.projectId,
        agentId: filters?.agentId,
      },
      [],
    ),
  listFirewallRules: (projectId?: string) => safeInvoke<FirewallRuleRecord[]>("list_firewall_rules", { projectId }, []),
  createFirewallRule: (request: CreateFirewallRuleRequest) =>
    safeInvoke<FirewallRuleRecord>("create_firewall_rule", { request }),
  removeFirewallRule: (ruleId: string) => safeInvoke<boolean>("remove_firewall_rule", { ruleId }, true),

  listProjects: () => safeInvoke<ProjectRecord[]>("list_projects", {}, []),
  addProject: (path: string) => safeInvoke<ProjectRecord>("add_project", { path }),
  removeProject: (projectId: string) => safeInvoke<boolean>("remove_project", { projectId }, true),
  updateProjectPolicy: (projectId: string, policyId: string) =>
    safeInvoke<boolean>("update_project_policy", { projectId, policyId }, true),
  getCurrentProject: () => safeInvoke<ProjectRecord | null>("get_current_project", {}, null),
  setCurrentProject: (projectId: string) => safeInvoke<boolean>("set_current_project", { projectId }, true),

  listPolicies: () => safeInvoke<PolicyRecord[]>("list_policies", {}, fallbackPolicies),
  updatePolicy: (policyId: string, policy: PolicyRecord) =>
    safeInvoke<PolicyRecord>("update_policy", { policyId, policy }),

  analyzeCommand: (command: string, projectId?: string, agentId?: string) =>
    safeInvoke<AnalyzeCommandResponse>("analyze_command", { command, projectId, agentId }),
  createCommandEvent: (command: string, agentId?: string, projectId?: string) =>
    safeInvoke<AuditEvent>("create_command_event", { command, agentId, projectId }),
  analyzeNetworkRequest: (url: string, method?: string, projectId?: string, agentId?: string) =>
    safeInvoke<AnalyzeNetworkResponse>("analyze_network_request", { url, method, projectId, agentId }),
  createNetworkEvent: (url: string, method?: string, agentId?: string, projectId?: string) =>
    safeInvoke<AuditEvent>("create_network_event", { url, method, agentId, projectId }),
  approveEvent: (eventId: string) => safeInvoke<boolean>("approve_event", { eventId }, true),
  denyEvent: (eventId: string) => safeInvoke<boolean>("deny_event", { eventId }, true),
  sandboxEvent: (eventId: string) => safeInvoke<boolean>("sandbox_event", { eventId }, true),

  listAuditEvents: (filter?: AuditEventFilter) => safeInvoke<AuditEvent[]>("list_audit_events", { filter }, []),
  getAuditEvent: (eventId: string) => safeInvoke<AuditEvent | null>("get_audit_event", { eventId }, null),
  createAuditEvent: (event: AuditEvent) => safeInvoke<AuditEvent>("create_audit_event", { event }),
  updateAuditEventResult: (eventId: string, result: string) =>
    safeInvoke<boolean>("update_audit_event_result", { eventId, result }, true),
  exportAuditJson: (redact = true) => safeInvoke<string>("export_audit_json", { redact }, "[]"),
  exportAuditHtml: (redact = true) => safeInvoke<string>("export_audit_html", { redact }, "<html></html>"),
  clearAuditEvents: () => safeInvoke<boolean>("clear_audit_events", {}, true),

  scanProjectSecrets: (projectId: string) => safeInvoke<FindingRecord[]>("scan_project_secrets", { projectId }, []),
  listSecretFindings: (projectId: string) => safeInvoke<FindingRecord[]>("list_secret_findings", { projectId }, []),
  redactText: (content: string) => safeInvoke<string>("redact_text", { content }, content),
  isSensitivePath: (path: string) => safeInvoke<boolean>("is_sensitive_path", { path }, false),
  createSecretAccessEvent: (path: string, agentId?: string, projectId?: string) =>
    safeInvoke<AuditEvent>("create_secret_access_event", { path, agentId, projectId }),

  scanPromptInjection: (projectId: string) => safeInvoke<FindingRecord[]>("scan_prompt_injection", { projectId }, []),
  listPromptFindings: (projectId: string) => safeInvoke<FindingRecord[]>("list_prompt_findings", { projectId }, []),
  scanGitDiff: (projectId: string) => safeInvoke<FindingRecord[]>("scan_git_diff", { projectId }, []),
  listDiffFindings: (projectId: string) => safeInvoke<FindingRecord[]>("list_diff_findings", { projectId }, []),

  getDashboardSummary: () => safeInvoke<DashboardSummary>("get_dashboard_summary", {}, emptySummary),
};
