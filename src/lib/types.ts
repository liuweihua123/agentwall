export type RiskLevel = "低" | "中" | "高" | "严重" | "信息";
export type EventResult = "已允许" | "已拒绝" | "已阻断" | "待确认" | "已脱敏" | "沙箱执行" | "已记录";
export type FirewallRuleKind = "manual" | "session_allow_proxy" | "session_block_all" | "unknown";
export type FirewallRuleSource = "user" | "agentwall_auto" | "unknown";

export interface AgentRecord {
  id: string;
  name: string;
  kind: string;
  executablePath?: string | null;
  version: string;
  status: "已保护" | "运行中" | "未启动" | "未检测到";
  protected: boolean;
  lastSeenAt?: string | null;
  createdAt?: string | null;
  updatedAt?: string | null;
}

export interface AgentSessionRecord {
  id: string;
  agentId?: string | null;
  agentName?: string | null;
  projectId?: string | null;
  projectName?: string | null;
  policyId?: string | null;
  policyName?: string | null;
  processId?: number | null;
  status: string;
  shimDir?: string | null;
  proxyPort?: number | null;
  controlPort?: number | null;
  startedAt?: string | null;
  stoppedAt?: string | null;
  createdAt?: string | null;
  updatedAt?: string | null;
}

export interface GuardStatus {
  running: boolean;
  pid?: number | null;
  controlPort?: number | null;
  proxyPort?: number | null;
  startedAt?: string | null;
  tokenPresent: boolean;
}

export interface AgentWallServiceStatus {
  serviceName: string;
  displayName: string;
  installed: boolean;
  running: boolean;
  startMode: string;
  version?: string | null;
  lastHeartbeatAt?: string | null;
  lastError?: string | null;
  requiresAdmin: boolean;
  heartbeatPath: string;
}

export interface ProcessEventRecord {
  id: string;
  timestamp: string;
  sessionId?: string | null;
  agentId?: string | null;
  projectId?: string | null;
  pid?: number | null;
  parentPid?: number | null;
  processName?: string | null;
  executablePath?: string | null;
  commandLinePreview?: string | null;
  cwd?: string | null;
  eventKind: string;
  riskLevel: string;
  result: string;
  explanation?: string | null;
  metadataJson?: string | null;
}

export interface CommandEventRecord {
  id: string;
  sessionId?: string | null;
  agentId?: string | null;
  projectId?: string | null;
  timestamp: string;
  commandName?: string | null;
  argvJson?: string | null;
  cwd?: string | null;
  riskLevel?: string | null;
  action?: string | null;
  result?: string | null;
  explanation?: string | null;
  recommendation?: string | null;
  realExecutable?: string | null;
  exitCode?: number | null;
  metadataJson?: string | null;
}

export interface NetworkEventRecord {
  id: string;
  sessionId?: string | null;
  agentId?: string | null;
  projectId?: string | null;
  timestamp: string;
  method?: string | null;
  scheme?: string | null;
  host?: string | null;
  port?: number | null;
  pathPreview?: string | null;
  riskLevel?: string | null;
  action?: string | null;
  result?: string | null;
  explanation?: string | null;
  metadataJson?: string | null;
}

export interface FirewallRuleRecord {
  id: string;
  sessionId?: string | null;
  projectId?: string | null;
  ruleName: string;
  direction: string;
  action: string;
  programPath?: string | null;
  remoteHost?: string | null;
  remotePort?: string | null;
  protocol?: string | null;
  enabled: boolean;
  createdBy?: string | null;
  createdAt?: string | null;
  removedAt?: string | null;
  metadataJson?: string | null;
  ruleKind?: FirewallRuleKind | string | null;
  ruleSource?: FirewallRuleSource | string | null;
}

export interface CreateFirewallRuleRequest {
  sessionId?: string | null;
  projectId?: string | null;
  ruleName: string;
  direction: string;
  action: string;
  programPath?: string | null;
  remoteHost?: string | null;
  remotePort?: string | null;
  protocol?: string | null;
  createdBy?: string | null;
  ruleKind?: FirewallRuleKind | string | null;
  ruleSource?: FirewallRuleSource | string | null;
}

export interface ProcessTreeNode {
  pid: number;
  parentPid?: number | null;
  processName: string;
  executablePath?: string | null;
  commandLinePreview?: string | null;
  running: boolean;
  children: ProcessTreeNode[];
}

export interface ProtectedProcessSummary {
  sessionId: string;
  agentName?: string | null;
  projectName?: string | null;
  pid?: number | null;
  processName?: string | null;
  running: boolean;
}

export interface ProtectionCapability {
  key: string;
  available: boolean;
  enabled: boolean;
  requiresAdmin: boolean;
  mode: string;
  lastCheckedAt?: string | null;
  error?: string | null;
}

export interface AdvancedProtectionSnapshot {
  serviceStatus?: AgentWallServiceStatus | null;
  capabilities: ProtectionCapability[];
  protectedProcesses: ProtectedProcessSummary[];
  processEventsCount: number;
  activeSessions: number;
}

export interface ProjectRecord {
  id: string;
  name: string;
  path: string;
  policyId?: string | null;
  securityScore: number;
  createdAt?: string | null;
  updatedAt?: string | null;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  agentId?: string | null;
  agentName?: string | null;
  projectId?: string | null;
  projectName?: string | null;
  eventType: string;
  target?: string | null;
  command?: string | null;
  riskLevel: RiskLevel;
  action?: string | null;
  result: EventResult;
  explanation?: string | null;
  recommendation?: string | null;
  metadataJson?: string | null;
}

export interface PendingApproval {
  id: string;
  approvalType: "command" | "network" | string;
  title: string;
  description: string;
  riskLevel: RiskLevel;
  target: string;
  command?: string | null;
  method?: string | null;
  host?: string | null;
  action: string;
  explanation: string;
  recommendation: string;
  matchedRules: string[];
  status: string;
  decision?: string | null;
  createdAt: string;
  expiresAt: string;
}

export interface AuditEventFilter {
  riskLevel?: string;
  eventType?: string;
  result?: string;
  agentId?: string;
  projectId?: string;
  keyword?: string;
  startTime?: string;
  endTime?: string;
}

export interface FindingRecord {
  id: string;
  projectId: string;
  findingType: string;
  filePath: string;
  line?: number | null;
  riskLevel: RiskLevel;
  title: string;
  description: string;
  recommendation: string;
  snippet?: string | null;
}

export interface PolicyConfig {
  blockUnknownNetwork: boolean;
  blockAllNetwork: boolean;
  requireApprovalForMediumRisk: boolean;
  requireApprovalForHighRisk: boolean;
  redactSecrets: boolean;
  allowSecretRead: boolean;
  enableDiffReview: boolean;
  enablePromptScan: boolean;
  networkMode: string;
  commandMode: string;
}

export interface PolicyRecord {
  id: string;
  name: string;
  mode: string;
  description: string;
  config: PolicyConfig;
  isBuiltin: boolean;
}

export interface ModuleStatus {
  key: string;
  name: string;
  enabled: boolean;
}

export interface DashboardSummary {
  protectionEnabled: boolean;
  blockedToday: number;
  protectedSecrets: number;
  auditedCommands: number;
  networkRequests: number;
  activeAgents: number;
  activeSessions: number;
  guardRunning: boolean;
  latestEvents: AuditEvent[];
  currentProject?: ProjectRecord | null;
  currentPolicy?: PolicyRecord | null;
  securityScore: number;
  modules: ModuleStatus[];
}

export interface AnalyzeCommandResponse {
  riskLevel: RiskLevel;
  action: "allow" | "ask" | "deny" | "monitor";
  explanation: string;
  recommendation: string;
  matchedRules: string[];
}

export interface AnalyzeNetworkResponse {
  riskLevel: RiskLevel;
  action: "allow" | "ask" | "deny" | "monitor";
  explanation: string;
  recommendation: string;
  matchedRules: string[];
}

export interface AppSettings {
  language: string;
  theme: string;
  autoLaunch: boolean;
  retentionDays: number;
  storagePath: string;
  localProxy: boolean;
  commandShim: boolean;
  highRiskDialog: boolean;
  redactLogs: boolean;
}

export interface ToastMessage {
  id: string;
  tone: "success" | "error" | "info";
  text: string;
}
