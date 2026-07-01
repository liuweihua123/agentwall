import type { AppSettings, DashboardSummary, PolicyRecord } from "./types";

export const mockSettings: AppSettings = {
  language: "中文",
  theme: "浅色",
  autoLaunch: false,
  retentionDays: 30,
  storagePath: "AgentWall 本地数据目录",
  localProxy: true,
  commandShim: true,
  highRiskDialog: true,
  redactLogs: true,
};

export const emptySummary: DashboardSummary = {
  protectionEnabled: false,
  blockedToday: 0,
  protectedSecrets: 0,
  auditedCommands: 0,
  networkRequests: 0,
  activeAgents: 0,
  activeSessions: 0,
  guardRunning: false,
  latestEvents: [],
  currentProject: null,
  currentPolicy: null,
  securityScore: 100,
  modules: [],
};

export const fallbackPolicies: PolicyRecord[] = [
  {
    id: "strict",
    name: "严格模式",
    mode: "企业级",
    description: "适合公司项目，默认阻断未知网络，敏感文件不允许直接读取。",
    isBuiltin: true,
    config: {
      blockUnknownNetwork: true,
      blockAllNetwork: false,
      requireApprovalForMediumRisk: true,
      requireApprovalForHighRisk: true,
      redactSecrets: true,
      allowSecretRead: false,
      enableDiffReview: true,
      enablePromptScan: true,
      networkMode: "whitelist",
      commandMode: "approve",
    },
  },
];
