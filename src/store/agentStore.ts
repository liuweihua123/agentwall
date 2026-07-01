import { create } from "zustand";
import { api } from "@/lib/api";
import type { AgentRecord, AgentSessionRecord, GuardStatus } from "@/lib/types";
import { useAppStore } from "./appStore";

interface AgentState {
  agents: AgentRecord[];
  sessions: AgentSessionRecord[];
  guardStatus: GuardStatus;
  loading: boolean;
  detectAgents: () => Promise<void>;
  loadSessions: () => Promise<void>;
  loadGuardStatus: () => Promise<void>;
  startGuard: () => Promise<void>;
  stopGuard: () => Promise<void>;
  addAgent: (path: string) => Promise<void>;
  removeAgent: (agentId: string) => Promise<void>;
  launchAgent: (agentId: string, projectId: string, policyId: string) => Promise<void>;
  stopAgent: (agentId: string) => Promise<void>;
}

const stoppedGuardStatus: GuardStatus = {
  running: false,
  tokenPresent: false,
};

export const useAgentStore = create<AgentState>((set, get) => ({
  agents: [],
  sessions: [],
  guardStatus: stoppedGuardStatus,
  loading: false,
  detectAgents: async () => {
    set({ loading: true });
    try {
      const agents = await api.detectAgents();
      set({ agents });
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "检测 Agent 失败");
    } finally {
      set({ loading: false });
    }
  },
  loadSessions: async () => {
    try {
      const sessions = await api.listActiveSessions();
      set({ sessions });
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "读取会话失败");
    }
  },
  loadGuardStatus: async () => {
    try {
      const guardStatus = await api.getGuardStatus();
      set({ guardStatus });
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "读取 Guard 状态失败");
    }
  },
  startGuard: async () => {
    const guardStatus = await api.startGuard();
    set({ guardStatus });
    await useAppStore.getState().refreshSummary();
    useAppStore.getState().pushToast("success", "Guard 已启动");
  },
  stopGuard: async () => {
    await api.stopGuard();
    set({ guardStatus: stoppedGuardStatus, sessions: [] });
    await useAppStore.getState().refreshSummary();
    useAppStore.getState().pushToast("success", "Guard 已停止");
  },
  addAgent: async (path) => {
    const created = await api.addAgent(path);
    set((state) => ({ agents: [...state.agents, created] }));
    useAppStore.getState().pushToast("success", "已添加 Agent 路径");
  },
  removeAgent: async (agentId) => {
    await api.removeAgent(agentId);
    set((state) => ({ agents: state.agents.filter((agent) => agent.id !== agentId) }));
    useAppStore.getState().pushToast("success", "已移除 Agent");
  },
  launchAgent: async (agentId, projectId, policyId) => {
    await api.launchAgent(agentId, projectId, policyId);
    await get().detectAgents();
    await get().loadGuardStatus();
    await get().loadSessions();
    await useAppStore.getState().refreshSummary();
    useAppStore.getState().pushToast("success", "已通过 AgentWall 启动 Agent");
  },
  stopAgent: async (agentId) => {
    await api.stopAgent(agentId);
    await get().detectAgents();
    await get().loadSessions();
    await useAppStore.getState().refreshSummary();
    useAppStore.getState().pushToast("success", "已停止 Agent 保护");
  },
}));
