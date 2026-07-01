import { create } from "zustand";
import { api } from "@/lib/api";
import type { FindingRecord } from "@/lib/types";
import { useAppStore } from "./appStore";

interface FindingState {
  secretFindings: FindingRecord[];
  promptFindings: FindingRecord[];
  diffFindings: FindingRecord[];
  scanningSecrets: boolean;
  scanningPrompt: boolean;
  scanningDiff: boolean;
  loadAllFindings: (projectId: string) => Promise<void>;
  scanSecrets: (projectId: string) => Promise<void>;
  scanPrompt: (projectId: string) => Promise<void>;
  scanDiff: (projectId: string) => Promise<void>;
}

export const useFindingStore = create<FindingState>((set) => ({
  secretFindings: [],
  promptFindings: [],
  diffFindings: [],
  scanningSecrets: false,
  scanningPrompt: false,
  scanningDiff: false,
  loadAllFindings: async (projectId) => {
    const [secretFindings, promptFindings, diffFindings] = await Promise.all([
      api.listSecretFindings(projectId),
      api.listPromptFindings(projectId),
      api.listDiffFindings(projectId),
    ]);
    set({ secretFindings, promptFindings, diffFindings });
  },
  scanSecrets: async (projectId) => {
    set({ scanningSecrets: true });
    try {
      const secretFindings = await api.scanProjectSecrets(projectId);
      set({ secretFindings });
      useAppStore.getState().pushToast("success", "密钥扫描完成");
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "密钥扫描失败");
    } finally {
      set({ scanningSecrets: false });
    }
  },
  scanPrompt: async (projectId) => {
    set({ scanningPrompt: true });
    try {
      const promptFindings = await api.scanPromptInjection(projectId);
      set({ promptFindings });
      useAppStore.getState().pushToast("success", "Prompt 注入扫描完成");
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "Prompt 扫描失败");
    } finally {
      set({ scanningPrompt: false });
    }
  },
  scanDiff: async (projectId) => {
    set({ scanningDiff: true });
    try {
      const diffFindings = await api.scanGitDiff(projectId);
      set({ diffFindings });
      useAppStore.getState().pushToast("success", "Diff 安全审查完成");
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "Diff 审查失败");
    } finally {
      set({ scanningDiff: false });
    }
  },
}));
