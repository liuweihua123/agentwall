import { create } from "zustand";
import { api } from "@/lib/api";
import { emptySummary, mockSettings } from "@/lib/mockData";
import type { AppSettings, DashboardSummary, ToastMessage } from "@/lib/types";
import { useAgentStore } from "./agentStore";
import { useFindingStore } from "./findingStore";
import { usePolicyStore } from "./policyStore";
import { useProjectStore } from "./projectStore";

interface AppState {
  summary: DashboardSummary;
  settings: AppSettings;
  protectionEnabled: boolean;
  commandDialogOpen: boolean;
  secretDialogOpen: boolean;
  networkDialogOpen: boolean;
  closeDialogOpen: boolean;
  closeActionPending: boolean;
  closeBypassRequested: boolean;
  bootstrapping: boolean;
  toasts: ToastMessage[];
  bootstrap: () => Promise<void>;
  refreshSummary: () => Promise<void>;
  setDialog: (dialog: "command" | "secret" | "network", open: boolean) => void;
  setCloseDialogOpen: (open: boolean) => void;
  setCloseActionPending: (pending: boolean) => void;
  setCloseBypassRequested: (allow: boolean) => void;
  minimizeToTray: () => Promise<void>;
  exitApplication: () => Promise<void>;
  toggleProtection: () => Promise<void>;
  updateSetting: <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => Promise<void>;
  pushToast: (tone: ToastMessage["tone"], text: string) => void;
  dismissToast: (id: string) => void;
}

export const useAppStore = create<AppState>((set, get) => ({
  summary: emptySummary,
  settings: mockSettings,
  protectionEnabled: false,
  commandDialogOpen: false,
  secretDialogOpen: false,
  networkDialogOpen: false,
  closeDialogOpen: false,
  closeActionPending: false,
  closeBypassRequested: false,
  bootstrapping: false,
  toasts: [],
  bootstrap: async () => {
    set({ bootstrapping: true });
    try {
      const settings = await api.getAppSettings();
      set({ settings });
      await Promise.all([
        useAgentStore.getState().detectAgents(),
        useAgentStore.getState().loadGuardStatus(),
        useAgentStore.getState().loadSessions(),
        useProjectStore.getState().loadProjects(),
        usePolicyStore.getState().loadPolicies(),
      ]);
      const currentProject = useProjectStore.getState().currentProject;
      if (currentProject) {
        await useFindingStore.getState().loadAllFindings(currentProject.id);
      }
      await get().refreshSummary();
    } catch (error) {
      get().pushToast("error", error instanceof Error ? error.message : "初始化失败");
    } finally {
      set({ bootstrapping: false });
    }
  },
  refreshSummary: async () => {
    try {
      const summary = await api.getDashboardSummary();
      set({ summary, protectionEnabled: summary.protectionEnabled });
    } catch (error) {
      get().pushToast("error", error instanceof Error ? error.message : "读取总览失败");
    }
  },
  setDialog: (dialog, open) =>
    set({
      commandDialogOpen: dialog === "command" ? open : get().commandDialogOpen,
      secretDialogOpen: dialog === "secret" ? open : get().secretDialogOpen,
      networkDialogOpen: dialog === "network" ? open : get().networkDialogOpen,
    }),
  setCloseDialogOpen: (open) => set({ closeDialogOpen: open }),
  setCloseActionPending: (pending) => set({ closeActionPending: pending }),
  setCloseBypassRequested: (allow) => set({ closeBypassRequested: allow }),
  minimizeToTray: async () => {
    set({ closeActionPending: true });
    try {
      await api.minimizeToTray();
      set({ closeDialogOpen: false });
      get().pushToast("info", "AgentWall 已最小化到系统托盘");
    } catch (error) {
      get().pushToast("error", error instanceof Error ? error.message : "最小化到托盘失败");
    } finally {
      set({ closeActionPending: false });
    }
  },
  exitApplication: async () => {
    set({ closeActionPending: true, closeDialogOpen: false, closeBypassRequested: true });
    try {
      await api.exitApp();
    } catch (error) {
      set({ closeActionPending: false, closeBypassRequested: false });
      get().pushToast("error", error instanceof Error ? error.message : "退出应用失败");
    }
  },
  toggleProtection: async () => {
    const enabled = get().protectionEnabled;
    try {
      if (enabled) {
        await useAgentStore.getState().stopGuard();
        set({ protectionEnabled: false });
      } else {
        await useAgentStore.getState().startGuard();
        set({ protectionEnabled: true });
      }
      await get().refreshSummary();
    } catch (error) {
      get().pushToast("error", error instanceof Error ? error.message : "切换防护状态失败");
    }
  },
  updateSetting: async (key, value) => {
    const previous = get().settings;
    set({
      settings: {
        ...previous,
        [key]: value,
      },
    });
    try {
      const settings = await api.updateAppSetting(key, value);
      set({ settings });
      get().pushToast("success", "设置已保存");
    } catch (error) {
      set({ settings: previous });
      get().pushToast("error", error instanceof Error ? error.message : "保存设置失败");
    }
  },
  pushToast: (tone, text) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    set((state) => ({ toasts: [...state.toasts, { id, tone, text }] }));
    window.setTimeout(() => get().dismissToast(id), 3500);
  },
  dismissToast: (id) => set((state) => ({ toasts: state.toasts.filter((toast) => toast.id !== id) })),
}));

export const useBootstrapApp = () => useAppStore((state) => state.bootstrap);
