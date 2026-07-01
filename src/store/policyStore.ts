import { create } from "zustand";
import { api } from "@/lib/api";
import type { PolicyRecord } from "@/lib/types";
import { useAppStore } from "./appStore";

interface PolicyState {
  policies: PolicyRecord[];
  loading: boolean;
  loadPolicies: () => Promise<void>;
  updatePolicy: (policy: PolicyRecord) => Promise<void>;
}

export const usePolicyStore = create<PolicyState>((set) => ({
  policies: [],
  loading: false,
  loadPolicies: async () => {
    set({ loading: true });
    try {
      const policies = await api.listPolicies();
      set({ policies });
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "读取策略失败");
    } finally {
      set({ loading: false });
    }
  },
  updatePolicy: async (policy) => {
    const saved = await api.updatePolicy(policy.id, policy);
    set((state) => ({ policies: state.policies.map((item) => (item.id === saved.id ? saved : item)) }));
    useAppStore.getState().pushToast("success", "策略已更新");
  },
}));
