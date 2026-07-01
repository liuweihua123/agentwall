import { create } from "zustand";
import { isPermissionGranted, requestPermission, sendNotification } from "@tauri-apps/plugin-notification";
import { api } from "@/lib/api";
import type { PendingApproval } from "@/lib/types";
import { useAppStore } from "./appStore";

interface ApprovalState {
  approvals: PendingApproval[];
  selectedApproval?: PendingApproval | null;
  polling: boolean;
  loadApprovals: () => Promise<void>;
  startPolling: () => void;
  stopPolling: () => void;
  selectApproval: (approval?: PendingApproval | null) => void;
  decideApproval: (approvalId: string, decision: "allow" | "deny") => Promise<void>;
}

let timer: number | undefined;
const notified = new Set<string>();

export const useApprovalStore = create<ApprovalState>((set, get) => ({
  approvals: [],
  selectedApproval: null,
  polling: false,
  loadApprovals: async () => {
    const approvals = await api.listPendingApprovals();
    set({ approvals });
    const selected = get().selectedApproval;
    const nextSelected =
      selected && approvals.some((item) => item.id === selected.id) ? selected : approvals[0] ?? null;
    set({ selectedApproval: nextSelected });

    if (approvals.length > 0) {
      const first = approvals[0];
      const dialog = first.approvalType === "network" ? "network" : "command";
      useAppStore.getState().setDialog(dialog, true);
      if (!notified.has(first.id)) {
        notified.add(first.id);
        useAppStore.getState().pushToast("info", `${first.title}：等待审批`);
        void notifyApproval(first);
      }
    }
  },
  startPolling: () => {
    if (timer !== undefined) return;
    set({ polling: true });
    timer = window.setInterval(() => {
      void get().loadApprovals().catch(() => {
        set({ approvals: [], selectedApproval: null });
      });
    }, 1500);
  },
  stopPolling: () => {
    if (timer !== undefined) {
      window.clearInterval(timer);
      timer = undefined;
    }
    set({ polling: false });
  },
  selectApproval: (selectedApproval) => set({ selectedApproval }),
  decideApproval: async (approvalId, decision) => {
    await api.decidePendingApproval(approvalId, decision);
    set((state) => ({
      approvals: state.approvals.filter((item) => item.id !== approvalId),
      selectedApproval: state.selectedApproval?.id === approvalId ? null : state.selectedApproval,
    }));
    useAppStore.getState().setDialog("command", false);
    useAppStore.getState().setDialog("network", false);
    useAppStore.getState().pushToast("success", decision === "allow" ? "已允许本次操作" : "已拒绝本次操作");
    await get().loadApprovals().catch(() => undefined);
  },
}));

async function notifyApproval(approval: PendingApproval) {
  const title = "AgentWall 等待审批";
  const body = `${approval.title}: ${approval.target}`;
  try {
    let granted = await isPermissionGranted();
    if (!granted) {
      granted = (await requestPermission()) === "granted";
    }
    if (granted) {
      sendNotification({ title, body });
      return;
    }
  } catch {
    // Fall through to the Web Notification API when the native plugin is unavailable.
  }
  if (!("Notification" in window)) return;
  if (Notification.permission === "default") {
    await Notification.requestPermission().catch(() => undefined);
  }
  if (Notification.permission === "granted") {
    new Notification(title, { body });
  }
}
