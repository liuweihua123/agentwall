import { create } from "zustand";
import { api } from "@/lib/api";
import type { AnalyzeCommandResponse, AuditEvent, AuditEventFilter, EventResult } from "@/lib/types";
import { useAppStore } from "./appStore";

interface EventState {
  events: AuditEvent[];
  selectedEvent?: AuditEvent | null;
  commandAnalysis?: AnalyzeCommandResponse | null;
  loading: boolean;
  loadEvents: (filter?: AuditEventFilter) => Promise<void>;
  analyzeCommand: (command: string, projectId?: string, agentId?: string) => Promise<void>;
  createCommandEvent: (command: string, agentId?: string, projectId?: string) => Promise<AuditEvent | undefined>;
  selectEvent: (event?: AuditEvent | null) => void;
  refreshEvent: (eventId: string) => Promise<void>;
  updateEventResult: (eventId: string, result: EventResult) => Promise<void>;
  approveEvent: (eventId: string) => Promise<void>;
  denyEvent: (eventId: string) => Promise<void>;
  sandboxEvent: (eventId: string) => Promise<void>;
  clearEvents: () => Promise<void>;
}

export const useEventStore = create<EventState>((set, get) => ({
  events: [],
  selectedEvent: null,
  commandAnalysis: null,
  loading: false,
  loadEvents: async (filter) => {
    set({ loading: true });
    try {
      const events = await api.listAuditEvents(filter);
      set({ events });
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "读取审计日志失败");
    } finally {
      set({ loading: false });
    }
  },
  analyzeCommand: async (command, projectId, agentId) => {
    const commandAnalysis = await api.analyzeCommand(command, projectId, agentId);
    set({ commandAnalysis });
  },
  createCommandEvent: async (command, agentId, projectId) => {
    const event = await api.createCommandEvent(command, agentId, projectId);
    set((state) => ({ events: [event, ...state.events], selectedEvent: event }));
    await useAppStore.getState().refreshSummary();
    return event;
  },
  selectEvent: (selectedEvent) => set({ selectedEvent }),
  refreshEvent: async (eventId) => {
    const event = await api.getAuditEvent(eventId);
    if (!event) return;
    set((state) => ({
      selectedEvent: event,
      events: state.events.map((item) => (item.id === event.id ? event : item)),
    }));
  },
  updateEventResult: async (eventId, result) => {
    await api.updateAuditEventResult(eventId, result);
    await get().loadEvents();
    await useAppStore.getState().refreshSummary();
  },
  approveEvent: async (eventId) => {
    await api.approveEvent(eventId);
    await get().loadEvents();
    useAppStore.getState().pushToast("success", "已批准本次操作");
  },
  denyEvent: async (eventId) => {
    await api.denyEvent(eventId);
    await get().loadEvents();
    useAppStore.getState().pushToast("success", "已拒绝本次操作");
  },
  sandboxEvent: async (eventId) => {
    await api.sandboxEvent(eventId);
    await get().loadEvents();
    useAppStore.getState().pushToast("success", "已标记为沙箱执行");
  },
  clearEvents: async () => {
    await api.clearAuditEvents();
    set({ events: [], selectedEvent: null });
    useAppStore.getState().pushToast("success", "审计日志已清空");
  },
}));
