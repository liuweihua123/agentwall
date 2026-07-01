import { create } from "zustand";
import { api } from "@/lib/api";
import type { ProjectRecord } from "@/lib/types";
import { useAppStore } from "./appStore";
import { useFindingStore } from "./findingStore";

interface ProjectState {
  projects: ProjectRecord[];
  currentProject?: ProjectRecord | null;
  loading: boolean;
  loadProjects: () => Promise<void>;
  addProject: (path: string) => Promise<void>;
  removeProject: (projectId: string) => Promise<void>;
  setCurrentProject: (projectId: string) => Promise<void>;
  updateProjectPolicy: (projectId: string, policyId: string) => Promise<void>;
}

export const useProjectStore = create<ProjectState>((set, get) => ({
  projects: [],
  currentProject: null,
  loading: false,
  loadProjects: async () => {
    set({ loading: true });
    try {
      const [projects, currentProject] = await Promise.all([api.listProjects(), api.getCurrentProject()]);
      set({ projects, currentProject });
    } catch (error) {
      useAppStore.getState().pushToast("error", error instanceof Error ? error.message : "读取项目失败");
    } finally {
      set({ loading: false });
    }
  },
  addProject: async (path) => {
    const project = await api.addProject(path);
    set((state) => ({ projects: [project, ...state.projects], currentProject: project }));
    await useAppStore.getState().refreshSummary();
    await useFindingStore.getState().loadAllFindings(project.id);
    useAppStore.getState().pushToast("success", "项目已添加并设为当前项目");
  },
  removeProject: async (projectId) => {
    await api.removeProject(projectId);
    const wasCurrent = get().currentProject?.id === projectId;
    const nextProjects = get().projects.filter((project) => project.id !== projectId);
    set({
      projects: nextProjects,
      currentProject: wasCurrent ? null : get().currentProject,
    });
    await useAppStore.getState().refreshSummary();
    useAppStore.getState().pushToast("success", "项目已移除");
  },
  setCurrentProject: async (projectId) => {
    await api.setCurrentProject(projectId);
    const currentProject = get().projects.find((project) => project.id === projectId) ?? null;
    set({ currentProject });
    if (currentProject) {
      await useFindingStore.getState().loadAllFindings(currentProject.id);
    }
    await useAppStore.getState().refreshSummary();
    useAppStore.getState().pushToast("success", "当前项目已切换");
  },
  updateProjectPolicy: async (projectId, policyId) => {
    await api.updateProjectPolicy(projectId, policyId);
    set((state) => ({
      projects: state.projects.map((project) => (project.id === projectId ? { ...project, policyId } : project)),
      currentProject: state.currentProject?.id === projectId ? { ...state.currentProject, policyId } : state.currentProject,
    }));
    await useAppStore.getState().refreshSummary();
    useAppStore.getState().pushToast("success", "项目策略已切换");
  },
}));
