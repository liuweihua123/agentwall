import { FolderOpen, Search, Shield, Trash2 } from "lucide-react";
import { useState } from "react";
import { EmptyState } from "@/components/common/EmptyState";
import { api } from "@/lib/api";
import { useAppStore } from "@/store/appStore";
import { useFindingStore } from "@/store/findingStore";
import { usePolicyStore } from "@/store/policyStore";
import { useProjectStore } from "@/store/projectStore";

export function ProjectSandbox() {
  const [path, setPath] = useState("");
  const projects = useProjectStore((state) => state.projects);
  const currentProject = useProjectStore((state) => state.currentProject);
  const loading = useProjectStore((state) => state.loading);
  const addProject = useProjectStore((state) => state.addProject);
  const removeProject = useProjectStore((state) => state.removeProject);
  const setCurrentProject = useProjectStore((state) => state.setCurrentProject);
  const updateProjectPolicy = useProjectStore((state) => state.updateProjectPolicy);
  const policies = usePolicyStore((state) => state.policies);
  const scanSecrets = useFindingStore((state) => state.scanSecrets);
  const scanPrompt = useFindingStore((state) => state.scanPrompt);
  const scanDiff = useFindingStore((state) => state.scanDiff);
  const scanningSecrets = useFindingStore((state) => state.scanningSecrets);
  const scanningPrompt = useFindingStore((state) => state.scanningPrompt);
  const scanningDiff = useFindingStore((state) => state.scanningDiff);
  const pushToast = useAppStore((state) => state.pushToast);

  const chooseDirectory = async () => {
    try {
      const selected = await api.pickProjectDirectory();
      if (selected) {
        setPath(selected);
      }
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "选择项目目录失败");
    }
  };

  const handleAddProject = async () => {
    const nextPath = path.trim();
    if (!nextPath) {
      pushToast("error", "请先选择或输入项目目录");
      return;
    }

    try {
      await addProject(nextPath);
      setPath("");
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "添加项目失败");
    }
  };

  return (
    <div className="space-y-6">
      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold">受保护项目</h2>
            <p className="mt-2 text-sm text-slate-500">
              先把你的本地项目加入这里，再绑定策略并设为当前项目，后续 Agent 才能按这个项目上下文启动保护。
            </p>
          </div>
          <div className="flex w-full max-w-[720px] flex-wrap gap-2">
            <input
              className="min-w-[260px] flex-1 rounded-xl border border-slate-200 px-3 py-2"
              placeholder="输入项目目录，或点击“选择目录”"
              value={path}
              onChange={(e) => setPath(e.target.value)}
            />
            <button
              className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 font-semibold text-slate-700"
              onClick={() => void chooseDirectory()}
              type="button"
            >
              <FolderOpen size={16} />
              选择目录
            </button>
            <button className="rounded-xl bg-indigo-600 px-4 py-2 font-semibold text-white" onClick={() => void handleAddProject()} type="button">
              添加项目
            </button>
          </div>
        </div>
        <div className="mt-4 rounded-[18px] border border-indigo-100 bg-indigo-50 px-4 py-3 text-sm text-indigo-700">
          使用顺序：添加项目目录 {"->"} 设为当前项目 {"->"} 选择策略 {"->"} 去“受保护 Agent”启动保护。
        </div>
      </div>

      {loading ? (
        <div className="card rounded-2xl p-5 text-sm text-slate-500">正在读取项目列表...</div>
      ) : projects.length === 0 ? (
        <EmptyState title="暂无受保护项目" description="点击上方“选择目录”后添加项目，这里就会出现项目卡片。" />
      ) : (
        <div className="grid gap-4">
          {projects.map((project) => (
            <div key={project.id} className="card rounded-2xl p-5 xl:p-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-3">
                    <h3 className="text-2xl font-bold">{project.name}</h3>
                    {currentProject?.id === project.id ? (
                      <span className="rounded-full bg-indigo-100 px-3 py-1 text-xs font-semibold text-indigo-700">当前项目</span>
                    ) : null}
                  </div>
                  <p className="mt-2 font-mono text-sm text-slate-500">{project.path}</p>
                  <p className="mt-2 text-sm text-slate-500">安全评分：{project.securityScore}</p>
                </div>
                <div className="flex flex-wrap gap-3">
                  <select
                    className="rounded-xl border border-slate-200 px-3 py-2 text-sm"
                    value={project.policyId ?? ""}
                    onChange={(e) => void updateProjectPolicy(project.id, e.target.value)}
                  >
                    {policies.map((policy) => (
                      <option key={policy.id} value={policy.id}>
                        {policy.name}
                      </option>
                    ))}
                  </select>
                  <button
                    className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
                    onClick={() => void setCurrentProject(project.id)}
                    type="button"
                  >
                    设为当前项目
                  </button>
                  <button
                    className="inline-flex items-center gap-2 rounded-xl border border-red-200 px-4 py-2 text-sm font-semibold text-red-700"
                    onClick={() => window.confirm("确认删除该项目吗？") && void removeProject(project.id)}
                    type="button"
                  >
                    <Trash2 size={16} />
                    删除
                  </button>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
                  disabled={scanningSecrets}
                  onClick={() => void scanSecrets(project.id)}
                  type="button"
                >
                  <Shield size={16} />
                  {scanningSecrets ? "扫描中..." : "扫描密钥"}
                </button>
                <button
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
                  disabled={scanningPrompt}
                  onClick={() => void scanPrompt(project.id)}
                  type="button"
                >
                  <Search size={16} />
                  {scanningPrompt ? "扫描中..." : "扫描 Prompt 注入"}
                </button>
                <button
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
                  disabled={scanningDiff}
                  onClick={() => void scanDiff(project.id)}
                  type="button"
                >
                  <Search size={16} />
                  {scanningDiff ? "扫描中..." : "审查 Git Diff"}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
