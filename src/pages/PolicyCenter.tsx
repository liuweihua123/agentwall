import { EmptyState } from "@/components/common/EmptyState";
import { usePolicyStore } from "@/store/policyStore";
import { useProjectStore } from "@/store/projectStore";

export function PolicyCenter() {
  const policies = usePolicyStore((state) => state.policies);
  const loading = usePolicyStore((state) => state.loading);
  const currentProject = useProjectStore((state) => state.currentProject);
  const updateProjectPolicy = useProjectStore((state) => state.updateProjectPolicy);

  if (loading) {
    return <div className="card rounded-3xl p-5 text-sm text-slate-500">正在读取策略中心数据...</div>;
  }

  if (policies.length === 0) {
    return <EmptyState title="暂无策略数据" description="应用初始化后会自动写入内置策略。" />;
  }

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      {policies.map((policy) => {
        const active = currentProject?.policyId === policy.id;
        return (
          <button
            key={policy.id}
            className={`card rounded-3xl p-5 xl:p-6 text-left transition ${active ? "ring-2 ring-indigo-500" : ""}`}
            onClick={() => currentProject && void updateProjectPolicy(currentProject.id, policy.id)}
          >
            <div className="flex items-center justify-between">
              <div>
                <div className="text-2xl font-bold">{policy.name}</div>
                <div className="mt-1 text-sm text-slate-500">{policy.mode}</div>
              </div>
              <span className={`rounded-full px-3 py-2 text-xs font-semibold ${active ? "bg-indigo-100 text-indigo-700" : "bg-slate-100 text-slate-600"}`}>
                {active ? "当前策略" : "点击应用"}
              </span>
            </div>
            <p className="mt-4 text-sm text-slate-700">{policy.description}</p>
            <div className="mt-5 flex flex-wrap gap-2 text-xs text-slate-600">
              <span className="rounded-xl bg-slate-100 px-3 py-2">命令模式：{policy.config.commandMode}</span>
              <span className="rounded-xl bg-slate-100 px-3 py-2">网络模式：{policy.config.networkMode}</span>
              <span className="rounded-xl bg-slate-100 px-3 py-2">Diff 审查：{policy.config.enableDiffReview ? "开启" : "关闭"}</span>
              <span className="rounded-xl bg-slate-100 px-3 py-2">Prompt 扫描：{policy.config.enablePromptScan ? "开启" : "关闭"}</span>
            </div>
          </button>
        );
      })}
    </div>
  );
}
