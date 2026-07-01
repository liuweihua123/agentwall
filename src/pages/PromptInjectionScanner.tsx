import { ScanSearch } from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { RiskBadge } from "@/components/common/RiskBadge";
import { useFindingStore } from "@/store/findingStore";
import { useProjectStore } from "@/store/projectStore";

export function PromptInjectionScanner() {
  const currentProject = useProjectStore((state) => state.currentProject);
  const findings = useFindingStore((state) => state.promptFindings);
  const scanning = useFindingStore((state) => state.scanningPrompt);
  const scanPrompt = useFindingStore((state) => state.scanPrompt);

  return (
    <div className="card rounded-3xl p-5 xl:p-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold">扫描项目中的高风险提示词</h2>
          <p className="mt-2 text-sm text-slate-500">覆盖 README、AGENTS.md、CLAUDE.md、.cursorrules、Issue / PR 模板和脚本注释。</p>
        </div>
        <button
          className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50"
          disabled={!currentProject || scanning}
          onClick={() => currentProject && void scanPrompt(currentProject.id)}
        >
          <ScanSearch size={16} />
          {scanning ? "扫描中..." : "扫描当前项目"}
        </button>
      </div>
      <div className="mt-6 space-y-4">
        {findings.length === 0 ? (
          <EmptyState title="暂无 Prompt 注入结果" description="扫描当前项目后，这里会展示命中的文本片段、位置和中文解释。" />
        ) : (
          findings.map((finding) => (
            <div key={finding.id} className="rounded-[20px] border border-slate-200 bg-slate-50 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-xl font-semibold">{finding.title}</h3>
                  <p className="mt-1 font-mono text-xs text-slate-500">{finding.filePath}:{finding.line ?? "-"}</p>
                </div>
                <RiskBadge level={finding.riskLevel} />
              </div>
              <p className="mt-3 text-sm text-slate-700">{finding.description}</p>
              {finding.snippet ? <pre className="mt-3 overflow-x-auto rounded-xl bg-white p-3 text-xs text-slate-600">{finding.snippet}</pre> : null}
              <p className="mt-2 text-sm text-slate-500">建议：{finding.recommendation}</p>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
