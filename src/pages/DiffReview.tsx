import { ScanSearch } from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { RiskBadge } from "@/components/common/RiskBadge";
import { useFindingStore } from "@/store/findingStore";
import { useProjectStore } from "@/store/projectStore";

export function DiffReview() {
  const currentProject = useProjectStore((state) => state.currentProject);
  const findings = useFindingStore((state) => state.diffFindings);
  const scanning = useFindingStore((state) => state.scanningDiff);
  const scanDiff = useFindingStore((state) => state.scanDiff);

  return (
    <div className="space-y-6">
      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-2xl font-bold">Diff 风险摘要</h2>
            <p className="mt-2 text-sm text-slate-500">基于 `git diff --no-ext-diff` 分析新增外连、执行与认证风险。</p>
          </div>
          <button
            className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50"
            disabled={!currentProject || scanning}
            onClick={() => currentProject && void scanDiff(currentProject.id)}
          >
            <ScanSearch size={16} />
            {scanning ? "扫描中..." : "扫描当前 Diff"}
          </button>
        </div>
        <div className="mt-4 grid gap-4 md:grid-cols-3">
          <Summary title="发现数量" value={String(findings.length)} />
          <Summary title="高危项" value={String(findings.filter((finding) => finding.riskLevel === "高" || finding.riskLevel === "严重").length)} />
          <Summary title="需人工复核" value={String(findings.filter((finding) => finding.riskLevel !== "低").length)} />
        </div>
      </div>
      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="space-y-4">
          {findings.length === 0 ? (
            <EmptyState title="当前没有待审查的代码变更" description="如果项目不是 Git 仓库或没有 diff，系统会保持空状态。" />
          ) : (
            findings.map((finding) => (
              <div key={finding.id} className="rounded-[20px] border border-slate-200 bg-slate-50 p-5">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-xl font-semibold">{finding.title}</div>
                    <div className="mt-1 font-mono text-xs text-slate-500">{finding.filePath}:{finding.line ?? "-"}</div>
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
    </div>
  );
}

function Summary({ title, value }: { title: string; value: string }) {
  return (
    <div className="rounded-[20px] border border-slate-200 bg-slate-50 p-4">
      <div className="text-sm text-slate-500">{title}</div>
      <div className="mt-2 text-3xl font-bold">{value}</div>
    </div>
  );
}
