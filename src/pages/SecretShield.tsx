import { Copy, ScanSearch } from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { RiskBadge } from "@/components/common/RiskBadge";
import { useAppStore } from "@/store/appStore";
import { useFindingStore } from "@/store/findingStore";
import { useProjectStore } from "@/store/projectStore";

const defaultRules = [".env", ".env.local", "id_rsa", "*.pem", ".aws/credentials", "secrets.yaml", ".npmrc"];

export function SecretShield() {
  const currentProject = useProjectStore((state) => state.currentProject);
  const findings = useFindingStore((state) => state.secretFindings);
  const scanning = useFindingStore((state) => state.scanningSecrets);
  const scanSecrets = useFindingStore((state) => state.scanSecrets);
  const pushToast = useAppStore((state) => state.pushToast);

  return (
    <div className="space-y-6">
      <div className="grid gap-4 xl:grid-cols-3">
        {defaultRules.map((item) => (
          <div key={item} className="card rounded-[22px] p-5">
            <div className="text-sm text-slate-500">默认敏感路径</div>
            <div className="mt-2 font-mono text-xl font-semibold">{item}</div>
            <div className="mt-4 rounded-xl bg-emerald-100 px-3 py-2 text-xs font-semibold text-emerald-700">只保存脱敏描述</div>
          </div>
        ))}
      </div>
      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-2xl font-bold">项目密钥扫描结果</h2>
            <p className="mt-2 text-sm text-slate-500">{currentProject ? `当前项目：${currentProject.name}` : "请先选择当前项目"}</p>
          </div>
          <div className="flex gap-2">
            <button
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50"
              disabled={!currentProject || scanning}
              onClick={() => currentProject && void scanSecrets(currentProject.id)}
            >
              <ScanSearch size={16} />
              {scanning ? "扫描中..." : "扫描当前项目"}
            </button>
            <button
              className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
              onClick={() => {
                const text = findings.map((finding) => `${finding.filePath}:${finding.line ?? 0} ${finding.title} - ${finding.description}`).join("\n");
                void navigator.clipboard.writeText(text);
                pushToast("success", "已复制脱敏报告");
              }}
            >
              <Copy size={16} />
              复制脱敏报告
            </button>
          </div>
        </div>
        {findings.length === 0 ? (
          <EmptyState title="暂无扫描结果" description="扫描当前项目后，这里会展示真实的密钥发现列表，并且不会暴露真实值。" />
        ) : (
          <div className="space-y-4">
            {findings.map((finding) => (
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
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
