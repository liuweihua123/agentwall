import { Download, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { resultTone } from "@/lib/risk";
import { RiskBadge } from "@/components/common/RiskBadge";
import { EmptyState } from "@/components/common/EmptyState";
import { useAppStore } from "@/store/appStore";
import { useEventStore } from "@/store/eventStore";

export function AuditLogs() {
  const events = useEventStore((state) => state.events);
  const loading = useEventStore((state) => state.loading);
  const selectedEvent = useEventStore((state) => state.selectedEvent);
  const loadEvents = useEventStore((state) => state.loadEvents);
  const selectEvent = useEventStore((state) => state.selectEvent);
  const clearEvents = useEventStore((state) => state.clearEvents);
  const pushToast = useAppStore((state) => state.pushToast);
  const redactLogs = useAppStore((state) => state.settings.redactLogs);
  const [keyword, setKeyword] = useState("");
  const [riskLevel, setRiskLevel] = useState("");
  const [eventType, setEventType] = useState("");
  const [result, setResult] = useState("");

  useEffect(() => {
    void loadEvents({
      keyword: keyword || undefined,
      riskLevel: riskLevel || undefined,
      eventType: eventType || undefined,
      result: result || undefined,
    });
  }, [eventType, keyword, loadEvents, result, riskLevel]);

  return (
    <div className="space-y-5">
      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap gap-2">
            <input className="w-full max-w-[260px] rounded-xl border border-slate-200 px-3 py-2" placeholder="搜索 Agent、项目或目标" value={keyword} onChange={(e) => setKeyword(e.target.value)} />
            <select className="rounded-xl border border-slate-200 px-3 py-2" value={riskLevel} onChange={(e) => setRiskLevel(e.target.value)}>
              <option value="">全部风险</option>
              <option value="低">低</option>
              <option value="中">中</option>
              <option value="高">高</option>
              <option value="严重">严重</option>
            </select>
            <select className="rounded-xl border border-slate-200 px-3 py-2" value={eventType} onChange={(e) => setEventType(e.target.value)}>
              <option value="">全部类型</option>
              <option value="命令执行">命令执行</option>
              <option value="文件读取">文件读取</option>
              <option value="网络访问">网络访问</option>
              <option value="Prompt 注入">Prompt 注入</option>
              <option value="Diff 审查">Diff 审查</option>
            </select>
            <select className="rounded-xl border border-slate-200 px-3 py-2" value={result} onChange={(e) => setResult(e.target.value)}>
              <option value="">全部结果</option>
              <option value="待确认">待确认</option>
              <option value="已阻断">已阻断</option>
              <option value="已拒绝">已拒绝</option>
              <option value="已记录">已记录</option>
              <option value="已允许">已允许</option>
            </select>
          </div>
          <div className="flex gap-2">
            <button
              className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white"
              onClick={async () => {
                const content = await api.exportAuditJson(redactLogs);
                download("agentwall-audit.json", content, "application/json");
                pushToast("success", "已导出 JSON 审计日志");
              }}
            >
              <Download size={16} />
              导出 JSON
            </button>
            <button
              className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
              onClick={async () => {
                const content = await api.exportAuditHtml(redactLogs);
                download("agentwall-audit.html", content, "text/html");
                pushToast("success", "已导出 HTML 审计报告");
              }}
            >
              <Download size={16} />
              导出 HTML
            </button>
            <button
              className="inline-flex items-center gap-2 rounded-xl border border-red-200 px-4 py-2 text-sm font-semibold text-red-700"
              onClick={() => window.confirm("确认清空所有审计日志吗？") && void clearEvents()}
            >
              <Trash2 size={16} />
              清空日志
            </button>
          </div>
        </div>
        {loading ? (
          <div className="text-sm text-slate-500">正在读取审计日志...</div>
        ) : events.length === 0 ? (
          <EmptyState title="暂无审计日志" description="触发命令、扫描或项目操作后，这里会显示真实 SQLite 事件。" />
        ) : (
          <div className="overflow-hidden rounded-[22px] border border-slate-200">
            <table className="min-w-full text-left text-sm">
              <thead className="bg-slate-50 text-slate-500">
                <tr>
                  <th className="px-4 py-3">时间</th>
                  <th className="px-4 py-3">Agent</th>
                  <th className="px-4 py-3">项目</th>
                  <th className="px-4 py-3">操作类型</th>
                  <th className="px-4 py-3">目标</th>
                  <th className="px-4 py-3">风险</th>
                  <th className="px-4 py-3">处理结果</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id} className="cursor-pointer border-t border-slate-100 hover:bg-slate-50" onClick={() => selectEvent(event)}>
                    <td className="px-4 py-4">{event.timestamp}</td>
                    <td className="px-4 py-4">{event.agentName ?? "System"}</td>
                    <td className="px-4 py-4">{event.projectName ?? "-"}</td>
                    <td className="px-4 py-4">{event.eventType}</td>
                    <td className="px-4 py-4">{event.target ?? "-"}</td>
                    <td className="px-4 py-4">
                      <RiskBadge level={event.riskLevel} />
                    </td>
                    <td className="px-4 py-4">
                      <span className={`rounded-full px-3 py-1 text-xs font-semibold ${resultTone[event.result]}`}>{event.result}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedEvent ? (
        <div className="card rounded-3xl p-5 xl:p-6">
          <h3 className="text-xl font-bold">事件详情</h3>
          <div className="mt-4 grid gap-3 text-sm md:grid-cols-2">
            <Info label="时间" value={selectedEvent.timestamp} />
            <Info label="Agent" value={selectedEvent.agentName ?? "System"} />
            <Info label="项目" value={selectedEvent.projectName ?? "-"} />
            <Info label="事件类型" value={selectedEvent.eventType} />
            <Info label="目标" value={selectedEvent.target ?? "-"} />
            <Info label="风险等级" value={selectedEvent.riskLevel} />
            <Info label="处理结果" value={selectedEvent.result} />
            <Info label="动作" value={selectedEvent.action ?? "-"} />
          </div>
          <p className="mt-4 text-sm text-slate-700">{selectedEvent.explanation ?? "无附加说明"}</p>
          {selectedEvent.recommendation ? <p className="mt-2 text-sm text-slate-500">建议：{selectedEvent.recommendation}</p> : null}
        </div>
      ) : null}
    </div>
  );
}

function Info({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-[18px] border border-slate-200 bg-slate-50 px-4 py-3">
      <div className="text-xs text-slate-500">{label}</div>
      <div className="mt-1">{value}</div>
    </div>
  );
}

function download(name: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  URL.revokeObjectURL(url);
}
