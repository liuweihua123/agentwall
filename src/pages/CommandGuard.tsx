import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { CommandEventRecord, PendingApproval, RiskLevel } from "@/lib/types";
import { RiskBadge } from "@/components/common/RiskBadge";
import { EmptyState } from "@/components/common/EmptyState";
import { useAppStore } from "@/store/appStore";
import { useApprovalStore } from "@/store/approvalStore";
import { useEventStore } from "@/store/eventStore";
import { useProjectStore } from "@/store/projectStore";

export function CommandGuard() {
  const [input, setInput] = useState("npm install some-package");
  const [riskFilter, setRiskFilter] = useState("");
  const [commandEvents, setCommandEvents] = useState<CommandEventRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const commandAnalysis = useEventStore((state) => state.commandAnalysis);
  const analyzeCommand = useEventStore((state) => state.analyzeCommand);
  const createCommandEvent = useEventStore((state) => state.createCommandEvent);
  const selectEvent = useEventStore((state) => state.selectEvent);
  const approvals = useApprovalStore((state) => state.approvals);
  const selectApproval = useApprovalStore((state) => state.selectApproval);
  const decideApproval = useApprovalStore((state) => state.decideApproval);
  const loadApprovals = useApprovalStore((state) => state.loadApprovals);
  const setDialog = useAppStore((state) => state.setDialog);
  const highRiskDialog = useAppStore((state) => state.settings.highRiskDialog);
  const pushToast = useAppStore((state) => state.pushToast);
  const currentProject = useProjectStore((state) => state.currentProject);

  const filtered = useMemo(
    () => commandEvents.filter((event) => !riskFilter || event.riskLevel === riskFilter),
    [commandEvents, riskFilter],
  );

  const commandApprovals = useMemo(
    () => approvals.filter((item) => item.approvalType === "command"),
    [approvals],
  );

  async function loadCommandEvents() {
    try {
      setLoading(true);
      const items = await api.listCommandEvents({ projectId: currentProject?.id });
      setCommandEvents(items);
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "读取命令事件失败");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void Promise.all([loadCommandEvents(), loadApprovals().catch(() => undefined)]);
  }, [currentProject?.id]);

  return (
    <div className="space-y-6">
      <div className="card rounded-3xl p-5 xl:p-6">
        <h2 className="text-2xl font-bold">命令风险规则引擎</h2>
        <div className="mt-3 text-sm text-slate-500">
          这里既可以做静态命令分析，也会展示受控 Agent 会话里真实经过 Shim 的命令执行记录。
        </div>
        <div className="mt-4 grid gap-4 xl:grid-cols-[1.5fr,1fr]">
          <div>
            <textarea
              className="min-h-32 w-full rounded-[20px] border border-slate-200 bg-slate-50 p-4 font-mono text-sm"
              value={input}
              onChange={(e) => setInput(e.target.value)}
            />
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white"
                onClick={() => void analyzeCommand(input, currentProject?.id)}
              >
                分析命令
              </button>
              <button
                className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
                onClick={async () => {
                  const event = await createCommandEvent(input, undefined, currentProject?.id);
                  if (!event) return;
                  selectEvent(event);
                  await Promise.all([loadCommandEvents(), loadApprovals().catch(() => undefined)]);
                  if (highRiskDialog && (event.riskLevel === "高" || event.riskLevel === "严重")) {
                    setDialog("command", true);
                  }
                }}
              >
                写入审计事件
              </button>
              <button
                className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
                onClick={() => void Promise.all([loadCommandEvents(), loadApprovals().catch(() => undefined)])}
              >
                刷新记录
              </button>
            </div>
          </div>
          <div className="rounded-[20px] border border-slate-200 bg-slate-50 p-4">
            {commandAnalysis ? (
              <>
                <div className="flex items-center justify-between">
                  <span className="text-sm text-slate-500">当前评级</span>
                  <RiskBadge level={commandAnalysis.riskLevel} />
                </div>
                <p className="mt-4 text-sm text-slate-700">{commandAnalysis.explanation}</p>
                <p className="mt-2 text-sm text-slate-500">建议：{commandAnalysis.recommendation}</p>
                <div className="mt-4 flex flex-wrap gap-2">
                  {commandAnalysis.matchedRules.map((rule) => (
                    <span key={rule} className="rounded-full bg-slate-200 px-3 py-1 text-xs text-slate-700">
                      {rule}
                    </span>
                  ))}
                </div>
              </>
            ) : (
              <EmptyState
                title="尚未分析命令"
                description="输入命令后点击“分析命令”，这里会展示风险等级、建议和命中规则。"
              />
            )}
          </div>
        </div>
      </div>

      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-2xl font-bold">待审批命令</h2>
            <p className="mt-1 text-sm text-slate-500">高风险命令或未知操作会暂停等待批准，这里展示当前未决审批。</p>
          </div>
          <button
            className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
            onClick={() => void loadApprovals()}
          >
            刷新审批
          </button>
        </div>

        {commandApprovals.length === 0 ? (
          <EmptyState title="当前没有待审批命令" description="当 Guard 拦住高风险命令后，这里会立即出现对应审批项。" />
        ) : (
          <div className="grid gap-3">
            {commandApprovals.map((approval) => (
              <PendingApprovalCard
                key={approval.id}
                approval={approval}
                onOpen={() => {
                  selectApproval(approval);
                  setDialog("command", true);
                }}
                onAllow={() => void decideApproval(approval.id, "allow")}
                onDeny={() => void decideApproval(approval.id, "deny")}
              />
            ))}
          </div>
        )}
      </div>

      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-2xl font-bold">真实命令执行记录</h2>
            <p className="mt-1 text-sm text-slate-500">
              当前展示的是落在本地 SQLite 的 `command_events`，主要来自受控启动会话中的真实命令执行。
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              className="rounded-xl border border-slate-200 px-3 py-2"
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
            >
              <option value="">全部风险</option>
              <option value="中">中</option>
              <option value="高">高</option>
              <option value="严重">严重</option>
            </select>
          </div>
        </div>
        {loading ? (
          <div className="rounded-[22px] border border-slate-200 bg-slate-50 px-4 py-8 text-center text-sm text-slate-500">
            正在读取命令事件...
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            title="暂无真实命令事件"
            description="请从“受保护 Agent”页启动受控会话，并在会话里执行通过 Shim 的命令。记录落库后会显示在这里。"
          />
        ) : (
          <div className="overflow-hidden rounded-[22px] border border-slate-200">
            <table className="min-w-full text-left text-sm">
              <thead className="bg-slate-50 text-slate-500">
                <tr>
                  <th className="px-4 py-3">时间</th>
                  <th className="px-4 py-3">命令</th>
                  <th className="px-4 py-3">风险</th>
                  <th className="px-4 py-3">动作</th>
                  <th className="px-4 py-3">结果</th>
                  <th className="px-4 py-3">退出码</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((event) => (
                  <tr key={event.id} className="border-t border-slate-100 align-top">
                    <td className="px-4 py-4">{event.timestamp}</td>
                    <td className="px-4 py-4">
                      <div className="font-mono text-xs text-slate-900">{formatArgv(event)}</div>
                      {event.realExecutable ? <div className="mt-1 text-xs text-slate-500">{event.realExecutable}</div> : null}
                    </td>
                    <td className="px-4 py-4">
                      <RiskBadge level={((event.riskLevel as RiskLevel | undefined) ?? "信息") as RiskLevel} />
                    </td>
                    <td className="px-4 py-4">{event.action ?? "-"}</td>
                    <td className="px-4 py-4">{event.result ?? "-"}</td>
                    <td className="px-4 py-4">{event.exitCode ?? "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function formatArgv(event: CommandEventRecord) {
  if (event.argvJson) {
    try {
      const argv = JSON.parse(event.argvJson) as string[];
      if (Array.isArray(argv) && argv.length > 0) {
        return argv.join(" ");
      }
    } catch {
      // ignore parse failure and fall back
    }
  }
  return event.commandName ?? "未知命令";
}

function PendingApprovalCard({
  approval,
  onOpen,
  onAllow,
  onDeny,
}: {
  approval: PendingApproval;
  onOpen: () => void;
  onAllow: () => void;
  onDeny: () => void;
}) {
  return (
    <div className="rounded-[20px] border border-amber-200 bg-amber-50 px-4 py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="font-semibold text-slate-900">{approval.title}</div>
          <div className="mt-1 text-xs text-slate-500">创建时间 {approval.createdAt}</div>
          <div className="mt-2 rounded-xl bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100">
            {approval.command ?? approval.target}
          </div>
          <div className="mt-2 text-sm text-slate-600">{approval.explanation}</div>
        </div>
        <div className="flex flex-col items-end gap-2">
          <RiskBadge level={approval.riskLevel} />
          <span className="rounded-full bg-white px-3 py-1 text-xs font-semibold text-amber-700">等待审批</span>
        </div>
      </div>
      <div className="mt-4 flex flex-wrap gap-2">
        <button className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold text-slate-700" onClick={onOpen}>
          查看详情
        </button>
        <button className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white" onClick={onAllow}>
          允许
        </button>
        <button className="rounded-xl bg-red-600 px-4 py-2 text-sm font-semibold text-white" onClick={onDeny}>
          拒绝
        </button>
      </div>
    </div>
  );
}
