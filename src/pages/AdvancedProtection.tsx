import { useEffect, useMemo, useState } from "react";
import { Activity, RefreshCcw, Shield, ShieldCheck, ShieldEllipsis, ShieldPlus, Workflow } from "lucide-react";
import { api } from "@/lib/api";
import type {
  AdvancedProtectionSnapshot,
  FirewallRuleRecord,
  ProcessEventRecord,
  ProcessTreeNode,
  ProtectionCapability,
} from "@/lib/types";
import { EmptyState } from "@/components/common/EmptyState";
import { useAppStore } from "@/store/appStore";

const emptySnapshot: AdvancedProtectionSnapshot = {
  serviceStatus: null,
  capabilities: [],
  protectedProcesses: [],
  processEventsCount: 0,
  activeSessions: 0,
};

export function AdvancedProtection() {
  const [snapshot, setSnapshot] = useState<AdvancedProtectionSnapshot>(emptySnapshot);
  const [processEvents, setProcessEvents] = useState<ProcessEventRecord[]>([]);
  const [firewallRules, setFirewallRules] = useState<FirewallRuleRecord[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>("");
  const [processTree, setProcessTree] = useState<ProcessTreeNode[]>([]);
  const [loading, setLoading] = useState(true);
  const [treeLoading, setTreeLoading] = useState(false);
  const pushToast = useAppStore((state) => state.pushToast);

  const selectedProcess = useMemo(
    () => snapshot.protectedProcesses.find((item) => item.sessionId === selectedSessionId) ?? null,
    [selectedSessionId, snapshot.protectedProcesses],
  );

  const sessionFirewallRules = useMemo(
    () => firewallRules.filter((item) => item.sessionId === selectedSessionId),
    [firewallRules, selectedSessionId],
  );

  const refresh = async () => {
    try {
      setLoading(true);
      await api.refreshProcessSnapshot();
      const [nextSnapshot, nextEvents, nextRules] = await Promise.all([
        api.getAdvancedProtectionSnapshot(),
        api.listProcessEvents(),
        api.listFirewallRules(),
      ]);
      setSnapshot(nextSnapshot);
      setProcessEvents(nextEvents.slice(0, 18));
      setFirewallRules(nextRules);

      const firstSessionId =
        selectedSessionId && nextSnapshot.protectedProcesses.some((item) => item.sessionId === selectedSessionId)
          ? selectedSessionId
          : nextSnapshot.protectedProcesses[0]?.sessionId ?? "";
      setSelectedSessionId(firstSessionId);
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "读取高级防护数据失败");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  useEffect(() => {
    if (!selectedSessionId) {
      setProcessTree([]);
      return;
    }

    const loadTree = async () => {
      try {
        setTreeLoading(true);
        const tree = await api.getProcessTree(selectedSessionId);
        setProcessTree(tree);
      } catch (error) {
        pushToast("error", error instanceof Error ? error.message : "读取进程树失败");
      } finally {
        setTreeLoading(false);
      }
    };

    void loadTree();
  }, [selectedSessionId, pushToast]);

  const capabilityGroups = useMemo(() => {
    const available = snapshot.capabilities.filter((item) => item.available);
    const planned = snapshot.capabilities.filter((item) => !item.available);
    return { available, planned };
  }, [snapshot.capabilities]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold xl:text-[28px]">高级防护中心</h2>
          <p className="mt-2 max-w-3xl text-sm text-slate-500">
            这里汇总 Windows Service、受控会话进程树、系统能力探测结果，以及最近写入数据库的进程审计记录。
            当前版本已经会持续刷新受控会话的真实进程状态，并把结果写入本地数据库。
          </p>
        </div>
        <button
          className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
          disabled={loading}
          onClick={() => void refresh()}
        >
          <RefreshCcw size={16} />
          刷新防护状态
        </button>
      </div>

      <div className="grid gap-5 xl:grid-cols-4">
        <SnapshotCard
          title="活动会话"
          value={snapshot.activeSessions}
          note="当前正由 AgentWall 保护的运行中会话数量"
          icon={<ShieldEllipsis className="text-indigo-600" size={20} />}
        />
        <SnapshotCard
          title="进程事件"
          value={snapshot.processEventsCount}
          note="已写入本地数据库的进程启动、观察和退出记录"
          icon={<Activity className="text-emerald-600" size={20} />}
        />
        <SnapshotCard
          title="已探测能力"
          value={capabilityGroups.available.length}
          note="当前机器上已完成探测并可用的模块"
          icon={<ShieldCheck className="text-sky-600" size={20} />}
        />
        <SnapshotCard
          title="规划中能力"
          value={capabilityGroups.planned.length}
          note="已预留入口、后续会继续接入的系统能力"
          icon={<ShieldPlus className="text-amber-600" size={20} />}
        />
      </div>

      <div className="grid gap-5 2xl:grid-cols-[minmax(0,1.15fr)_minmax(320px,0.85fr)]">
        <section className="card rounded-3xl p-5 xl:p-6">
          <div className="flex items-center gap-3">
            <Shield className="text-indigo-600" />
            <h3 className="text-2xl font-bold">系统级能力</h3>
          </div>

          <div className="mt-5 grid gap-4 md:grid-cols-2">
            {snapshot.capabilities.length === 0 ? (
              <div className="md:col-span-2">
                <EmptyState
                  title="暂无能力探测结果"
                  description="刷新后这里会显示 Windows Service、进程树、Firewall 等能力的可用性和当前模式。"
                />
              </div>
            ) : (
              snapshot.capabilities.map((capability) => <CapabilityCard key={capability.key} capability={capability} />)
            )}
          </div>
        </section>

        <section className="card rounded-3xl p-5 xl:p-6">
          <div className="flex items-center gap-3">
            <ShieldCheck className="text-emerald-600" />
            <h3 className="text-2xl font-bold">Service 摘要</h3>
          </div>

          {snapshot.serviceStatus ? (
            <div className="mt-5 space-y-3 text-sm">
              <SummaryRow label="服务名称" value={snapshot.serviceStatus.displayName} />
              <SummaryRow label="安装状态" value={snapshot.serviceStatus.installed ? "已安装" : "未安装"} />
              <SummaryRow label="运行状态" value={snapshot.serviceStatus.running ? "运行中" : "未运行"} />
              <SummaryRow label="启动模式" value={snapshot.serviceStatus.startMode || "unknown"} />
              <SummaryRow label="最近心跳" value={snapshot.serviceStatus.lastHeartbeatAt ?? "暂无"} />
              <SummaryRow label="心跳文件" value={snapshot.serviceStatus.heartbeatPath || "暂无"} />
              {snapshot.serviceStatus.lastError ? (
                <div className="rounded-[18px] border border-amber-200 bg-amber-50 px-4 py-3 text-amber-800">
                  最近错误：{snapshot.serviceStatus.lastError}
                </div>
              ) : null}
            </div>
          ) : (
            <div className="mt-5">
              <EmptyState
                title="Service 状态尚未读取"
                description="如果当前未安装 Windows Service，这里会保持为空；安装后即可看到完整心跳和运行摘要。"
              />
            </div>
          )}
        </section>
      </div>

      <div className="grid gap-5 2xl:grid-cols-2">
        <section className="card rounded-3xl p-5 xl:p-6">
          <div className="flex items-center gap-3">
            <Workflow className="text-violet-600" />
            <h3 className="text-2xl font-bold">受保护进程</h3>
          </div>

          <div className="mt-5 space-y-3">
            {snapshot.protectedProcesses.length === 0 ? (
              <EmptyState
                title="当前没有运行中的受保护会话"
                description="从“受保护 Agent”页启动受控会话后，这里会显示对应进程、项目和运行状态。"
              />
            ) : (
              snapshot.protectedProcesses.map((process) => (
                <button
                  key={process.sessionId}
                  className={`w-full rounded-[20px] border px-4 py-4 text-left transition ${
                    selectedSessionId === process.sessionId
                      ? "border-indigo-300 bg-indigo-50"
                      : "border-slate-200 bg-white hover:bg-slate-50"
                  }`}
                  onClick={() => setSelectedSessionId(process.sessionId)}
                >
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <div className="font-semibold text-slate-900">{process.agentName ?? "未命名 Agent"}</div>
                      <div className="mt-1 text-sm text-slate-500">{process.projectName ?? "未绑定项目"}</div>
                      <div className="mt-2 text-xs text-slate-500">
                        PID {process.pid ?? "-"} · {process.processName ?? "未知进程"}
                      </div>
                    </div>
                    <span
                      className={`rounded-full px-3 py-1 text-xs font-semibold ${
                        process.running ? "bg-emerald-100 text-emerald-700" : "bg-slate-100 text-slate-600"
                      }`}
                    >
                      {process.running ? "运行中" : "已退出"}
                    </span>
                  </div>
                </button>
              ))
            )}
          </div>
        </section>

        <section className="card rounded-3xl p-5 xl:p-6">
          <div className="flex items-center gap-3">
            <Workflow className="text-sky-600" />
            <h3 className="text-2xl font-bold">进程树</h3>
          </div>

          {selectedProcess ? (
            <div className="mt-4 rounded-[18px] border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-700">
              当前会话：{selectedProcess.agentName ?? "未命名 Agent"} / PID {selectedProcess.pid ?? "-"}
            </div>
          ) : null}

          <div className="mt-5">
            {treeLoading ? (
              <EmptyState title="正在读取进程树" description="AgentWall 正在查询当前会话的实时进程结构。" />
            ) : processTree.length === 0 ? (
              <EmptyState
                title="暂无进程树数据"
                description="选择左侧受保护进程后，这里会显示主进程及其子进程关系。"
              />
            ) : (
              <div className="space-y-3">
                {processTree.map((node) => (
                  <ProcessTreeBranch key={node.pid} node={node} depth={0} />
                ))}
              </div>
            )}
          </div>
        </section>
      </div>

      <div className="grid gap-5 2xl:grid-cols-[minmax(0,1fr)_360px]">
        <section className="card rounded-3xl p-5 xl:p-6">
          <div className="flex items-center gap-3">
            <Activity className="text-red-600" />
            <h3 className="text-2xl font-bold">最近进程事件</h3>
          </div>
          <div className="mt-5 space-y-3">
            {processEvents.length === 0 ? (
              <EmptyState
                title="暂无进程事件"
                description="启动受控 Agent 并刷新后，这里会显示主进程启动、子进程观察和退出记录。"
              />
            ) : (
              processEvents.map((event) => (
                <div key={event.id} className="rounded-[20px] border border-slate-200 bg-white px-4 py-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="font-semibold text-slate-900">
                      {event.processName ?? "未知进程"} · {event.eventKind}
                    </div>
                    <span className="rounded-full bg-slate-100 px-3 py-1 text-xs font-semibold text-slate-700">
                      {event.timestamp}
                    </span>
                  </div>
                  <div className="mt-2 text-sm text-slate-600">
                    PID {event.pid ?? "-"} · 会话 {event.sessionId ?? "-"} · 结果 {event.result}
                  </div>
                  {event.commandLinePreview ? (
                    <div className="mt-2 rounded-xl bg-slate-50 px-3 py-2 font-mono text-xs text-slate-600">
                      {event.commandLinePreview}
                    </div>
                  ) : null}
                  {event.explanation ? <div className="mt-2 text-sm text-slate-500">{event.explanation}</div> : null}
                </div>
              ))
            )}
          </div>
        </section>

        <section className="card rounded-3xl p-5 xl:p-6">
          <div className="flex items-center gap-3">
            <ShieldCheck className="text-indigo-600" />
            <h3 className="text-2xl font-bold">会话网络约束</h3>
          </div>

          {!selectedSessionId ? (
            <div className="mt-5">
              <EmptyState title="未选择会话" description="先在左侧选中一个受保护会话，这里才会显示它的防火墙约束。" />
            </div>
          ) : sessionFirewallRules.length === 0 ? (
            <div className="mt-5">
              <EmptyState title="当前会话暂无防火墙规则" description="如果启用了本地代理或离线策略，会话启动时会在这里看到自动规则。" />
            </div>
          ) : (
            <div className="mt-5 space-y-3">
              {sessionFirewallRules.map((rule) => (
                <div key={rule.id} className="rounded-[20px] border border-slate-200 bg-slate-50 px-4 py-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="font-semibold text-slate-900">{rule.ruleName}</div>
                      <div className="mt-1 text-sm text-slate-500">
                        {firewallRuleKindLabel(rule.ruleKind)} · {firewallRuleSourceLabel(rule.ruleSource)}
                      </div>
                    </div>
                    <span
                      className={`rounded-full px-3 py-1 text-xs font-semibold ${
                        rule.action === "block" ? "bg-red-100 text-red-700" : "bg-emerald-100 text-emerald-700"
                      }`}
                    >
                      {rule.action === "block" ? "阻断" : "放行"}
                    </span>
                  </div>
                  <div className="mt-2 text-xs text-slate-500">
                    {rule.direction} · {rule.protocol ?? "ANY"} · {rule.remoteHost ?? "*"}
                    {rule.remotePort ? `:${rule.remotePort}` : ""}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function SnapshotCard({
  title,
  value,
  note,
  icon,
}: {
  title: string;
  value: number;
  note: string;
  icon: React.ReactNode;
}) {
  return (
    <div className="card rounded-[22px] p-6">
      <div className="mb-3 flex items-center justify-between">
        <div className="text-sm font-semibold text-slate-500">{title}</div>
        {icon}
      </div>
      <div className="text-[42px] font-bold leading-none">{value}</div>
      <p className="mt-3 text-sm text-slate-600">{note}</p>
    </div>
  );
}

function CapabilityCard({ capability }: { capability: ProtectionCapability }) {
  const badgeClass = capability.available ? "bg-emerald-100 text-emerald-700" : "bg-amber-100 text-amber-700";

  return (
    <div className="rounded-[20px] border border-slate-200 bg-white p-4">
      <div className="flex items-center justify-between gap-3">
        <div className="font-semibold text-slate-900">{capability.key}</div>
        <span className={`rounded-full px-3 py-1 text-xs font-semibold ${badgeClass}`}>
          {capability.available ? "已探测" : "规划中"}
        </span>
      </div>
      <div className="mt-3 flex flex-wrap gap-2 text-xs">
        <span className="rounded-full bg-slate-100 px-3 py-1 text-slate-700">模式 {capability.mode}</span>
        <span className="rounded-full bg-slate-100 px-3 py-1 text-slate-700">
          {capability.enabled ? "已启用" : "未启用"}
        </span>
        <span className="rounded-full bg-slate-100 px-3 py-1 text-slate-700">
          {capability.requiresAdmin ? "需要管理员" : "无需管理员"}
        </span>
      </div>
      {capability.lastCheckedAt ? <div className="mt-3 text-sm text-slate-500">最近检测：{capability.lastCheckedAt}</div> : null}
      {capability.error ? <div className="mt-2 text-sm text-amber-700">检测信息：{capability.error}</div> : null}
    </div>
  );
}

function SummaryRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-slate-100 pb-3">
      <span className="text-slate-500">{label}</span>
      <span className="max-w-[70%] text-right font-semibold text-slate-900">{value}</span>
    </div>
  );
}

function ProcessTreeBranch({ node, depth }: { node: ProcessTreeNode; depth: number }) {
  return (
    <div className="space-y-3">
      <div
        className="rounded-[18px] border border-slate-200 bg-white px-4 py-3"
        style={{ marginLeft: `${depth * 18}px` }}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="font-semibold text-slate-900">
              {node.processName} · PID {node.pid}
            </div>
            {node.commandLinePreview ? (
              <div className="mt-2 rounded-xl bg-slate-50 px-3 py-2 font-mono text-xs text-slate-600">
                {node.commandLinePreview}
              </div>
            ) : null}
          </div>
          <span
            className={`rounded-full px-3 py-1 text-xs font-semibold ${
              node.running ? "bg-emerald-100 text-emerald-700" : "bg-slate-100 text-slate-600"
            }`}
          >
            {node.running ? "运行中" : "已退出"}
          </span>
        </div>
      </div>
      {node.children.map((child) => (
        <ProcessTreeBranch key={child.pid} node={child} depth={depth + 1} />
      ))}
    </div>
  );
}

function firewallRuleKindLabel(kind?: string | null) {
  switch (kind) {
    case "session_allow_proxy":
      return "会话自动放行";
    case "session_block_all":
      return "会话全阻断";
    case "manual":
      return "手工规则";
    default:
      return "未知类型";
  }
}

function firewallRuleSourceLabel(source?: string | null) {
  switch (source) {
    case "agentwall_auto":
      return "AgentWall 自动创建";
    case "user":
      return "用户创建";
    default:
      return "未知来源";
  }
}
