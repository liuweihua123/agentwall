import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type {
  AnalyzeNetworkResponse,
  CreateFirewallRuleRequest,
  FirewallRuleRecord,
  NetworkEventRecord,
  PendingApproval,
  RiskLevel,
} from "@/lib/types";
import { RiskBadge } from "@/components/common/RiskBadge";
import { EmptyState } from "@/components/common/EmptyState";
import { useAppStore } from "@/store/appStore";
import { useApprovalStore } from "@/store/approvalStore";
import { useProjectStore } from "@/store/projectStore";
import { useAgentStore } from "@/store/agentStore";

const emptyFirewallForm: CreateFirewallRuleRequest = {
  ruleName: "AgentWall Block Unknown Host",
  direction: "out",
  action: "block",
  remoteHost: "",
  remotePort: "",
  protocol: "TCP",
  createdBy: "AgentWall Console",
  ruleKind: "manual",
  ruleSource: "user",
};

export function NetworkFirewall() {
  const projects = useProjectStore((state) => state.projects);
  const currentProject = useProjectStore((state) => state.currentProject);
  const sessions = useAgentStore((state) => state.sessions);
  const approvals = useApprovalStore((state) => state.approvals);
  const selectApproval = useApprovalStore((state) => state.selectApproval);
  const decideApproval = useApprovalStore((state) => state.decideApproval);
  const loadApprovals = useApprovalStore((state) => state.loadApprovals);
  const setDialog = useAppStore((state) => state.setDialog);
  const pushToast = useAppStore((state) => state.pushToast);
  const [url, setUrl] = useState("https://unknown-api.dev/v1/upload");
  const [method, setMethod] = useState("POST");
  const [riskFilter, setRiskFilter] = useState("");
  const [selectedSessionId, setSelectedSessionId] = useState("");
  const [analysis, setAnalysis] = useState<AnalyzeNetworkResponse | null>(null);
  const [networkEvents, setNetworkEvents] = useState<NetworkEventRecord[]>([]);
  const [firewallRules, setFirewallRules] = useState<FirewallRuleRecord[]>([]);
  const [firewallForm, setFirewallForm] = useState<CreateFirewallRuleRequest>(emptyFirewallForm);
  const [loading, setLoading] = useState(false);
  const [ruleLoading, setRuleLoading] = useState(false);

  const activeSession = useMemo(
    () => sessions.find((session) => session.id === selectedSessionId) ?? null,
    [sessions, selectedSessionId],
  );

  const filteredEvents = useMemo(
    () =>
      networkEvents.filter(
        (item) =>
          (!riskFilter || item.riskLevel === riskFilter) &&
          (!selectedSessionId || item.sessionId === selectedSessionId),
      ),
    [networkEvents, riskFilter, selectedSessionId],
  );

  const visibleRules = useMemo(
    () => firewallRules.filter((rule) => !selectedSessionId || rule.sessionId === selectedSessionId),
    [firewallRules, selectedSessionId],
  );

  const networkApprovals = useMemo(
    () => approvals.filter((item) => item.approvalType === "network"),
    [approvals],
  );

  async function loadNetworkEvents() {
    try {
      const items = await api.listNetworkEvents({
        projectId: currentProject?.id,
        sessionId: selectedSessionId || undefined,
      });
      setNetworkEvents(items);
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "读取网络事件失败");
    }
  }

  async function loadFirewallRules() {
    try {
      const items = await api.listFirewallRules(currentProject?.id);
      setFirewallRules(items);
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "读取防火墙规则失败");
    }
  }

  useEffect(() => {
    void Promise.all([loadNetworkEvents(), loadFirewallRules(), loadApprovals().catch(() => undefined)]);
  }, [currentProject?.id, selectedSessionId]);

  async function analyze(writeEvent = false) {
    if (!url.trim()) {
      pushToast("error", "请输入网络目标");
      return;
    }
    setLoading(true);
    try {
      const result = await api.analyzeNetworkRequest(
        url.trim(),
        method,
        currentProject?.id,
        activeSession?.agentId ?? undefined,
      );
      setAnalysis(result);
      if (writeEvent) {
        await api.createNetworkEvent(url.trim(), method, activeSession?.agentId ?? undefined, currentProject?.id);
        await Promise.all([loadNetworkEvents(), loadApprovals().catch(() => undefined)]);
        pushToast("success", "网络访问事件已写入审计日志");
      }
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "网络策略分析失败");
    } finally {
      setLoading(false);
    }
  }

  async function createFirewallRule() {
    if (!firewallForm.ruleName.trim()) {
      pushToast("error", "请填写规则名称");
      return;
    }
    setRuleLoading(true);
    try {
      await api.createFirewallRule({
        ...firewallForm,
        projectId: currentProject?.id,
        sessionId: selectedSessionId || undefined,
      });
      await loadFirewallRules();
      pushToast("success", "Windows 防火墙规则已创建");
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "创建防火墙规则失败");
    } finally {
      setRuleLoading(false);
    }
  }

  async function removeFirewallRule(ruleId: string) {
    setRuleLoading(true);
    try {
      await api.removeFirewallRule(ruleId);
      await loadFirewallRules();
      pushToast("success", "Windows 防火墙规则已删除");
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "删除防火墙规则失败");
    } finally {
      setRuleLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="card rounded-3xl p-5 xl:p-6">
        <h2 className="text-2xl font-bold">本地代理与网络策略</h2>
        <div className="mt-4 grid gap-4 md:grid-cols-3">
          <PolicyItem title="代理注入" value="HTTP_PROXY / HTTPS_PROXY" />
          <PolicyItem title="未知外联处理" value="高风险时进入等待审批" />
          <PolicyItem title="本机规则下发" value="netsh advfirewall" />
        </div>
      </div>

      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <div className="flex-1">
            <h2 className="text-2xl font-bold">会话视角</h2>
            <p className="mt-1 text-sm text-slate-500">
              可以按当前受控会话筛选网络访问记录和防火墙规则，直接看到某个 Agent 会话的外联行为。
            </p>
          </div>
          <select
            className="rounded-xl border border-slate-200 px-3 py-2"
            value={selectedSessionId}
            onChange={(event) => setSelectedSessionId(event.target.value)}
          >
            <option value="">全部会话</option>
            {sessions.map((session) => (
              <option key={session.id} value={session.id}>
                {session.agentName ?? "Agent"} · {session.projectName ?? "未绑定项目"}
              </option>
            ))}
          </select>
        </div>
        <div className="rounded-[20px] border border-slate-200 bg-slate-50 px-4 py-4 text-sm text-slate-600">
          {activeSession
            ? `当前会话：${activeSession.agentName ?? "Agent"} / ${activeSession.projectName ?? "未绑定项目"} / 会话 ${activeSession.id}`
            : "当前显示所有受控会话的网络记录。"}
        </div>
      </div>

      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="flex flex-col gap-4 xl:flex-row xl:items-end">
          <label className="flex-1">
            <span className="text-sm font-semibold text-slate-600">网络目标</span>
            <input
              className="mt-2 w-full rounded-xl border border-slate-200 px-4 py-3 font-mono text-sm"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="https://api.example.com/v1"
            />
          </label>
          <label className="w-full xl:w-44">
            <span className="text-sm font-semibold text-slate-600">方法</span>
            <select
              className="mt-2 w-full rounded-xl border border-slate-200 px-4 py-3"
              value={method}
              onChange={(event) => setMethod(event.target.value)}
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
              <option value="PATCH">PATCH</option>
            </select>
          </label>
          <button
            className="rounded-xl bg-slate-900 px-5 py-3 text-sm font-semibold text-white"
            disabled={loading}
            onClick={() => void analyze(false)}
          >
            {loading ? "分析中..." : "分析请求"}
          </button>
          <button
            className="rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white"
            disabled={loading}
            onClick={() => void analyze(true)}
          >
            写入审计
          </button>
        </div>
        {analysis ? (
          <div className="mt-5 rounded-2xl border border-slate-200 bg-slate-50 p-5">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge level={analysis.riskLevel} />
              <span className="rounded-full bg-white px-3 py-1 text-sm font-semibold text-slate-700">
                动作：{actionLabel(analysis.action)}
              </span>
              {analysis.matchedRules.map((rule) => (
                <span key={rule} className="rounded-full bg-white px-3 py-1 text-xs text-slate-600">
                  {rule}
                </span>
              ))}
            </div>
            <p className="mt-4 text-sm text-slate-700">{analysis.explanation}</p>
            <p className="mt-2 text-sm text-slate-500">建议：{analysis.recommendation}</p>
          </div>
        ) : null}
      </div>

      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-2xl font-bold">待审批网络请求</h2>
            <p className="mt-1 text-sm text-slate-500">未知域名或受限外联会暂停等待用户批准，这里展示当前未决请求。</p>
          </div>
          <button
            className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
            onClick={() => void loadApprovals()}
          >
            刷新审批
          </button>
        </div>
        {networkApprovals.length === 0 ? (
          <EmptyState title="当前没有待审批网络请求" description="当 Guard 暂停未知网络访问后，这里会立即出现待决请求。" />
        ) : (
          <div className="grid gap-3">
            {networkApprovals.map((approval) => (
              <PendingNetworkApprovalCard
                key={approval.id}
                approval={approval}
                onOpen={() => {
                  selectApproval(approval);
                  setDialog("network", true);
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
            <h2 className="text-2xl font-bold">真实网络访问记录</h2>
            <p className="mt-1 text-sm text-slate-500">
              这里直接展示 `network_events`。当前已支持按受控会话筛选。
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              className="rounded-xl border border-slate-200 px-3 py-2"
              value={riskFilter}
              onChange={(event) => setRiskFilter(event.target.value)}
            >
              <option value="">全部风险</option>
              <option value="中">中</option>
              <option value="高">高</option>
              <option value="严重">严重</option>
            </select>
            <button
              className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
              onClick={() => void loadNetworkEvents()}
            >
              刷新记录
            </button>
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <EmptyState
            title="暂无真实网络事件"
            description="请启动受控 Agent，并在会话中发起网络请求。经过本地代理层的访问会显示在这里。"
          />
        ) : (
          <div className="overflow-hidden rounded-[22px] border border-slate-200">
            <table className="min-w-full text-left text-sm">
              <thead className="bg-slate-50 text-slate-500">
                <tr>
                  <th className="px-4 py-3">时间</th>
                  <th className="px-4 py-3">目标</th>
                  <th className="px-4 py-3">方法</th>
                  <th className="px-4 py-3">风险</th>
                  <th className="px-4 py-3">动作</th>
                  <th className="px-4 py-3">结果</th>
                </tr>
              </thead>
              <tbody>
                {filteredEvents.map((event) => (
                  <tr key={event.id} className="border-t border-slate-100 align-top">
                    <td className="px-4 py-4">{event.timestamp}</td>
                    <td className="px-4 py-4">
                      <div className="font-mono text-xs text-slate-900">
                        {event.scheme ?? "http"}://{event.host ?? "-"}
                        {event.port ? `:${event.port}` : ""}
                        {event.pathPreview ?? ""}
                      </div>
                      <div className="mt-1 text-xs text-slate-500">
                        会话 {event.sessionId ?? "-"} · 项目 {event.projectId ?? "-"}
                      </div>
                    </td>
                    <td className="px-4 py-4">{event.method ?? "-"}</td>
                    <td className="px-4 py-4">
                      <RiskBadge level={((event.riskLevel as RiskLevel | undefined) ?? "信息") as RiskLevel} />
                    </td>
                    <td className="px-4 py-4">{event.action ?? "-"}</td>
                    <td className="px-4 py-4">{event.result ?? "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-2xl font-bold">Windows 防火墙规则</h2>
            <p className="mt-1 text-sm text-slate-500">
              离线或全阻断策略的受控会话，启动时会自动创建会话级出站规则；这里也可以手工添加规则。
            </p>
          </div>
          <button
            className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
            onClick={() => void loadFirewallRules()}
          >
            刷新规则
          </button>
        </div>

        <div className="grid gap-4 lg:grid-cols-[1.1fr,0.9fr]">
          <div className="rounded-[20px] border border-slate-200 bg-slate-50 p-4">
            <div className="grid gap-3 md:grid-cols-2">
              <Field label="规则名称">
                <input
                  className="w-full rounded-xl border border-slate-200 px-3 py-2"
                  value={firewallForm.ruleName}
                  onChange={(event) => setFirewallForm((prev) => ({ ...prev, ruleName: event.target.value }))}
                />
              </Field>
              <Field label="协议">
                <select
                  className="w-full rounded-xl border border-slate-200 px-3 py-2"
                  value={firewallForm.protocol ?? "TCP"}
                  onChange={(event) => setFirewallForm((prev) => ({ ...prev, protocol: event.target.value }))}
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="ANY">ANY</option>
                </select>
              </Field>
              <Field label="远程主机">
                <input
                  className="w-full rounded-xl border border-slate-200 px-3 py-2"
                  placeholder="example.com 或 1.2.3.4"
                  value={firewallForm.remoteHost ?? ""}
                  onChange={(event) => setFirewallForm((prev) => ({ ...prev, remoteHost: event.target.value }))}
                />
              </Field>
              <Field label="远程端口">
                <input
                  className="w-full rounded-xl border border-slate-200 px-3 py-2"
                  placeholder="443"
                  value={firewallForm.remotePort ?? ""}
                  onChange={(event) => setFirewallForm((prev) => ({ ...prev, remotePort: event.target.value }))}
                />
              </Field>
            </div>
            <div className="mt-4 flex gap-2">
              <button
                className="rounded-xl bg-slate-900 px-4 py-2 text-sm font-semibold text-white"
                disabled={ruleLoading}
                onClick={() => void createFirewallRule()}
              >
                {ruleLoading ? "处理中..." : "创建规则"}
              </button>
            </div>
          </div>

          <div className="space-y-3">
            {visibleRules.length === 0 ? (
              <EmptyState
                title="暂无本地防火墙规则记录"
                description="创建规则后，这里会显示当前项目或当前会话登记的 Windows 防火墙规则。"
              />
            ) : (
              visibleRules.map((rule) => (
                <div key={rule.id} className="rounded-[20px] border border-slate-200 bg-white px-4 py-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="font-semibold text-slate-900">{rule.ruleName}</div>
                      <div className="mt-1 text-sm text-slate-500">
                        {firewallRuleKindLabel(rule.ruleKind)} · {firewallRuleSourceLabel(rule.ruleSource)}
                      </div>
                      <div className="mt-2 text-sm text-slate-500">
                        {rule.action} · {rule.direction} · {rule.protocol ?? "ANY"}
                      </div>
                      <div className="mt-2 font-mono text-xs text-slate-600">
                        {(rule.remoteHost && `${rule.remoteHost}`) || "*"}
                        {rule.remotePort ? `:${rule.remotePort}` : ""}
                      </div>
                      <div className="mt-1 text-xs text-slate-500">
                        会话 {rule.sessionId ?? "-"} · 创建时间 {rule.createdAt ?? "-"}
                      </div>
                    </div>
                    <button
                      className="rounded-xl border border-red-200 px-3 py-2 text-xs font-semibold text-red-700"
                      disabled={ruleLoading}
                      onClick={() => void removeFirewallRule(rule.id)}
                    >
                      删除
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        {projects.map((project) => (
          <div key={project.id} className="card rounded-2xl p-5 xl:p-6">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h3 className="text-xl font-bold">{project.name}</h3>
                <p className="mt-1 text-sm text-slate-500">{project.path}</p>
              </div>
              <button
                className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white"
                onClick={() =>
                  void api
                    .createNetworkEvent(url.trim(), method, activeSession?.agentId ?? undefined, project.id)
                    .then(async () => {
                      if (project.id === currentProject?.id) {
                        await loadNetworkEvents();
                      }
                      pushToast("success", "已按该项目策略写入网络审计");
                    })
                }
              >
                按该项目记录
              </button>
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              <span className="rounded-full bg-slate-100 px-3 py-2 text-xs text-slate-700">
                当前策略：{project.policyId ?? "未设置"}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function actionLabel(action: AnalyzeNetworkResponse["action"]) {
  return {
    allow: "允许",
    ask: "等待审批",
    deny: "阻断",
    monitor: "仅记录",
  }[action];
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

function PolicyItem({ title, value }: { title: string; value: string }) {
  return (
    <div className="rounded-[20px] border border-slate-200 bg-slate-50 p-4">
      <div className="text-sm text-slate-500">{title}</div>
      <div className="mt-2 text-lg font-semibold">{value}</div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <div className="mb-2 text-sm font-semibold text-slate-600">{label}</div>
      {children}
    </label>
  );
}

function PendingNetworkApprovalCard({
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
            {approval.method ? `${approval.method} ` : ""}
            {approval.host ?? approval.target}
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
