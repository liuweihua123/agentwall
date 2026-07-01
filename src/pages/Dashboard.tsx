import {
  Activity,
  KeyRound,
  Network,
  ShieldAlert,
  ShieldCheck,
  ShieldEllipsis,
  TerminalSquare,
  Vault,
  Waypoints,
} from "lucide-react";
import { useNavigate } from "react-router-dom";
import { StatCard } from "@/components/common/StatCard";
import { AgentCard } from "@/components/common/AgentCard";
import { ModuleCard } from "@/components/common/ModuleCard";
import { EventItem } from "@/components/common/EventItem";
import { SecurityScore } from "@/components/charts/SecurityScore";
import { EmptyState } from "@/components/common/EmptyState";
import { useAgentStore } from "@/store/agentStore";
import { useAppStore } from "@/store/appStore";
import { useEventStore } from "@/store/eventStore";

export function Dashboard() {
  const navigate = useNavigate();
  const summary = useAppStore((state) => state.summary);
  const setDialog = useAppStore((state) => state.setDialog);
  const agents = useAgentStore((state) => state.agents);
  const events = summary.latestEvents;
  const selectEvent = useEventStore((state) => state.selectEvent);

  return (
    <div className="space-y-[var(--section-gap)]">
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        <StatCard
          title="今日拦截风险"
          value={summary.blockedToday}
          note="今天已拒绝或已阻断的中高风险事件数量"
          badge="来自真实审计聚合"
          accent="#d21f1f"
          Icon={ShieldAlert}
        />
        <StatCard
          title="受保护会话"
          value={summary.activeSessions}
          note="当前通过 AgentWall 启动并仍在运行的 Agent 会话数量"
          badge={summary.guardRunning ? "Guard 运行中" : "Guard 未启动"}
          accent="#0c7a4d"
          Icon={ShieldEllipsis}
        />
        <StatCard
          title="已审计命令"
          value={summary.auditedCommands}
          note="来自本地 SQLite 审计事件表的命令执行记录"
          badge="已接入命令审计链路"
          accent="#4b4de2"
          Icon={TerminalSquare}
        />
        <StatCard
          title="网络请求"
          value={summary.networkRequests}
          note="已记录的网络访问事件总数"
          badge="已接入本地代理审计"
          accent="#2563eb"
          Icon={Network}
        />
        <StatCard
          title="受保护 Agent"
          value={summary.activeAgents}
          note="当前处于保护状态的 Agent 数量"
          badge="已接入受控启动"
          accent="#7c3aed"
          Icon={ShieldCheck}
        />
        <StatCard
          title="受保护密钥"
          value={summary.protectedSecrets}
          note="密钥扫描结果与默认敏感路径规则的合计数量"
          badge="全程脱敏存储"
          accent="#f59e0b"
          Icon={KeyRound}
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.45fr)_minmax(320px,0.88fr)]">
        <div className="space-y-6">
          <section className="card rounded-3xl p-5">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-2xl font-bold xl:text-[28px]">
                <ShieldCheck className="text-indigo-600" />
                受保护的 AI Coding Agent
              </h2>
            </div>
            <div className="space-y-3">
              {agents.length === 0 ? (
                <EmptyState title="未检测到 Agent" description="前往“受保护 Agent”页面添加本机 Agent 路径后，这里会显示受管控的 Agent。" />
              ) : (
                agents.map((agent) => <AgentCard key={agent.id} agent={agent} />)
              )}
            </div>
          </section>

          <section>
            <div className="mb-4 flex items-center justify-between gap-3">
              <h2 className="flex items-center gap-2 text-2xl font-bold xl:text-[28px]">
                <Vault className="text-indigo-600" />
                核心防护模块
              </h2>
              <div className="text-sm text-slate-500">点击卡片可直接进入对应功能页面</div>
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              {summary.modules.length === 0 ? (
                <div className="md:col-span-2">
                  <EmptyState title="暂无模块状态" description="完成初始化后，这里会显示各模块开关和入口。" />
                </div>
              ) : (
                <>
                  <ModuleCard
                    title="命令守卫"
                    description="分析命令风险、生成审计事件，并在需要时进入审批。"
                    active={summary.modules.find((m) => m.key === "command_guard")?.enabled ?? false}
                    accent="#4b4de2"
                    Icon={TerminalSquare}
                    onClick={() => navigate("/command-guard")}
                  />
                  <ModuleCard
                    title="密钥防护"
                    description="扫描当前项目中的敏感文件和可疑凭据，并统一脱敏展示。"
                    active={summary.modules.find((m) => m.key === "secret_shield")?.enabled ?? false}
                    accent="#0c7a4d"
                    Icon={KeyRound}
                    onClick={() => navigate("/secret-shield")}
                  />
                  <ModuleCard
                    title="网络防护"
                    description="分析外部网络访问、联动策略，并支持待审批网络请求。"
                    active={summary.modules.find((m) => m.key === "network_firewall")?.enabled ?? false}
                    accent="#2563eb"
                    Icon={Network}
                    onClick={() => navigate("/network-firewall")}
                  />
                  <ModuleCard
                    title="项目沙箱"
                    description="为项目绑定目录、策略和当前工作上下文，是受控启动的前置步骤。"
                    active
                    accent="#7c3aed"
                    Icon={Vault}
                    onClick={() => navigate("/sandbox")}
                  />
                  <ModuleCard
                    title="Prompt 注入扫描"
                    description="识别 README、规则文件和模板中的越权注入文本。"
                    active={summary.modules.find((m) => m.key === "prompt_scan")?.enabled ?? false}
                    accent="#64748b"
                    Icon={Activity}
                    onClick={() => navigate("/prompt-scanner")}
                  />
                  <ModuleCard
                    title="Diff 安全审查"
                    description="分析 Git Diff 中新增的外联、执行与认证风险。"
                    active={summary.modules.find((m) => m.key === "diff_review")?.enabled ?? false}
                    accent="#10b981"
                    Icon={Waypoints}
                    onClick={() => navigate("/diff-review")}
                  />
                </>
              )}
            </div>
          </section>
        </div>

        <div className="space-y-6">
          <section className="card rounded-3xl p-5">
            <h2 className="mb-4 text-2xl font-bold xl:text-[26px]">当前项目沙箱</h2>
            {summary.currentProject ? (
              <>
                <div className="rounded-[18px] border border-slate-200 bg-slate-50 px-4 py-3 font-mono text-sm">{summary.currentProject.path}</div>
                <div className="mt-4 space-y-3 text-sm">
                  <div className="flex justify-between">
                    <span className="text-slate-500">当前项目</span>
                    <span className="font-semibold">{summary.currentProject.name}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">策略模式</span>
                    <span className="font-semibold text-emerald-700">{summary.currentPolicy?.name ?? "未绑定"}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">Guard 状态</span>
                    <span className={`font-semibold ${summary.guardRunning ? "text-emerald-700" : "text-amber-700"}`}>
                      {summary.guardRunning ? "运行中" : "未启动"}
                    </span>
                  </div>
                </div>
                <div className="mt-4 rounded-[18px] border border-indigo-100 bg-indigo-50 px-4 py-3 text-sm text-indigo-700">
                  使用顺序：先到“项目沙箱”添加项目并设为当前项目，再到“受保护 Agent”启动保护。
                </div>
                <div className="mt-6 border-t border-slate-200 pt-5">
                  <SecurityScore value={summary.securityScore} />
                </div>
              </>
            ) : (
              <EmptyState title="暂无受保护项目" description="前往“项目沙箱”添加项目目录并设为当前项目后，这里会显示项目状态。" />
            )}
          </section>

          <section className="card rounded-3xl p-5">
            <div className="mb-5 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-2xl font-bold xl:text-[26px]">
                <ShieldAlert className="text-red-600" />
                实时风险事件
              </h2>
            </div>
            <div className="relative space-y-5 before:absolute before:bottom-0 before:left-[11px] before:top-2 before:w-px before:bg-slate-200">
              {events.length === 0 ? (
                <EmptyState title="暂无风险事件" description="一旦产生命令、网络或扫描事件，这里会自动刷新。" />
              ) : (
                events.map((event) => (
                  <EventItem
                    key={event.id}
                    event={event}
                    onOpen={() => {
                      selectEvent(event);
                      if (event.eventType === "命令执行") setDialog("command", true);
                      else if (event.eventType === "文件读取") setDialog("secret", true);
                      else if (event.eventType === "网络访问") setDialog("network", true);
                    }}
                  />
                ))
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
