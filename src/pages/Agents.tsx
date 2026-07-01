import { AlertCircle, FolderOpen, Play, Plus, RefreshCw, Shield, ShieldOff, Square, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { EmptyState } from "@/components/common/EmptyState";
import { api } from "@/lib/api";
import { useAppStore } from "@/store/appStore";
import { useAgentStore } from "@/store/agentStore";
import { usePolicyStore } from "@/store/policyStore";
import { useProjectStore } from "@/store/projectStore";

export function Agents() {
  const navigate = useNavigate();
  const [manualPath, setManualPath] = useState("");
  const agents = useAgentStore((state) => state.agents);
  const sessions = useAgentStore((state) => state.sessions);
  const guardStatus = useAgentStore((state) => state.guardStatus);
  const loading = useAgentStore((state) => state.loading);
  const detectAgents = useAgentStore((state) => state.detectAgents);
  const addAgent = useAgentStore((state) => state.addAgent);
  const removeAgent = useAgentStore((state) => state.removeAgent);
  const launchAgent = useAgentStore((state) => state.launchAgent);
  const stopAgent = useAgentStore((state) => state.stopAgent);
  const startGuard = useAgentStore((state) => state.startGuard);
  const stopGuard = useAgentStore((state) => state.stopGuard);
  const projects = useProjectStore((state) => state.projects);
  const currentProject = useProjectStore((state) => state.currentProject);
  const policies = usePolicyStore((state) => state.policies);
  const pushToast = useAppStore((state) => state.pushToast);

  const selectedProjectId = currentProject?.id ?? projects[0]?.id;
  const selectedPolicyId = useMemo(
    () => currentProject?.policyId ?? projects.find((project) => project.id === selectedProjectId)?.policyId ?? policies[0]?.id,
    [currentProject, policies, projects, selectedProjectId],
  );

  const launchBlockedReason = !selectedProjectId
    ? "请先到“项目沙箱”添加项目并设为当前项目。"
    : !selectedPolicyId
      ? "当前项目还没有绑定策略，请先到“策略中心”或“项目沙箱”选择策略。"
      : "";

  const chooseExecutable = async () => {
    try {
      const selected = await api.pickAgentExecutable();
      if (selected) {
        setManualPath(selected);
      }
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "选择 Agent 可执行文件失败");
    }
  };

  const handleAddAgent = async () => {
    const nextPath = manualPath.trim();
    if (!nextPath) {
      pushToast("error", "请先选择或输入 Agent 可执行文件路径");
      return;
    }

    try {
      await addAgent(nextPath);
      setManualPath("");
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "添加 Agent 路径失败");
    }
  };

  return (
    <div className="space-y-6">
      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
          <div>
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="text-2xl font-bold">Agent 检测与受控启动</h2>
              <button
                className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-3 py-2 text-sm font-semibold text-slate-700"
                onClick={() => void detectAgents()}
                type="button"
              >
                <RefreshCw size={16} />
                重新检测
              </button>
            </div>
            <p className="mt-2 text-sm text-slate-500">
              正确使用顺序是：先在“项目沙箱”添加当前项目，确认项目策略，再在这里为具体 Agent 创建受保护会话。
            </p>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <span
                className={`rounded-full px-3 py-1 text-xs font-semibold ${
                  guardStatus.running ? "bg-emerald-100 text-emerald-700" : "bg-amber-100 text-amber-700"
                }`}
              >
                {guardStatus.running ? `Guard 运行中 · 端口 ${guardStatus.controlPort ?? "-"}` : "Guard 未启动"}
              </span>
              {guardStatus.running ? (
                <button
                  className="inline-flex items-center gap-2 rounded-xl bg-slate-800 px-4 py-2 text-sm font-semibold text-white"
                  onClick={() => void stopGuard()}
                  type="button"
                >
                  <ShieldOff size={16} />
                  停止 Guard
                </button>
              ) : (
                <button
                  className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white"
                  onClick={() => void startGuard()}
                  type="button"
                >
                  <Shield size={16} />
                  启动 Guard
                </button>
              )}
            </div>
          </div>

          <div className="rounded-[20px] border border-slate-200 bg-slate-50 p-4">
            <div className="text-sm font-semibold text-slate-700">手工添加 Agent 路径</div>
            <div className="mt-3 space-y-2">
              <div className="flex gap-2">
                <input
                  className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2"
                  placeholder="输入 exe / cmd / bat 路径，或点击“选择文件”"
                  value={manualPath}
                  onChange={(e) => setManualPath(e.target.value)}
                />
                <button
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-700"
                  onClick={() => void chooseExecutable()}
                  type="button"
                >
                  <FolderOpen size={16} />
                  选择文件
                </button>
                <button className="rounded-xl bg-indigo-600 px-4 py-2 text-white" onClick={() => void handleAddAgent()} type="button">
                  <Plus size={18} />
                </button>
              </div>
              <p className="text-xs text-slate-500">
                如果自动检测不到 Claude、Codex、Gemini、OpenCode 等可执行入口，可以在这里手工指定本机路径。
              </p>
            </div>
          </div>
        </div>

        <div className="mt-5 grid gap-3 xl:grid-cols-3">
          <InfoBox label="当前项目" value={currentProject?.name ?? "未设置"} actionLabel="去项目沙箱" onAction={() => navigate("/sandbox")} />
          <InfoBox label="当前策略" value={currentProject?.policyId ?? "未绑定"} actionLabel="去策略中心" onAction={() => navigate("/policy-center")} />
          <InfoBox label="使用提示" value="检测或添加 Agent -> 选定项目上下文 -> 启动保护" />
        </div>

        {launchBlockedReason ? (
          <div className="mt-4 rounded-[18px] border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800">
            <div className="flex items-center gap-2 font-semibold">
              <AlertCircle size={16} />
              启动保护前还有一步
            </div>
            <div className="mt-1">{launchBlockedReason}</div>
          </div>
        ) : null}
      </div>

      <div className="card rounded-2xl p-5">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-xl font-bold">当前会话</h3>
          <span className="text-sm text-slate-500">运行中 {sessions.length} 个</span>
        </div>
        {sessions.length === 0 ? (
          <EmptyState title="暂无受控会话" description="通过 AgentWall 启动 Agent 后，会话会在这里显示。" />
        ) : (
          <div className="grid gap-3">
            {sessions.map((session) => (
              <div key={session.id} className="rounded-[18px] border border-slate-200 bg-slate-50 p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="text-base font-semibold text-slate-900">
                      {session.agentName ?? "未知 Agent"} · {session.projectName ?? "未知项目"}
                    </div>
                    <div className="mt-1 text-sm text-slate-500">
                      会话 {session.id.slice(0, 18)} · PID {session.processId ?? "-"} · 策略 {session.policyName ?? "-"}
                    </div>
                    <div className="mt-1 text-xs text-slate-400">
                      Shim 目录 {session.shimDir ?? "-"} · 控制端口 {session.controlPort ?? "-"}
                    </div>
                  </div>
                  <span className="rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-700">
                    {session.status}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {loading ? (
        <div className="card rounded-2xl p-5 text-sm text-slate-500">正在检测本机 Agent...</div>
      ) : agents.length === 0 ? (
        <EmptyState title="未检测到任何 Agent" description="可以点击上方“选择文件”或手工输入路径，把本机 AI Coding Agent 纳入 AgentWall 管理。" />
      ) : (
        <div className="grid gap-4">
          {agents.map((agent) => {
            const disabled = !selectedProjectId || !selectedPolicyId || !agent.executablePath;
            const disabledReason = !agent.executablePath ? "该 Agent 还没有有效可执行路径。" : launchBlockedReason;

            return (
              <div key={agent.id} className="card rounded-2xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-3">
                      <h3 className="text-2xl font-bold">{agent.name}</h3>
                      <span
                        className={`rounded-full px-3 py-1 text-xs font-semibold ${
                          agent.protected ? "bg-emerald-100 text-emerald-700" : "bg-slate-100 text-slate-500"
                        }`}
                      >
                        {agent.status}
                      </span>
                    </div>
                    <p className="mt-2 font-mono text-sm text-slate-500">{agent.executablePath ?? "未检测到，可手工添加"}</p>
                    <p className="mt-1 text-sm text-slate-500">版本 {agent.version || "未知版本"}</p>
                    {!agent.protected && disabledReason ? <p className="mt-2 text-sm text-amber-700">{disabledReason}</p> : null}
                  </div>
                  <div className="flex flex-wrap gap-3">
                    {agent.kind === "custom" ? (
                      <button
                        className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
                        onClick={() => void removeAgent(agent.id)}
                        type="button"
                      >
                        <Trash2 size={16} />
                        移除
                      </button>
                    ) : null}
                    {agent.protected ? (
                      <button
                        className="inline-flex items-center gap-2 rounded-xl bg-slate-700 px-4 py-2 text-sm font-semibold text-white"
                        onClick={() => void stopAgent(agent.id)}
                        type="button"
                      >
                        <Square size={16} />
                        停止保护
                      </button>
                    ) : (
                      <button
                        className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
                        disabled={disabled}
                        onClick={() => selectedProjectId && selectedPolicyId && void launchAgent(agent.id, selectedProjectId, selectedPolicyId)}
                        type="button"
                        title={disabledReason}
                      >
                        <Play size={16} />
                        启动保护
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function InfoBox({
  label,
  value,
  actionLabel,
  onAction,
}: {
  label: string;
  value: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="rounded-[18px] border border-slate-200 bg-slate-50 px-4 py-3">
      <div className="text-xs font-semibold uppercase tracking-[0.08em] text-slate-500">{label}</div>
      <div className="mt-2 text-sm font-semibold text-slate-900">{value}</div>
      {actionLabel && onAction ? (
        <button className="mt-3 text-sm font-semibold text-indigo-600" onClick={onAction} type="button">
          {actionLabel}
        </button>
      ) : null}
    </div>
  );
}
