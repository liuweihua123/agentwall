import { ShieldCheck } from "lucide-react";
import { initials } from "@/lib/format";
import type { AgentRecord } from "@/lib/types";
import { StatusBadge } from "./StatusBadge";

export function AgentCard({ agent }: { agent: AgentRecord }) {
  return (
    <div
      className={`rounded-2xl border p-4 ${
        agent.protected ? "border-slate-200 bg-white" : "border-slate-200 bg-slate-50 opacity-90"
      }`}
    >
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-slate-100 text-lg font-bold text-indigo-600">
            {initials(agent.name)}
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="text-lg font-semibold">{agent.name}</h4>
              <StatusBadge label={agent.status} active={agent.protected} />
            </div>
            <p className="mt-1 text-sm leading-6 text-slate-500">
              {agent.executablePath ?? "未检测到可执行路径"} · 版本 {agent.version || "未知版本"}
            </p>
          </div>
        </div>
        {agent.protected ? <ShieldCheck className="text-emerald-600" size={18} /> : null}
      </div>
    </div>
  );
}
