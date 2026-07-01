import type { ReactNode } from "react";
import { RiskBadge } from "./RiskBadge";
import type { AuditEvent } from "@/lib/types";

interface EventItemProps {
  event: AuditEvent;
  onOpen: () => void;
  action?: ReactNode;
}

export function EventItem({ event, onOpen, action }: EventItemProps) {
  return (
    <div className="relative pl-7">
      <div className="absolute left-0 top-1 h-6 w-6 rounded-full border-2 border-current bg-white text-red-500">
        <div className="mx-auto mt-[7px] h-2 w-2 rounded-full bg-current" />
      </div>
      <div className="mb-1 flex items-center justify-between gap-3 text-xs text-slate-500">
        <span>
          {event.timestamp} 路 {event.agentName}
        </span>
        <RiskBadge level={event.riskLevel} />
      </div>
      <div className={`${event.command ? "rounded-xl border border-red-200 bg-red-50 p-3 font-mono text-sm" : "text-sm"} break-words text-slate-800`}>
        {event.command ?? event.target}
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        <button className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700" onClick={onOpen} type="button">
          查看详情
        </button>
        {action}
      </div>
    </div>
  );
}
