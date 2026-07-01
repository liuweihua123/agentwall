import type { LucideIcon } from "lucide-react";
import { StatusBadge } from "./StatusBadge";

interface ModuleCardProps {
  title: string;
  description: string;
  active: boolean;
  accent: string;
  Icon: LucideIcon;
  onClick?: () => void;
}

export function ModuleCard({ title, description, active, accent, Icon, onClick }: ModuleCardProps) {
  return (
    <button
      className="card w-full rounded-2xl p-4 text-left transition hover:-translate-y-0.5"
      onClick={onClick}
      type="button"
    >
      <div className="mb-4 flex items-start justify-between gap-3">
        <Icon size={24} style={{ color: accent }} />
        <div className={`relative h-6 w-11 rounded-full ${active ? "bg-indigo-200" : "bg-slate-200"}`}>
          <div className={`absolute top-1 h-4 w-4 rounded-full bg-white shadow ${active ? "right-1" : "left-1"}`} />
        </div>
      </div>
      <h4 className="text-lg font-semibold leading-tight tracking-[-0.01em]">{title}</h4>
      <p className="mt-2 text-sm leading-6 text-slate-600">{description}</p>
      <div className="mt-4">
        <StatusBadge label={active ? "运行中" : "已关闭"} active={active} />
      </div>
    </button>
  );
}
