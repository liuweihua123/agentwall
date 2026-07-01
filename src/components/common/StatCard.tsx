import type { LucideIcon } from "lucide-react";
import { formatCount } from "@/lib/format";

interface StatCardProps {
  title: string;
  value: number;
  note: string;
  badge: string;
  accent: string;
  Icon: LucideIcon;
}

export function StatCard({ title, value, note, badge, accent, Icon }: StatCardProps) {
  return (
    <div className="card rounded-2xl border-t-2 p-4" style={{ borderTopColor: accent }}>
      <div className="mb-2 flex items-start justify-between gap-3">
        <span className="text-sm font-medium text-slate-500">{title}</span>
        <Icon size={18} style={{ color: accent }} />
      </div>
      <div className="text-[30px] font-bold leading-none xl:text-[34px]">{formatCount(value)}</div>
      <p className="mt-2 min-h-[36px] text-sm leading-6 text-slate-600">{note}</p>
      <span className="mt-3 inline-flex rounded-xl px-3 py-1.5 text-xs font-semibold" style={{ color: accent, backgroundColor: `${accent}1A` }}>
        {badge}
      </span>
    </div>
  );
}
