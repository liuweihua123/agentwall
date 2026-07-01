import { riskTone } from "@/lib/risk";
import type { RiskLevel } from "@/lib/types";

export function RiskBadge({ level }: { level: RiskLevel }) {
  return <span className={`rounded-full px-2.5 py-1 text-xs font-semibold ${riskTone[level]}`}>{level}</span>;
}
