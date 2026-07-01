import type { EventResult, RiskLevel } from "./types";

export const riskTone: Record<RiskLevel, string> = {
  低: "bg-slate-100 text-slate-700",
  中: "bg-amber-100 text-amber-700",
  高: "bg-red-100 text-red-700",
  严重: "bg-rose-800 text-white",
  信息: "bg-sky-100 text-sky-700",
};

export const resultTone: Record<EventResult, string> = {
  已允许: "bg-emerald-100 text-emerald-700",
  已记录: "bg-sky-100 text-sky-700",
  已脱敏: "bg-cyan-100 text-cyan-700",
  已拒绝: "bg-red-100 text-red-700",
  已阻断: "bg-red-100 text-red-700",
  待确认: "bg-amber-100 text-amber-700",
  沙箱执行: "bg-violet-100 text-violet-700",
};
