import { ShieldCheck, X } from "lucide-react";
import { useAppStore } from "@/store/appStore";

interface TopBarProps {
  title: string;
  subtitle: string;
}

export function TopBar({ title, subtitle }: TopBarProps) {
  const protectionEnabled = useAppStore((state) => state.protectionEnabled);
  const toggleProtection = useAppStore((state) => state.toggleProtection);
  const summary = useAppStore((state) => state.summary);
  const setCloseDialogOpen = useAppStore((state) => state.setCloseDialogOpen);
  const setCloseActionPending = useAppStore((state) => state.setCloseActionPending);

  return (
    <header className="mb-5 flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
      <div className="max-w-4xl">
        <h1 className="text-[34px] font-bold leading-tight tracking-[-0.03em] xl:text-[38px] 2xl:text-[42px]">{title}</h1>
        <p className="mt-2 max-w-4xl text-[15px] leading-7 text-slate-600 xl:text-[17px]">{subtitle}</p>
      </div>

      <div className="card flex w-full flex-wrap items-center gap-4 rounded-3xl px-4 py-4 xl:w-auto xl:min-w-[420px] xl:max-w-[520px] xl:flex-nowrap xl:px-5">
        <div
          className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-full ${
            protectionEnabled ? "bg-emerald-100 text-emerald-700" : "bg-amber-100 text-amber-700"
          }`}
        >
          <ShieldCheck size={28} />
        </div>
        <div className="min-w-[180px] flex-1">
          <div className={`text-base font-bold ${protectionEnabled ? "text-emerald-700" : "text-amber-700"}`}>
            {protectionEnabled ? "已开启保护" : "保护已暂停"}
          </div>
          <div className="mt-1 text-[15px] text-slate-600">{summary.activeAgents} 个 Agent 正在受保护</div>
        </div>
        <div className="hidden h-10 w-px bg-slate-200 xl:block" />
        <div className="ml-auto flex flex-wrap items-center gap-3 xl:flex-col xl:items-end">
          <label className="flex items-center gap-3 text-sm font-semibold text-slate-600">
            全局防护
            <button
              aria-label={protectionEnabled ? "暂停全局防护" : "开启全局防护"}
              className={`relative h-8 w-14 rounded-full transition ${protectionEnabled ? "bg-indigo-500" : "bg-slate-300"}`}
              onClick={() => void toggleProtection()}
              type="button"
            >
              <span className={`absolute top-1 h-6 w-6 rounded-full bg-white shadow transition ${protectionEnabled ? "right-1" : "left-1"}`} />
            </button>
          </label>
          <div className="flex items-center gap-2">
            <button
              className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
              onClick={() => void toggleProtection()}
              type="button"
            >
              {protectionEnabled ? "暂停保护" : "恢复保护"}
            </button>
            <button
              aria-label="关闭应用"
              className="rounded-xl border border-slate-200 p-2 text-slate-600 hover:bg-slate-50"
              onClick={() => {
                setCloseActionPending(false);
                setCloseDialogOpen(true);
              }}
              type="button"
            >
              <X size={18} />
            </button>
          </div>
        </div>
      </div>
    </header>
  );
}
