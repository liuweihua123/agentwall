import { Outlet, useLocation } from "react-router-dom";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { CommandApprovalDialog } from "../dialogs/CommandApprovalDialog";
import { SecretAccessDialog } from "../dialogs/SecretAccessDialog";
import { NetworkRequestDialog } from "../dialogs/NetworkRequestDialog";
import { CloseActionDialog } from "../dialogs/CloseActionDialog";
import { useAppStore } from "@/store/appStore";

const titles: Record<string, { title: string; subtitle: string }> = {
  "/": { title: "安全总览", subtitle: "统一保护你的 Claude Code、Codex、Gemini CLI 和 OpenCode" },
  "/agents": { title: "受保护 Agent", subtitle: "发现、接管并审计本机 AI Coding Agent 的执行入口" },
  "/sandbox": { title: "项目沙箱", subtitle: "以项目为边界配置目录、网络与命令审批策略" },
  "/command-guard": { title: "命令守卫", subtitle: "对命令执行做风险判断、审批与审计记录" },
  "/secret-shield": { title: "密钥保护", subtitle: "识别敏感文件与密钥模式，并保证全程脱敏" },
  "/network-firewall": { title: "网络防护", subtitle: "对外部域名访问、请求体与上传行为建立控制" },
  "/prompt-scanner": { title: "Prompt 注入扫描", subtitle: "扫描仓库中的隐藏指令、越权诱导和泄密提示" },
  "/diff-review": { title: "Diff 安全审查", subtitle: "检查 AI 修改是否引入网络、认证与执行风险" },
  "/audit-logs": { title: "审计日志", subtitle: "按事件、风险等级与处理结果追踪完整审计链路" },
  "/policy-center": { title: "策略中心", subtitle: "切换内置策略模板，并保存项目级策略快照" },
  "/settings": { title: "设置", subtitle: "配置本地代理、命令 Shim、日志保留和数据目录" },
};

export function AppShell() {
  const location = useLocation();
  const meta = titles[location.pathname] ?? titles["/"];
  const bootstrapping = useAppStore((state) => state.bootstrapping);
  const toasts = useAppStore((state) => state.toasts);
  const dismissToast = useAppStore((state) => state.dismissToast);
  const minimizeToTray = useAppStore((state) => state.minimizeToTray);
  const exitApplication = useAppStore((state) => state.exitApplication);

  return (
    <div className="min-h-screen">
      <Sidebar />
      <main className="ml-[var(--sidebar-width)] min-h-screen px-[var(--content-gutter)] py-5 xl:py-6">
        <TopBar title={meta.title} subtitle={meta.subtitle} />
        <Outlet />
      </main>

      {bootstrapping ? (
        <div className="fixed inset-0 z-30 flex items-center justify-center bg-white/50 backdrop-blur-sm">
          <div className="card rounded-[24px] px-6 py-4 text-sm font-semibold text-slate-700">正在加载本地数据...</div>
        </div>
      ) : null}

      <div className="fixed right-4 top-4 z-50 space-y-2 xl:right-6 xl:top-6">
        {toasts.map((toast) => (
          <button
            key={toast.id}
            className={`card min-w-[240px] max-w-[320px] rounded-2xl px-4 py-3 text-left text-sm ${
              toast.tone === "error"
                ? "border-red-200 bg-red-50 text-red-700"
                : toast.tone === "success"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                  : "border-sky-200 bg-sky-50 text-sky-700"
            }`}
            onClick={() => dismissToast(toast.id)}
            type="button"
          >
            {toast.text}
          </button>
        ))}
      </div>

      <CommandApprovalDialog />
      <SecretAccessDialog />
      <NetworkRequestDialog />
      <CloseActionDialog onMinimizeToTray={minimizeToTray} onExitApp={exitApplication} />
    </div>
  );
}
