import {
  Blocks,
  Bot,
  Cable,
  FileSearch,
  FolderLock,
  Gauge,
  Logs,
  Network,
  ScanSearch,
  Settings,
  Shield,
  ShieldPlus,
  TerminalSquare,
} from "lucide-react";
import { NavLink } from "react-router-dom";

const navItems = [
  { to: "/", label: "控制面板", icon: Gauge },
  { to: "/agents", label: "受保护 Agent", icon: Shield },
  { to: "/sandbox", label: "项目沙箱", icon: FolderLock },
  { to: "/command-guard", label: "命令守卫", icon: TerminalSquare },
  { to: "/secret-shield", label: "密钥保护", icon: Bot },
  { to: "/network-firewall", label: "网络防护", icon: Network },
  { to: "/prompt-scanner", label: "Prompt 注入扫描", icon: ScanSearch },
  { to: "/diff-review", label: "Diff 安全审查", icon: Cable },
  { to: "/audit-logs", label: "审计日志", icon: Logs },
  { to: "/policy-center", label: "策略中心", icon: Blocks },
  { to: "/advanced-protection", label: "高级防护", icon: ShieldPlus },
  { to: "/settings", label: "设置", icon: Settings },
];

export function Sidebar() {
  return (
    <aside className="glass fixed left-0 top-0 z-30 flex h-screen w-[var(--sidebar-width)] flex-col border-r border-white/60 px-4 py-5">
      <div className="px-2">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
            <Shield size={20} />
          </div>
          <div>
            <div className="text-[18px] font-bold tracking-[-0.02em]">AgentWall</div>
            <p className="text-xs text-slate-500">AI Agent Security</p>
          </div>
        </div>
      </div>

      <nav className="scrollbar-thin mt-7 flex-1 space-y-1 overflow-y-auto pr-1">
        {navItems.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-3 py-3 text-[15px] transition ${
                isActive
                  ? "border-l-4 border-indigo-600 bg-sky-100/80 font-semibold text-indigo-700"
                  : "text-slate-700 hover:bg-white/70"
              }`
            }
          >
            <Icon size={20} />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="mt-4 space-y-3 border-t border-slate-200/80 pt-4">
        <div className="rounded-2xl bg-slate-100 px-4 py-3 text-center">
          <div className="text-xs font-bold tracking-[0.18em] text-slate-700">LOCAL PROTECTION MODE</div>
          <div className="mt-1 text-lg font-semibold text-slate-800">GUARDING</div>
        </div>
        <div className="flex items-center gap-3 px-2 text-sm text-slate-600">
          <FileSearch size={18} />
          <span>帮助中心</span>
        </div>
      </div>
    </aside>
  );
}
