import { useEffect, useState, type ReactNode } from "react";
import { Shield, ShieldAlert, Wrench } from "lucide-react";
import { api } from "@/lib/api";
import type { AgentWallServiceStatus } from "@/lib/types";
import { useAppStore } from "@/store/appStore";

const fallbackServiceStatus: AgentWallServiceStatus = {
  serviceName: "AgentWallService",
  displayName: "AgentWall Protection Service",
  installed: false,
  running: false,
  startMode: "unknown",
  requiresAdmin: true,
  heartbeatPath: "",
};

export function Settings() {
  const [serviceStatus, setServiceStatus] = useState<AgentWallServiceStatus>(fallbackServiceStatus);
  const [isAdmin, setIsAdmin] = useState(false);
  const [loading, setLoading] = useState(true);
  const settings = useAppStore((state) => state.settings);
  const updateSetting = useAppStore((state) => state.updateSetting);
  const pushToast = useAppStore((state) => state.pushToast);

  const refreshSecurityStatus = async () => {
    try {
      const [admin, status] = await Promise.all([api.checkAdminPrivileges(), api.getAgentWallServiceStatus()]);
      setIsAdmin(admin);
      setServiceStatus(status);
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "读取高级防护状态失败");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refreshSecurityStatus();
  }, []);

  const runAction = async (action: () => Promise<AgentWallServiceStatus>, successText: string) => {
    try {
      setLoading(true);
      const nextStatus = await action();
      setServiceStatus(nextStatus);
      pushToast("success", successText);
    } catch (error) {
      pushToast("error", error instanceof Error ? error.message : "服务操作失败");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="card rounded-3xl p-5 xl:p-6">
        <h2 className="text-2xl font-bold">本地客户端设置</h2>
        <div className="mt-6 grid gap-4 xl:grid-cols-2">
          <Field label="语言">
            <input className="w-full rounded-xl border border-slate-200 px-3 py-2" value={settings.language} readOnly />
          </Field>
          <Field label="主题">
            <input className="w-full rounded-xl border border-slate-200 px-3 py-2" value={settings.theme} readOnly />
          </Field>
          <Field label="日志保留天数">
            <input
              className="w-full rounded-xl border border-slate-200 px-3 py-2"
              type="number"
              min={1}
              max={3650}
              value={settings.retentionDays}
              onChange={(event) => void updateSetting("retentionDays", Number(event.target.value))}
            />
          </Field>
          <Field label="数据存储路径">
            <input className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-600" value={settings.storagePath} readOnly />
          </Field>
        </div>
        <div className="mt-6 grid gap-3">
          <Switch
            label="开机启动"
            description="写入当前 Windows 用户的启动项，不需要管理员权限。"
            value={settings.autoLaunch}
            onChange={(value) => void updateSetting("autoLaunch", value)}
          />
          <Switch
            label="启用本地代理"
            description="启动受保护 Agent 时注入 HTTP_PROXY / HTTPS_PROXY，代理只监听 127.0.0.1，不解密 HTTPS。"
            value={settings.localProxy}
            onChange={(value) => void updateSetting("localProxy", value)}
          />
          <Switch
            label="启用命令 Shim"
            description="启动受保护 Agent 时决定是否创建 shim 并改写 PATH。"
            value={settings.commandShim}
            onChange={(value) => void updateSetting("commandShim", value)}
          />
          <Switch
            label="显示高风险弹窗"
            description="关闭后，命令守卫页面仍会记录事件，但不自动弹出审批窗口。"
            value={settings.highRiskDialog}
            onChange={(value) => void updateSetting("highRiskDialog", value)}
          />
          <Switch
            label="日志脱敏"
            description="导出时始终强制密钥脱敏；该开关保留为展示偏好。"
            value={settings.redactLogs}
            onChange={(value) => void updateSetting("redactLogs", value)}
          />
        </div>
      </div>

      <div className="card rounded-3xl p-5 xl:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-3">
              <Shield className="text-indigo-600" />
              <h3 className="text-2xl font-bold">Windows 原生高级防护</h3>
            </div>
            <p className="mt-2 text-sm text-slate-500">
              当前版本先提供 Windows Service 的安装、启动、自启动和心跳状态闭环，为后续接入进程树、Job Object、ETW、
              Firewall 与文件监控打基础。
            </p>
          </div>
          <button
            className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700"
            onClick={() => void refreshSecurityStatus()}
          >
            刷新状态
          </button>
        </div>

        <div className="mt-5 grid gap-4 xl:grid-cols-2">
          <StatusCard
            title="管理员权限"
            value={isAdmin ? "已获取" : "未获取"}
            tone={isAdmin ? "success" : "warning"}
            note={
              isAdmin
                ? "当前可以执行服务安装、启动、停止、重启与卸载。"
                : "控制 Windows Service 需要管理员权限，应用不会静默提权。"
            }
          />
          <StatusCard
            title="Service 状态"
            value={serviceStatus.running ? "运行中" : serviceStatus.installed ? "已安装未运行" : "未安装"}
            tone={serviceStatus.running ? "success" : serviceStatus.installed ? "info" : "warning"}
            note={`${serviceStatus.displayName} · 启动模式 ${serviceStatus.startMode || "unknown"}`}
          />
        </div>

        <div className="mt-6 grid gap-4 xl:grid-cols-2">
          <Field label="最近心跳">
            <input className="w-full rounded-xl border border-slate-200 px-3 py-2" value={serviceStatus.lastHeartbeatAt ?? "暂无"} readOnly />
          </Field>
          <Field label="心跳文件">
            <input className="w-full rounded-xl border border-slate-200 px-3 py-2" value={serviceStatus.heartbeatPath || "暂无"} readOnly />
          </Field>
        </div>

        {serviceStatus.lastError ? (
          <div className="mt-4 rounded-[18px] border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800">
            最近错误：{serviceStatus.lastError}
          </div>
        ) : null}

        {!isAdmin ? (
          <div className="mt-4 rounded-[18px] border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldAlert size={16} />
              需要管理员权限
            </div>
            <div className="mt-1">
              基础客户端功能仍可正常使用，但安装和控制 Windows Service 需要你以管理员身份重新打开 AgentWall。
            </div>
          </div>
        ) : null}

        <div className="mt-6 flex flex-wrap gap-3">
          <ActionButton
            disabled={loading || !isAdmin || serviceStatus.installed}
            onClick={() => void runAction(api.installAgentWallService, "Windows Service 已安装")}
          >
            安装服务
          </ActionButton>
          <ActionButton
            disabled={loading || !isAdmin || !serviceStatus.installed || serviceStatus.running}
            onClick={() => void runAction(api.startAgentWallService, "Windows Service 已启动")}
          >
            启动服务
          </ActionButton>
          <ActionButton
            disabled={loading || !isAdmin || !serviceStatus.running}
            onClick={() => void runAction(api.stopAgentWallService, "Windows Service 已停止")}
          >
            停止服务
          </ActionButton>
          <ActionButton
            disabled={loading || !isAdmin || !serviceStatus.installed}
            onClick={() => void runAction(api.restartAgentWallService, "Windows Service 已重启")}
          >
            重启服务
          </ActionButton>
          <ActionButton
            disabled={loading || !isAdmin || !serviceStatus.installed || serviceStatus.startMode === "auto"}
            onClick={() => void runAction(api.enableServiceAutostart, "已启用自动启动")}
          >
            启用自动启动
          </ActionButton>
          <ActionButton
            disabled={loading || !isAdmin || !serviceStatus.installed || serviceStatus.startMode !== "auto"}
            onClick={() => void runAction(api.disableServiceAutostart, "已关闭自动启动")}
          >
            关闭自动启动
          </ActionButton>
          <ActionButton
            disabled={loading || !isAdmin || !serviceStatus.installed}
            onClick={() => void runAction(api.uninstallAgentWallService, "Windows Service 已卸载")}
          >
            卸载服务
          </ActionButton>
        </div>

        <div className="mt-5 rounded-[18px] border border-slate-200 bg-slate-50 px-4 py-4 text-sm text-slate-600">
          <div className="flex items-center gap-2 font-semibold text-slate-800">
            <Wrench size={16} />
            当前阶段说明
          </div>
          <div className="mt-2">
            这一版先把 Service 基座做扎实。后续新增的 ETW、进程树、Job Object、Firewall 和文件监控能力会统一汇聚到“高级防护”页。
          </div>
        </div>
      </div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <div className="mb-2 text-sm font-semibold text-slate-600">{label}</div>
      {children}
    </label>
  );
}

function Switch({
  label,
  description,
  value,
  onChange,
}: {
  label: string;
  description?: string;
  value: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-[20px] border border-slate-200 bg-slate-50 px-4 py-4">
      <div>
        <div className="font-semibold">{label}</div>
        {description ? <div className="mt-1 text-sm text-slate-500">{description}</div> : null}
      </div>
      <button
        type="button"
        className={`relative h-7 w-12 rounded-full ${value ? "bg-indigo-500" : "bg-slate-300"}`}
        onClick={() => onChange(!value)}
      >
        <span className={`absolute top-1 h-5 w-5 rounded-full bg-white ${value ? "right-1" : "left-1"}`} />
      </button>
    </div>
  );
}

function ActionButton({ disabled, onClick, children }: { disabled?: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button
      disabled={disabled}
      className="rounded-xl bg-slate-900 px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
      onClick={onClick}
    >
      {children}
    </button>
  );
}

function StatusCard({
  title,
  value,
  note,
  tone,
}: {
  title: string;
  value: string;
  note: string;
  tone: "success" | "warning" | "info";
}) {
  const toneClass =
    tone === "success"
      ? "bg-emerald-100 text-emerald-700"
      : tone === "warning"
        ? "bg-amber-100 text-amber-700"
        : "bg-sky-100 text-sky-700";

  return (
    <div className="rounded-[20px] border border-slate-200 bg-white p-4">
      <div className="flex items-center justify-between gap-3">
        <div className="text-sm font-semibold text-slate-500">{title}</div>
        <span className={`rounded-full px-3 py-1 text-xs font-semibold ${toneClass}`}>{value}</span>
      </div>
      <div className="mt-3 text-sm text-slate-600">{note}</div>
    </div>
  );
}
