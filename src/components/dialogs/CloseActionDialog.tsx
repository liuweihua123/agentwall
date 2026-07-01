import { ConfirmDialog } from "../common/ConfirmDialog";
import { useAppStore } from "@/store/appStore";

interface CloseActionDialogProps {
  onMinimizeToTray: () => Promise<void>;
  onExitApp: () => Promise<void>;
}

export function CloseActionDialog({ onMinimizeToTray, onExitApp }: CloseActionDialogProps) {
  const open = useAppStore((state) => state.closeDialogOpen);
  const pending = useAppStore((state) => state.closeActionPending);
  const setOpen = useAppStore((state) => state.setCloseDialogOpen);

  return (
    <ConfirmDialog
      open={open}
      title="关闭 AgentWall"
      description="点击右上角关闭按钮时，可以选择最小化到系统托盘，或者直接退出程序。"
      actions={
        <div className="space-y-3">
          <button
            className="w-full rounded-2xl bg-indigo-600 px-4 py-3 font-semibold text-white disabled:cursor-not-allowed disabled:opacity-60"
            disabled={pending}
            onClick={() => void onMinimizeToTray()}
            type="button"
          >
            最小化到托盘
          </button>
          <button
            className="w-full rounded-2xl bg-slate-900 px-4 py-3 font-semibold text-white disabled:cursor-not-allowed disabled:opacity-60"
            disabled={pending}
            onClick={() => void onExitApp()}
            type="button"
          >
            直接退出
          </button>
          <button
            className="w-full rounded-2xl border border-slate-200 px-4 py-3 font-semibold text-slate-700 disabled:cursor-not-allowed disabled:opacity-60"
            disabled={pending}
            onClick={() => setOpen(false)}
            type="button"
          >
            取消
          </button>
        </div>
      }
    />
  );
}
