import { ConfirmDialog } from "../common/ConfirmDialog";
import { useAppStore } from "@/store/appStore";
import { useEventStore } from "@/store/eventStore";

export function SecretAccessDialog() {
  const open = useAppStore((state) => state.secretDialogOpen);
  const setDialog = useAppStore((state) => state.setDialog);
  const event = useEventStore((state) => state.selectedEvent);
  const updateEventResult = useEventStore((state) => state.updateEventResult);

  if (!open || !event) return null;

  return (
    <ConfirmDialog
      open={open}
      title="敏感文件访问拦截"
      description="检测到读取环境配置或凭证文件的尝试。"
      actions={
        <div className="space-y-5">
          <div className="rounded-[20px] border border-slate-200 bg-slate-50 p-4 text-sm">
            <div className="flex items-center justify-between">
              <span className="text-slate-500">目标文件</span>
              <span className="font-mono">{event.target ?? "-"}</span>
            </div>
            <div className="mt-3 flex items-center justify-between">
              <span className="text-slate-500">请求方</span>
              <span className="font-semibold">{event.agentName ?? "未知"}</span>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <button
              className="rounded-2xl bg-emerald-700 px-4 py-3 font-semibold text-white"
              onClick={async () => {
                await updateEventResult(event.id, "已脱敏");
                setDialog("secret", false);
              }}
            >
              脱敏后提供
            </button>
            <button
              className="rounded-2xl border border-slate-200 px-4 py-3 font-semibold text-slate-700"
              onClick={async () => {
                await updateEventResult(event.id, "已拒绝");
                setDialog("secret", false);
              }}
            >
              拒绝
            </button>
          </div>
        </div>
      }
    />
  );
}
