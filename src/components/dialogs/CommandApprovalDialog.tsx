import { ConfirmDialog } from "../common/ConfirmDialog";
import { useApprovalStore } from "@/store/approvalStore";
import { useAppStore } from "@/store/appStore";

export function CommandApprovalDialog() {
  const open = useAppStore((state) => state.commandDialogOpen);
  const setDialog = useAppStore((state) => state.setDialog);
  const approval = useApprovalStore((state) => state.selectedApproval);
  const decideApproval = useApprovalStore((state) => state.decideApproval);

  if (!open || !approval || approval.approvalType !== "command") return null;

  return (
    <ConfirmDialog
      open={open}
      title={approval.title}
      description={approval.description}
      actions={
        <div className="space-y-4">
          <div className="space-y-3 text-sm">
            <div className="flex items-center justify-between">
              <span className="text-slate-500">风险等级</span>
              <span className="rounded-lg bg-red-600 px-2 py-1 text-xs font-bold text-white">{approval.riskLevel}</span>
            </div>
            <div>
              <div className="mb-2 text-slate-500">暂停的命令</div>
              <div className="max-h-[180px] overflow-auto rounded-2xl bg-slate-900 p-4 font-mono text-sm text-slate-100">
                {approval.command ?? approval.target}
              </div>
            </div>
            <p className="text-slate-600">{approval.explanation}</p>
            {approval.recommendation ? <p className="text-slate-500">建议：{approval.recommendation}</p> : null}
          </div>
          <div className="space-y-2">
            <button
              className="w-full rounded-2xl bg-red-600 px-4 py-3 font-semibold text-white"
              onClick={async () => {
                await decideApproval(approval.id, "deny");
                setDialog("command", false);
              }}
            >
              拒绝执行
            </button>
            <div className="grid grid-cols-2 gap-2">
              <button
                className="rounded-2xl bg-indigo-600 px-4 py-3 font-semibold text-white"
                onClick={async () => {
                  await decideApproval(approval.id, "allow");
                  setDialog("command", false);
                }}
              >
                允许本次
              </button>
              <button className="rounded-2xl border border-slate-200 px-4 py-3 font-semibold text-slate-700" onClick={() => setDialog("command", false)}>
                稍后处理
              </button>
            </div>
          </div>
        </div>
      }
    />
  );
}
