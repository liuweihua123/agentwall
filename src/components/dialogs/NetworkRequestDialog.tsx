import { ConfirmDialog } from "../common/ConfirmDialog";
import { useApprovalStore } from "@/store/approvalStore";
import { useAppStore } from "@/store/appStore";

export function NetworkRequestDialog() {
  const open = useAppStore((state) => state.networkDialogOpen);
  const setDialog = useAppStore((state) => state.setDialog);
  const approval = useApprovalStore((state) => state.selectedApproval);
  const decideApproval = useApprovalStore((state) => state.decideApproval);

  if (!open || !approval || approval.approvalType !== "network") return null;

  return (
    <ConfirmDialog
      open={open}
      title={approval.title}
      description={approval.description}
      actions={
        <div className="space-y-4">
          <div className="space-y-3 text-sm">
            <div className="rounded-2xl bg-slate-950 p-4 font-mono text-sm text-white">
              {approval.method ? `${approval.method} ` : ""}
              {approval.host ?? approval.target}
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">风险等级</span>
              <span className="rounded-lg bg-amber-500 px-2 py-1 text-xs font-bold text-white">{approval.riskLevel}</span>
            </div>
            <p className="text-slate-600">{approval.explanation}</p>
            {approval.recommendation ? <p className="text-slate-500">建议：{approval.recommendation}</p> : null}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <button
              className="rounded-2xl bg-indigo-600 px-4 py-3 font-semibold text-white"
              onClick={async () => {
                await decideApproval(approval.id, "allow");
                setDialog("network", false);
              }}
            >
              允许本次
            </button>
            <button
              className="rounded-2xl border border-slate-200 px-4 py-3 font-semibold text-slate-700"
              onClick={async () => {
                await decideApproval(approval.id, "deny");
                setDialog("network", false);
              }}
            >
              保持阻断
            </button>
          </div>
        </div>
      }
    />
  );
}
