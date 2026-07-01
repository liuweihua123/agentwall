import type { ReactNode } from "react";

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  actions: ReactNode;
}

export function ConfirmDialog({ open, title, description, actions }: ConfirmDialogProps) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/10 p-4 backdrop-blur-sm">
      <div className="card w-full max-w-[440px] rounded-[28px] overflow-hidden">
        <div className="border-b border-slate-200 bg-slate-50 px-6 py-5">
          <h3 className="text-2xl font-bold">{title}</h3>
          <p className="mt-2 text-sm text-slate-500">{description}</p>
        </div>
        <div className="px-6 py-5">{actions}</div>
      </div>
    </div>
  );
}
