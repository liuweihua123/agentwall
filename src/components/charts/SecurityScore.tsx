export function SecurityScore({ value }: { value: number }) {
  const dash = `${value}, 100`;

  return (
    <div className="flex items-center gap-4">
      <div className="relative h-16 w-16 xl:h-18 xl:w-18">
        <svg className="h-full w-full -rotate-90" viewBox="0 0 36 36">
          <path d="M18 2.08a15.92 15.92 0 1 1 0 31.84a15.92 15.92 0 1 1 0-31.84" fill="none" stroke="#e6e9f2" strokeWidth="3" />
          <path d="M18 2.08a15.92 15.92 0 1 1 0 31.84a15.92 15.92 0 1 1 0-31.84" fill="none" stroke="#0c7a4d" strokeDasharray={dash} strokeWidth="3" />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center text-xl font-bold text-emerald-700">{value}</div>
      </div>
      <div>
        <p className="text-lg font-semibold">当前安全评分</p>
        <p className="mt-1 text-sm text-slate-500">包含 3 个改进建议待处理</p>
      </div>
    </div>
  );
}
