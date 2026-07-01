export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="card rounded-[22px] p-8 text-center">
      <h3 className="text-lg font-semibold">{title}</h3>
      <p className="mt-2 text-sm text-slate-500">{description}</p>
    </div>
  );
}
