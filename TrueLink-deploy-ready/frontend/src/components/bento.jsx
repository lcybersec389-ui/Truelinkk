import { styleFor } from "@/lib/format";

export const Bento = ({ className = "", delay = 0, children, ...rest }) => (
  <div className={`bento fade-up ${className}`} style={{ animationDelay: `${delay * 70}ms` }} {...rest}>
    {children}
  </div>
);

export const LabelBadge = ({ label, testId }) => {
  const s = styleFor(label);
  return (
    <span data-testid={testId} className="inline-flex self-start w-fit items-center gap-1.5 border-2 border-black px-2 py-0.5 text-xs font-bold uppercase tracking-wide text-black"
      style={{ background: s.hex, boxShadow: "2px 2px 0 #f2f2f2" }}>
      <span className="h-1.5 w-1.5 bg-black" />
      {label}
    </span>
  );
};

export const ScoreRing = ({ score, label, size = 180 }) => {
  const s = styleFor(label);
  const r = size / 2 - 12, c = 2 * Math.PI * r;
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90" style={{ color: s.hex }}>
        <circle cx={size / 2} cy={size / 2} r={r} stroke="rgba(255,255,255,0.06)" strokeWidth="10" fill="none" />
        <circle cx={size / 2} cy={size / 2} r={r} stroke={s.hex} strokeWidth="10" fill="none" strokeLinecap="butt"
          strokeDasharray={c} strokeDashoffset={c - (c * (score ?? 0)) / 100} style={{ transition: "stroke-dashoffset 900ms ease" }} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">
        <div>
          <div className={`font-display text-5xl font-semibold ${s.text}`} data-testid="risk-score-value">{score}</div>
          <div className="text-xs text-[#9a9a9a] mt-1">/ 100 risk</div>
        </div>
      </div>
    </div>
  );
};

export const RulesBars = ({ rules, testId = "rules-breakdown" }) => {
  if (!rules?.length)
    return <p className="text-sm text-emerald-400" data-testid={`${testId}-empty`}>No rules triggered. Nothing suspicious found.</p>;
  const max = Math.max(...rules.map((r) => r.points), 1);
  return (
    <ul className="space-y-4" data-testid={testId}>
      {[...rules].sort((a, b) => b.points - a.points).map((r, i) => {
        const tone = r.points >= 25 ? "bg-rose-400" : r.points >= 10 ? "bg-amber-400" : "bg-zinc-400";
        return (
          <li key={r.id + i} data-testid={`rule-${r.id}`}>
            <div className="flex items-baseline justify-between gap-3 text-sm">
              <span className="font-medium">{r.name}</span>
              <span className="font-mono text-xs text-[#9a9a9a] shrink-0">+{r.points}</span>
            </div>
            <div className="mt-1.5 h-1.5 rounded-sm bg-white/5 overflow-hidden">
              <div className={`h-full rounded-sm ${tone}`} style={{ width: `${(r.points / max) * 100}%`, transition: "width 700ms ease" }} />
            </div>
            <p className="mt-1 text-xs text-[#9a9a9a] break-words">{r.detail}</p>
          </li>
        );
      })}
    </ul>
  );
};

export const KV = ({ k, v, testId }) => (
  <div className="flex items-start justify-between gap-4 border-b border-white/5 py-2.5 last:border-0 text-sm">
    <span className="text-[#9a9a9a] shrink-0">{k}</span>
    <span className="text-right break-all font-mono text-xs pt-0.5" data-testid={testId}>{v ?? "—"}</span>
  </div>
);
