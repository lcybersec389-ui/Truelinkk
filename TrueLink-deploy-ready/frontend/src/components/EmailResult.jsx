import { CheckCircle2, XCircle, MinusCircle, Users, MessageSquareWarning, Link2, ListChecks } from "lucide-react";
import { Bento, LabelBadge, ScoreRing, RulesBars, KV } from "@/components/bento";
import { defang } from "@/lib/format";

const AuthCard = ({ name, value, delay }) => {
  const pass = value === "pass", fail = ["fail", "softfail", "permerror"].includes(value);
  const Icon = pass ? CheckCircle2 : fail ? XCircle : MinusCircle;
  const tone = pass ? "text-emerald-400 border-emerald-500/20 bg-emerald-500/5" : fail ? "text-rose-400 border-rose-500/20 bg-rose-500/5" : "text-amber-400 border-amber-500/20 bg-amber-500/5";
  return (
    <Bento className={`lg:col-span-2 ${tone}`} delay={delay} data-testid={`auth-card-${name.toLowerCase()}`}>
      <p className="bento-label">{name}</p>
      <Icon size={28} strokeWidth={1.5} className="mt-4" />
      <p className="mt-2 font-display text-2xl font-semibold capitalize" data-testid={`auth-${name.toLowerCase()}-value`}>{value}</p>
    </Bento>
  );
};

const PhraseList = ({ phrases }) => (
  <div className="space-y-3">
    {Object.entries(phrases || {}).map(([cat, hits]) => (
      <div key={cat}>
        <p className="text-xs text-[#9a9a9a] capitalize mb-1.5">{cat}</p>
        <div className="flex flex-wrap gap-1.5">
          {hits.length ? hits.map((h) => <span key={h} className="rounded-md border border-amber-500/20 bg-amber-500/10 px-2 py-0.5 text-xs text-amber-300">“{h}”</span>)
            : <span className="text-xs text-zinc-600">none</span>}
        </div>
      </div>
    ))}
  </div>
);

export const EmailResult = ({ r, onOpenLink }) => (
  <div className="grid grid-cols-1 lg:grid-cols-12 gap-5" data-testid="email-result">
    <Bento className="lg:col-span-4 lg:row-span-2 flex flex-col" data-testid="email-score-card">
      <p className="bento-label">Email risk</p>
      <div className="flex-1 grid place-items-center py-6"><ScoreRing score={r.score} label={r.label} /></div>
      <LabelBadge label={r.label} testId="email-risk-label" />
      <p className="mt-3 text-sm font-medium break-words" data-testid="email-subject">{r.headers?.subject || "(no subject)"}</p>
    </Bento>
    <AuthCard name="SPF" value={r.auth.spf} delay={1} />
    <AuthCard name="DKIM" value={r.auth.dkim} delay={2} />
    <AuthCard name="DMARC" value={r.auth.dmarc} delay={3} />
    <Bento className="lg:col-span-2 lg:row-span-1" delay={4} data-testid="mismatch-count-card">
      <p className="bento-label">Mismatches</p>
      <p className={`mt-4 font-display text-4xl font-semibold ${r.mismatches.length ? "text-rose-400" : "text-emerald-400"}`}>{r.mismatches.length}</p>
    </Bento>
    <Bento className="lg:col-span-8" delay={5} data-testid="sender-card">
      <p className="bento-label flex items-center gap-2 mb-3"><Users size={13} /> Sender identity</p>
      <KV k="Display name" v={r.headers?.from_name} testId="header-from-name" />
      <KV k="From" v={defang(r.headers?.from)} testId="header-from" />
      <KV k="Reply-To" v={r.headers?.reply_to ? defang(r.headers.reply_to) : null} testId="header-reply-to" />
      <KV k="Return-Path" v={r.headers?.return_path ? defang(r.headers.return_path) : null} testId="header-return-path" />
      {r.mismatches.map((m, i) => (
        <p key={i} className="mt-2 rounded-sm border border-rose-500/20 bg-rose-500/10 px-3 py-2 text-xs text-rose-300" data-testid={`mismatch-${i}`}>
          <b>{m.type}:</b> {defang(m.a)} ≠ {defang(m.b)}
        </p>
      ))}
    </Bento>
    <Bento className="lg:col-span-6" delay={6} data-testid="email-rules-card">
      <p className="bento-label flex items-center gap-2 mb-4"><ListChecks size={13} /> Explanation</p>
      <RulesBars rules={r.rules} testId="email-rules" />
    </Bento>
    <Bento className="lg:col-span-6" delay={7} data-testid="phrases-card">
      <p className="bento-label flex items-center gap-2 mb-4"><MessageSquareWarning size={13} /> Body language</p>
      <PhraseList phrases={r.phrases} />
    </Bento>
    <Bento className="lg:col-span-12" delay={8} data-testid="email-links-card">
      <p className="bento-label flex items-center gap-2 mb-4"><Link2 size={13} /> Links in body · {r.links.length}</p>
      {!r.links.length && <p className="text-sm text-[#9a9a9a]">No links found.</p>}
      <div className="grid gap-2">
        {r.links.map((l, i) => (
          <button key={i} type="button" onClick={() => onOpenLink?.(l.url)} data-testid={`email-link-${i}`}
            className="flex flex-col sm:flex-row sm:items-center gap-2 rounded-sm border border-white/5 bg-[#000000] px-4 py-3 text-left hover:border-white/20 transition-colors">
            <span className="font-mono text-xs break-all flex-1">{defang(l.url)}</span>
            <span className="text-xs text-[#9a9a9a]">{l.top_reason}</span>
            <span className="font-mono text-xs w-8">{l.score ?? "—"}</span>
            <LabelBadge label={l.label} />
          </button>
        ))}
      </div>
    </Bento>
  </div>
);
