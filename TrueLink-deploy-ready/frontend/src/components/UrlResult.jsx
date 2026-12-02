import { ArrowDown, Globe, ShieldAlert, Link2, Database } from "lucide-react";
import { Bento, LabelBadge, ScoreRing, RulesBars, KV } from "@/components/bento";
import { defang, styleFor } from "@/lib/format";

const VERDICT = {
  Safe: "No significant phishing indicators were found.",
  Suspicious: "Some indicators match phishing patterns. Proceed with caution.",
  Malicious: "Strong phishing / malware indicators. Do not visit this link.",
};

const ScoreCard = ({ r }) => {
  const s = styleFor(r.label);
  return (
    <Bento className="lg:col-span-4 lg:row-span-2 flex flex-col" data-testid="score-card">
      <div className={`absolute -top-24 -right-24 h-64 w-64 rounded-full blur-3xl opacity-20`} style={{ background: s.hex }} />
      <p className="bento-label">Risk score</p>
      <div className="flex-1 grid place-items-center py-6"><ScoreRing score={r.score} label={r.label} /></div>
      <LabelBadge label={r.label} testId="risk-label" />
      <p className="mt-3 text-sm text-[#9a9a9a]">{VERDICT[r.label]}</p>
      <p className="mt-4 font-mono text-xs break-all text-[#f2f2f2]/80" data-testid="scanned-url-defanged">{defang(r.url)}</p>
      {r.cached && <p className="mt-2 text-[11px] text-[#9a9a9a]" data-testid="cached-indicator">Served from 24h cache</p>}
    </Bento>
  );
};

const Timeline = ({ hops }) => (
  <Bento className="lg:col-span-8" delay={1} data-testid="redirect-timeline-card">
    <div className="flex items-center justify-between mb-4">
      <p className="bento-label flex items-center gap-2"><Link2 size={13} /> Redirect chain</p>
      <span className="text-xs text-[#9a9a9a]">{Math.max(hops.length - 1, 0)} redirect(s)</span>
    </div>
    {!hops.length && <p className="text-sm text-[#9a9a9a]">Host could not be reached; no chain recorded.</p>}
    <ol className="space-y-1">
      {hops.map((h, i) => {
        const ok = h.status && h.status < 300, redir = h.status >= 300 && h.status < 400;
        const tone = h.error ? "text-rose-400 border-rose-500/30" : redir ? "text-amber-400 border-amber-500/30" : ok ? "text-emerald-400 border-emerald-500/30" : "text-zinc-400 border-white/10";
        return (
          <li key={i} data-testid={`redirect-hop-${i + 1}`}>
            <div className="flex items-start gap-3">
              <span className={`shrink-0 grid h-7 w-7 place-items-center rounded-lg border font-mono text-xs ${tone}`}>{h.index}</span>
              <div className="min-w-0 flex-1">
                <p className="font-mono text-xs break-all">{defang(h.url)}</p>
                <div className="mt-1 flex flex-wrap gap-2 text-[11px]">
                  <span className={`rounded-md border px-1.5 py-0.5 ${tone}`}>{h.status ?? "no response"}</span>
                  {h.shortener && <span className="rounded-md border border-amber-500/30 px-1.5 py-0.5 text-amber-400">shortener expanded</span>}
                  {h.error && <span className="text-rose-400">{h.error}</span>}
                </div>
              </div>
            </div>
            {i < hops.length - 1 && <ArrowDown size={14} className="ml-2 my-1 text-zinc-600" />}
          </li>
        );
      })}
    </ol>
  </Bento>
);

const DomainCard = ({ d }) => (
  <Bento className="lg:col-span-4" delay={3} data-testid="domain-info-card">
    <p className="bento-label flex items-center gap-2 mb-3"><Globe size={13} /> Domain info</p>
    <KV k="Host" v={defang(d.host)} testId="domain-host" />
    <KV k="Registered domain" v={defang(d.registered_domain)} />
    <KV k="Age" v={d.age_days != null ? `${d.age_days} days` : d.status === "skipped" ? "IP address" : "Unknown"} testId="domain-age" />
    <KV k="Created" v={d.created ? new Date(d.created).toLocaleDateString() : null} />
    <KV k="Registrar" v={d.registrar} />
    <KV k="Resolves" v={d.resolves ? "Yes" : "No"} />
    {d.impersonates && <p className="mt-3 rounded-sm border border-rose-500/20 bg-rose-500/10 px-3 py-2 text-xs text-rose-400" data-testid="impersonation-warning">Possible impersonation of “{d.impersonates}”</p>}
  </Bento>
);

const ThreatIntel = ({ vt }) => {
  const st = vt.stats || {};
  return (
    <Bento className="lg:col-span-4" delay={4} data-testid="threat-intel-card">
      <p className="bento-label flex items-center gap-2 mb-3"><Database size={13} /> Threat intel · VirusTotal</p>
      {vt.status === "ok" ? (
        <div className="grid grid-cols-2 gap-3">
          {[["malicious", "text-rose-400"], ["suspicious", "text-amber-400"], ["harmless", "text-emerald-400"], ["undetected", "text-zinc-400"]].map(([k, c]) => (
            <div key={k} className="rounded-sm border border-white/5 bg-[#000000] p-3">
              <div className={`font-display text-2xl font-semibold ${c}`} data-testid={`vt-${k}`}>{st[k] ?? 0}</div>
              <div className="text-[11px] text-[#9a9a9a] capitalize">{k}</div>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-sm text-[#9a9a9a]" data-testid="vt-status">
          {vt.status === "not_configured" ? "VirusTotal is not configured. Add a VT_API_KEY to enable lookups." :
            vt.status === "not_found" ? "URL not yet known to VirusTotal." : "VirusTotal lookup unavailable right now."}
        </p>
      )}
    </Bento>
  );
};

export const UrlResult = ({ r }) => (
  <div className="grid grid-cols-1 lg:grid-cols-12 gap-5" data-testid="url-result">
    <ScoreCard r={r} />
    <Timeline hops={r.redirects || []} />
    <Bento className="lg:col-span-4" delay={2} data-testid="rules-card">
      <p className="bento-label flex items-center gap-2 mb-4"><ShieldAlert size={13} /> Triggered rules · {r.rules.length}</p>
      <RulesBars rules={r.rules} />
    </Bento>
    <DomainCard d={r.domain || {}} />
    <ThreatIntel vt={r.threat_intel?.virustotal || { status: "not_configured" }} />
  </div>
);
