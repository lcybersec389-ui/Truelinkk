import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { PieChart, Pie, Cell, ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, BarChart, Bar } from "recharts";
import { Activity, ShieldX, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import { defang, fmtDate } from "@/lib/format";
import { Bento, LabelBadge } from "@/components/bento";
import { PageHeader } from "@/components/PageHeader";

const C = { Safe: "#00ff9f", Suspicious: "#fcee0a", Malicious: "#ff2a6d" };
const tip = { contentStyle: { background: "#141414", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 12, fontSize: 12 }, labelStyle: { color: "#9a9a9a" } };

const Stat = ({ label, value, icon: Icon, tone, delay, id }) => (
  <Bento className="lg:col-span-3" delay={delay} data-testid={`stat-${id}`}>
    <div className="flex items-center justify-between">
      <p className="bento-label">{label}</p>
      <Icon size={18} strokeWidth={1.5} className={tone} />
    </div>
    <p className={`mt-6 font-display text-5xl font-semibold ${tone}`} data-testid={`stat-${id}-value`}>{value}</p>
  </Bento>
);

export default function Dashboard() {
  const nav = useNavigate();
  const [d, setD] = useState(null);
  useEffect(() => { api.get("/dashboard").then((r) => setD(r.data)); }, []);
  if (!d) return <div className="text-sm text-[#9a9a9a]" data-testid="dashboard-loading">Loading…</div>;
  const dist = ["Safe", "Suspicious", "Malicious"].map((k) => ({ name: k, value: d[k.toLowerCase()] }));

  return (
    <div>
      <PageHeader eyebrow="Dashboard" title="Threat overview" desc={`${d.by_type.url || 0} URL scans and ${d.by_type.email || 0} email scans so far.`} />
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-12 gap-5">
        <Stat label="Total scans" value={d.total} icon={Activity} tone="text-[#f2f2f2]" delay={0} id="total" />
        <Stat label="Malicious" value={d.malicious} icon={ShieldX} tone="text-rose-400" delay={1} id="malicious" />
        <Stat label="Suspicious" value={d.suspicious} icon={ShieldAlert} tone="text-amber-400" delay={2} id="suspicious" />
        <Stat label="Safe" value={d.safe} icon={ShieldCheck} tone="text-emerald-400" delay={3} id="safe" />

        <Bento className="md:col-span-2 lg:col-span-8" delay={4} data-testid="chart-over-time">
          <p className="bento-label mb-4">Scans over time · 14 days</p>
          <div className="h-64">
            <ResponsiveContainer>
              <AreaChart data={d.over_time.map((x) => ({ ...x, date: x.date.slice(5) }))}>
                <defs>{Object.entries(C).map(([k, c]) => (
                  <linearGradient key={k} id={`g${k}`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={c} stopOpacity={0.35} /><stop offset="1" stopColor={c} stopOpacity={0} /></linearGradient>
                ))}</defs>
                <XAxis dataKey="date" stroke="#444444" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis allowDecimals={false} stroke="#444444" fontSize={11} tickLine={false} axisLine={false} width={24} />
                <Tooltip {...tip} />
                {Object.entries(C).map(([k, c]) => <Area key={k} type="monotone" dataKey={k} stackId="1" stroke={c} fill={`url(#g${k})`} strokeWidth={1.5} />)}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Bento>

        <Bento className="md:col-span-2 lg:col-span-4" delay={5} data-testid="chart-risk-distribution">
          <p className="bento-label mb-2">Risk distribution</p>
          <div className="h-52 relative">
            <ResponsiveContainer>
              <PieChart>
                <Pie data={dist} dataKey="value" innerRadius={58} outerRadius={84} paddingAngle={3} stroke="none">
                  {dist.map((x) => <Cell key={x.name} fill={C[x.name]} />)}
                </Pie>
                <Tooltip {...tip} itemStyle={{ color: "#f2f2f2" }} />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 grid place-items-center pointer-events-none">
              <span className="font-display text-3xl font-semibold">{d.total}</span>
            </div>
          </div>
          <div className="flex justify-center gap-4 text-xs text-[#9a9a9a]">
            {dist.map((x) => <span key={x.name} className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-sm" style={{ background: C[x.name] }} />{x.name}</span>)}
          </div>
        </Bento>

        <Bento className="md:col-span-2 lg:col-span-5" delay={6} data-testid="chart-top-rules">
          <p className="bento-label mb-4">Top triggered rules</p>
          <div className="h-72">
            <ResponsiveContainer>
              <BarChart data={d.top_rules} layout="vertical" margin={{ left: 0, right: 12 }}>
                <XAxis type="number" hide allowDecimals={false} />
                <YAxis type="category" dataKey="name" width={140} stroke="#9a9a9a" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip {...tip} cursor={{ fill: "rgba(255,255,255,0.03)" }} itemStyle={{ color: "#f2f2f2" }} />
                <Bar dataKey="count" fill="#fcee0a" radius={[0, 6, 6, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Bento>

        <Bento className="md:col-span-2 lg:col-span-7" delay={7} data-testid="recent-scans-card">
          <div className="flex items-center justify-between mb-3">
            <p className="bento-label">Recent scans</p>
            <button className="text-xs text-[#9a9a9a] hover:text-[#f2f2f2]" onClick={() => nav("/history")} data-testid="view-all-history">View all →</button>
          </div>
          <div className="divide-y divide-white/5">
            {d.recent.map((s, i) => (
              <button key={s.id} onClick={() => nav(`/scan/${s.id}`)} data-testid={`recent-scan-${i}`}
                className="w-full flex items-center gap-3 py-3 text-left hover:bg-white/[0.02] transition-colors">
                <span className="rounded-md border border-white/10 px-1.5 py-0.5 text-[10px] uppercase text-[#9a9a9a]">{s.type}</span>
                <span className="flex-1 min-w-0 truncate font-mono text-xs">{s.type === "url" ? defang(s.input) : s.input}</span>
                <span className="hidden sm:block text-[11px] text-zinc-500">{fmtDate(s.created_at)}</span>
                <span className="font-mono text-xs w-7 text-right">{s.score}</span>
                <LabelBadge label={s.label} />
              </button>
            ))}
          </div>
        </Bento>
      </div>
    </div>
  );
}
