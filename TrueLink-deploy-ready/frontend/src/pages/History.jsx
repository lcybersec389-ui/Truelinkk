import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Download, Search } from "lucide-react";
import { toast } from "sonner";
import { api, errMsg } from "@/lib/api";
import { defang, fmtDate } from "@/lib/format";
import { Bento, LabelBadge } from "@/components/bento";
import { PageHeader } from "@/components/PageHeader";

const Pills = ({ value, onChange, options, id }) => (
  <div className="flex rounded-sm border border-white/10 p-1 text-xs" data-testid={`filter-${id}`}>
    {options.map(([v, l]) => (
      <button key={l} onClick={() => onChange(v)} data-testid={`filter-${id}-${l.toLowerCase()}`}
        className={`rounded-sm px-3 py-1.5 transition-colors ${value === v ? "bg-[#fcee0a] text-[#000000] font-semibold" : "text-[#9a9a9a] hover:text-[#f2f2f2]"}`}>{l}</button>
    ))}
  </div>
);

export default function History() {
  const nav = useNavigate();
  const [type, setType] = useState("");
  const [label, setLabel] = useState("");
  const [q, setQ] = useState("");
  const [data, setData] = useState({ items: [], total: 0 });

  useEffect(() => {
    const t = setTimeout(() => {
      api.get("/scans", { params: { type: type || undefined, label: label || undefined, q: q || undefined, limit: 500 } })
        .then((r) => setData(r.data)).catch((e) => toast.error(errMsg(e)));
    }, 250);
    return () => clearTimeout(t);
  }, [type, label, q]);

  const exportJson = async () => {
    try {
      const { data: rows } = await api.get("/scans/export");
      const blob = new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" });
      const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: "truelink-scans.json" });
      a.click();
      URL.revokeObjectURL(a.href);
      toast.success(`Exported ${rows.length} scans`);
    } catch (e) {
      toast.error(errMsg(e));
    }
  };

  return (
    <div>
      <PageHeader eyebrow="History" title="Every scan, on record">
        <button className="btn-ghost" onClick={exportJson} data-testid="export-json-button"><Download size={15} /> Export JSON</button>
      </PageHeader>
      <Bento className="flex flex-col xl:flex-row gap-3 xl:items-center">
        <div className="relative flex-1">
          <Search size={15} className="absolute left-4 top-1/2 -translate-y-1/2 text-zinc-500" />
          <input className="field pl-10 !py-2.5" placeholder="Search URL or subject…" value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} data-testid="history-search-input" />
        </div>
        <div className="flex flex-wrap gap-2">
          <Pills id="type" value={type} onChange={setType} options={[["", "All"], ["url", "URL"], ["email", "Email"]]} />
          <Pills id="label" value={label} onChange={setLabel} options={[["", "Any"], ["Safe", "Safe"], ["Suspicious", "Suspicious"], ["Malicious", "Malicious"]]} />
        </div>
      </Bento>
      <Bento className="mt-5 !p-0 overflow-x-auto" delay={1} data-testid="history-table">
        <table className="w-full text-sm min-w-[680px]">
          <thead className="text-left text-[11px] uppercase tracking-[0.15em] text-[#9a9a9a]">
            <tr className="border-b border-white/10"><th className="p-4">Type</th><th className="p-4">Input</th><th className="p-4">Score</th><th className="p-4">Label</th><th className="p-4">Date</th></tr>
          </thead>
          <tbody>
            {data.items.map((s, i) => (
              <tr key={s.id} onClick={() => nav(`/scan/${s.id}`)} data-testid={`history-row-${i}`} className="cursor-pointer border-b border-white/5 last:border-0 hover:bg-[#222222] transition-colors">
                <td className="p-4"><span className="rounded-md border border-white/10 px-1.5 py-0.5 text-[10px] uppercase text-[#9a9a9a]">{s.type}</span></td>
                <td className="p-4 font-mono text-xs break-all max-w-lg">{s.type === "url" ? defang(s.input) : s.input}</td>
                <td className="p-4 font-mono">{s.score}</td>
                <td className="p-4"><LabelBadge label={s.label} /></td>
                <td className="p-4 text-xs text-[#9a9a9a] whitespace-nowrap">{fmtDate(s.created_at)}</td>
              </tr>
            ))}
            {!data.items.length && <tr><td colSpan={5} className="p-10 text-center text-sm text-[#9a9a9a]" data-testid="history-empty">No scans match these filters.</td></tr>}
          </tbody>
        </table>
      </Bento>
      <p className="mt-3 text-xs text-[#9a9a9a]" data-testid="history-total">{data.total} scan(s)</p>
    </div>
  );
}
