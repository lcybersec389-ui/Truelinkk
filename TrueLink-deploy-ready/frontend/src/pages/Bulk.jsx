import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2, Layers } from "lucide-react";
import { toast } from "sonner";
import { api, errMsg } from "@/lib/api";
import { defang } from "@/lib/format";
import { Bento, LabelBadge } from "@/components/bento";
import { PageHeader, Scanning } from "@/components/PageHeader";

export default function Bulk() {
  const nav = useNavigate();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [rows, setRows] = useState(null);
  const urls = text.split("\n").map((s) => s.trim()).filter(Boolean);

  const run = async () => {
    if (!urls.length) return toast.error("Add at least one URL");
    if (urls.length > 20) return toast.error("Maximum 20 URLs per bulk scan");
    setBusy(true);
    setRows(null);
    try {
      const { data } = await api.post("/scan/bulk", { urls });
      setRows(data.results);
    } catch (err) {
      toast.error(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  const counts = (rows || []).reduce((a, r) => ({ ...a, [r.label || "Error"]: (a[r.label || "Error"] || 0) + 1 }), {});

  return (
    <div>
      <PageHeader eyebrow="Bulk Scan" title="Scan up to 20 links" desc="One URL per line. Each result is saved to your history." />
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Bento className="lg:col-span-8">
          <textarea className="field font-mono min-h-[220px] resize-y" placeholder={"https://example.com\nbit.ly/abc\nsecure-login.top/verify"}
            value={text} onChange={(e) => setText(e.target.value)} data-testid="bulk-textarea" />
          <div className="mt-4 flex items-center justify-between">
            <span className={`text-xs ${urls.length > 20 ? "text-rose-400" : "text-[#9a9a9a]"}`} data-testid="bulk-count">{urls.length} / 20 URLs</span>
            <button className="btn-primary" onClick={run} disabled={busy} data-testid="bulk-scan-button">
              {busy ? <Loader2 size={16} className="animate-spin" /> : <Layers size={16} />} Scan all
            </button>
          </div>
        </Bento>
        <Bento className="lg:col-span-4" delay={1} data-testid="bulk-summary-card">
          <p className="bento-label mb-4">Summary</p>
          {["Safe", "Suspicious", "Malicious", "Error"].map((l) => (
            <div key={l} className="flex justify-between border-b border-white/5 py-2.5 text-sm last:border-0">
              <span className="text-[#9a9a9a]">{l}</span>
              <span className="font-mono" data-testid={`bulk-summary-${l.toLowerCase()}`}>{counts[l] || 0}</span>
            </div>
          ))}
        </Bento>
      </div>
      {busy && <Scanning text={`Scanning ${urls.length} URLs`} />}
      {rows && (
        <Bento className="mt-5 !p-0 overflow-x-auto" data-testid="bulk-results-table">
          <table className="w-full text-sm min-w-[640px]">
            <thead className="text-left text-[11px] uppercase tracking-[0.15em] text-[#9a9a9a]">
              <tr className="border-b border-white/10"><th className="p-4">URL</th><th className="p-4">Score</th><th className="p-4">Label</th><th className="p-4">Top reason</th></tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i} data-testid={`bulk-row-${i}`} onClick={() => r.id && nav(`/scan/${r.id}`)}
                  className={`border-b border-white/5 last:border-0 transition-colors ${r.id ? "cursor-pointer hover:bg-[#222222]" : ""}`}>
                  <td className="p-4 font-mono text-xs break-all max-w-md">{defang(r.url || r.input)}</td>
                  <td className="p-4 font-mono">{r.score ?? "—"}</td>
                  <td className="p-4">{r.label ? <LabelBadge label={r.label} /> : <span className="text-xs text-zinc-500">Error</span>}</td>
                  <td className="p-4 text-xs text-[#9a9a9a]">{r.top_reason || r.error}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Bento>
      )}
    </div>
  );
}
