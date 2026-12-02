import { useState } from "react";
import { Search, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { api, errMsg } from "@/lib/api";
import { UrlResult } from "@/components/UrlResult";
import { PageHeader, Scanning } from "@/components/PageHeader";

const EXAMPLES = ["paypa1-secure-login.xyz/verify", "https://bit.ly/3example", "https://github.com"];

export default function Scanner() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);

  const scan = async (e, value) => {
    e?.preventDefault();
    const target = (value ?? url).trim();
    if (!target) return toast.error("Enter a URL to scan");
    setBusy(true);
    setRes(null);
    try {
      const { data } = await api.post("/scan/url", { url: target });
      setRes(data.result);
    } catch (err) {
      toast.error(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <PageHeader eyebrow="URL Scanner" title="Is this link safe?" desc="Lexical heuristics, typosquatting, domain age, redirect chain and threat intel in one scan." />
      <form onSubmit={scan} className="bento fade-up flex flex-col sm:flex-row gap-3" data-testid="url-scan-form">
        <div className="relative flex-1">
          <Search size={16} className="absolute left-4 top-1/2 -translate-y-1/2 text-zinc-500" />
          <input className="field pl-11 font-mono" placeholder="https://example.com/login" value={url} maxLength={2048}
            onChange={(e) => setUrl(e.target.value)} data-testid="url-input" />
        </div>
        <button className="btn-primary" disabled={busy} data-testid="url-scan-button">
          {busy && <Loader2 size={16} className="animate-spin" />} Scan URL
        </button>
      </form>
      <div className="mt-3 flex flex-wrap gap-2 text-xs">
        {EXAMPLES.map((x) => (
          <button key={x} type="button" className="btn-ghost !py-1 !text-xs font-mono" onClick={() => { setUrl(x); scan(null, x); }} data-testid={`example-${x.replace(/\W+/g, "-")}`}>{x}</button>
        ))}
      </div>
      {busy && <Scanning />}
      {res && <div className="mt-6"><UrlResult r={res} /></div>}
    </div>
  );
}
