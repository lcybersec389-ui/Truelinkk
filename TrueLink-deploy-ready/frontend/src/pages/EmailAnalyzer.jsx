import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2, Upload, FileText, X } from "lucide-react";
import { toast } from "sonner";
import { api, errMsg } from "@/lib/api";
import { Bento } from "@/components/bento";
import { EmailResult } from "@/components/EmailResult";
import { PageHeader, Scanning } from "@/components/PageHeader";

const SAMPLE = `From: "PayPal Support" <service@paypal-alerts.top>
Reply-To: help@mail-support.xyz
Return-Path: <bounce@mailer-x.ru>
Subject: URGENT: Your account has been suspended
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypal-alerts.top; dkim=none; dmarc=fail
Received-SPF: fail (domain does not designate sender)

Dear customer, unusual activity was detected. Your account suspended.
Verify now at http://paypa1-secure-login.xyz/verify and enter your password within 24 hours.`;

export default function EmailAnalyzer() {
  const nav = useNavigate();
  const fileRef = useRef(null);
  const [raw, setRaw] = useState("");
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);

  const pick = (f) => {
    if (!f) return;
    if (!f.name.toLowerCase().endsWith(".eml")) return toast.error("Only .eml files are accepted");
    if (f.size > 2_000_000) return toast.error("File too large (max 2 MB)");
    setFile(f);
  };

  const run = async () => {
    if (!file && !raw.trim()) return toast.error("Paste headers or upload a .eml file");
    const fd = new FormData();
    file ? fd.append("file", file) : fd.append("raw", raw);
    setBusy(true);
    setRes(null);
    try {
      const { data } = await api.post("/scan/email", fd);
      setRes(data.result);
    } catch (err) {
      toast.error(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  const openLink = async (url) => {
    try {
      const { data } = await api.post("/scan/url", { url });
      nav(`/scan/${data.id}`);
    } catch (err) {
      toast.error(errMsg(err));
    }
  };

  return (
    <div>
      <PageHeader eyebrow="Email Analyzer" title="Inspect a suspicious email" desc="Checks SPF / DKIM / DMARC, sender mismatches, pressure language and every link in the body." />
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Bento className="lg:col-span-8">
          <div className="flex items-center justify-between mb-3">
            <p className="bento-label">Raw headers / source</p>
            <button type="button" className="text-xs text-[#9a9a9a] hover:text-[#f2f2f2]" onClick={() => { setFile(null); setRaw(SAMPLE); }} data-testid="email-sample-button">Load sample</button>
          </div>
          <textarea className="field font-mono min-h-[260px] resize-y text-xs" disabled={!!file} placeholder="Paste the full raw email or just its headers…"
            value={raw} onChange={(e) => setRaw(e.target.value)} data-testid="email-raw-textarea" />
        </Bento>
        <Bento className="lg:col-span-4 flex flex-col" delay={1}>
          <p className="bento-label mb-3">Or upload .eml</p>
          <button type="button" onClick={() => fileRef.current?.click()} data-testid="eml-upload-button"
            onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); pick(e.dataTransfer.files[0]); }}
            className="flex-1 min-h-[140px] grid place-items-center rounded-sm border border-dashed border-white/15 hover:border-white/30 transition-colors text-center p-4">
            <div><Upload className="mx-auto text-zinc-500" size={22} /><p className="mt-2 text-xs text-[#9a9a9a]">Click or drop a .eml file (max 2 MB)</p></div>
          </button>
          <input ref={fileRef} type="file" accept=".eml,message/rfc822" className="hidden" onChange={(e) => { pick(e.target.files[0]); e.target.value = ""; }} data-testid="eml-file-input" />
          {file && (
            <div className="mt-3 flex items-center gap-2 rounded-sm border border-white/10 px-3 py-2 text-xs" data-testid="eml-file-chip">
              <FileText size={14} /> <span className="truncate flex-1">{file.name}</span>
              <button onClick={() => setFile(null)} data-testid="eml-file-remove"><X size={14} /></button>
            </div>
          )}
          <button className="btn-primary mt-4" onClick={run} disabled={busy} data-testid="email-analyze-button">
            {busy && <Loader2 size={16} className="animate-spin" />} Analyze email
          </button>
        </Bento>
      </div>
      {busy && <Scanning text="Analyzing email" />}
      {res && <div className="mt-6"><EmailResult r={res} onOpenLink={openLink} /></div>}
    </div>
  );
}
