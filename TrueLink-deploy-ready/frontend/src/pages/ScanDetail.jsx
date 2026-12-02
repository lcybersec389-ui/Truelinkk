import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { api, errMsg } from "@/lib/api";
import { fmtDate } from "@/lib/format";
import { UrlResult } from "@/components/UrlResult";
import { EmailResult } from "@/components/EmailResult";
import { PageHeader } from "@/components/PageHeader";

export default function ScanDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const [s, setS] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => { setS(null); api.get(`/scans/${id}`).then((r) => setS(r.data)).catch((e) => setErr(errMsg(e))); }, [id]);

  const openLink = async (url) => {
    const { data } = await api.post("/scan/url", { url });
    nav(`/scan/${data.id}`);
  };

  return (
    <div>
      <button className="btn-ghost mb-6" onClick={() => nav(-1)} data-testid="back-button"><ArrowLeft size={15} /> Back</button>
      {err && <p className="text-rose-400 text-sm" data-testid="scan-detail-error">{err}</p>}
      {s && (
        <>
          <PageHeader eyebrow={`${s.type} scan · ${fmtDate(s.created_at)}`} title={s.type === "url" ? "URL report" : "Email report"} />
          {s.type === "url" ? <UrlResult r={s.result} /> : <EmailResult r={s.result} onOpenLink={openLink} />}
        </>
      )}
    </div>
  );
}
