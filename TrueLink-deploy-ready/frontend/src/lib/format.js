export const defang = (u = "") =>
  String(u).replace(/^http/i, (m) => (m[0] === "H" ? "Hxxp" : "hxxp")).replace(/\./g, "[.]");

export const LABEL_STYLE = {
  Safe: { text: "text-emerald-400", bg: "bg-emerald-500/10", border: "border-emerald-500/20", hex: "#00ff9f", bar: "bg-emerald-400" },
  Suspicious: { text: "text-amber-400", bg: "bg-amber-500/10", border: "border-amber-500/20", hex: "#fcee0a", bar: "bg-amber-400" },
  Malicious: { text: "text-rose-400", bg: "bg-rose-500/10", border: "border-rose-500/20", hex: "#ff2a6d", bar: "bg-rose-400" },
  Blocked: { text: "text-zinc-400", bg: "bg-zinc-500/10", border: "border-zinc-500/20", hex: "#9a9a9a", bar: "bg-zinc-400" },
};

export const styleFor = (label) => LABEL_STYLE[label] || LABEL_STYLE.Blocked;

export const fmtDate = (iso) =>
  iso ? new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";
