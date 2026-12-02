import { useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { ShieldCheck, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/context/AuthContext";
import { errMsg } from "@/lib/api";

const BG = "https://images.unsplash.com/photo-1519608487953-e999c86e7455?crop=entropy&cs=srgb&fm=jpg&q=85&w=1600";

export default function Login() {
  const { user, authenticate } = useAuth();
  const nav = useNavigate();
  const [mode, setMode] = useState("login");
  const [f, setF] = useState({ name: "", email: "", password: "" });
  const [busy, setBusy] = useState(false);
  if (user) return <Navigate to="/" replace />;

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      const body = mode === "login" ? { email: f.email, password: f.password } : f;
      await authenticate(mode, body);
      nav("/");
    } catch (err) {
      toast.error(errMsg(err));
    } finally {
      setBusy(false);
    }
  };
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });

  return (
    <div className="min-h-screen grid lg:grid-cols-2 gap-4 p-4">
      <div className="hidden lg:flex relative rounded-sm overflow-hidden border border-white/10 flex-col justify-end p-10">
        <img src={BG} alt="" className="absolute inset-0 h-full w-full object-cover opacity-75" />
        <div className="absolute inset-0 bg-gradient-to-t from-[#000000] via-[#000000]/60 to-transparent" />
        <div className="relative">
          <p className="bento-label mb-4">Phishing &amp; malicious URL detection</p>
          <h1 className="font-display text-5xl font-semibold tracking-tight leading-tight">Know where a link<br />really goes.</h1>
          <div className="mt-8 flex gap-3 text-xs">
            <span className="rounded-sm border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-emerald-400">Safe</span>
            <span className="rounded-sm border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-amber-400">Suspicious</span>
            <span className="rounded-sm border border-rose-500/30 bg-rose-500/10 px-3 py-1 text-rose-400">Malicious</span>
          </div>
        </div>
      </div>
      <div className="flex items-center justify-center">
        <form onSubmit={submit} className="bento w-full max-w-md fade-up" data-testid="auth-form">
          <div className="flex items-center gap-2 mb-8">
            <ShieldCheck className="text-emerald-400" size={22} />
            <span className="font-display text-2xl font-semibold">TrueLink</span>
          </div>
          <div className="mb-6 grid grid-cols-2 rounded-sm border border-white/10 p-1 text-sm">
            {["login", "register"].map((m) => (
              <button key={m} type="button" onClick={() => setMode(m)} data-testid={`auth-tab-${m}`}
                className={`rounded-sm py-2 capitalize transition-colors ${mode === m ? "bg-[#fcee0a] text-[#000000] font-semibold" : "text-[#9a9a9a]"}`}>
                {m === "login" ? "Sign in" : "Register"}
              </button>
            ))}
          </div>
          <div className="space-y-3">
            {mode === "register" && <input className="field" placeholder="Full name" value={f.name} onChange={set("name")} required maxLength={60} data-testid="auth-name-input" />}
            <input className="field" type="email" placeholder="Email" value={f.email} onChange={set("email")} required data-testid="auth-email-input" />
            <input className="field" type="password" placeholder={mode === "register" ? "Password (min 8 chars)" : "Password"} value={f.password}
              onChange={set("password")} required minLength={mode === "register" ? 8 : 1} data-testid="auth-password-input" />
          </div>
          <button className="btn-primary w-full mt-6" disabled={busy} data-testid="auth-submit-button">
            {busy && <Loader2 size={16} className="animate-spin" />}{mode === "login" ? "Sign in" : "Create account"}
          </button>
          <button type="button" data-testid="demo-login-fill" onClick={() => { setMode("login"); setF({ name: "", email: "demo@truelink.app", password: "Demo@12345" }); }}
            className="mt-4 w-full text-xs text-[#9a9a9a] hover:text-[#f2f2f2] transition-colors">
            Use demo account · demo@truelink.app
          </button>
        </form>
      </div>
    </div>
  );
}
