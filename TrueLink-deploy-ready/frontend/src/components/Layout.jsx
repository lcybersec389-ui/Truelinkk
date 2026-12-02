import { NavLink, useNavigate } from "react-router-dom";
import { ScanLine, Layers, Mail, LayoutDashboard, History, LogOut, ShieldCheck } from "lucide-react";
import { useAuth } from "@/context/AuthContext";

const NAV = [
  { to: "/", label: "URL Scanner", icon: ScanLine, id: "scanner" },
  { to: "/bulk", label: "Bulk Scan", icon: Layers, id: "bulk" },
  { to: "/email", label: "Email Analyzer", icon: Mail, id: "email" },
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard, id: "dashboard" },
  { to: "/history", label: "History", icon: History, id: "history" },
];

const Item = ({ n, compact }) => (
  <NavLink
    to={n.to}
    end
    data-testid={`${compact ? "mobile-" : ""}nav-${n.id}`}
    className={({ isActive }) =>
      `flex items-center gap-3 px-3 py-2.5 text-sm uppercase tracking-wider font-semibold transition-transform duration-100 ${
        isActive ? "nav-active" : "text-[#f2f2f2] border-[3px] border-transparent hover:border-[#f2f2f2] hover:translate-x-1"
      } ${compact ? "shrink-0" : ""}`
    }
  >
    <n.icon size={17} strokeWidth={2.2} />
    <span className={compact ? "hidden sm:inline" : ""}>{n.label}</span>
  </NavLink>
);

export default function Layout({ children }) {
  const { user, logout } = useAuth();
  const nav = useNavigate();
  const out = () => { logout(); nav("/login"); };
  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      <aside className="hidden lg:flex w-64 shrink-0 flex-col border-r-[3px] border-[#f2f2f2] bg-black p-5 sticky top-0 h-screen">
        <div className="flex items-center gap-2 mb-10 bg-[#fcee0a] text-black border-[3px] border-black px-3 py-2 shadow-[5px_5px_0_#00f0ff]" data-testid="brand-logo">
          <ShieldCheck size={22} strokeWidth={2.5} />
          <span className="font-display text-xl uppercase">TrueLink</span>
        </div>
        <p className="mb-3 font-mono text-[10px] tracking-[0.3em] text-[#9a9a9a]">[ MODULES ]</p>
        <nav className="flex flex-col gap-2">{NAV.map((n) => <Item key={n.to} n={n} />)}</nav>
        <div className="mt-auto border-[3px] border-[#f2f2f2] bg-[#141414] p-4 shadow-[5px_5px_0_#ff00e5]">
          <p className="font-mono text-[10px] tracking-[0.3em] text-[#9a9a9a] mb-1">OPERATOR</p>
          <p className="text-sm font-bold truncate" data-testid="current-user-name">{user?.name}</p>
          <p className="text-xs text-[#9a9a9a] truncate">{user?.email}</p>
          <button onClick={out} data-testid="logout-button" className="mt-3 flex items-center gap-2 text-xs font-bold uppercase bg-[#ff2a6d] text-black border-2 border-black px-2 py-1 hover:translate-x-[2px] hover:translate-y-[2px] transition-transform">
            <LogOut size={14} /> Sign out
          </button>
        </div>
      </aside>
      <header className="lg:hidden sticky top-0 z-40 border-b-[3px] border-[#f2f2f2] bg-black">
        <div className="flex items-center justify-between px-4 pt-3">
          <span className="font-display text-lg uppercase flex items-center gap-2 bg-[#fcee0a] text-black px-2 border-2 border-black"><ShieldCheck size={18} />TrueLink</span>
          <button onClick={out} data-testid="mobile-logout-button" className="text-[#ff2a6d]"><LogOut size={20} /></button>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-3 py-2">{NAV.map((n) => <Item key={n.to} n={n} compact />)}</nav>
      </header>
      <main className="flex-1 min-w-0">
        <div className="ticker" aria-hidden="true">
          <div>{Array(2).fill("★ TRUELINK THREAT ENGINE ONLINE ★ DEFANG EVERYTHING ★ TRUST NO LINK ★ VERIFY BEFORE YOU CLICK ★ SPF / DKIM / DMARC ★ REDIRECTS TRACED ★ TYPOSQUATS FLAGGED ").join("")}</div>
        </div>
        <div className="p-4 md:p-6 lg:p-10">{children}</div>
      </main>
    </div>
  );
}
