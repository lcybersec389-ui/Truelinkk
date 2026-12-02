export const PageHeader = ({ eyebrow, title, desc, children }) => (
  <div className="mb-8 flex flex-col md:flex-row md:items-end md:justify-between gap-4 fade-up">
    <div>
      <p className="bento-label mb-2">{eyebrow}</p>
      <h1 data-text={typeof title === "string" ? title : ""} className="glitch font-display uppercase text-3xl sm:text-4xl lg:text-5xl font-semibold tracking-tight">{title}</h1>
      {desc && <p className="mt-2 text-sm md:text-base text-[#9a9a9a] max-w-2xl">{desc}</p>}
    </div>
    {children}
  </div>
);

export const Scanning = ({ text = "Scanning" }) => (
  <div className="bento mt-5" data-testid="scan-loading">
    <div className="relative h-1 overflow-hidden rounded-sm bg-white/5">
      <div className="scanline absolute h-full w-1/3 bg-gradient-to-r from-transparent via-emerald-400 to-transparent" />
    </div>
    <p className="mt-4 text-sm text-[#9a9a9a]">{text}: lexical checks, brand match, RDAP, redirects, threat intel…</p>
  </div>
);
