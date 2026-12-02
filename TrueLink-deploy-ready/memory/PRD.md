# TrueLink — PRD

## Original problem statement
Full-stack phishing & malicious URL detection app (React, FastAPI, MongoDB). Bento dark UI (green safe / amber suspicious / red malicious), JWT login/register, rate limiting + input validation. Pages: URL Scanner, Bulk Scan, Email Analyzer, Dashboard, History. (Full spec in first user message.)

## User choices
- VirusTotal: skipped for now (graceful "not configured"); add VT_API_KEY later
- Ready demo login with seeded scans: demo@truelink.app / Demo@12345

## Architecture
- backend/server.py: auth (bcrypt + PyJWT HS256, 24h), in-memory rate limits (scan 20/min/user, bulk 5/min, auth 10/min/IP), scan/history/dashboard APIs, startup seeding + indexes (url_cache TTL 24h)
- backend/scanner.py: SSRF guard, lexical rules, typosquat/brand impersonation (30 brands, Levenshtein + homoglyphs), RDAP age, manual redirect chain (10 hops), VirusTotal
- backend/email_analyzer.py: header parsing (Authentication-Results, Received-SPF), mismatches, phrase detection, link extraction
- frontend: pages Login, Scanner, Bulk, EmailAnalyzer, Dashboard (recharts), History, ScanDetail; bento components

## Implemented (Nov 2026)
- All 5 pages + auth, defanged URL display, JSON export, demo seed
- Tested: iteration_1 backend 34/36 → 2 minor fixed (non-http schemes, display-name lookalike), frontend 100%

## Backlog
- P1: Add VirusTotal key; DNS-rebinding hardening (pin resolved IP for requests)
- P2: Redis-backed rate limit for multi-instance; PDF report export; browser extension

## Nov 2026 update
- Cyberpunk theme: Orbitron/Chakra Petch/Share Tech Mono, neon cyan/magenta chrome, neon green/yellow/pink status colors, grid + scanline bg, glitch headings, corner-bracket bento cards, clipped yellow buttons
