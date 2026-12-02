import asyncio
import base64
import ipaddress
import os
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import httpx

SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "click", "country", "work", "rest", "cam"}
KEYWORDS = ["login", "verify", "secure", "update", "account", "signin", "banking", "confirm", "password"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "tiny.cc", "rb.gy", "bl.ink", "s.id", "t.ly"}
BRANDS = {
    "paypal": ["paypal.com"], "google": ["google.com"], "sbi": ["sbi.co.in", "onlinesbi.com", "onlinesbi.sbi"],
    "amazon": ["amazon.com", "amazon.in"], "microsoft": ["microsoft.com"], "apple": ["apple.com"],
    "facebook": ["facebook.com"], "instagram": ["instagram.com"], "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"], "twitter": ["twitter.com", "x.com"], "whatsapp": ["whatsapp.com"],
    "yahoo": ["yahoo.com"], "outlook": ["outlook.com", "live.com"], "office365": ["office.com", "office365.com"],
    "dropbox": ["dropbox.com"], "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"], "citibank": ["citibank.com", "citi.com"], "hdfcbank": ["hdfcbank.com"],
    "icicibank": ["icicibank.com"], "axisbank": ["axisbank.com"], "paytm": ["paytm.com"],
    "flipkart": ["flipkart.com"], "ebay": ["ebay.com"], "adobe": ["adobe.com"], "github": ["github.com"],
    "binance": ["binance.com"], "coinbase": ["coinbase.com"],
}
OFFICIAL = {d for ds in BRANDS.values() for d in ds}
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu", "gen", "firm", "ind"}
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("4", "a"), ("7", "t"), ("8", "b")]
UA = {"User-Agent": "Mozilla/5.0 (TrueLink URL Scanner)"}


class BlockedURL(Exception):
    pass


def normalize_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url or len(url) > 2048 or any(c in url for c in " \n\r\t"):
        raise ValueError("Invalid URL")
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d)", url) and not re.match(r"^https?://", url, re.I):
        raise ValueError("Only http/https URLs with a hostname are allowed")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    p = urlparse(url)
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise ValueError("Only http/https URLs with a hostname are allowed")
    return url


def registered_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _bad_ip(ip: str) -> bool:
    a = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified


async def ssrf_check(host: str) -> bool:
    """Raises BlockedURL for internal targets; returns False if the host does not resolve."""
    h = host.lower().strip("[]")
    if h == "localhost" or h.endswith(".localhost") or h.endswith(".local") or h.endswith(".internal"):
        raise BlockedURL("Localhost/internal hostnames are not allowed")
    if is_ip(h):
        if _bad_ip(h):
            raise BlockedURL("Private/internal IP addresses are not allowed")
        return True
    try:
        infos = await asyncio.wait_for(asyncio.to_thread(socket.getaddrinfo, h, None), 5)
    except Exception:
        return False
    for info in infos:
        if _bad_ip(info[4][0]):
            raise BlockedURL("Hostname resolves to a private/internal IP address")
    return True


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def unglyph(s: str) -> str:
    for k, v in HOMOGLYPHS:
        s = s.replace(k, v)
    return s


def brand_checks(host: str, url: str):
    rules = []
    reg = registered_domain(host)
    if reg in OFFICIAL or is_ip(host):
        return rules, None
    sld = reg.split(".")[0]
    parts = [sld] + [p for p in sld.split("-") if p != sld]
    for brand, domains in BRANDS.items():
        for part in parts:
            dist = levenshtein(part, brand)
            limit = 1 if len(brand) <= 5 else 2
            if part != brand and (unglyph(part) == brand or (0 < dist <= limit and len(brand) >= 4)):
                rules.append({"id": "typosquat", "name": "Typosquatting",
                              "detail": f"{reg} looks like {domains[0]} (edit distance {dist})", "points": 35})
                return rules, brand
    tokens = re.split(r"[.\-_/]", host.lower() + "/" + urlparse(url).path.lower())
    for brand, domains in BRANDS.items():
        if len(brand) >= 4 and (brand in tokens or brand in sld):
            rules.append({"id": "brand_impersonation", "name": "Brand impersonation",
                          "detail": f"Mentions '{brand}' but is not hosted on {domains[0]}", "points": 25})
            return rules, brand
    return rules, None


def lexical_checks(url: str, host: str):
    rules = []
    if is_ip(host):
        rules.append({"id": "ip_url", "name": "IP-based URL", "detail": f"Host is a raw IP address ({host})", "points": 20})
    else:
        sub = host.split(".")[:-len(registered_domain(host).split("."))]
        sub = [s for s in sub if s and s != "www"]
        if len(sub) > 3:
            rules.append({"id": "many_subdomains", "name": "Excessive subdomains",
                          "detail": f"{len(sub)} subdomain levels", "points": 10})
        tld = host.rsplit(".", 1)[-1].lower()
        if tld in SUSPICIOUS_TLDS:
            rules.append({"id": "suspicious_tld", "name": "Suspicious TLD", "detail": f".{tld} is commonly abused", "points": 15})
    if "@" in url.split("://", 1)[-1]:
        rules.append({"id": "at_symbol", "name": "'@' in URL", "detail": "Browser ignores everything before '@'", "points": 15})
    if len(url) > 75:
        rules.append({"id": "long_url", "name": "Long URL", "detail": f"{len(url)} characters (> 75)", "points": 5})
    low = url.lower()
    found = [k for k in KEYWORDS if k in low]
    if found:
        rules.append({"id": "keywords", "name": "Phishing keywords", "detail": ", ".join(found),
                      "points": min(5 * len(found), 15)})
    if low.startswith("http://"):
        rules.append({"id": "no_https", "name": "No HTTPS", "detail": "Connection is not encrypted", "points": 5})
    return rules


async def domain_age(domain: str):
    try:
        async with httpx.AsyncClient(timeout=6, follow_redirects=True, headers=UA) as c:
            r = await c.get(f"https://rdap.org/domain/{domain}")
        if r.status_code != 200:
            return {"source": "RDAP", "status": "unavailable"}
        data = r.json()
        info = {"source": "RDAP", "status": "ok", "registrar": None, "created": None, "age_days": None}
        for e in data.get("events", []):
            if e.get("eventAction") == "registration":
                created = datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
                info["created"] = created.isoformat()
                info["age_days"] = (datetime.now(timezone.utc) - created).days
            if e.get("eventAction") == "expiration":
                info["expires"] = e.get("eventDate")
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                for item in (ent.get("vcardArray") or [None, []])[1]:
                    if item[0] == "fn":
                        info["registrar"] = item[3]
        return info
    except Exception:
        return {"source": "RDAP", "status": "unavailable"}


async def redirect_chain(url: str):
    hops, current = [], url
    async with httpx.AsyncClient(timeout=6, follow_redirects=False, headers=UA, verify=False) as c:
        for i in range(10):
            host = urlparse(current).hostname or ""
            hop = {"index": i + 1, "url": current, "status": None,
                   "shortener": host.lower().removeprefix("www.") in SHORTENERS}
            try:
                if not await ssrf_check(host):
                    hop["error"] = "DNS resolution failed"
                    hops.append(hop)
                    break
            except BlockedURL as e:
                hop["error"] = f"Blocked: {e}"
                hops.append(hop)
                break
            try:
                async with c.stream("GET", current) as r:
                    hop["status"] = r.status_code
                    loc = r.headers.get("location")
            except Exception as e:
                hop["error"] = type(e).__name__
                hops.append(hop)
                break
            hops.append(hop)
            if 300 <= hop["status"] < 400 and loc:
                nxt = urljoin(current, loc)
                if urlparse(nxt).scheme not in ("http", "https"):
                    break
                current = nxt
            else:
                break
    return hops


async def virustotal(url: str):
    key = os.environ.get("VT_API_KEY")
    if not key:
        return {"status": "not_configured"}
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        async with httpx.AsyncClient(timeout=8) as c:
            r = await c.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key})
        if r.status_code == 404:
            return {"status": "not_found"}
        if r.status_code != 200:
            return {"status": "error", "code": r.status_code}
        stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
        return {"status": "ok", "stats": stats}
    except Exception:
        return {"status": "error"}


def label_for(score: int) -> str:
    return "Malicious" if score >= 60 else "Suspicious" if score >= 30 else "Safe"


async def scan_url(raw: str) -> dict:
    url = normalize_url(raw)
    host = urlparse(url).hostname.lower()
    resolves = await ssrf_check(host)
    rules = lexical_checks(url, host)
    brand_rules, brand = brand_checks(host, url)
    rules += brand_rules
    reg = host if is_ip(host) else registered_domain(host)

    age_task = domain_age(reg) if not is_ip(host) else asyncio.sleep(0, {"source": "RDAP", "status": "skipped"})
    hops_task = redirect_chain(url) if resolves else asyncio.sleep(0, [])
    age, hops, vt = await asyncio.gather(age_task, hops_task, virustotal(url))

    if not resolves:
        rules.append({"id": "no_dns", "name": "Domain does not resolve", "detail": "No DNS record found", "points": 10})
    if age.get("age_days") is not None and age["age_days"] < 30:
        rules.append({"id": "new_domain", "name": "Newly registered domain",
                      "detail": f"Registered {age['age_days']} days ago", "points": 25})
    if hops and hops[0]["shortener"]:
        rules.append({"id": "shortener", "name": "URL shortener", "detail": "Destination hidden behind a shortener", "points": 5})
    redirects = max(len(hops) - 1, 0)
    if redirects >= 3:
        rules.append({"id": "many_redirects", "name": "Long redirect chain", "detail": f"{redirects} redirects", "points": 10})
    if hops and any("Blocked" in (h.get("error") or "") for h in hops):
        rules.append({"id": "redirect_internal", "name": "Redirects to internal host",
                      "detail": "Chain tried to reach a private address", "points": 20})
    final_host = (urlparse(hops[-1]["url"]).hostname or "") if hops else host
    if redirects and not is_ip(final_host) and registered_domain(final_host) != reg:
        rules.append({"id": "cross_domain", "name": "Cross-domain redirect",
                      "detail": f"Lands on {registered_domain(final_host)}", "points": 5})
    if vt.get("status") == "ok":
        m, s = vt["stats"].get("malicious", 0), vt["stats"].get("suspicious", 0)
        if m >= 3:
            rules.append({"id": "vt_malicious", "name": "VirusTotal: malicious", "detail": f"{m} engines flagged", "points": 50})
        elif m >= 1:
            rules.append({"id": "vt_malicious", "name": "VirusTotal: malicious", "detail": f"{m} engine flagged", "points": 30})
        elif s >= 1:
            rules.append({"id": "vt_suspicious", "name": "VirusTotal: suspicious", "detail": f"{s} engines", "points": 10})

    score = min(sum(r["points"] for r in rules), 100)
    return {
        "url": url, "score": score, "label": label_for(score), "rules": rules,
        "domain": {"host": host, "registered_domain": reg, "is_ip": is_ip(host), "resolves": resolves,
                   "impersonates": brand, **age},
        "redirects": hops, "final_url": hops[-1]["url"] if hops else url,
        "threat_intel": {"virustotal": vt},
    }
