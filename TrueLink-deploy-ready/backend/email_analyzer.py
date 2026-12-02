import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html import unescape

URGENCY = ["urgent", "immediately", "verify now", "act now", "within 24 hours", "final notice", "expires today",
           "action required", "last warning", "asap"]
CREDENTIAL = ["password", "login", "sign in", "verify your account", "confirm your identity", "social security",
              "credit card", "bank details", "otp", "pin", "update your payment"]
THREATS = ["account suspended", "account will be closed", "legal action", "unauthorized access", "suspended",
           "locked", "terminated", "penalty", "unusual activity"]
URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.I)


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _auth_results(msg):
    res = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    ar = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    for k in res:
        m = re.search(rf"\b{k}\s*=\s*([a-z]+)", ar, re.I)
        if m:
            res[k] = m.group(1).lower()
    rspf = msg.get("Received-SPF")
    if rspf and res["spf"] == "missing":
        res["spf"] = str(rspf).strip().split()[0].lower()
    return res


def _body(msg) -> str:
    parts = []
    if msg.is_multipart():
        for p in msg.walk():
            if p.get_content_type() in ("text/plain", "text/html") and not p.is_attachment():
                try:
                    parts.append(p.get_content())
                except Exception:
                    parts.append(p.get_payload(decode=True).decode("utf-8", "ignore") if p.get_payload(decode=True) else "")
    else:
        try:
            parts.append(msg.get_content())
        except Exception:
            parts.append(str(msg.get_payload()))
    return "\n".join(x for x in parts if isinstance(x, str))


def parse_email(raw: str) -> dict:
    msg = Parser(policy=policy.default).parsestr(raw)
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    body = _body(msg)
    hrefs = re.findall(r"href=[\"'](https?://[^\"']+)", body, re.I)
    text = unescape(re.sub(r"<[^>]+>", " ", body))
    links = list(dict.fromkeys([u.rstrip(".,;") for u in hrefs + URL_RE.findall(text)]))[:10]
    return {
        "subject": str(msg.get("Subject", "")), "from_name": from_name, "from": from_addr.lower(),
        "reply_to": reply_to.lower(), "return_path": return_path.lower(), "date": str(msg.get("Date", "")),
        "auth": _auth_results(msg), "body_text": text, "links": links,
    }


def analyze(parsed: dict):
    rules, auth = [], parsed["auth"]
    pts = {"fail": 15, "softfail": 8, "permerror": 10, "temperror": 5, "none": 5, "neutral": 5}
    for k in ("spf", "dkim", "dmarc"):
        v = auth[k]
        if v in pts:
            rules.append({"id": f"{k}_{v}", "name": f"{k.upper()} {v}", "detail": f"{k.upper()} check returned '{v}'",
                          "points": pts[v] + (5 if k == "dmarc" and v == "fail" else 0)})
        elif v == "missing":
            rules.append({"id": f"{k}_missing", "name": f"{k.upper()} missing", "detail": "No result in headers", "points": 3})

    fd, mismatches = _domain(parsed["from"]), []
    if parsed["reply_to"] and fd and _domain(parsed["reply_to"]) != fd:
        mismatches.append({"type": "From vs Reply-To", "a": parsed["from"], "b": parsed["reply_to"]})
        rules.append({"id": "reply_to_mismatch", "name": "Reply-To mismatch",
                      "detail": f"Replies go to {_domain(parsed['reply_to'])}, not {fd}", "points": 15})
    if parsed["return_path"] and fd and _domain(parsed["return_path"]) != fd:
        mismatches.append({"type": "From vs Return-Path", "a": parsed["from"], "b": parsed["return_path"]})
        rules.append({"id": "return_path_mismatch", "name": "Return-Path mismatch",
                      "detail": f"Bounces go to {_domain(parsed['return_path'])}", "points": 10})
    name = (parsed["from_name"] or "").lower()
    if name and fd:
        emb = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", name)
        tokens = [t for t in re.split(r"[^a-z0-9]+", name) if len(t) >= 4]
        if emb and emb.group(1) != fd:
            mismatches.append({"type": "Display name vs address", "a": parsed["from_name"], "b": parsed["from"]})
            rules.append({"id": "display_name_spoof", "name": "Display name spoofing",
                          "detail": f"Name shows {emb.group(0)} but sent from {parsed['from']}", "points": 20})
        else:
            from scanner import BRANDS, registered_domain
            brand = next((t for t in tokens if t in BRANDS and registered_domain(fd) not in BRANDS[t]), None)
            if brand:
                mismatches.append({"type": "Display name vs address", "a": parsed["from_name"], "b": parsed["from"]})
                rules.append({"id": "display_name_spoof", "name": "Display name spoofing",
                              "detail": f"Claims to be '{brand}' but sent from {fd}", "points": 20})

    low = parsed["body_text"].lower()
    phrases = {}
    for cat, lst, each, cap in (("urgency", URGENCY, 5, 15), ("credential", CREDENTIAL, 8, 20), ("threat", THREATS, 8, 15)):
        hits = [p for p in lst if re.search(rf"\b{re.escape(p)}\b", low)]
        phrases[cat] = hits
        if hits:
            rules.append({"id": f"{cat}_phrases", "name": f"{cat.capitalize()} language",
                          "detail": ", ".join(f'"{h}"' for h in hits[:5]), "points": min(each * len(hits), cap)})
    return rules, mismatches, phrases
