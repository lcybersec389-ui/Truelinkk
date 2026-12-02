import uuid
from datetime import datetime, timedelta, timezone


def _r(id_, name, detail, points):
    return {"id": id_, "name": name, "detail": detail, "points": points}


def _url(url, host, reg, rules, hops, age_days=None, brand=None, vt=None):
    score = min(sum(r["points"] for r in rules), 100)
    label = "Malicious" if score >= 60 else "Suspicious" if score >= 30 else "Safe"
    created = (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat() if age_days is not None else None
    return score, label, rules, {
        "url": url, "score": score, "label": label, "rules": rules, "cached": False,
        "domain": {"host": host, "registered_domain": reg, "is_ip": False, "resolves": True, "impersonates": brand,
                   "source": "RDAP", "status": "ok" if age_days is not None else "unavailable",
                   "registrar": "Demo Registrar" if age_days is not None else None, "created": created, "age_days": age_days},
        "redirects": hops, "final_url": hops[-1]["url"], "threat_intel": {"virustotal": vt or {"status": "not_configured"}},
    }


def _hop(i, url, status, short=False):
    return {"index": i, "url": url, "status": status, "shortener": short}


def demo_scans(user_id: str):
    items = [
        ("url", "https://www.google.com/", *_url("https://www.google.com/", "www.google.com", "google.com", [],
                                                 [_hop(1, "https://www.google.com/", 200)], 10000)),
        ("url", "http://paypa1-secure-login.xyz/verify", *_url(
            "http://paypa1-secure-login.xyz/verify", "paypa1-secure-login.xyz", "paypa1-secure-login.xyz",
            [_r("suspicious_tld", "Suspicious TLD", ".xyz is commonly abused", 15),
             _r("keywords", "Phishing keywords", "login, verify, secure", 15),
             _r("no_https", "No HTTPS", "Connection is not encrypted", 5),
             _r("brand_impersonation", "Brand impersonation", "Mentions 'paypal' but is not hosted on paypal.com", 25),
             _r("new_domain", "Newly registered domain", "Registered 4 days ago", 25)],
            [_hop(1, "http://paypa1-secure-login.xyz/verify", 200)], 4, "paypal")),
        ("url", "https://bit.ly/3xSbiUpd", *_url(
            "https://bit.ly/3xSbiUpd", "bit.ly", "bit.ly",
            [_r("shortener", "URL shortener", "Destination hidden behind a shortener", 5),
             _r("cross_domain", "Cross-domain redirect", "Lands on sbi-kyc-update.top", 5),
             _r("suspicious_tld", "Suspicious TLD", ".top is commonly abused", 15),
             _r("keywords", "Phishing keywords", "update", 5)],
            [_hop(1, "https://bit.ly/3xSbiUpd", 301, True), _hop(2, "http://sbi-kyc-update.top/", 302),
             _hop(3, "http://sbi-kyc-update.top/update/index.php", 200)], 12)),
        ("url", "https://amaz0n.com/account", *_url(
            "https://amaz0n.com/account", "amaz0n.com", "amaz0n.com",
            [_r("typosquat", "Typosquatting", "amaz0n.com looks like amazon.com (edit distance 1)", 35),
             _r("keywords", "Phishing keywords", "account", 5)],
            [_hop(1, "https://amaz0n.com/account", 200)], 300, "amazon")),
        ("url", "https://github.com/", *_url("https://github.com/", "github.com", "github.com", [],
                                             [_hop(1, "https://github.com/", 200)], 6400)),
        ("url", "http://secure.update.login.microsoft-verify.tk/signin", *_url(
            "http://secure.update.login.microsoft-verify.tk/signin", "secure.update.login.microsoft-verify.tk",
            "microsoft-verify.tk",
            [_r("suspicious_tld", "Suspicious TLD", ".tk is commonly abused", 15),
             _r("keywords", "Phishing keywords", "login, verify, secure", 15),
             _r("no_https", "No HTTPS", "Connection is not encrypted", 5),
             _r("brand_impersonation", "Brand impersonation", "Mentions 'microsoft' but is not hosted on microsoft.com", 25),
             _r("new_domain", "Newly registered domain", "Registered 2 days ago", 25)],
            [_hop(1, "http://secure.update.login.microsoft-verify.tk/signin", 200)], 2, "microsoft")),
    ]
    email_rules = [_r("spf_fail", "SPF fail", "SPF check returned 'fail'", 15),
                   _r("dmarc_fail", "DMARC fail", "DMARC check returned 'fail'", 20),
                   _r("reply_to_mismatch", "Reply-To mismatch", "Replies go to mail-support.xyz, not paypal.com", 15),
                   _r("urgency_phrases", "Urgency language", '"urgent", "verify now"', 10),
                   _r("threat_phrases", "Threat language", '"account suspended"', 8)]
    email_result = {
        "score": 68, "label": "Malicious", "rules": email_rules,
        "auth": {"spf": "fail", "dkim": "none", "dmarc": "fail"},
        "headers": {"subject": "URGENT: Your account has been suspended", "from_name": "PayPal Support",
                    "from": "service@paypal.com", "reply_to": "help@mail-support.xyz",
                    "return_path": "bounce@mail-support.xyz", "date": ""},
        "mismatches": [{"type": "From vs Reply-To", "a": "service@paypal.com", "b": "help@mail-support.xyz"}],
        "phrases": {"urgency": ["urgent", "verify now"], "credential": [], "threat": ["account suspended"]},
        "links": [{"url": "http://paypa1-secure-login.xyz/verify", "score": 85, "label": "Malicious", "top_reason": "Brand impersonation"}],
        "explanation": [f"{r['name']}: {r['detail']} (+{r['points']})" for r in email_rules],
    }
    email_rules[1]["points"] = 20
    out, base = [], datetime.now(timezone.utc)
    offsets = [0, 1, 1, 3, 5, 6, 9]
    for i, (t, inp, score, label, rules, result) in enumerate(items):
        out.append({"id": str(uuid.uuid4()), "user_id": user_id, "type": t, "input": inp, "score": score, "label": label,
                    "rules": rules, "result": result, "created_at": (base - timedelta(days=offsets[i], hours=i)).isoformat()})
    out.append({"id": str(uuid.uuid4()), "user_id": user_id, "type": "email", "input": email_result["headers"]["subject"],
                "score": 68, "label": "Malicious", "rules": email_rules, "result": email_result,
                "created_at": (base - timedelta(days=2, hours=3)).isoformat()})
    return out
