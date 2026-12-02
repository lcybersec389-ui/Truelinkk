# TrueLink API regression tests: auth, URL scan, SSRF, validation, cache, bulk, email, history, dashboard, isolation, rate limit
import os
import time
import uuid

import pytest
import requests

BASE_URL = os.environ.get("REACT_APP_BACKEND_URL").rstrip("/")
API = f"{BASE_URL}/api"
DEMO = {"email": "demo@truelink.app", "password": "Demo@12345"}

SAMPLE_EMAIL = """From: "PayPal Support" <service@paypal-alerts.top>
Reply-To: help@mail-support.xyz
Return-Path: <bounce@mailer-x.ru>
Subject: URGENT: Your account has been suspended
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypal-alerts.top; dkim=none; dmarc=fail

Dear customer, unusual activity was detected. Your account suspended.
Verify now at http://paypa1-secure-login.xyz/verify and enter your password within 24 hours."""


@pytest.fixture(scope="session")
def demo_token():
    r = requests.post(f"{API}/auth/login", json=DEMO, timeout=30)
    if r.status_code != 200:
        pytest.skip(f"demo login failed {r.status_code} {r.text}")
    return r.json()["token"]


@pytest.fixture(scope="session")
def demo(demo_token):
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {demo_token}"
    return s


@pytest.fixture(scope="session")
def other_user():
    email = f"test_{uuid.uuid4().hex[:8]}@example.com"
    r = requests.post(f"{API}/auth/register", json={"name": "TEST Other", "email": email, "password": "Passw0rd!x"}, timeout=30)
    assert r.status_code == 200, r.text
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {r.json()['token']}"
    return {"session": s, "email": email, "data": r.json()}


# ---- auth ----
class TestAuth:
    def test_register_and_me(self, other_user):
        d = other_user["data"]
        assert d["user"]["email"] == other_user["email"]
        r = other_user["session"].get(f"{API}/auth/me")
        assert r.status_code == 200 and r.json()["email"] == other_user["email"]
        assert "password_hash" not in r.json()

    def test_duplicate_register(self, other_user):
        r = requests.post(f"{API}/auth/register", json={"name": "x", "email": other_user["email"], "password": "Passw0rd!x"})
        assert r.status_code == 400

    def test_invalid_password(self):
        r = requests.post(f"{API}/auth/login", json={"email": DEMO["email"], "password": "wrongpass1"})
        assert r.status_code == 401

    @pytest.mark.parametrize("method,path", [("get", "/auth/me"), ("get", "/scans"), ("get", "/dashboard"),
                                             ("post", "/scan/url"), ("get", "/scans/export")])
    def test_protected_401(self, method, path):
        r = getattr(requests, method)(f"{API}{path}", json={"url": "example.com"} if method == "post" else None)
        assert r.status_code == 401

    def test_bad_token_401(self):
        r = requests.get(f"{API}/auth/me", headers={"Authorization": "Bearer abc.def.ghi"})
        assert r.status_code == 401


# ---- url scan ----
class TestUrlScan:
    def test_phishing_url(self, demo):
        r = demo.post(f"{API}/scan/url", json={"url": "paypa1-secure-login.xyz/verify"}, timeout=60)
        assert r.status_code == 200, r.text
        d = r.json()
        ids = {x["id"] for x in d["rules"]}
        assert {"typosquat", "suspicious_tld", "keywords"} <= ids, ids
        assert d["score"] == min(sum(x["points"] for x in d["rules"]), 100)
        exp = "Malicious" if d["score"] >= 60 else "Suspicious" if d["score"] >= 30 else "Safe"
        assert d["label"] == exp
        assert d["result"]["threat_intel"]["virustotal"]["status"] == "not_configured"
        g = demo.get(f"{API}/scans/{d['id']}")
        assert g.status_code == 200 and g.json()["input"] == d["input"]

    def test_cache_second_scan(self, demo):
        u = f"https://example.com/?t={uuid.uuid4().hex[:6]}"
        r1 = demo.post(f"{API}/scan/url", json={"url": u}, timeout=60)
        assert r1.status_code == 200
        assert r1.json()["result"]["cached"] is False
        r2 = demo.post(f"{API}/scan/url", json={"url": u}, timeout=60)
        assert r2.status_code == 200 and r2.json()["result"]["cached"] is True

    @pytest.mark.parametrize("u", ["http://127.0.0.1", "http://localhost", "http://169.254.169.254", "http://10.0.0.1",
                                   "http://2130706433", "http://[::1]/", "http://0.0.0.0", "http://192.168.1.1:8080/x"])
    def test_ssrf_blocked(self, demo, u):
        r = demo.post(f"{API}/scan/url", json={"url": u}, timeout=30)
        assert r.status_code == 400, f"{u}: {r.status_code} {r.text}"
        assert "Blocked" in r.json()["detail"]

    @pytest.mark.parametrize("u", ["ftp://x", "", "   ", "http://" + "a" * 2050, "javascript:alert(1)"])
    def test_invalid_422(self, demo, u):
        r = demo.post(f"{API}/scan/url", json={"url": u}, timeout=30)
        assert r.status_code == 422, f"{u[:30]}: {r.status_code} {r.text[:200]}"


# ---- bulk ----
class TestBulk:
    def test_bulk_mixed(self, demo):
        r = demo.post(f"{API}/scan/bulk", json={"urls": ["https://github.com", "http://127.0.0.1", "ftp://bad", "amaz0n.com/account"]}, timeout=120)
        assert r.status_code == 200, r.text
        res = r.json()["results"]
        assert len(res) == 4
        assert "error" in res[1] and "error" in res[2]
        assert res[0].get("id") and res[3].get("id")
        assert demo.get(f"{API}/scans/{res[0]['id']}").status_code == 200

    def test_bulk_over_20(self, demo):
        r = demo.post(f"{API}/scan/bulk", json={"urls": [f"https://e{i}.com" for i in range(21)]})
        assert r.status_code == 422


# ---- email ----
class TestEmail:
    def test_email_raw(self, demo):
        r = demo.post(f"{API}/scan/email", data={"raw": SAMPLE_EMAIL}, timeout=90)
        assert r.status_code == 200, r.text
        res = r.json()["result"]
        assert res["auth"] == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
        types = {m["type"] for m in res["mismatches"]}
        assert {"From vs Reply-To", "From vs Return-Path", "Display name vs address"} <= types
        assert res["phrases"]["urgency"] and res["phrases"]["credential"] and res["phrases"]["threat"]
        assert any("paypa1" in lk["url"] for lk in res["links"])
        assert r.json()["type"] == "email"

    def test_email_eml_upload(self, demo):
        r = demo.post(f"{API}/scan/email", files={"file": ("x.eml", SAMPLE_EMAIL.encode(), "message/rfc822")}, timeout=90)
        assert r.status_code == 200, r.text

    def test_email_non_eml(self, demo):
        r = demo.post(f"{API}/scan/email", files={"file": ("x.txt", b"hello", "text/plain")})
        assert r.status_code == 422

    def test_email_empty(self, demo):
        r = demo.post(f"{API}/scan/email", data={"raw": "   "})
        assert r.status_code == 422


# ---- history / dashboard / isolation ----
class TestHistory:
    def test_filters(self, demo):
        items = demo.get(f"{API}/scans", params={"type": "email"}).json()["items"]
        assert items and all(i["type"] == "email" for i in items)
        items = demo.get(f"{API}/scans", params={"label": "Malicious"}).json()["items"]
        assert items and all(i["label"] == "Malicious" for i in items)
        items = demo.get(f"{API}/scans", params={"q": "github"}).json()["items"]
        assert items and all("github" in i["input"].lower() for i in items)
        assert demo.get(f"{API}/scans", params={"label": "bogus"}).status_code == 422

    def test_export(self, demo):
        r = demo.get(f"{API}/scans/export")
        assert r.status_code == 200 and isinstance(r.json(), list) and len(r.json()) >= 8
        assert "attachment" in r.headers.get("content-disposition", "")
        assert all("_id" not in x for x in r.json())

    def test_dashboard(self, demo):
        d = demo.get(f"{API}/dashboard").json()
        assert d["total"] >= 8 and d["total"] == d["safe"] + d["suspicious"] + d["malicious"]
        assert len(d["over_time"]) == 14 and len(d["recent"]) == 5 and d["top_rules"]

    def test_isolation(self, demo, other_user):
        sid = demo.get(f"{API}/scans", params={"limit": 1}).json()["items"][0]["id"]
        r = other_user["session"].get(f"{API}/scans/{sid}")
        assert r.status_code == 404
        assert other_user["session"].get(f"{API}/scans").json()["total"] == 0

    def test_get_missing_404(self, demo):
        assert demo.get(f"{API}/scans/nope").status_code == 404


# ---- rate limit (runs last, uses fresh user) ----
class TestZRateLimit:
    def test_scan_rate_limit(self, other_user):
        s = other_user["session"]
        codes = []
        for i in range(23):
            # blocked URLs fail fast (400) but still count toward the limit
            codes.append(s.post(f"{API}/scan/url", json={"url": "http://127.0.0.1"}).status_code)
        assert 429 in codes, codes
        assert codes.index(429) == 20, codes
