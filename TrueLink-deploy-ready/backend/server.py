import asyncio
import json
import logging
import os
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Literal, Optional

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, EmailStr, Field, field_validator
from starlette.middleware.cors import CORSMiddleware

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

from scanner import BlockedURL, label_for, normalize_url, scan_url  # noqa: E402
from email_analyzer import analyze, parse_email  # noqa: E402
from seed import demo_scans  # noqa: E402

client = AsyncIOMotorClient(os.environ["MONGO_URL"])
db = client[os.environ["DB_NAME"]]
JWT_SECRET = os.environ["JWT_SECRET"]
logger = logging.getLogger("truelink")
logging.basicConfig(level=logging.INFO)

app = FastAPI(title="TrueLink")
api = APIRouter(prefix="/api")
bearer = HTTPBearer(auto_error=False)


def now():
    return datetime.now(timezone.utc)


# ---------- rate limiting ----------
_hits = defaultdict(deque)


def rate_limit(key: str, limit: int, window: int = 60):
    q, t = _hits[key], time.time()
    while q and q[0] < t - window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, f"Rate limit exceeded: max {limit} requests per {window}s")
    q.append(t)


# ---------- auth ----------
class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


def make_token(uid: str) -> str:
    return jwt.encode({"sub": uid, "exp": now() + timedelta(hours=24), "type": "access"}, JWT_SECRET, algorithm="HS256")


def public_user(u):
    return {"id": u["id"], "email": u["email"], "name": u["name"]}


async def current_user(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)):
    if not creds:
        raise HTTPException(401, "Not authenticated")
    try:
        payload = jwt.decode(creds.credentials, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token")
    user = await db.users.find_one({"id": payload["sub"]}, {"_id": 0})
    if not user:
        raise HTTPException(401, "User not found")
    return user


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else request.client.host


@api.post("/auth/register")
async def register(body: RegisterIn, request: Request):
    rate_limit(f"auth:{client_ip(request)}", 10)
    email = body.email.lower()
    if await db.users.find_one({"email": email}):
        raise HTTPException(400, "Email already registered")
    user = {"id": str(uuid.uuid4()), "email": email, "name": body.name.strip(),
            "password_hash": bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode(),
            "created_at": now().isoformat()}
    await db.users.insert_one(user)
    return {"token": make_token(user["id"]), "user": public_user(user)}


@api.post("/auth/login")
async def login(body: LoginIn, request: Request):
    rate_limit(f"auth:{client_ip(request)}", 10)
    user = await db.users.find_one({"email": body.email.lower()})
    if not user or not bcrypt.checkpw(body.password.encode(), user["password_hash"].encode()):
        raise HTTPException(401, "Invalid email or password")
    return {"token": make_token(user["id"]), "user": public_user(user)}


@api.get("/auth/me")
async def me(user=Depends(current_user)):
    return public_user(user)


# ---------- scanning ----------
class UrlIn(BaseModel):
    url: str = Field(min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def valid(cls, v):
        return normalize_url(v)


class BulkIn(BaseModel):
    urls: List[str] = Field(min_length=1, max_length=20)


async def cached_scan(url: str) -> dict:
    hit = await db.url_cache.find_one({"url": url}, {"_id": 0})
    if hit:
        return {**hit["result"], "cached": True}
    result = await scan_url(url)
    await db.url_cache.update_one({"url": url}, {"$set": {"url": url, "result": result, "created_at": now()}}, upsert=True)
    return {**result, "cached": False}


async def save_scan(user_id: str, type_: str, input_: str, result: dict) -> dict:
    doc = {"id": str(uuid.uuid4()), "user_id": user_id, "type": type_, "input": input_, "score": result["score"],
           "label": result["label"], "rules": result["rules"], "result": result, "created_at": now().isoformat()}
    await db.scans.insert_one(doc)
    doc.pop("_id", None)
    return doc


async def run_url(url: str) -> dict:
    try:
        return await cached_scan(url)
    except BlockedURL as e:
        raise HTTPException(400, f"Blocked (SSRF protection): {e}")
    except ValueError as e:
        raise HTTPException(422, str(e))


@api.post("/scan/url")
async def scan_url_ep(body: UrlIn, user=Depends(current_user)):
    rate_limit(f"scan:{user['id']}", 20)
    result = await run_url(body.url)
    return await save_scan(user["id"], "url", body.url, result)


@api.post("/scan/bulk")
async def scan_bulk(body: BulkIn, user=Depends(current_user)):
    rate_limit(f"bulk:{user['id']}", 5)
    urls = list(dict.fromkeys(u.strip() for u in body.urls if u.strip()))[:20]
    if not urls:
        raise HTTPException(422, "No URLs provided")
    sem = asyncio.Semaphore(5)

    async def one(raw):
        async with sem:
            try:
                url = normalize_url(raw)
                doc = await save_scan(user["id"], "url", url, await run_url(url))
                top = max(doc["rules"], key=lambda r: r["points"], default=None)
                return {"input": raw, "id": doc["id"], "url": url, "score": doc["score"], "label": doc["label"],
                        "top_reason": top["name"] if top else "No risk indicators"}
            except HTTPException as e:
                return {"input": raw, "error": e.detail}
            except ValueError as e:
                return {"input": raw, "error": str(e)}
    return {"results": await asyncio.gather(*(one(u) for u in urls))}


@api.post("/scan/email")
async def scan_email(raw: Optional[str] = Form(None), file: Optional[UploadFile] = File(None), user=Depends(current_user)):
    rate_limit(f"scan:{user['id']}", 20)
    if file is not None:
        if not (file.filename or "").lower().endswith(".eml"):
            raise HTTPException(422, "Only .eml files are accepted")
        data = await file.read(2_000_001)
        if len(data) > 2_000_000:
            raise HTTPException(413, "File too large (max 2 MB)")
        raw = data.decode("utf-8", "ignore")
    if not raw or not raw.strip():
        raise HTTPException(422, "Paste raw headers or upload a .eml file")
    if len(raw) > 2_000_000:
        raise HTTPException(413, "Input too large (max 2 MB)")

    parsed = parse_email(raw)
    if not parsed["from"] and not any(v != "missing" for v in parsed["auth"].values()):
        raise HTTPException(422, "Could not find any email headers (From / Authentication-Results)")
    rules, mismatches, phrases = analyze(parsed)

    async def link(u):
        try:
            r = await cached_scan(normalize_url(u))
            return {"url": r["url"], "score": r["score"], "label": r["label"],
                    "top_reason": max(r["rules"], key=lambda x: x["points"])["name"] if r["rules"] else "No risk indicators"}
        except (BlockedURL, ValueError) as e:
            return {"url": u, "score": None, "label": "Blocked", "top_reason": str(e)}
    links = await asyncio.gather(*(link(u) for u in parsed["links"]))
    worst = max([lk["score"] for lk in links if lk["score"] is not None], default=0)
    if worst >= 60:
        rules.append({"id": "malicious_link", "name": "Malicious link in body", "detail": f"Worst link scored {worst}", "points": 30})
    elif worst >= 30:
        rules.append({"id": "suspicious_link", "name": "Suspicious link in body", "detail": f"Worst link scored {worst}", "points": 15})

    score = min(sum(r["points"] for r in rules), 100)
    result = {"score": score, "label": label_for(score), "rules": rules, "auth": parsed["auth"],
              "headers": {k: parsed[k] for k in ("subject", "from_name", "from", "reply_to", "return_path", "date")},
              "mismatches": mismatches, "phrases": phrases, "links": links,
              "explanation": [f"{r['name']}: {r['detail']} (+{r['points']})" for r in rules] or ["No risk indicators found"]}
    title = parsed["subject"] or parsed["from"] or "Email"
    return await save_scan(user["id"], "email", title[:200], result)


# ---------- history & dashboard ----------
@api.get("/scans")
async def list_scans(type: Optional[Literal["url", "email"]] = None,
                     label: Optional[Literal["Safe", "Suspicious", "Malicious"]] = None,
                     q: Optional[str] = Query(None, max_length=200), limit: int = Query(100, ge=1, le=500),
                     user=Depends(current_user)):
    f = {"user_id": user["id"]}
    if type:
        f["type"] = type
    if label:
        f["label"] = label
    if q:
        import re
        f["input"] = {"$regex": re.escape(q), "$options": "i"}
    items = await db.scans.find(f, {"_id": 0, "result": 0}).sort("created_at", -1).to_list(limit)
    return {"items": items, "total": await db.scans.count_documents(f)}


@api.get("/scans/export")
async def export_scans(user=Depends(current_user)):
    items = await db.scans.find({"user_id": user["id"]}, {"_id": 0}).sort("created_at", -1).to_list(5000)
    return JSONResponse(items, headers={"Content-Disposition": "attachment; filename=truelink-scans.json"})


@api.get("/scans/{scan_id}")
async def get_scan(scan_id: str, user=Depends(current_user)):
    doc = await db.scans.find_one({"id": scan_id, "user_id": user["id"]}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Scan not found")
    return doc


@api.get("/dashboard")
async def dashboard(user=Depends(current_user)):
    f = {"user_id": user["id"]}
    counts = {d["_id"]: d["n"] async for d in db.scans.aggregate([{"$match": f}, {"$group": {"_id": "$label", "n": {"$sum": 1}}}])}
    by_type = {d["_id"]: d["n"] async for d in db.scans.aggregate([{"$match": f}, {"$group": {"_id": "$type", "n": {"$sum": 1}}}])}
    start = (now() - timedelta(days=13)).date()
    days = {(start + timedelta(days=i)).isoformat(): {"Safe": 0, "Suspicious": 0, "Malicious": 0} for i in range(14)}
    async for d in db.scans.find({**f, "created_at": {"$gte": start.isoformat()}}, {"created_at": 1, "label": 1}):
        k = d["created_at"][:10]
        if k in days:
            days[k][d["label"]] += 1
    top = [{"name": d["_id"], "count": d["n"]} async for d in db.scans.aggregate([
        {"$match": f}, {"$unwind": "$rules"}, {"$group": {"_id": "$rules.name", "n": {"$sum": 1}}},
        {"$sort": {"n": -1}}, {"$limit": 8}])]
    recent = await db.scans.find(f, {"_id": 0, "result": 0}).sort("created_at", -1).to_list(5)
    return {"total": sum(counts.values()), "malicious": counts.get("Malicious", 0),
            "suspicious": counts.get("Suspicious", 0), "safe": counts.get("Safe", 0), "by_type": by_type,
            "over_time": [{"date": k, **v} for k, v in days.items()], "top_rules": top, "recent": recent}


app.include_router(api)
app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=os.environ.get("CORS_ORIGINS", "*").split(","),
                   allow_methods=["*"], allow_headers=["*"])


@app.on_event("startup")
async def startup():
    await db.users.create_index("email", unique=True)
    await db.users.create_index("id", unique=True)
    await db.scans.create_index([("user_id", 1), ("created_at", -1)])
    await db.url_cache.create_index("url", unique=True)
    await db.url_cache.create_index("created_at", expireAfterSeconds=86400)
    email, pw = os.environ["DEMO_EMAIL"].lower(), os.environ["DEMO_PASSWORD"]
    user = await db.users.find_one({"email": email})
    if not user:
        user = {"id": str(uuid.uuid4()), "email": email, "name": "Demo Analyst", "created_at": now().isoformat(),
                "password_hash": bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()}
        await db.users.insert_one(user)
    elif not bcrypt.checkpw(pw.encode(), user["password_hash"].encode()):
        await db.users.update_one({"email": email}, {"$set": {"password_hash": bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()}})
    if await db.scans.count_documents({"user_id": user["id"]}) == 0:
        await db.scans.insert_many(demo_scans(user["id"]))
        logger.info("Seeded demo scans")


@app.on_event("shutdown")
async def shutdown():
    client.close()
