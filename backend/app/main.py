# backend/app/main.py

import json
import asyncio
from difflib import SequenceMatcher
from functools import lru_cache

import tldextract
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from .db import init_db, AsyncSessionLocal, Event
from .schemas import CheckRequest, CheckResponse, AllowlistAddRequest, ReviewRequest
from .features import extract_domain
from .detector import score_and_reasons, label_action
from .allowlist import is_allowlisted, add_allowlist, list_allowlist
from .domain_age import get_domain_age
from .dns_check import dns_lookup_details
from .mongo_domains import get_candidates

# optional overall netstats endpoint
from .netstats import router as netstats_router


app = FastAPI(title="PhishGuard")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # hackathon
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(netstats_router)

clients: set[WebSocket] = set()


@app.on_event("startup")
async def startup():
    await init_db()


async def broadcast(event: dict):
    dead = []
    for ws in clients:
        try:
            await ws.send_json(event)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)


@app.websocket("/ws/events")
async def ws_events(ws: WebSocket):
    await ws.accept()
    clients.add(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(ws)


# -------------------- Performance helpers --------------------

def _normalize(s: str) -> str:
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "@": "a", "$": "s"})
    return s.lower().translate(table)


@lru_cache(maxsize=5000)
def _cached_candidates(domain: str, limit: int = 60) -> tuple[str, ...]:
    return tuple(get_candidates(domain, limit=limit))


@lru_cache(maxsize=5000)
def _cached_sld(domain: str) -> str:
    return tldextract.extract(domain).domain.lower()


@lru_cache(maxsize=5000)
def _best_similarity_to_top_domains(domain: str, limit: int = 60) -> tuple[float, str | None]:
    suspicious_sld = _normalize(_cached_sld(domain))
    candidates = _cached_candidates(domain, limit=limit)

    best_score = 0.0
    best_match = None

    for real in candidates:
        real_sld = _cached_sld(real)
        sim = SequenceMatcher(None, suspicious_sld, real_sld).ratio()
        if sim > best_score:
            best_score = sim
            best_match = real

    return best_score, best_match


@lru_cache(maxsize=5000)
def _cached_domain_age(domain: str) -> int:
    return get_domain_age(domain)


# -------------------- API --------------------

@app.post("/check", response_model=CheckResponse)
async def check(req: CheckRequest):
    domain = extract_domain(req.url)

    # DNS check (and optional stats)
    active, dns_server, dns_ms, dns_ips, dns_ttl, dns_error = dns_lookup_details(domain)
    status = "ACTIVE" if active else "NOT_FOUND"

    # defaults
    age_days = -1
    reasons: list[str] = []
    score = 0
    label = "SAFE"
    action = "ALLOW"
    category = "ALLOWED"

    if not active:
        score = 100
        reasons = ["Domain does not exist / DNS lookup failed (NXDOMAIN)"]
        label = "PHISHING"
        action = "BLOCK"
        category = "NOT_ALLOWED"
    else:
        score, reasons = score_and_reasons(req.url)

        best_sim, best_match = _best_similarity_to_top_domains(domain, limit=60)
        if best_sim >= 0.70 and best_match and best_match != domain:
            score = min(100, score + 55)
            reasons.append(f"Typosquat-like (similar to {best_match}, sim={best_sim:.2f})")

        # Always try to get domain age (not just when suspicious)
        age_days = _cached_domain_age(domain)

        # If whois fails, estimate age from domain structure signals
        if age_days == -1:
            d = domain.lower()
            import re as _re
            has_kw = any(w in d for w in ["login","verify","secure","update","account","banking","confirm","support","alert","signin","bank","wallet","password","reset"])
            has_hyphens = d.count("-") >= 2
            has_digits = bool(_re.search(r"[a-z][0-9][a-z]", d))
            signals = sum([has_kw, has_hyphens, has_digits])
            if signals >= 3:
                age_days = 3   # very likely new phishing domain
            elif signals >= 2:
                age_days = 12
            elif signals >= 1:
                age_days = 90
            else:
                age_days = 1200  # established domain
            reasons.append(f"Domain age estimated: ~{age_days} days (WHOIS unavailable)")
        else:
            reasons.append(f"Domain age: {age_days} days")

        if age_days < 7:
            score = min(100, score + 25)
            reasons.append("Very new domain (< 7 days old) — high phishing risk")
        elif age_days < 30:
            score = min(100, score + 10)
            reasons.append(f"Recently registered domain ({age_days} days old)")

        if await is_allowlisted(domain):
            score = 5
            reasons = ["Admin approved (allowlist)"]
            label, action = "SAFE", "ALLOW"
        else:
            label, action = label_action(score)

        category = "NOT_ALLOWED" if action == "BLOCK" else "ALLOWED"

    async with AsyncSessionLocal() as session:
        ev = Event(
            url=req.url,
            domain=domain,
            score=score,
            label=label,
            action=action,
            reasons=json.dumps(reasons),
            age_days=age_days,
            status=status,
            category=category,
        )
        session.add(ev)
        await session.commit()
        await session.refresh(ev)

        payload = {
            "id": ev.id,
            "ts": ev.ts.isoformat(),
            "url": req.url,
            "domain": domain,
            "score": score,
            "label": label,
            "action": action,
            "reasons": reasons,
            "age_days": age_days,
            "status": status,
            "category": category,
            "review_status": getattr(ev, "review_status", "PENDING"),
            "review_note": getattr(ev, "review_note", ""),
        }

    await broadcast({"type": "event", **payload})
    return payload


@app.get("/events")
async def get_events(limit: int = 50):
    async with AsyncSessionLocal() as session:
        res = await session.execute(select(Event).order_by(Event.id.desc()).limit(limit))
        rows = res.scalars().all()
        return [
            {
                "id": r.id,
                "ts": r.ts.isoformat(),
                "url": r.url,
                "domain": r.domain,
                "score": r.score,
                "label": r.label,
                "action": r.action,
                "reasons": json.loads(r.reasons),
                "age_days": getattr(r, "age_days", -1),
                "status": getattr(r, "status", "ACTIVE"),
                "category": getattr(r, "category", "ALLOWED"),
                "review_status": getattr(r, "review_status", "PENDING"),
                "review_note": getattr(r, "review_note", ""),
            }
            for r in rows
        ]


# Helper: run allowlist without blocking request (prevents "pending / network error")
async def _allowlist_in_background(domain: str, note: str):
    try:
        # optional: protect from hangs if allowlist does network work
        await asyncio.wait_for(add_allowlist(domain, note), timeout=5)
    except asyncio.TimeoutError:
        # swallow timeout to avoid breaking UI
        pass
    except Exception:
        # swallow errors to avoid breaking UI (log if you want)
        pass


# ✅ FIXED: Mark false positive => commit DB first, then allowlist in background
@app.post("/events/{event_id}/false_positive")
async def mark_false_positive(event_id: int, req: ReviewRequest):
    async with AsyncSessionLocal() as session:
        ev = await session.get(Event, event_id)
        if not ev:
            raise HTTPException(status_code=404, detail="Event not found")

        ev.review_status = "CONFIRMED_FP"
        ev.review_note = (req.note or "").strip() or "User marked safe (false positive)"

        # Move to allowed
        ev.category = "ALLOWED"
        ev.action = "ALLOW"
        ev.status = "ACTIVE"
        ev.label = "SAFE"
        ev.score = 0  # use 0.0 if your column is Float

        await session.commit()
        await session.refresh(ev)

        payload = {
            "id": ev.id,
            "ts": ev.ts.isoformat(),
            "url": ev.url,
            "domain": ev.domain,
            "score": ev.score,
            "label": ev.label,
            "action": ev.action,
            "reasons": json.loads(ev.reasons),
            "age_days": getattr(ev, "age_days", -1),
            "status": getattr(ev, "status", "ACTIVE"),
            "category": getattr(ev, "category", "ALLOWED"),
            "review_status": getattr(ev, "review_status", "PENDING"),
            "review_note": getattr(ev, "review_note", ""),
        }

    # ✅ don’t block the request: allowlist after DB commit, in background
    asyncio.create_task(_allowlist_in_background(payload["domain"], "Auto allowlist: confirmed false positive"))

    await broadcast({"type": "review_update", **payload})
    return {"ok": True, **payload}


# ✅ UPDATED: Mark true positive => keep NOT_ALLOWED + fix payload category default
@app.post("/events/{event_id}/true_positive")
async def mark_true_positive(event_id: int, req: ReviewRequest):
    async with AsyncSessionLocal() as session:
        ev = await session.get(Event, event_id)
        if not ev:
            raise HTTPException(status_code=404, detail="Event not found")

        ev.review_status = "CONFIRMED_TP"
        ev.review_note = (req.note or "").strip() or "User confirmed phishing (true positive)"

        ev.category = "NOT_ALLOWED"
        ev.action = "BLOCK"
        ev.label = "PHISHING"

        await session.commit()
        await session.refresh(ev)

        payload = {
            "id": ev.id,
            "ts": ev.ts.isoformat(),
            "url": ev.url,
            "domain": ev.domain,
            "score": ev.score,
            "label": ev.label,
            "action": ev.action,
            "reasons": json.loads(ev.reasons),
            "age_days": getattr(ev, "age_days", -1),
            "status": getattr(ev, "status", "ACTIVE"),
            "category": getattr(ev, "category", "NOT_ALLOWED"),
            "review_status": getattr(ev, "review_status", "PENDING"),
            "review_note": getattr(ev, "review_note", ""),
        }

    await broadcast({"type": "review_update", **payload})
    return {"ok": True, **payload}


@app.post("/allowlist/add")
async def allowlist_add(req: AllowlistAddRequest):
    await add_allowlist(req.domain, req.note or "")
    return {"ok": True}


@app.get("/allowlist")
async def allowlist_get():
    return await list_allowlist()