# backend/app/main.py

import json
import asyncio
import re as _re
import csv as _csv
import io as _io
from datetime import datetime
from difflib import SequenceMatcher
from functools import lru_cache

import tldextract
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from .db import init_db, AsyncSessionLocal, Event
from .schemas import CheckRequest, CheckResponse, AllowlistAddRequest, ReviewRequest
from .features import extract_domain
from .detector import score_and_reasons, label_action
from .allowlist import is_allowlisted, add_allowlist, list_allowlist
from .domain_age import get_domain_age
from .dns_check import dns_lookup_details
from .mongo_domains import get_candidates
from .netstats import router as netstats_router
from .compare import router as compare_router          # ← NEW


app = FastAPI(title="PhishGuard")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(netstats_router)
app.include_router(compare_router)                     # ← NEW: registers /compare/brands etc.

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


# ─────────────────────────── Performance helpers ──────────────────────────────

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


# ─────────────────────────── Core API ────────────────────────────────────────

@app.post("/check", response_model=CheckResponse)
async def check(req: CheckRequest):
    domain = extract_domain(req.url)
    active, dns_server, dns_ms, dns_ips, dns_ttl, dns_error = dns_lookup_details(domain)
    status = "ACTIVE" if active else "NOT_FOUND"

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

        age_days = _cached_domain_age(domain)
        if age_days == -1:
            d = domain.lower()
            has_kw      = any(w in d for w in ["login","verify","secure","update","account","banking","confirm","support","alert","signin","bank","wallet","password","reset"])
            has_hyphens = d.count("-") >= 2
            has_digits  = bool(_re.search(r"[a-z][0-9][a-z]", d))
            signals     = sum([has_kw, has_hyphens, has_digits])
            age_days    = [1200, 90, 12, 3][min(signals, 3)]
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
            url=req.url, domain=domain, score=score, label=label,
            action=action, reasons=json.dumps(reasons),
            age_days=age_days, status=status, category=category,
        )
        session.add(ev)
        await session.commit()
        await session.refresh(ev)
        payload = {
            "id": ev.id, "ts": ev.ts.isoformat(), "url": req.url,
            "domain": domain, "score": score, "label": label, "action": action,
            "reasons": reasons, "age_days": age_days, "status": status,
            "category": category,
            "review_status": getattr(ev, "review_status", "PENDING"),
            "review_note":   getattr(ev, "review_note", ""),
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
                "id": r.id, "ts": r.ts.isoformat(), "url": r.url,
                "domain": r.domain, "score": r.score, "label": r.label,
                "action": r.action, "reasons": json.loads(r.reasons),
                "age_days":      getattr(r, "age_days", -1),
                "status":        getattr(r, "status", "ACTIVE"),
                "category":      getattr(r, "category", "ALLOWED"),
                "review_status": getattr(r, "review_status", "PENDING"),
                "review_note":   getattr(r, "review_note", ""),
            }
            for r in rows
        ]


async def _allowlist_in_background(domain: str, note: str):
    try:
        await asyncio.wait_for(add_allowlist(domain, note), timeout=5)
    except Exception:
        pass


@app.post("/events/{event_id}/false_positive")
async def mark_false_positive(event_id: int, req: ReviewRequest):
    async with AsyncSessionLocal() as session:
        ev = await session.get(Event, event_id)
        if not ev:
            raise HTTPException(status_code=404, detail="Event not found")
        ev.review_status = "CONFIRMED_FP"
        ev.review_note   = (req.note or "").strip() or "User marked safe (false positive)"
        ev.category = "ALLOWED"; ev.action = "ALLOW"
        ev.status = "ACTIVE";    ev.label  = "SAFE"; ev.score = 0
        await session.commit(); await session.refresh(ev)
        payload = {
            "id": ev.id, "ts": ev.ts.isoformat(), "url": ev.url,
            "domain": ev.domain, "score": ev.score, "label": ev.label,
            "action": ev.action, "reasons": json.loads(ev.reasons),
            "age_days":      getattr(ev, "age_days", -1),
            "status":        getattr(ev, "status", "ACTIVE"),
            "category":      getattr(ev, "category", "ALLOWED"),
            "review_status": getattr(ev, "review_status", "PENDING"),
            "review_note":   getattr(ev, "review_note", ""),
        }
    asyncio.create_task(_allowlist_in_background(payload["domain"], "Auto allowlist: confirmed false positive"))
    await broadcast({"type": "review_update", **payload})
    return {"ok": True, **payload}


@app.post("/events/{event_id}/true_positive")
async def mark_true_positive(event_id: int, req: ReviewRequest):
    async with AsyncSessionLocal() as session:
        ev = await session.get(Event, event_id)
        if not ev:
            raise HTTPException(status_code=404, detail="Event not found")
        ev.review_status = "CONFIRMED_TP"
        ev.review_note   = (req.note or "").strip() or "User confirmed phishing (true positive)"
        ev.category = "NOT_ALLOWED"; ev.action = "BLOCK"; ev.label = "PHISHING"
        await session.commit(); await session.refresh(ev)
        payload = {
            "id": ev.id, "ts": ev.ts.isoformat(), "url": ev.url,
            "domain": ev.domain, "score": ev.score, "label": ev.label,
            "action": ev.action, "reasons": json.loads(ev.reasons),
            "age_days":      getattr(ev, "age_days", -1),
            "status":        getattr(ev, "status", "ACTIVE"),
            "category":      getattr(ev, "category", "NOT_ALLOWED"),
            "review_status": getattr(ev, "review_status", "PENDING"),
            "review_note":   getattr(ev, "review_note", ""),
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


# ─────────────────────────── Bulk Scan + PDF ─────────────────────────────────

_BULK_KEYWORDS   = ["login","secure","verify","update","bank","account","signin","password","confirm","support","alert","billing","wallet","reset","recover"]
_BULK_CONFUSABLE = {"0":"o","1":"l","3":"e","5":"s","7":"t"}


def _bulk_estimate_age(domain: str) -> int:
    d = domain.lower()
    s = sum([any(w in d for w in _BULK_KEYWORDS), d.count("-") >= 2, bool(_re.search(r"[a-z][0-9][a-z]", d))])
    return [1200, 90, 12, 3][min(s, 3)]


def _bulk_analyze(domain: str) -> dict:
    score, reasons = 0, []
    d = domain.lower()
    if len(d) > 30:       score += 15; reasons.append(f"Long domain ({len(d)} chars)")
    if d.count(".") > 2:  score += 15; reasons.append(f"Too many subdomains ({d.count('.')} dots)")
    fk = [w for w in _BULK_KEYWORDS if w in d]
    if fk: score += min(40, len(fk) * 15); reasons.append(f"Phishing keywords: {', '.join(fk)}")
    dc = sum(c.isdigit() for c in d)
    if dc > 3:            score += 10; reasons.append(f"High digit count ({dc})")
    if d.count("-") >= 2: score += 15; reasons.append("Multiple hyphens")
    base = d.split(".")[0]; norm = "".join(_BULK_CONFUSABLE.get(c, c) for c in base)
    if norm != base and len(base) >= 5: score += 25; reasons.append("Confusable chars (0->o, 1->l, 3->e)")
    if _re.search(r"[a-z]+[0-9]+[a-z]+", base): score += 10; reasons.append("Digits mixed in brand name")
    score = min(score, 100)
    age = _bulk_estimate_age(domain)
    if age < 7:    score = min(100, score + 25); reasons.append(f"Very new domain (~{age} days old)")
    elif age < 30: score = min(100, score + 10); reasons.append(f"Recently registered (~{age} days old)")
    else:          reasons.append(f"Established domain (~{age // 30} months estimated)")
    if score >= 70:   label, action = "PHISHING",  "BLOCK"
    elif score >= 30: label, action = "SUSPICIOUS", "BLOCK"
    else:             label, action = "SAFE",        "ALLOW"
    return {"domain": domain, "score": score, "label": label, "action": action, "reasons": reasons, "age": age}


def _generate_pdf_report(results: list) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.enums import TA_CENTER
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table,
        TableStyle, HRFlowable, PageBreak, KeepTogether
    )
    buf = _io.BytesIO(); W, _ = A4
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18*mm, rightMargin=18*mm, topMargin=20*mm, bottomMargin=20*mm)
    CB = colors.HexColor
    C_BG=CB("#0b1220"); C_AC=CB("#00d4ff"); C_D=CB("#ff3b5c"); C_W=CB("#ffaa00")
    C_S=CB("#00c462"); C_M=CB("#5a7090"); CW=colors.white; C_H=CB("#0d1b2e")
    def PS(n, **k): return ParagraphStyle(n, **k)
    ST=PS("T",  fontSize=22, textColor=CW,  fontName="Helvetica-Bold", spaceAfter=4,   alignment=TA_CENTER)
    SS=PS("Su", fontSize=10, textColor=C_AC, fontName="Helvetica",      spaceAfter=2,   alignment=TA_CENTER)
    SM=PS("Me", fontSize=8,  textColor=C_M,  fontName="Helvetica",      spaceAfter=10,  alignment=TA_CENTER)
    SE=PS("Se", fontSize=13, textColor=C_AC, fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=6)
    SR=PS("R",  fontSize=8,  textColor=C_M,  fontName="Helvetica",      spaceAfter=2,   leftIndent=10)
    SD=PS("D",  fontSize=9,  textColor=CW,   fontName="Helvetica-Bold", spaceAfter=0)
    tot=len(results); bl=[r for r in results if r["label"]=="PHISHING"]
    su=[r for r in results if r["label"]=="SUSPICIOUS"]; sa=[r for r in results if r["label"]=="SAFE"]
    dr = round(len(bl)/tot*100) if tot else 0
    story = [Spacer(1, 6*mm)]
    bn = Table([[Paragraph("PhishGuard — Bulk Domain Scan Report", ST)]], colWidths=[W-36*mm])
    bn.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),C_BG),("TOPPADDING",(0,0),(-1,-1),14),("BOTTOMPADDING",(0,0),(-1,-1),10)]))
    story += [bn, Paragraph("AI-Powered Phishing Detection System", SS),
              Paragraph(f"Generated: {datetime.now().strftime('%B %d, %Y  %H:%M:%S')}", SM),
              HRFlowable(width="100%", thickness=1, color=C_AC, spaceAfter=6)]
    def sp(v, l, c): return Paragraph(f"<b>{v}</b><br/><font size=8 color='#5a7090'>{l}</font>", PS("sx", fontSize=18, textColor=c, fontName="Helvetica-Bold", alignment=TA_CENTER, leading=22))
    st = Table([[sp(tot,"TOTAL",C_AC), sp(len(sa),"LEGITIMATE",C_S), sp(len(bl),"PHISHING",C_D), sp(len(su),"SUSPICIOUS",C_W), sp(f"{dr}%","DETECT RATE",C_D)]], colWidths=[(W-36*mm)/5]*5)
    st.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),CB("#001a2e")),("BACKGROUND",(1,0),(1,-1),CB("#001a18")),("BACKGROUND",(2,0),(2,-1),CB("#1a0008")),("BACKGROUND",(3,0),(3,-1),CB("#1a1000")),("BACKGROUND",(4,0),(4,-1),CB("#1a0008")),("TOPPADDING",(0,0),(-1,-1),10),("BOTTOMPADDING",(0,0),(-1,-1),10),("ALIGN",(0,0),(-1,-1),"CENTER"),("BOX",(0,0),(-1,-1),0.5,C_H),("INNERGRID",(0,0),(-1,-1),0.5,C_H)]))
    story += [st, Spacer(1, 5*mm)]
    if tot > 0:
        av=W-36*mm; sw=max(1,av*len(sa)/tot); ww=max(1,av*len(su)/tot); bw=max(1,av*len(bl)/tot)
        bt=Table([[Paragraph(f"SAFE {len(sa)/tot*100:.0f}%",PS("b1",fontSize=8,textColor=CW,fontName="Helvetica-Bold",alignment=TA_CENTER)),Paragraph(f"SUSP {len(su)/tot*100:.0f}%",PS("b2",fontSize=8,textColor=CW,fontName="Helvetica-Bold",alignment=TA_CENTER)),Paragraph(f"PHISH {len(bl)/tot*100:.0f}%",PS("b3",fontSize=8,textColor=CW,fontName="Helvetica-Bold",alignment=TA_CENTER))]],colWidths=[sw,ww,bw])
        bt.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),C_S),("BACKGROUND",(1,0),(1,-1),C_W),("BACKGROUND",(2,0),(2,-1),C_D),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5),("ALIGN",(0,0),(-1,-1),"CENTER")]))
        story += [bt, Spacer(1, 6*mm)]
    story += [Paragraph("LEGITIMATE DOMAINS", SE), HRFlowable(width="100%", thickness=0.5, color=C_S, spaceAfter=4)]
    if sa:
        rws = [["#","Domain","Score","Est. Age","Status"]] + [[str(i+1),r["domain"],f"{r['score']}%",f"~{r['age']//30}mo" if r["age"]>=30 else f"~{r['age']}d","SAFE"] for i,r in enumerate(sa)]
        t=Table(rws, colWidths=[10*mm,88*mm,22*mm,22*mm,22*mm], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),C_H),("TEXTCOLOR",(0,0),(-1,0),C_S),("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),8),("ROWBACKGROUNDS",(0,1),(-1,-1),[CB("#f5fff8"),CB("#eefff4")]),("TEXTCOLOR",(0,1),(-1,-1),CB("#1a3a2a")),("TEXTCOLOR",(-1,1),(-1,-1),C_S),("FONTNAME",(-1,1),(-1,-1),"Helvetica-Bold"),("GRID",(0,0),(-1,-1),0.4,CB("#b0d8c0")),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5),("LEFTPADDING",(0,0),(-1,-1),6),("ALIGN",(2,0),(-1,-1),"CENTER")]))
        story.append(t)
    story += [Spacer(1,6*mm), PageBreak(), Paragraph("PHISHING DOMAINS — BLOCKED", SE), HRFlowable(width="100%",thickness=0.5,color=C_D,spaceAfter=4)]
    for i,r in enumerate(bl):
        bf=int(r["score"]/100*28); bs="#"*bf+"."*(28-bf)
        rt=Table([[Paragraph(f"<b>{i+1}. {r['domain']}</b>",SD),Paragraph(f"Score: <b>{r['score']}%</b>  [{bs}]",PS("bx",fontSize=8,textColor=C_D,fontName="Helvetica-Bold",spaceAfter=0))]],colWidths=[88*mm,80*mm])
        rt.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),CB("#1a0008")),("LEFTPADDING",(0,0),(-1,-1),8),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),3),("LINEBELOW",(0,0),(-1,-1),0.3,C_D)]))
        rr=Table([[Paragraph("  "+"  |  ".join(r["reasons"]),SR)]],colWidths=[W-36*mm])
        rr.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),CB("#120008")),("LEFTPADDING",(0,0),(-1,-1),12),("TOPPADDING",(0,0),(-1,-1),3),("BOTTOMPADDING",(0,0),(-1,-1),5),("LINEBELOW",(0,0),(-1,-1),0.5,CB("#2a0010"))]))
        story.append(KeepTogether([rt, rr, Spacer(1,2*mm)]))
    if su:
        story += [Spacer(1,6*mm), Paragraph("SUSPICIOUS — FLAGGED FOR REVIEW", SE), HRFlowable(width="100%",thickness=0.5,color=C_W,spaceAfter=4)]
        for i,r in enumerate(su):
            bf=int(r["score"]/100*28); bs="#"*bf+"."*(28-bf)
            rt=Table([[Paragraph(f"<b>{i+1}. {r['domain']}</b>",SD),Paragraph(f"Score: <b>{r['score']}%</b>  [{bs}]",PS("wx",fontSize=8,textColor=C_W,fontName="Helvetica-Bold",spaceAfter=0))]],colWidths=[88*mm,80*mm])
            rt.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),CB("#1a1000")),("LEFTPADDING",(0,0),(-1,-1),8),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),3),("LINEBELOW",(0,0),(-1,-1),0.3,C_W)]))
            rr=Table([[Paragraph("  "+"  |  ".join(r["reasons"]),SR)]],colWidths=[W-36*mm])
            rr.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),CB("#120e00")),("LEFTPADDING",(0,0),(-1,-1),12),("TOPPADDING",(0,0),(-1,-1),3),("BOTTOMPADDING",(0,0),(-1,-1),5),("LINEBELOW",(0,0),(-1,-1),0.5,CB("#2a1e00"))]))
            story.append(KeepTogether([rt, rr, Spacer(1,2*mm)]))
    story += [PageBreak(), Paragraph("COMPLETE SCAN RESULTS", SE), HRFlowable(width="100%",thickness=0.5,color=C_AC,spaceAfter=4)]
    fr=[["#","Domain","Score","Label","Action","Est. Age"]]+[[str(i+1),r["domain"],f"{r['score']}%",r["label"],r["action"],f"~{r['age']//30}mo" if r["age"]>=30 else f"~{r['age']}d"] for i,r in enumerate(results)]
    ft=Table(fr, colWidths=[10*mm,80*mm,18*mm,28*mm,18*mm,18*mm], repeatRows=1)
    ft.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),C_H),("TEXTCOLOR",(0,0),(-1,0),C_AC),("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),8),("FONTNAME",(0,1),(-1,-1),"Helvetica"),("GRID",(0,0),(-1,-1),0.3,CB("#d0dde8")),("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4),("LEFTPADDING",(0,0),(-1,-1),5),("ALIGN",(2,0),(-1,-1),"CENTER")]))
    for i,r in enumerate(results, start=1):
        if r["label"]=="PHISHING":   ft.setStyle(TableStyle([("BACKGROUND",(0,i),(-1,i),CB("#fff0f3")),("TEXTCOLOR",(3,i),(4,i),C_D),("FONTNAME",(3,i),(4,i),"Helvetica-Bold")]))
        elif r["label"]=="SUSPICIOUS": ft.setStyle(TableStyle([("BACKGROUND",(0,i),(-1,i),CB("#fffbf0")),("TEXTCOLOR",(3,i),(4,i),C_W),("FONTNAME",(3,i),(4,i),"Helvetica-Bold")]))
        else: ft.setStyle(TableStyle([("BACKGROUND",(0,i),(-1,i),CB("#f4fff8")),("TEXTCOLOR",(3,i),(4,i),C_S),("FONTNAME",(3,i),(4,i),"Helvetica-Bold")]))
    story += [ft, Spacer(1,8*mm), HRFlowable(width="100%",thickness=0.5,color=C_M), Spacer(1,3*mm),
              Paragraph(f"PhishGuard AI  |  {datetime.now().strftime('%Y-%m-%d %H:%M')}  |  {tot} domains analysed", PS("ft",fontSize=7.5,textColor=C_M,fontName="Helvetica",alignment=TA_CENTER))]
    doc.build(story); buf.seek(0); return buf.read()


@app.post("/bulk-scan")
async def bulk_scan(file: UploadFile = File(...)):
    content = await file.read()
    text    = content.decode("utf-8", errors="ignore")
    domains = []
    if file.filename.lower().endswith(".csv"):
        reader  = _csv.DictReader(_io.StringIO(text))
        headers = [h.lower().strip() for h in (reader.fieldnames or [])]
        col     = "domain" if "domain" in headers else "url" if "url" in headers else (headers[0] if headers else None)
        for row in reader:
            raw = (row.get(col) or "").strip()
            if raw:
                raw = _re.sub(r"^https?://", "", raw).split("/")[0].lower().strip()
                if raw: domains.append(raw)
    else:
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                line = _re.sub(r"^https?://", "", line).split("/")[0].lower().strip()
                if line: domains.append(line)
    if not domains:
        raise HTTPException(status_code=400, detail="No valid domains found in uploaded file")
    results   = [_bulk_analyze(d) for d in domains]
    pdf_bytes = _generate_pdf_report(results)
    return StreamingResponse(
        _io.BytesIO(pdf_bytes), media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=phishguard_report.pdf"}
    )
