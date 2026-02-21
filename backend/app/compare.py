# backend/app/compare.py
"""
PhishGuard — Brand Phishing Comparison Router
Compares phishing activity across PayPal, PhonePe, Paytm (and more)
for time windows: 1 day, 1 week, 1 month.
Returns hit counts, phishing reasons, risk ranking, and brand API keys.
"""

import json
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter
from sqlalchemy import select
from .db import AsyncSessionLocal, Event

router = APIRouter(prefix="/compare", tags=["Brand Comparison"])

# ── Brand registry with API keys, colours, and detection keywords ─────────────
BRANDS = {
    "paypal": {
        "label":    "PayPal",
        "api_key":  "pg_brand_paypal_K7x9mN2pQ",
        "emoji":    "💳",
        "color":    "#009cde",
        "bg":       "#003087",
        "keywords": [
            "paypal", "paypa1", "paypai", "pay-pal", "paypallogin",
            "paypal-secure", "paypal-verify", "paypalsupport",
            "paypal-update", "paypal-account",
        ],
        "why_targeted": [
            "Handles billions in transactions — high financial reward",
            "Globally recognised brand with massive user base",
            "Password reset flow is easy to clone visually",
            "Users often act quickly on payment alerts",
        ],
    },
    "phonepe": {
        "label":    "PhonePe",
        "api_key":  "pg_brand_phonepe_R3wL8vJt5",
        "emoji":    "📱",
        "color":    "#7b2cbf",
        "bg":       "#5f259f",
        "keywords": [
            "phonepe", "phone-pe", "phonepay", "phonpe",
            "phone-pay", "phonepesupport", "phonepelogin",
            "phonepe-verify", "phonepe-upi", "myphonepe",
        ],
        "why_targeted": [
            "India's largest UPI payment platform — 500M+ users",
            "UPI PIN resets create urgency-based phishing hooks",
            "Many first-time digital payment users in rural India",
            "Rapid growth means users are unfamiliar with real UI",
        ],
    },
    "paytm": {
        "label":    "Paytm",
        "api_key":  "pg_brand_paytm_H6nP4sMz1",
        "emoji":    "🏦",
        "color":    "#00baf2",
        "bg":       "#022f6e",
        "keywords": [
            "paytm", "pay-tm", "paytmsupport", "paytmlogin",
            "paytmbank", "paytm-wallet", "paytmverify",
            "paytm-kyc", "paytmupi", "secure-paytm",
        ],
        "why_targeted": [
            "Paytm Wallet + Bank makes it a dual-target for phishers",
            "KYC verification flow is widely abused in scam pages",
            "Large merchant ecosystem creates fake invoice scams",
            "High-value cashback offers exploited as phishing lures",
        ],
    },
    "google": {
        "label":    "Google",
        "api_key":  "pg_brand_google_T2cY9bXq8",
        "emoji":    "🔍",
        "color":    "#4285f4",
        "bg":       "#1a237e",
        "keywords": [
            "g00gle", "g0ogle", "googIe", "google-secure",
            "google-verify", "googlelogin", "googlesupport",
            "google-account", "google-signin", "myaccount-google",
        ],
        "why_targeted": [
            "Google account = access to Gmail, Drive, YouTube, Cloud",
            "Most targeted brand globally for credential theft",
            "OAuth phishing lets attackers access all linked apps",
            "Lookalike domains exploit Google's trust reputation",
        ],
    },
    "amazon": {
        "label":    "Amazon",
        "api_key":  "pg_brand_amazon_W5dF3kUn7",
        "emoji":    "📦",
        "color":    "#ff9900",
        "bg":       "#131921",
        "keywords": [
            "amaz0n", "amazn", "amazon-secure", "amazon-verify",
            "amazonlogin", "amazon-support", "amazonsupport",
            "amazon-order", "amazon-prime", "amazon-account",
        ],
        "why_targeted": [
            "Order confirmation spoofing triggers panic responses",
            "Prime subscription lures attract millions of victims",
            "Fake refund / return scams redirect to credential pages",
            "AWS account takeover is extremely high value target",
        ],
    },
    "microsoft": {
        "label":    "Microsoft",
        "api_key":  "pg_brand_msft_X8gA6wEj4",
        "emoji":    "🖥️",
        "color":    "#00a4ef",
        "bg":       "#0a2d6e",
        "keywords": [
            "micros0ft", "microsoft-secure", "microsoft-verify",
            "microsoftlogin", "microsoftsupport", "microsoft-update",
            "ms-office", "microsoft365", "microsoft-account", "onedrive-verify",
        ],
        "why_targeted": [
            "Microsoft 365 credentials unlock corporate email & files",
            "#1 most impersonated brand in enterprise phishing kits",
            "MFA fatigue attacks combined with MS login pages",
            "Outlook phishing emails appear highly legitimate",
        ],
    },
}

WINDOWS = {
    "1day":   timedelta(days=1),
    "1week":  timedelta(weeks=1),
    "1month": timedelta(days=30),
}

WINDOW_LABELS = {
    "1day":  "Last 24 Hours",
    "1week": "Last 7 Days",
    "1month":"Last 30 Days",
}

# ── Helpers ───────────────────────────────────────────────────────────────────

def _now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _window_start(window_key: str) -> datetime:
    return _now_naive() - WINDOWS[window_key]


def _domain_matches(domain: str, keywords: list[str]) -> bool:
    d = domain.lower()
    return any(kw in d for kw in keywords)


def _parse_reasons(raw) -> list[str]:
    if isinstance(raw, list):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return []


def _top_reasons(events: list[dict]) -> list[dict]:
    freq: dict[str, int] = {}
    for e in events:
        for r in e["reasons"][:6]:
            key = str(r).strip()
            if key:
                freq[key] = freq.get(key, 0) + 1
    return [
        {"reason": r, "count": c}
        for r, c in sorted(freq.items(), key=lambda x: -x[1])[:5]
    ]


def _risk_level(count: int) -> str:
    if count >= 20: return "CRITICAL"
    if count >= 10: return "HIGH"
    if count >= 4:  return "MEDIUM"
    if count >= 1:  return "LOW"
    return "NONE"


def _risk_color(level: str) -> str:
    return {"CRITICAL": "#ff3b5c", "HIGH": "#ff6b35",
            "MEDIUM": "#ffaa00", "LOW": "#ffd166", "NONE": "#00c462"}.get(level, "#aaa")


def _enrich_rows(rows) -> list[dict]:
    return [
        {
            "id":      r.id,
            "ts":      r.ts.isoformat(),
            "domain":  r.domain,
            "score":   r.score,
            "label":   r.label,
            "action":  r.action,
            "reasons": _parse_reasons(r.reasons),
        }
        for r in rows
    ]


# ── Main comparison endpoint ──────────────────────────────────────────────────

@router.get("/brands")
async def compare_brands():
    """
    Compare phishing activity across all tracked brands for 1 day / 1 week / 1 month.
    Returns hit counts, phishing counts, top reasons, risk level and ranking.
    """
    cutoff = _now_naive() - timedelta(days=30)

    async with AsyncSessionLocal() as session:
        # All events (any label) in the last 30 days
        res_all = await session.execute(
            select(Event).where(Event.ts >= cutoff).order_by(Event.ts.desc())
        )
        all_events = _enrich_rows(res_all.scalars().all())

    brand_results = []

    for brand_key, info in BRANDS.items():
        keywords = info["keywords"]
        windows_data = {}

        for wk, wlabel in WINDOW_LABELS.items():
            w_start = _window_start(wk)

            in_window = [
                e for e in all_events
                if _domain_matches(e["domain"], keywords)
                and datetime.fromisoformat(e["ts"]) >= w_start
            ]

            phishing  = [e for e in in_window if e["label"] in ("PHISHING", "SUSPICIOUS")]
            user_hits = len(in_window)          # every scan = a "user hit"
            phish_cnt = len(phishing)
            avg_score = round(
                sum(e["score"] for e in phishing) / phish_cnt, 1
            ) if phish_cnt else 0

            unique_domains = list({e["domain"] for e in phishing})[:8]
            risk = _risk_level(phish_cnt)

            windows_data[wk] = {
                "label":           wlabel,
                "phishing_count":  phish_cnt,
                "user_hits":       user_hits,
                "avg_score":       avg_score,
                "risk_level":      risk,
                "risk_color":      _risk_color(risk),
                "top_reasons":     _top_reasons(phishing),
                "unique_domains":  unique_domains,
                "recent_events":   phishing[:5],
            }

        # Weighted overall threat (1-day counts 3×, week 2×, month 1×)
        overall = (
            windows_data["1day"]["phishing_count"]   * 3 +
            windows_data["1week"]["phishing_count"]  * 2 +
            windows_data["1month"]["phishing_count"] * 1
        )

        brand_results.append({
            "brand":         brand_key,
            "label":         info["label"],
            "api_key":       info["api_key"],
            "emoji":         info["emoji"],
            "color":         info["color"],
            "bg":            info["bg"],
            "why_targeted":  info["why_targeted"],
            "windows":       windows_data,
            "overall_score": overall,
        })

    brand_results.sort(key=lambda x: -x["overall_score"])
    for i, b in enumerate(brand_results):
        b["rank"] = i + 1

    # Summary: most-phished brand per window
    summary = {}
    for wk, wlabel in WINDOW_LABELS.items():
        top = max(brand_results, key=lambda b: b["windows"][wk]["phishing_count"])
        summary[wk] = {
            "label":              wlabel,
            "most_phished_brand": top["label"],
            "emoji":              top["emoji"],
            "count":              top["windows"][wk]["phishing_count"],
            "user_hits":          top["windows"][wk]["user_hits"],
        }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "brands":        brand_results,
        "summary":       summary,
        "window_keys":   list(WINDOW_LABELS.keys()),
    }


@router.get("/brands/keys")
async def list_api_keys():
    """List all brand API keys for integration."""
    return {
        "brands": [
            {
                "brand":   k,
                "label":   v["label"],
                "api_key": v["api_key"],
                "emoji":   v["emoji"],
                "color":   v["color"],
            }
            for k, v in BRANDS.items()
        ]
    }


@router.get("/brands/{brand_key}")
async def single_brand(brand_key: str):
    """Detailed phishing breakdown for a single brand."""
    if brand_key not in BRANDS:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=404,
            detail=f"Brand '{brand_key}' not found. Available: {list(BRANDS.keys())}"
        )

    info     = BRANDS[brand_key]
    keywords = info["keywords"]
    cutoff   = _now_naive() - timedelta(days=30)

    async with AsyncSessionLocal() as session:
        res = await session.execute(
            select(Event).where(Event.ts >= cutoff).order_by(Event.ts.desc())
        )
        all_events = _enrich_rows(res.scalars().all())

    windows_data = {}
    for wk, wlabel in WINDOW_LABELS.items():
        w_start   = _window_start(wk)
        in_window = [
            e for e in all_events
            if _domain_matches(e["domain"], keywords)
            and datetime.fromisoformat(e["ts"]) >= w_start
        ]
        phishing  = [e for e in in_window if e["label"] in ("PHISHING", "SUSPICIOUS")]
        risk      = _risk_level(len(phishing))
        windows_data[wk] = {
            "label":          wlabel,
            "phishing_count": len(phishing),
            "user_hits":      len(in_window),
            "avg_score":      round(sum(e["score"] for e in phishing) / len(phishing), 1) if phishing else 0,
            "risk_level":     risk,
            "risk_color":     _risk_color(risk),
            "top_reasons":    _top_reasons(phishing),
            "unique_domains": list({e["domain"] for e in phishing}),
            "all_events":     phishing,
        }

    return {
        "brand":        brand_key,
        "label":        info["label"],
        "api_key":      info["api_key"],
        "emoji":        info["emoji"],
        "color":        info["color"],
        "bg":           info["bg"],
        "keywords":     keywords,
        "why_targeted": info["why_targeted"],
        "windows":      windows_data,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
