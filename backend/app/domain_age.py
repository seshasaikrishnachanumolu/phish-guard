# backend/app/domain_age.py

import whois
import httpx
import tldextract
from datetime import datetime, date, timezone


def _to_dt_utc(value):
    """Convert WHOIS/RDAP variants into timezone-aware datetime (UTC)."""
    if value is None:
        return None

    if isinstance(value, list):
        value = next((v for v in value if v), None)
        if value is None:
            return None

    if isinstance(value, date) and not isinstance(value, datetime):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)

    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    return None


def _age_days(dt: datetime) -> int:
    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0, (now - dt).days)


def _whois_age(domain: str) -> int | None:
    """Try WHOIS first. Return age days or None."""
    try:
        w = whois.whois(domain)
        creation_raw = (
            getattr(w, "creation_date", None)
            or getattr(w, "created", None)
            or getattr(w, "created_date", None)
        )
        dt = _to_dt_utc(creation_raw)
        if not dt:
            return None
        return _age_days(dt)
    except Exception:
        return None


def _rdap_urls(domain: str) -> list[str]:
    """
    Build a small list of RDAP endpoints.
    rdap.org works for many domains, but some ccTLDs need registry RDAP.
    """
    tld = (tldextract.extract(domain).suffix or "").lower()

    urls = [f"https://rdap.org/domain/{domain}"]  # general gateway

    # Helpful registry endpoints (add more if you need)
    if tld == "in":
        urls.append(f"https://rdap.registry.in/domain/{domain}")

    return urls


def _rdap_age(domain: str) -> int | None:
    """RDAP fallback. Return age days or None."""
    for url in _rdap_urls(domain):
        try:
            with httpx.Client(timeout=6.0, follow_redirects=True) as client:
                r = client.get(url)

            if r.status_code != 200:
                continue

            data = r.json()
            events = data.get("events", []) or []

            # Prefer registration/creation date
            for ev in events:
                action = (ev.get("eventAction") or "").lower()
                if action in ("registration", "registered", "creation"):
                    dt_str = ev.get("eventDate")
                    if not dt_str:
                        continue
                    dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
                    return _age_days(dt)

        except Exception:
            continue

    return None


def get_domain_age(domain: str) -> int:
    """
    Returns domain age in days.
    1) WHOIS
    2) RDAP fallback (rdap.org + registry-specific)
    -1 if not available.
    """
    age = _whois_age(domain)
    if age is not None:
        return age

    age = _rdap_age(domain)
    if age is not None:
        return age

    return -1