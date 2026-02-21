import re
from .features import extract_domain

SUSPICIOUS_KEYWORDS = [
    "login", "secure", "verify", "update", "bank",
    "account", "signin", "password", "confirm", "support",
    "alert", "billing", "wallet", "reset", "recover"
]

CONFUSABLE_MAP = {"0": "o", "1": "l", "3": "e", "5": "s", "7": "t"}

def looks_like_typosquat(domain: str):
    reasons = []
    score_add = 0
    name = domain.split(".")[0].lower()

    if re.search(r"[a-z]+[0-9]+[a-z]*", name):
        score_add += 20
        reasons.append("Letters mixed with digits (possible typosquatting)")

    replaced = "".join(CONFUSABLE_MAP.get(c, c) for c in name)
    if replaced != name and len(name) >= 5:
        score_add += 25
        reasons.append("Confusable characters used (0->o, 1->l, 3->e, etc.)")

    if name.count("-") >= 2:
        score_add += 15
        reasons.append("Multiple hyphens in domain name")
    elif name.count("-") == 1:
        score_add += 5

    return score_add, reasons


def score_and_reasons(url: str):
    score = 0
    reasons = []

    domain = extract_domain(url)
    domain_lower = domain.lower()

    # length check
    if len(domain_lower) > 30:
        score += 15
        reasons.append(f"Long domain name ({len(domain_lower)} chars)")
    elif len(domain_lower) > 20:
        score += 5

    # many subdomains
    if domain_lower.count(".") > 2:
        score += 15
        reasons.append(f"Too many subdomains ({domain_lower.count('.')} dots)")

    # suspicious keywords — show ALL found
    found_keywords = [w for w in SUSPICIOUS_KEYWORDS if w in domain_lower]
    if found_keywords:
        score += min(40, len(found_keywords) * 15)
        reasons.append(f"Phishing keyword(s) found: {', '.join(found_keywords)}")

    # digit count
    digit_count = sum(c.isdigit() for c in domain_lower)
    if digit_count > 3:
        score += 10
        reasons.append(f"High digit count in domain ({digit_count} digits)")

    # typosquatting
    add, rs = looks_like_typosquat(domain_lower)
    score += add
    reasons.extend(rs)

    score = min(score, 100)
    return score, reasons


def label_action(score: int):
    if score >= 70:
        return "PHISHING", "BLOCK"
    elif score >= 30:
        return "SUSPICIOUS", "BLOCK"
    else:
        return "SAFE", "ALLOW"
