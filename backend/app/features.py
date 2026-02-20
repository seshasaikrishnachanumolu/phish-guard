import re
import tldextract

SUSPICIOUS_WORDS = ["login", "verify", "bank", "secure", "update", "account", "signin", "wallet"]
BRANDS = ["paypal", "google", "microsoft", "instagram", "facebook", "amazon", "apple"]

def extract_domain(url: str) -> str:
    # supports domain-only input too
    if "://" not in url:
        url = "http://" + url
    ext = tldextract.extract(url)
    registered = ".".join([p for p in [ext.domain, ext.suffix] if p])
    return registered.lower()

def count_subdomains(url: str) -> int:
    if "://" not in url:
        url = "http://" + url
    ext = tldextract.extract(url)
    sub = ext.subdomain.strip()
    if not sub:
        return 0
    return len([x for x in sub.split(".") if x])

def simple_brand_similarity(domain: str) -> tuple[str, float]:
    """
    Very simple similarity: normalized longest common substring ratio with brand tokens.
    Good enough for hackathon MVP; later you can replace with Jaro-Winkler.
    """
    d = domain.replace(".", "").lower()
    best_brand, best = "", 0.0
    for b in BRANDS:
        # longest common substring length
        m = 0
        for i in range(len(d)):
            for j in range(i + 1, len(d) + 1):
                if d[i:j] in b and (j - i) > m:
                    m = j - i
        score = m / max(len(b), 1)
        if score > best:
            best = score
            best_brand = b
    return best_brand, best

def build_features(url: str) -> dict:
    dom = extract_domain(url)
    digits = sum(c.isdigit() for c in url)
    hyphens = url.count("-")
    length = len(url)
    subdomains = count_subdomains(url)
    lower = url.lower()

    kw_hits = [w for w in SUSPICIOUS_WORDS if w in lower]
    brand, brand_sim = simple_brand_similarity(dom)

    return {
        "domain": dom,
        "length": length,
        "digits": digits,
        "hyphens": hyphens,
        "subdomains": subdomains,
        "kw_hits": kw_hits,
        "brand": brand,
        "brand_sim": brand_sim,
    }
