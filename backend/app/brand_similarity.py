# backend/app/brand_similarity.py

from difflib import SequenceMatcher
from functools import lru_cache
from pathlib import Path

# ---------- helpers ----------

def normalize(s: str) -> str:
    """
    Normalize common obfuscations used in typosquatting.
    0->o, 1->l, 3->e, @->a, $->s
    """
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "@": "a", "$": "s"})
    return s.lower().translate(table)


def _get_assets_path() -> Path:
    # brand_similarity.py is inside app/
    # assets folder should be: app/assets/brands.txt
    return Path(__file__).resolve().parent / "assets"/ "brands.txt"



def _load_brands() -> list[str]:
    assets = _get_assets_path()
    p = assets / "brands.txt"
    if not p.exists():
        # If file is missing, detection should not crash the API.
        return []
    lines = p.read_text(encoding="utf-8").splitlines()
    brands = []
    for line in lines:
        b = line.strip().lower()
        if not b or b.startswith("#"):
            continue
        brands.append(normalize(b))
    # remove duplicates while preserving order
    seen = set()
    out = []
    for b in brands:
        if b not in seen:
            out.append(b)
            seen.add(b)
    return out


BRANDS: list[str] = _load_brands()


def reload_brands() -> int:
    """
    Call this if you edit brands.txt while the server is running.
    (uvicorn --reload usually restarts automatically, but this is safe.)
    """
    global BRANDS
    BRANDS = _load_brands()
    best_brand_match.cache_clear()
    return len(BRANDS)


# ---------- scoring ----------

@lru_cache(maxsize=5000)
def best_brand_match(domain: str) -> tuple[float, str | None]:
    """
    Returns (best_similarity, best_brand) comparing domain SLD to brands.txt list.
    Example: pay1.com -> SLD 'pay1' -> normalized 'payl' -> compared with 'paypal'
    """
    if not BRANDS:
        return 0.0, None

    # SLD only
    sld = domain.split(".")[0]
    sld_norm = normalize(sld)

    best = 0.0
    best_brand = None

    for brand in BRANDS:
        sim = SequenceMatcher(None, sld_norm, brand).ratio()
        if sim > best:
            best = sim
            best_brand = brand

    return best, best_brand
