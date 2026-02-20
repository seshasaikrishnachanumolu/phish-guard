from difflib import SequenceMatcher
from functools import lru_cache
import tldextract

from .mongo_domains import get_candidates


# normalize numbers → letters (paypa1 -> paypal, g00gle -> google)
def _normalize(name: str) -> str:
    replace_map = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "@": "a",
        "$": "s"
    })
    return name.lower().translate(replace_map)


# cache domain extraction (very expensive otherwise)
@lru_cache(maxsize=5000)
def _get_sld(domain: str) -> str:
    return tldextract.extract(domain).domain.lower()


# cache mongo candidates (network call -> slow)
@lru_cache(maxsize=5000)
def _cached_candidates(domain: str):
    return tuple(get_candidates(domain, limit=30))


# main function used by API
def check_typosquat(domain: str) -> tuple[float, str | None]:
    """
    Returns:
        similarity_score, matched_domain
    """

    suspicious = _normalize(_get_sld(domain))
    candidates = _cached_candidates(domain)

    best_score = 0.0
    best_match = None

    for real in candidates:
        real_sld = _get_sld(real)

        score = SequenceMatcher(None, suspicious, real_sld).ratio()

        if score > best_score:
            best_score = score
            best_match = real

    return best_score, best_match
