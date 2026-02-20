from pymongo import MongoClient
from pymongo.errors import PyMongoError
from .config import MONGO_URI, MONGO_DB, MONGO_DOMAINS_COLL

_client = None
_col = None


def _get_col():
    global _client, _col
    if _col is None:
        _client = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=2000,  # fail fast
            connectTimeoutMS=2000,
            socketTimeoutMS=2000,
            tls=True,
        )
        _col = _client[MONGO_DB][MONGO_DOMAINS_COLL]
    return _col


def _prefix_variants(sld: str) -> list[str]:
    """
    Generate multiple prefixes so typos like gogle -> google still find candidates.
    We query:
      - first 3 chars
      - first 2 chars (important)
      - first 1 char (fallback)
      - first 3 chars after normalization (0->o, 1->l, etc.)
    """
    s = sld.lower()

    # normalize digit substitutions
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "@": "a", "$": "s"})
    n = s.translate(table)

    variants = set()

    def add_prefixes(x: str):
        if len(x) >= 3:
            variants.add(x[:3])
        if len(x) >= 2:
            variants.add(x[:2])
        if len(x) >= 1:
            variants.add(x[:1])

    add_prefixes(s)
    add_prefixes(n)

    return list(variants)


def get_candidates(domain: str, limit: int = 80) -> list[str]:
    """
    Return candidate top domains from MongoDB.
    Uses multiple prefixes to improve recall.
    """
    try:
        sld = domain.split(".")[0].lower()
        prefixes = _prefix_variants(sld)

        col = _get_col()
        cur = col.find(
            {"prefix": {"$in": prefixes}},
            {"domain": 1, "_id": 0}
        ).limit(limit)

        return [d["domain"] for d in cur]

    except PyMongoError:
        return []
    except Exception:
        return []
