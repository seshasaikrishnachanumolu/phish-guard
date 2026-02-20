import whois
from datetime import datetime, timezone

def get_domain_age(domain: str) -> int:
    try:
        w = whois.whois(domain)
        creation = w.creation_date

        if isinstance(creation, list):
            creation = creation[0]

        if creation is None:
            return -1

        now = datetime.now(timezone.utc)
        age = (now - creation.replace(tzinfo=timezone.utc)).days
        return age

    except Exception:
        return -1
