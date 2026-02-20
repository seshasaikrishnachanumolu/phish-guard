import csv
import tldextract
from pymongo import MongoClient
from app.config import MONGO_URI, MONGO_DB, MONGO_DOMAINS_COLL

CSV_PATH = "app/assets/top-1000.csv"

client = MongoClient(MONGO_URI)
col = client[MONGO_DB][MONGO_DOMAINS_COLL]

col.delete_many({})

# indexes for fast lookup
col.create_index("prefix2")
col.create_index("prefix3")
col.create_index("domain", unique=True)

count = 0
with open(CSV_PATH, newline="", encoding="utf-8") as f:
    reader = csv.reader(f)
    header = next(reader, None)

    for row in reader:
        domain = row[0].strip().lower()
        if not domain or "." not in domain:
            continue

        ext = tldextract.extract(domain)
        sld = ext.domain.lower()
        if not sld:
            continue

        p2 = sld[:2] if len(sld) >= 2 else sld
        p3 = sld[:3] if len(sld) >= 3 else sld

        try:
            col.insert_one({
                "domain": domain,
                "sld": sld,
                "prefix2": p2,
                "prefix3": p3
            })
            count += 1
        except Exception:
            pass

print("Inserted:", count)
