from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "backend" / "phish_guard.sqlite3"
MODEL_PATH = BASE_DIR / "backend" / "model.pkl"  # optional later
MONGO_URI = "mongodb+srv://phishuser:Phish1234@cluster0.w0sgd2n.mongodb.net/?retryWrites=true&w=majority"
MONGO_DB = "phishguard"
MONGO_DOMAINS_COLL = "top_domains"