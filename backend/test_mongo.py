from pymongo import MongoClient

MONGO_URI = "mongodb+srv://2300090063_db_user:desi.seshu@cluster0.w0sgd2n.mongodb.net/?appName=Cluster0"

client = MongoClient(MONGO_URI)

db = client["phishguard"]

print("Connected!")
print(db.list_collection_names())
