from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker, DeclarativeBase, Mapped, mapped_column
from sqlalchemy import String, Integer, DateTime, Text
from datetime import datetime
from .config import DB_PATH

DATABASE_URL = f"sqlite+aiosqlite:///{DB_PATH}"

engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class Event(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    url: Mapped[str] = mapped_column(Text)
    domain: Mapped[str] = mapped_column(String(255))

    score: Mapped[int] = mapped_column(Integer)
    label: Mapped[str] = mapped_column(String(20))   # SAFE/SUSPICIOUS/PHISHING
    action: Mapped[str] = mapped_column(String(10))  # ALLOW/BLOCK
    reasons: Mapped[str] = mapped_column(Text)       # JSON string

    age_days: Mapped[int] = mapped_column(Integer, default=-1)
    status: Mapped[str] = mapped_column(String(20), default="ACTIVE")      # ACTIVE / NOT_FOUND
    category: Mapped[str] = mapped_column(String(20), default="ALLOWED")   # ALLOWED / NOT_ALLOWED

    # ✅ NEW: review workflow
    review_status: Mapped[str] = mapped_column(String(20), default="PENDING")  # PENDING/CONFIRMED_FP/CONFIRMED_TP
    review_note: Mapped[str] = mapped_column(Text, default="")


class Allowlist(Base):
    __tablename__ = "allowlist"
    domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    note: Mapped[str] = mapped_column(String(255), default="")
    added_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)