from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .db import AsyncSessionLocal, Allowlist


def _norm(domain: str) -> str:
    return (domain or "").lower().strip()


async def is_allowlisted(domain: str) -> bool:
    d = _norm(domain)
    if not d:
        return False

    async with AsyncSessionLocal() as session:
        res = await session.execute(
            select(Allowlist.domain).where(Allowlist.domain == d).limit(1)
        )
        return res.scalar_one_or_none() is not None


async def add_allowlist(domain: str, note: str = "") -> None:
    """
    Idempotent add:
    - If domain already exists, update note (optional) and return.
    - If new, insert.
    """
    d = _norm(domain)
    if not d:
        return

    n = (note or "").strip()

    async with AsyncSessionLocal() as session:
        # check existing
        res = await session.execute(select(Allowlist).where(Allowlist.domain == d).limit(1))
        existing = res.scalar_one_or_none()

        if existing:
            # optional: update note if provided and different
            if n and existing.note != n:
                existing.note = n
                await session.commit()
            return

        # insert new
        obj = Allowlist(domain=d, note=n)
        session.add(obj)

        try:
            await session.commit()
        except IntegrityError:
            # In case of race / UNIQUE constraint (two requests at same time)
            await session.rollback()
            # make it idempotent: treat as success
            return


async def list_allowlist() -> list[dict]:
    async with AsyncSessionLocal() as session:
        res = await session.execute(select(Allowlist).order_by(Allowlist.added_at.desc()))
        rows = res.scalars().all()
        return [
            {
                "domain": r.domain,
                "note": r.note,
                "added_at": r.added_at.isoformat() if r.added_at else None,
            }
            for r in rows
        ]