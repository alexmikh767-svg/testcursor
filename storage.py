"""Per-user SQLite: own keypair and named public keys (address book)."""

from __future__ import annotations

import aiosqlite


SCHEMA = """
CREATE TABLE IF NOT EXISTS user_keys (
    user_id INTEGER PRIMARY KEY,
    secret_key BLOB NOT NULL,
    public_key BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS contacts (
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    public_key BLOB NOT NULL,
    PRIMARY KEY (user_id, name)
);

CREATE INDEX IF NOT EXISTS idx_contacts_user ON contacts(user_id);
"""


class AddressBook:
    def __init__(self, path: str) -> None:
        self.path = path

    async def init(self) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.executescript(SCHEMA)
            await db.commit()

    async def get_user_keys(self, user_id: int) -> tuple[bytes, bytes] | None:
        async with aiosqlite.connect(self.path) as db:
            db.row_factory = aiosqlite.Row
            cur = await db.execute(
                "SELECT secret_key, public_key FROM user_keys WHERE user_id = ?",
                (user_id,),
            )
            row = await cur.fetchone()
            if row is None:
                return None
            return row["secret_key"], row["public_key"]

    async def save_user_keys(self, user_id: int, secret_key: bytes, public_key: bytes) -> None:
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """
                INSERT INTO user_keys (user_id, secret_key, public_key)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    secret_key = excluded.secret_key,
                    public_key = excluded.public_key
                """,
                (user_id, secret_key, public_key),
            )
            await db.commit()

    async def add_contact(self, user_id: int, name: str, public_key: bytes) -> None:
        n = name.strip()
        if not n:
            raise ValueError("Empty name")
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                """
                INSERT INTO contacts (user_id, name, public_key)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id, name) DO UPDATE SET public_key = excluded.public_key
                """,
                (user_id, n, public_key),
            )
            await db.commit()

    async def get_contact_key(self, user_id: int, name: str) -> bytes | None:
        async with aiosqlite.connect(self.path) as db:
            cur = await db.execute(
                "SELECT public_key FROM contacts WHERE user_id = ? AND name = ? COLLATE NOCASE",
                (user_id, name.strip()),
            )
            row = await cur.fetchone()
            return row[0] if row else None

    async def list_contacts(self, user_id: int) -> list[tuple[str, bytes]]:
        async with aiosqlite.connect(self.path) as db:
            cur = await db.execute(
                "SELECT name, public_key FROM contacts WHERE user_id = ? ORDER BY name COLLATE NOCASE",
                (user_id,),
            )
            rows = await cur.fetchall()
            return [(r[0], r[1]) for r in rows]

    async def delete_contact(self, user_id: int, name: str) -> bool:
        async with aiosqlite.connect(self.path) as db:
            cur = await db.execute(
                "DELETE FROM contacts WHERE user_id = ? AND name = ? COLLATE NOCASE",
                (user_id, name.strip()),
            )
            await db.commit()
            return cur.rowcount > 0
