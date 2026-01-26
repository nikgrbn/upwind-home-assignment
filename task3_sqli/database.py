from __future__ import annotations

import logging
import sqlite3
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# Stable DB location anchored to this module directory
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "users.db"


def get_db_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Returns a sqlite3 connection with Row factory for name-based access."""
    path = db_path or DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[Path] = None) -> None:
    """Creates table and seeds users if they don't exist."""
    path = db_path or DEFAULT_DB_PATH

    with get_db_connection(path) as conn:
        cur = conn.cursor()

        try:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    role TEXT DEFAULT 'user'
                )
                """
            )

            # Seed Data (In reality password is hashed!!!)
            seed_data = [
                ("admin", "SuperSecretAdminPass", "admin"),
                ("alice", "alice123", "user"),
                ("bob", "bob123", "user"),
            ]

            cur.executemany(
                """
                INSERT OR IGNORE INTO users (username, password, role)
                VALUES (?, ?, ?)
                """,
                seed_data,
            )

            conn.commit()
            logger.info("Database initialized (and seeded if needed) at %s", path)

        except sqlite3.IntegrityError:
            logger.exception("Integrity error while initializing DB at %s", path)
            raise
        except sqlite3.OperationalError:
            logger.exception("Operational error while initializing DB at %s", path)
            raise
        except sqlite3.Error:
            logger.exception("SQLite error while initializing DB at %s", path)
            raise


if __name__ == "__main__":
    init_db()
