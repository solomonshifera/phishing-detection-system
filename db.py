import os
import sqlite3
from flask import g

DATABASE = os.environ.get("DB_PATH", "/tmp/phishing.db")


def _ensure_parent_dir(db_path):
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def get_db():
    if "db" not in g:
        _ensure_parent_dir(DATABASE)
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    _ensure_parent_dir(DATABASE)
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                indicators TEXT NOT NULL,
                breakdown TEXT NOT NULL DEFAULT '[]',
                scanned_at TEXT NOT NULL
            )
        """)
        cols = [row[1] for row in conn.execute("PRAGMA table_info(scans)").fetchall()]
        if "breakdown" not in cols:
            conn.execute("ALTER TABLE scans ADD COLUMN breakdown TEXT NOT NULL DEFAULT '[]'")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS blocklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT UNIQUE NOT NULL,
                added_at TEXT NOT NULL
            )
        """)
        conn.commit()
