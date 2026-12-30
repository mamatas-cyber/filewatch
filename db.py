import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = "filewatch.db"


def get_connection(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                level TEXT NOT NULL,
                event_type TEXT NOT NULL,
                message TEXT NOT NULL,
                source_file TEXT NOT NULL DEFAULT 'filewatch.log',
                line_hash TEXT UNIQUE
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)"
        )


def insert_events(events: list[dict], db_path: str = DEFAULT_DB_PATH) -> int:
    init_db(db_path)
    inserted = 0
    with get_connection(db_path) as conn:
        for e in events:
            line_hash = e.get("line_hash")
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO events
                    (timestamp, level, event_type, message, source_file, line_hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    e["timestamp"],
                    e["level"],
                    e["event_type"],
                    e["message"],
                    e.get("source_file", "filewatch.log"),
                    line_hash,
                ),
            )
            if cur.rowcount > 0:
                inserted += 1
    return inserted


def query_events(
    db_path: str = DEFAULT_DB_PATH,
    event_types: list[str] | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
) -> list[dict]:
    path = Path(db_path)
    if not path.exists():
        return []

    init_db(db_path)
    clauses = []
    params: list[str] = []

    if event_types:
        placeholders = ",".join("?" for _ in event_types)
        clauses.append(f"event_type IN ({placeholders})")
        params.extend(event_types)

    if start_date:
        clauses.append("substr(timestamp, 1, 10) >= ?")
        params.append(start_date)

    if end_date:
        clauses.append("substr(timestamp, 1, 10) <= ?")
        params.append(end_date)

    sql = "SELECT timestamp, level, event_type, message FROM events"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY timestamp ASC, id ASC"

    with get_connection(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]