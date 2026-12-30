import argparse
import hashlib
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from db import init_db, insert_events, query_events

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+\[(?P<level>[A-Z]+)\]\s+(?P<message>.*)$"
)


def parse_log(log_path: str = "filewatch.log") -> list[dict]:
    path = Path(log_path)
    if not path.exists():
        return []

    events: list[dict] = []
    source_file = str(path)

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue

        match = LOG_PATTERN.match(line)
        if not match:
            continue

        msg = match.group("message")
        event_type = match.group("level")
        for label in ("ADDED", "MODIFIED", "DELETED", "HMAC mismatch"):
            if label in msg:
                event_type = label
                break

        line_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
        events.append(
            {
                "timestamp": match.group("timestamp"),
                "level": match.group("level"),
                "event_type": event_type,
                "message": msg,
                "source_file": source_file,
                "line_hash": line_hash,
            }
        )

    return events


def sync_log_to_db(
    log_path: str = "filewatch.log",
    db_path: str = "filewatch.db",
) -> int:
    init_db(db_path)
    events = parse_log(log_path)
    return insert_events(events, db_path=db_path)


def generate_markdown_report(
    events: list[dict],
    out_path: str = "integrity_report.md",
) -> Path:
    counts = Counter(e["event_type"] for e in events)
    lines = [
        "# FileWatch Integrity Report",
        f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Total parsed events: {len(events)}",
        "",
        "## Counts by Type",
    ]

    if counts:
        for event_type, count in sorted(counts.items()):
            lines.append(f"- **{event_type}**: {count}")
    else:
        lines.append("- No events recorded.")

    lines += [
        "",
        "## Recent Events",
        "| Timestamp | Type | Details |",
        "| --- | --- | --- |",
    ]
    for e in events[-50:]:
        safe_msg = e["message"].replace("|", "\\|")
        lines.append(f"| {e['timestamp']} | {e['event_type']} | {safe_msg} |")

    target = Path(out_path)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate FileWatch integrity report")
    parser.add_argument("--input", default="filewatch.log", help="Path to log file")
    parser.add_argument("--out", default="integrity_report.md", help="Output Markdown path")
    parser.add_argument("--db", default="filewatch.db", help="Path to SQLite database")
    args = parser.parse_args()

    inserted = sync_log_to_db(args.input, args.db)
    events = query_events(db_path=args.db) if Path(args.db).exists() else parse_log(args.input)
    out = generate_markdown_report(events, args.out)
    print(f"[OK] Synced {inserted} new events to {args.db}; wrote {out} ({len(events)} total events)")


if __name__ == "__main__":
    main()