from pathlib import Path
from report_generator import generate_markdown_report, parse_log


def test_parse_log_missing_file(tmp_path):
    missing = tmp_path / "does_not_exist.log"
    assert parse_log(str(missing)) == []


def test_parse_log_and_generate_report(tmp_path):
    log_file = tmp_path / "filewatch.log"
    log_file.write_text(
        "2026-12-30 20:13:55 [ALERT] ADDED: demo.txt (size: 6 B)\n"
        "2026-12-30 20:13:56 [WARNING] HMAC mismatch on 'baseline.json'\n",
        encoding="utf-8",
    )

    events = parse_log(str(log_file))
    assert len(events) == 2
    assert events[0]["event_type"] == "ADDED"
    assert events[1]["event_type"] == "HMAC mismatch"

    out_report = generate_markdown_report(events, str(tmp_path / "report.md"))
    content = Path(out_report).read_text(encoding="utf-8")
    assert "# FileWatch Integrity Report" in content
    assert "ADDED" in content