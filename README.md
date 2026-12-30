# FileWatch — File Integrity Monitor

A Python-based File Integrity Monitor (FIM) that computes cryptographic hashes for files in a directory to detect unauthorized changes.

## Legal & Ethical Notice

Scanning or attacking systems you do not own or have written permission to test is illegal, and this tool only monitors your own test folder.


## How to Run (Week 1)

Scan `test_folder` using the default **SHA-256** algorithm:

```bash
python3 filewatch.py test_folder
```

Scan `test_folder` using the **SHA-256** algorithm:
```bash
python3 filewatch.py test_folder --algo sha1
```

## Why SHA-256 Is Preferred Over SHA-1?

- **Collision resistance:** SHA-1 has known practical collision attacks (two different files can produce the same hash), making it unsafe for tamper detection. SHA-256 has no practical collision attacks.
- **Larger output size:** SHA-256 produces a 256-bit (64-character hex) digest compared to SHA-1's 160-bit (40-character hex) digest, providing a much stronger security margin.
- **Industry standard:** Modern integrity monitoring, software signing, and security frameworks standardize on SHA-256 (or stronger).

## Features (Week 2)

- **Baseline creation (`baseline`):** Recursively scans a target directory with `pathlib` and saves a structured JSON snapshot (`baseline.json`) containing each file's `hash`, `size` (bytes), and `mtime` (last-modified timestamp).
- **Change detection (`check`):** Compares a live directory snapshot against a saved baseline and reports **ADDED**, **MODIFIED**, and **DELETED** files in separate sections, including byte sizes and formatted UTC timestamps.
- **Algorithm support:** Supports SHA-256 (default) and SHA-1 via `--algo`.
- **Automated testing:** Includes a `pytest` suite (`test_filewatch.py`) using `tmp_path` to verify hashing, metadata persistence, nested paths, and change detection.

## How to Run (Week 2)

```bash
python3 filewatch.py baseline test_folder
python3 filewatch.py check test_folder
python3 -m pytest -v
```

## Features (Week 3)

- **Continuous monitoring (`watch`):** Polls a target directory every `N` seconds (`--interval`) and alerts on `ADDED`, `MODIFIED`, and `DELETED` files with ANSI terminal colors.
- **Structured logging:** Writes timestamped alerts, warnings, and critical tamper events to `filewatch.log` using Python's `logging` module.
- **Ignore patterns (`.filewatchignore`):** Filters out noisy paths such as `*.tmp`, `.git`, `__pycache__`, `.DS_Store`, and `filewatch.log` using `fnmatch`.
- **Resilient error handling:** Catches `PermissionError` and `FileNotFoundError` during scans, logs warnings, and keeps the monitor running.
- **Clean shutdown:** Catches `KeyboardInterrupt` (`Ctrl+C`) to exit without a traceback.
- **HMAC-SHA256 baseline signing (Stretch Goal):** Signs `baseline.json` into `baseline.json.sig` using `--hmac-key` or `FILEWATCH_HMAC_KEY`, and verifies it with `hmac.compare_digest` during `check` and `watch` to detect baseline tampering.

## How to Run (Week 3)
Set a secret key (recommended for HMAC signing and verification):
```bash
export FILEWATCH_HMAC_KEY="your-secret-key"
```
Create and sign a baseline, then run a one-time check or start continuous monitoring:
```bash
python3 filewatch.py baseline test_folder
python3 filewatch.py check test_folder
python3 filewatch.py watch test_folder --interval 2
python3 -m pytest -v
```

## Features (Week 4)

- **Markdown report generator (`report_generator.py`):** Parses `filewatch.log`, extracts event labels (`ADDED`, `MODIFIED`, `DELETED`, `HMAC mismatch`), computes SHA-256 line hashes for deduplication, syncs events to SQLite, and exports `integrity_report.md`.
- **SQLite event store (`db.py`):** Persists parsed events in `filewatch.db` with `INSERT OR IGNORE` deduplication, timestamp/type indexes, and filtered queries.
- **Interactive dashboard (`dashboard.py`):** Streamlit UI displaying total event counts, alert counts, event-type bar charts, hourly timelines, date-range and event-type filters, recent events table, and one-click Markdown report export.
- **Reporting & DB tests (`test_report.py`):** Validates missing-file handling, log parsing, Markdown export, and SQLite deduplication/filtering[cite: 16].

## How to Run (Week 4)
```bash
source .venv/bin/activate
pip install streamlit pandas
python3 report_generator.py --input filewatch.log --out integrity_report.md --db filewatch.db
python3 -m pytest -v
streamlit run dashboard.py
```

## Project Structure

```text
filewatch/
├── filewatch.py        # CLI tool with baseline, check, and watch subcommands
├── report_generator.py # Log parser, SQLite sync helper, and Markdown report exporter
├── db.py               # SQLite schema, deduplicated inserts, and filtered queries
├── dashboard.py        # Streamlit integrity dashboard with date & type filters
├── .filewatchignore    # fnmatch exclusion patterns for scans and monitoring
├── baseline.json       # Saved baseline snapshot (hash, size, mtime)
├── baseline.json.sig   # HMAC-SHA256 signature for baseline.json (ignored in git)
├── filewatch.log       # Structured log output (ignored in git)
├── filewatch.db        # SQLite event database (ignored in git)
├── integrity_report.md # Generated Markdown report (ignored in git)
├── test_filewatch.py   # pytest test suite for core FIM & HMAC logic
├── test_report.py      # pytest test suite for report parsing & SQLite storage
├── test_folder/        # Sample folder used for manual verification
├── .gitignore          # Excludes .venv/, .pytest_cache/, __pycache__/, db, reports, logs, and sigs
└── README.md
```

## Internship

This project was built during the remote [cybersecurity internship](https://www.skill-me-intern.in/internships/cybersecurity?utm_source=github&utm_medium=readme&utm_campaign=project_readme) at [SkillMe](https://www.skill-me-intern.in/?utm_source=github&utm_medium=readme). Each weekly milestone was reviewed and approved by the SkillMe team.

[![SkillMe cybersecurity internship](https://img.shields.io/static/v1?label=SkillMe&message=cybersecurity%20internship&color=4f46e5)](https://www.skill-me-intern.in/portfolio.html?student_id=4124)

Verified Proof of Work: https://www.skill-me-intern.in/portfolio.html?student_id=4124
