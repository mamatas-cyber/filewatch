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

## Project Structure

```text
filewatch/
├── filewatch.py        # CLI tool with baseline and check subcommands
├── baseline.json       # Saved baseline snapshot (hash, size, mtime)
├── test_filewatch.py   # pytest test suite (5 tests)
├── test_folder/        # Sample folder used for manual verification
├── .gitignore          # Excludes .venv/, .pytest_cache/, and __pycache__/
└── README.md
```
## How to Run (Week 2)

```bash
python3 filewatch.py baseline test_folder
python3 filewatch.py check test_folder
python3 -m pytest -v
```

## Internship

This project was built during the remote [cybersecurity internship](https://www.skill-me-intern.in/internships/cybersecurity?utm_source=github&utm_medium=readme&utm_campaign=project_readme) at [SkillMe](https://www.skill-me-intern.in/?utm_source=github&utm_medium=readme). Each weekly milestone was reviewed and approved by the SkillMe team.

[![SkillMe cybersecurity internship](https://img.shields.io/static/v1?label=SkillMe&message=cybersecurity%20internship&color=4f46e5)](https://www.skill-me-intern.in/portfolio.html?student_id=4124)

Verified Proof of Work: https://www.skill-me-intern.in/portfolio.html?student_id=4124
