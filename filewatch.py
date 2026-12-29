import argparse
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_IGNORE_FILE = ".filewatchignore"
DEFAULT_LOG_FILE = "filewatch.log"
DEFAULT_SIG_SUFFIX = ".sig"
DEFAULT_HMAC_KEY = "dev-insecure-filewatch-key-change-me"

# ANSI color codes for terminal alerts
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
RESET = "\033[0m"


def setup_logging(log_file: str = DEFAULT_LOG_FILE) -> logging.Logger:
    logger = logging.getLogger("filewatch")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        handler = logging.FileHandler(log_file, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def get_hmac_key(cli_key: str | None = None) -> tuple[bytes, bool]:
    key = cli_key or os.environ.get("FILEWATCH_HMAC_KEY")
    if key:
        return key.encode("utf-8"), False
    return DEFAULT_HMAC_KEY.encode("utf-8"), True


def sign_baseline_bytes(payload: bytes, key: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def write_signature(
    baseline_file: str,
    payload: bytes,
    key: bytes,
    logger: logging.Logger | None = None,
) -> Path:
    sig_path = Path(f"{baseline_file}{DEFAULT_SIG_SUFFIX}")
    sig_path.write_text(sign_baseline_bytes(payload, key), encoding="utf-8")
    if logger:
        logger.info("Signed baseline '%s' -> '%s'", baseline_file, sig_path)
    return sig_path


def verify_baseline_signature(
    baseline_file: str,
    key: bytes,
    logger: logging.Logger | None = None,
) -> tuple[bool, str]:
    base_path = Path(baseline_file)
    sig_path = Path(f"{baseline_file}{DEFAULT_SIG_SUFFIX}")
    if not sig_path.exists():
        msg = f"Missing HMAC signature file '{sig_path}'."
        if logger:
            logger.warning(msg)
        return False, msg

    expected = sign_baseline_bytes(base_path.read_bytes(), key)
    actual = sig_path.read_text(encoding="utf-8").strip()
    if not hmac.compare_digest(expected, actual):
        msg = f"HMAC mismatch on '{baseline_file}': baseline may have been tampered with!"
        if logger:
            logger.critical(msg)
        return False, msg
    return True, "HMAC signature valid."


def load_ignore_patterns(ignore_file: str = DEFAULT_IGNORE_FILE) -> list[str]:
    path = Path(ignore_file)
    if not path.exists():
        return []
    patterns = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            patterns.append(stripped)
    return patterns


def is_ignored(rel_path: str, patterns: list[str]) -> bool:
    name = Path(rel_path).name
    parts = Path(rel_path).parts
    for pattern in patterns:
        if (
            fnmatch.fnmatch(rel_path, pattern)
            or fnmatch.fnmatch(name, pattern)
            or any(fnmatch.fnmatch(part, pattern) for part in parts)
        ):
            return True
    return False


def compute_hash(file_path: Path, algo: str = "sha256") -> str:
    h = hashlib.new(algo)
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def format_mtime(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def scan_directory(
    target_dir: str,
    algo: str = "sha256",
    ignore_patterns: list[str] | None = None,
    logger: logging.Logger | None = None,
) -> dict[str, dict]:
    root = Path(target_dir)
    patterns = ignore_patterns if ignore_patterns is not None else load_ignore_patterns()
    snapshot: dict[str, dict] = {}

    for path in sorted(root.rglob("*")):
        try:
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if is_ignored(rel, patterns):
                continue

            stat = path.stat()
            file_hash = compute_hash(path, algo=algo)
            snapshot[rel] = {
                "hash": file_hash,
                "size": stat.st_size,
                "mtime": stat.st_mtime,
            }
        except PermissionError as e:
            msg = f"Permission denied while scanning '{path}': {e}"
            print(f"{YELLOW}[WARN]{RESET} {msg}")
            if logger:
                logger.warning(msg)
        except FileNotFoundError as e:
            msg = f"File disappeared during scan '{path}': {e}"
            print(f"{YELLOW}[WARN]{RESET} {msg}")
            if logger:
                logger.warning(msg)

    return snapshot


def save_baseline(
    target_dir: str,
    baseline_file: str = "baseline.json",
    algo: str = "sha256",
    hmac_key: str | None = None,
) -> dict:
    logger = setup_logging()
    snapshot = scan_directory(target_dir, algo=algo, logger=logger)
    payload = json.dumps(snapshot, indent=2).encode("utf-8")
    Path(baseline_file).write_bytes(payload)

    key, used_default = get_hmac_key(hmac_key)
    if used_default:
        warn_msg = "Using default HMAC key. Set FILEWATCH_HMAC_KEY or pass --hmac-key for real security."
        print(f"{YELLOW}[WARN]{RESET} {warn_msg}")
        logger.warning(warn_msg)

    sig_path = write_signature(baseline_file, payload, key, logger=logger)
    print(f"{GREEN}[OK]{RESET} Baseline saved to {baseline_file} ({len(snapshot)} files) and signed ({sig_path}).")
    logger.info("Baseline created for '%s' (%d files, algo=%s)", target_dir, len(snapshot), algo)
    return snapshot


def compare_snapshots(old: dict, new: dict) -> tuple[list[str], list[str], list[str]]:
    old_keys = set(old.keys())
    new_keys = set(new.keys())
    added = sorted(new_keys - old_keys)
    deleted = sorted(old_keys - new_keys)
    modified = sorted(
        k for k in (old_keys & new_keys)
        if old[k]["hash"] != new[k]["hash"]
    )
    return added, deleted, modified


def print_report(
    added: list[str],
    deleted: list[str],
    modified: list[str],
    old: dict,
    new: dict,
    logger: logging.Logger | None = None,
) -> bool:
    if not (added or deleted or modified):
        return False

    print(f"\n{CYAN}=== FileWatch Alert ==={RESET}")
    if added:
        print(f"{GREEN}ADDED ({len(added)}):{RESET}")
        for f in added:
            info = new[f]
            line = f"ADDED: {f} (size: {info['size']} B, mtime: {format_mtime(info['mtime'])})"
            print(f"  {GREEN}+{RESET} {f}  (size: {info['size']} B, mtime: {format_mtime(info['mtime'])})")
            if logger:
                logger.warning(line)

    if deleted:
        print(f"{RED}DELETED ({len(deleted)}):{RESET}")
        for f in deleted:
            info = old[f]
            line = f"DELETED: {f} (size: {info['size']} B, mtime: {format_mtime(info['mtime'])})"
            print(f"  {RED}-{RESET} {f}  (size: {info['size']} B, mtime: {format_mtime(info['mtime'])})")
            if logger:
                logger.warning(line)

    if modified:
        print(f"{YELLOW}MODIFIED ({len(modified)}):{RESET}")
        for f in modified:
            o, n = old[f], new[f]
            line = (
                f"MODIFIED: {f} (size: {o['size']} B -> {n['size']} B, "
                f"mtime: {format_mtime(o['mtime'])} -> {format_mtime(n['mtime'])})"
            )
            print(
                f"  {YELLOW}~{RESET} {f}  (size: {o['size']} B -> {n['size']} B, "
                f"mtime: {format_mtime(o['mtime'])} -> {format_mtime(n['mtime'])})"
            )
            if logger:
                logger.warning(line)
    return True


def check_directory(
    target_dir: str,
    baseline_file: str = "baseline.json",
    algo: str = "sha256",
    hmac_key: str | None = None,
) -> None:
    logger = setup_logging()
    baseline_path = Path(baseline_file)
    if not baseline_path.exists():
        print(f"{RED}[ERROR]{RESET} Baseline file '{baseline_file}' not found.")
        return

    key, _ = get_hmac_key(hmac_key)
    ok, reason = verify_baseline_signature(baseline_file, key, logger=logger)
    if not ok:
        print(f"{RED}[TAMPER]{RESET} {reason}")

    old = json.loads(baseline_path.read_text(encoding="utf-8"))
    new = scan_directory(target_dir, algo=algo, logger=logger)
    added, deleted, modified = compare_snapshots(old, new)

    if not print_report(added, deleted, modified, old, new, logger=logger):
        print(f"{GREEN}No changes detected.{RESET}")


def watch_directory(
    target_dir: str,
    baseline_file: str = "baseline.json",
    interval: int = 3,
    algo: str = "sha256",
    ignore_file: str = DEFAULT_IGNORE_FILE,
    hmac_key: str | None = None,
) -> None:
    logger = setup_logging()
    patterns = load_ignore_patterns(ignore_file)
    baseline_path = Path(baseline_file)
    key, _ = get_hmac_key(hmac_key)

    if baseline_path.exists():
        ok, reason = verify_baseline_signature(baseline_file, key, logger=logger)
        if not ok:
            print(f"{RED}[TAMPER]{RESET} {reason}")
        current = json.loads(baseline_path.read_text(encoding="utf-8"))
    else:
        print(f"{YELLOW}[INFO]{RESET} No baseline found. Creating initial snapshot in memory...")
        current = scan_directory(target_dir, algo=algo, ignore_patterns=patterns, logger=logger)

    print(
        f"{CYAN}[WATCH]{RESET} Monitoring '{target_dir}' every {interval}s "
        f"(algo={algo}, ignore={len(patterns)} patterns). Press Ctrl+C to stop."
    )
    logger.info(
        "Started watching '%s' (interval=%ds, algo=%s, ignore_patterns=%s)",
        target_dir,
        interval,
        algo,
        patterns,
    )

    try:
        while True:
            time.sleep(interval)
            if baseline_path.exists():
                ok, reason = verify_baseline_signature(baseline_file, key, logger=logger)
                if not ok:
                    print(f"{RED}[TAMPER]{RESET} {reason}")
            new_snapshot = scan_directory(target_dir, algo=algo, ignore_patterns=patterns, logger=logger)
            added, deleted, modified = compare_snapshots(current, new_snapshot)
            if print_report(added, deleted, modified, current, new_snapshot, logger=logger):
                current = new_snapshot
    except KeyboardInterrupt:
        print(f"\n{CYAN}[STOP]{RESET} Monitoring stopped cleanly.")
        logger.info("Monitoring stopped cleanly by user (Ctrl+C).")


def main() -> None:
    parser = argparse.ArgumentParser(description="FileWatch — File Integrity Monitor")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_base = subparsers.add_parser("baseline", help="Create a baseline JSON snapshot")
    p_base.add_argument("target", help="Directory to scan")
    p_base.add_argument("--baseline", default="baseline.json", help="Baseline JSON path")
    p_base.add_argument("--algo", default="sha256", choices=["sha256", "sha1"])
    p_base.add_argument("--hmac-key", default=None, help="Secret key for HMAC signing")

    p_check = subparsers.add_parser("check", help="Check directory against baseline")
    p_check.add_argument("target", help="Directory to scan")
    p_check.add_argument("--baseline", default="baseline.json", help="Baseline JSON path")
    p_check.add_argument("--algo", default="sha256", choices=["sha256", "sha1"])
    p_check.add_argument("--hmac-key", default=None, help="Secret key for HMAC verification")

    p_watch = subparsers.add_parser("watch", help="Continuously monitor a directory")
    p_watch.add_argument("target", help="Directory to monitor")
    p_watch.add_argument("--baseline", default="baseline.json", help="Baseline JSON path")
    p_watch.add_argument("--interval", type=int, default=3, help="Seconds between scans")
    p_watch.add_argument("--algo", default="sha256", choices=["sha256", "sha1"])
    p_watch.add_argument("--ignore", default=DEFAULT_IGNORE_FILE, help="Ignore patterns file")
    p_watch.add_argument("--hmac-key", default=None, help="Secret key for HMAC verification")

    args = parser.parse_args()

    if args.command == "baseline":
        save_baseline(args.target, baseline_file=args.baseline, algo=args.algo, hmac_key=args.hmac_key)
    elif args.command == "check":
        check_directory(args.target, baseline_file=args.baseline, algo=args.algo, hmac_key=args.hmac_key)
    elif args.command == "watch":
        watch_directory(
            args.target,
            baseline_file=args.baseline,
            interval=args.interval,
            algo=args.algo,
            ignore_file=args.ignore,
            hmac_key=args.hmac_key,
        )


if __name__ == "__main__":
    main()