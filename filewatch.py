import argparse
import hashlib
import json
from pathlib import Path


def hash_file(file_path: Path, algo: str = "sha256") -> str:
    """Compute the cryptographic hash of a single file."""
    hasher = hashlib.new(algo)
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def build_snapshot(directory: Path, algo: str = "sha256") -> dict[str, str]:
    """Walk directory (including subfolders) and return {relative_path: hash}."""
    snapshot: dict[str, str] = {}
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            rel_path = path.relative_to(directory).as_posix()
            snapshot[rel_path] = hash_file(path, algo=algo)
    return snapshot


def save_baseline(directory: Path, baseline_path: Path, algo: str = "sha256") -> dict[str, str]:
    """Build a snapshot and save it to baseline_path as JSON."""
    snapshot = build_snapshot(directory, algo=algo)
    with baseline_path.open("w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2, sort_keys=True)
    return snapshot


def load_baseline(baseline_path: Path) -> dict[str, str]:
    """Load a saved baseline dictionary from JSON."""
    with baseline_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def compare_snapshots(baseline: dict[str, str], current: dict[str, str]) -> dict[str, list[str]]:
    """Compare baseline and current snapshots using sets."""
    old_keys = set(baseline.keys())
    new_keys = set(current.keys())

    added = sorted(new_keys - old_keys)
    deleted = sorted(old_keys - new_keys)
    modified = sorted(path for path in (old_keys & new_keys) if baseline[path] != current[path])

    return {
        "added": added,
        "modified": modified,
        "deleted": deleted,
    }


def print_report(changes: dict[str, list[str]]) -> None:
    """Print added, modified, and deleted files in separate sections."""
    if not any(changes.values()):
        print("No changes detected.")
        return

    for label in ("added", "modified", "deleted"):
        print(f"\n{label.upper()} ({len(changes[label])}):")
        if changes[label]:
            for path in changes[label]:
                print(f"  - {path}")
        else:
            print("  (none)")


def main() -> None:
    parser = argparse.ArgumentParser(description="FileWatch - File Integrity Monitor")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # baseline command
    p_base = subparsers.add_parser("baseline", help="Create a hash baseline for a folder")
    p_base.add_argument("directory", type=Path, help="Folder to scan")
    p_base.add_argument("-o", "--output", type=Path, default=Path("baseline.json"), help="Output baseline JSON file")
    p_base.add_argument("--algo", choices=["sha256", "sha1"], default="sha256", help="Hash algorithm")

    # check command
    p_check = subparsers.add_parser("check", help="Compare a folder against a saved baseline")
    p_check.add_argument("directory", type=Path, help="Folder to check")
    p_check.add_argument("-b", "--baseline", type=Path, default=Path("baseline.json"), help="Baseline JSON file")
    p_check.add_argument("--algo", choices=["sha256", "sha1"], default="sha256", help="Hash algorithm")

    args = parser.parse_args()

    if not args.directory.is_dir():
        parser.error(f"Directory not found: {args.directory}")

    if args.command == "baseline":
        snapshot = save_baseline(args.directory, args.output, algo=args.algo)
        print(f"Baseline saved to {args.output} ({len(snapshot)} files).")
    elif args.command == "check":
        if not args.baseline.is_file():
            parser.error(f"Baseline file not found: {args.baseline}")
        baseline = load_baseline(args.baseline)
        current = build_snapshot(args.directory, algo=args.algo)
        changes = compare_snapshots(baseline, current)
        print_report(changes)


if __name__ == "__main__":
    main()