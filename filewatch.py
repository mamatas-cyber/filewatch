import argparse
import hashlib
from pathlib import Path

CHUNK_SIZE = 65536  # 64 KB


def hash_file(file_path: Path, algo: str = "sha256") -> str:
    if not file_path.is_file():
        raise FileNotFoundError(f"Not a regular file: {file_path}")
    hasher = hashlib.new(algo)
    with file_path.open("rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def scan_directory(target: Path, algo: str = "sha256") -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        try:
            rel_key = path.relative_to(target).as_posix()
            hashes[rel_key] = hash_file(path, algo=algo)
        except (PermissionError, OSError) as exc:
            print(f"[WARN] Skipped {path}: {exc}")
    return hashes


def main() -> None:
    parser = argparse.ArgumentParser(description="FileWatch Week 1: Hashing files in Python.")
    parser.add_argument("directory", type=Path, help="Folder to hash")
    parser.add_argument("--algo", default="sha256", choices=["sha256", "sha1"])
    args = parser.parse_args()

    if not args.directory.exists() or not args.directory.is_dir():
        raise SystemExit(f"Invalid directory: {args.directory}")

    results = scan_directory(args.directory, algo=args.algo)
    for rel_path, digest in results.items():
        print(f"{digest}  {rel_path}")


if __name__ == "__main__":
    main()