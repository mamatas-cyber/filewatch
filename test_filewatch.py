import json
from pathlib import Path

from filewatch import (
    compute_hash,
    compare_snapshots,
    is_ignored,
    load_ignore_patterns,
    save_baseline,
    scan_directory,
    sign_baseline_bytes,
    verify_baseline_signature,
    write_signature,
)


def test_baseline_saves_json_and_hashes_files(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "a.txt").write_text("alpha", encoding="utf-8")
    (folder / "b.txt").write_text("beta", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    snapshot = save_baseline(str(folder), str(baseline_file), hmac_key="test-secret")

    assert baseline_file.exists()
    loaded = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert loaded == snapshot
    assert set(loaded.keys()) == {"a.txt", "b.txt"}
    assert {"hash", "size", "mtime"} <= set(loaded["a.txt"].keys())
    assert loaded["a.txt"]["size"] == 5


def test_no_changes_detected_on_unchanged_folder(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "a.txt").write_text("same", encoding="utf-8")

    baseline = scan_directory(str(folder), ignore_patterns=[])
    current = scan_directory(str(folder), ignore_patterns=[])
    added, deleted, modified = compare_snapshots(baseline, current)

    assert (added, deleted, modified) == ([], [], [])


def test_detects_added_modified_and_deleted_files(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "keep.txt").write_text("v1", encoding="utf-8")
    (folder / "remove.txt").write_text("bye", encoding="utf-8")

    baseline = scan_directory(str(folder), ignore_patterns=[])

    (folder / "keep.txt").write_text("v2 longer", encoding="utf-8")
    (folder / "remove.txt").unlink()
    (folder / "new.txt").write_text("hello", encoding="utf-8")

    current = scan_directory(str(folder), ignore_patterns=[])
    added, deleted, modified = compare_snapshots(baseline, current)

    assert added == ["new.txt"]
    assert modified == ["keep.txt"]
    assert deleted == ["remove.txt"]

    assert baseline["keep.txt"]["hash"] != current["keep.txt"]["hash"]
    assert baseline["keep.txt"]["size"] != current["keep.txt"]["size"]


def test_includes_subfolders_with_relative_posix_paths(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    nested = folder / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "deep.txt").write_text("nested", encoding="utf-8")

    snapshot = scan_directory(str(folder), ignore_patterns=[])
    assert "a/b/deep.txt" in snapshot


def test_compute_hash_supports_sha1_and_sha256(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.txt"
    file_path.write_text("integrity", encoding="utf-8")

    sha256_hash = compute_hash(file_path, algo="sha256")
    sha1_hash = compute_hash(file_path, algo="sha1")

    assert len(sha256_hash) == 64
    assert len(sha1_hash) == 40
    assert sha256_hash != sha1_hash


def test_ignore_patterns_filter_matching_files(tmp_path: Path) -> None:
    ignore_file = tmp_path / ".filewatchignore"
    ignore_file.write_text("*.tmp\n.git/*\n", encoding="utf-8")

    patterns = load_ignore_patterns(str(ignore_file))
    assert is_ignored("debug.tmp", patterns)
    assert is_ignored(".git/HEAD", patterns)
    assert not is_ignored("notes.txt", patterns)


def test_hmac_signature_detects_tampering(tmp_path: Path) -> None:
    baseline_file = tmp_path / "baseline.json"
    payload = b'{"a.txt": {"hash": "abc", "size": 5, "mtime": 1.0}}'
    baseline_file.write_bytes(payload)

    key = b"my-secret-key"
    write_signature(str(baseline_file), payload, key)

    ok, _ = verify_baseline_signature(str(baseline_file), key)
    assert ok

    assert sign_baseline_bytes(payload, key) != sign_baseline_bytes(payload + b" ", key)
    baseline_file.write_bytes(payload + b" ")
    ok_after_tamper, reason = verify_baseline_signature(str(baseline_file), key)
    assert not ok_after_tamper
    assert "mismatch" in reason.lower()