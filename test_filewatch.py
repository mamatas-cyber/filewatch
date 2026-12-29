from pathlib import Path

from filewatch import (
    build_snapshot,
    compare_snapshots,
    hash_file,
    load_baseline,
    save_baseline,
)


def test_baseline_saves_json_and_hashes_files(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "a.txt").write_text("alpha", encoding="utf-8")
    (folder / "b.txt").write_text("beta", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    snapshot = save_baseline(folder, baseline_file)

    assert baseline_file.exists()
    loaded = load_baseline(baseline_file)
    assert loaded == snapshot
    assert set(loaded.keys()) == {"a.txt", "b.txt"}
    assert {"hash", "size", "mtime"} <= set(loaded["a.txt"].keys())
    assert loaded["a.txt"]["size"] == 5


def test_no_changes_detected_on_unchanged_folder(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "a.txt").write_text("same", encoding="utf-8")

    baseline = build_snapshot(folder)
    current = build_snapshot(folder)
    changes = compare_snapshots(baseline, current)

    assert changes == {"added": [], "modified": [], "deleted": []}


def test_detects_added_modified_and_deleted_files(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "keep.txt").write_text("v1", encoding="utf-8")
    (folder / "remove.txt").write_text("bye", encoding="utf-8")

    baseline = build_snapshot(folder)

    (folder / "keep.txt").write_text("v2 longer", encoding="utf-8")
    (folder / "remove.txt").unlink()
    (folder / "new.txt").write_text("hello", encoding="utf-8")

    current = build_snapshot(folder)
    changes = compare_snapshots(baseline, current)

    assert [item["path"] for item in changes["added"]] == ["new.txt"]
    assert [item["path"] for item in changes["modified"]] == ["keep.txt"]
    assert [item["path"] for item in changes["deleted"]] == ["remove.txt"]

    modified = changes["modified"][0]
    assert modified["old"]["hash"] != modified["new"]["hash"]
    assert modified["old"]["size"] != modified["new"]["size"]


def test_includes_subfolders_with_relative_posix_paths(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    nested = folder / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "deep.txt").write_text("nested", encoding="utf-8")

    snapshot = build_snapshot(folder)
    assert "a/b/deep.txt" in snapshot


def test_hash_file_supports_sha1_and_sha256(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.txt"
    file_path.write_text("integrity", encoding="utf-8")

    sha256_hash = hash_file(file_path, algo="sha256")
    sha1_hash = hash_file(file_path, algo="sha1")

    assert len(sha256_hash) == 64
    assert len(sha1_hash) == 40
    assert sha256_hash != sha1_hash