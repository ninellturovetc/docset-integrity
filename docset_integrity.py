"""Offline, read-only file verification using SHA-256 manifests."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile

VERSION = 1
CHUNK_SIZE = 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")


class IntegrityError(Exception):
    """Invalid input or an incomplete scan."""


def hash_file(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise IntegrityError(f"Not a regular file: {path}")
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    latest = path.stat()
    signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if signature(before) != signature(after) or signature(after) != signature(latest):
        raise IntegrityError(f"File changed while being read: {path}")
    return {"size": after.st_size, "sha256": digest.hexdigest()}


def checked_root(root: Path) -> Path:
    if root.is_symlink() or not root.is_dir():
        raise IntegrityError("Root must be an existing, non-symlink directory.")
    return root.resolve()


def portable_path(name: str) -> bool:
    if not name or "\\" in name or ":" in name or any(ord(c) < 32 for c in name):
        return False
    p = PurePosixPath(name)
    return not p.is_absolute() and p.as_posix() == name and all(
        part not in {"", ".", ".."} for part in name.split("/")
    )


def scan(root: Path) -> dict:
    root = checked_root(root)
    entries = {}
    def onerror(error):
        raise IntegrityError(f"Incomplete directory scan: {error}")
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        for name in sorted(dirs + files):
            path = Path(directory) / name
            if path.is_symlink():
                raise IntegrityError(f"Symbolic links are not supported: {path}")
            if path.is_dir():
                continue
            relative = path.relative_to(root).as_posix()
            if not portable_path(relative):
                raise IntegrityError(f"Unsupported filename: {relative!r}")
            entries[relative] = hash_file(path)
    return dict(sorted(entries.items()))


def manifest_path(root: Path, manifest: Path) -> Path:
    if manifest.is_symlink():
        raise IntegrityError("Manifest path must not be a symbolic link.")
    path = manifest.resolve()
    if path.is_relative_to(root):
        raise IntegrityError("Keep the manifest outside the scanned directory.")
    return path


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise IntegrityError(f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def read_manifest(path: Path) -> dict:
    with path.open(encoding="utf-8") as file:
        data = json.load(file, object_pairs_hook=reject_duplicate_keys)
    if not isinstance(data, dict) or set(data) != {"version", "algorithm", "files"}:
        raise IntegrityError("Invalid manifest structure.")
    if type(data["version"]) is not int or data["version"] != VERSION or data["algorithm"] != "sha256":
        raise IntegrityError("Unsupported manifest version or algorithm.")
    entries = data["files"]
    if not isinstance(entries, dict):
        raise IntegrityError("Manifest files must be an object.")
    for name, metadata in entries.items():
        if not portable_path(name) or not isinstance(metadata, dict) or set(metadata) != {"size", "sha256"}:
            raise IntegrityError(f"Invalid manifest entry: {name!r}")
        if type(metadata["size"]) is not int or metadata["size"] < 0:
            raise IntegrityError(f"Invalid file size: {name!r}")
        digest = metadata["sha256"]
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise IntegrityError(f"Invalid SHA-256: {name!r}")
    return entries


def duplicates(entries: dict) -> list:
    groups = {}
    for name, data in entries.items():
        groups.setdefault((data["size"], data["sha256"]), []).append(name)
    return sorted(sorted(names) for names in groups.values() if len(names) > 1)


def create_manifest(root: Path, destination: Path) -> dict:
    root = checked_root(root)
    destination = manifest_path(root, destination)
    entries = scan(root)
    data = {"version": VERSION, "algorithm": "sha256", "files": entries}
    # A temporary file and an exclusive hard-link avoid overwriting existing
    # manifests and publishing partially written data.
    fd, temp = tempfile.mkstemp(prefix=".docset-", dir=destination.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
            file.write("\n")
        os.link(temp, destination)
    finally:
        os.unlink(temp)
    return {"status": "created", "file_count": len(entries), "duplicates": duplicates(entries)}


def verify_manifest(root: Path, manifest: Path) -> dict:
    root = checked_root(root)
    expected = read_manifest(manifest_path(root, manifest))
    actual = scan(root)
    missing = sorted(expected.keys() - actual.keys())
    unexpected = sorted(actual.keys() - expected.keys())
    changed = [
        {"path": name, "expected": expected[name], "actual": actual[name]}
        for name in sorted(expected.keys() & actual.keys()) if expected[name] != actual[name]
    ]
    clean = not (missing or unexpected or changed)
    return {"status": "clean" if clean else "different", "expected_count": len(expected),
            "actual_count": len(actual), "missing": missing, "unexpected": unexpected,
            "changed": changed, "duplicates": duplicates(actual)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("snapshot", "verify"):
        op = sub.add_parser(command)
        op.add_argument("directory", type=Path)
        op.add_argument("manifest", type=Path, help="JSON file outside the directory")
    args = parser.parse_args(argv)
    try:
        report = (create_manifest if args.command == "snapshot" else verify_manifest)(
            args.directory, args.manifest
        )
    except (IntegrityError, OSError, UnicodeError, ValueError) as error:
        print(json.dumps({"status": "error", "message": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 1 if report["status"] == "different" else 0


if __name__ == "__main__":
    sys.exit(main())
