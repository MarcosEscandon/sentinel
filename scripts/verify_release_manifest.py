"""Verify a release manifest (schema + sha256/size checks)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest")
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    root = Path(args.root)
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise SystemExit("manifest has no artifacts")
    errors = []
    for item in artifacts:
        name = item.get("name")
        rel = item.get("path") or name
        path = root / rel
        if not path.is_file():
            # also try by name in root
            path = root / str(name)
        if not path.is_file():
            errors.append(f"missing: {name}")
            continue
        size = path.stat().st_size
        if int(item.get("size", size)) != size:
            errors.append(f"size mismatch: {name}")
        digest = sha256(path)
        if str(item.get("sha256", "")).lower() != digest:
            errors.append(f"sha256 mismatch: {name}")
    if errors:
        for e in errors:
            print(e)
        return 1
    print(f"OK: {len(artifacts)} artifact(s) verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
