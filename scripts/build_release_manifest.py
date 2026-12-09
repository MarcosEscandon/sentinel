"""Build a release manifest (SHA-256/size) for release artifacts.

Usage:
  python scripts/build_release_manifest.py dist/* --output dist/release-manifest.json --root dist
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from sentinel.core.models import utc_now


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("files", nargs="+")
    parser.add_argument("--output", required=True)
    parser.add_argument("--name", default="sentinel")
    parser.add_argument("--version", default="")
    parser.add_argument("--root", default="", help="If set, store artifact paths relative to this root.")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else None
    artifacts = []
    for raw in args.files:
        path = Path(raw)
        if not path.is_file():
            continue
        rel = path.name
        if root is not None:
            try:
                rel = path.resolve().relative_to(root).as_posix()
            except (OSError, ValueError):
                rel = path.name
        artifacts.append(
            {
                "name": path.name,
                "path": rel,
                "sha256": sha256(path),
                "size": path.stat().st_size,
            }
        )
    if not artifacts:
        raise SystemExit("no files matched")

    manifest = {
        "schema": 1,
        "product": args.name,
        "version": args.version,
        "generated_at": utc_now(),
        "artifacts": sorted(artifacts, key=lambda item: item["name"]),
    }
    out = Path(args.output)
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {out} ({len(artifacts)} artifacts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
