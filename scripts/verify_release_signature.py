"""Verify a detached Ed25519 signature for a file."""
from __future__ import annotations

import argparse
from pathlib import Path

from sentinel import crypto


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    parser.add_argument("--signature", required=True)
    parser.add_argument("--public-key", required=True)
    args = parser.parse_args(argv)
    ok = crypto.verify_payload(Path(args.file).read_bytes(), Path(args.signature).read_bytes(), args.public_key)
    if not ok:
        raise SystemExit("invalid signature")
    print("signature ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
