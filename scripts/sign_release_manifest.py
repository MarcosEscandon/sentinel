"""Sign a release manifest with an Ed25519 private key."""
from __future__ import annotations

import argparse
from pathlib import Path

from sentinel import crypto


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest")
    parser.add_argument("--key", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    sig = crypto.sign_payload(Path(args.manifest).read_bytes(), args.key)
    Path(args.output).write_bytes(sig)
    print(f"Wrote {args.output} ({len(sig)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
