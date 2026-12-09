"""Trust anchors and verified loading of signature databases.

The CLI, GUI, real-time monitor, and Windows service all resolve the trusted
Ed25519 public key the same way: an explicit path, ``SENTINEL_PUBLIC_KEY``,
``<home>/signing.pub``, and ``<signatures>.pub`` (in that order). A database is
only used when its detached 64-byte signature validates against one of those
keys. Unsigned loading is blocked by default and only available for local
development when explicitly enabled.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .engine.signatures import SignatureDatabase
from .integrity import verify_signatures_bundle

PUBLIC_KEY_ENV = "SENTINEL_PUBLIC_KEY"
"""Environment variable pointing at the trusted PEM public key."""

ALLOW_UNSIGNED_ENV = "SENTINEL_ALLOW_UNSIGNED_SIGNATURES"
"""Development-only escape hatch; must be set to '1' to allow unsigned databases."""

DEFAULT_HOME = Path(os.environ.get("SENTINEL_HOME", str(Path.home() / ".sentinel")))


def public_key_candidates(
    home: str | Path | None,
    signatures: str | Path,
    explicit: str | Path | None = None,
) -> list[Path]:
    """Return the supported public-key locations, most trusted first."""
    root = Path(home) if home is not None else DEFAULT_HOME
    database = Path(signatures)
    candidates = [
        Path(explicit) if explicit is not None else None,
        Path(configured) if (configured := os.environ.get(PUBLIC_KEY_ENV, "").strip()) else None,
        root / "signing.pub",
        Path(f"{database}.pub"),
    ]
    trusted_dir = root / "trusted_keys"
    if trusted_dir.is_dir():
        candidates.extend(sorted(trusted_dir.glob("*.pub")))

    unique: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate is None:
            continue
        resolved = candidate.resolve() if candidate.exists() else candidate
        if resolved not in seen:
            seen.add(resolved)
            unique.append(candidate)
    return unique


def trusted_public_key(
    home: str | Path | None,
    signatures: str | Path,
    explicit: str | Path | None = None,
) -> Path | None:
    """Return the first configured public key that exists on disk."""
    return next(
        (candidate for candidate in public_key_candidates(home, signatures, explicit) if candidate.is_file()),
        None,
    )


def _unsigned_allowed() -> bool:
    if getattr(sys, "frozen", False) or os.environ.get("SENTINEL_RELEASE", "").strip() == "1":
        return False
    return os.environ.get(ALLOW_UNSIGNED_ENV, "").strip() == "1"


def load_database(
    signatures: str | Path,
    *,
    home: str | Path | None = None,
    public_key: str | Path | None = None,
    require_signature: bool = True,
) -> SignatureDatabase:
    """Load a database, verifying its Ed25519 signature by default.

    ``require_signature=False`` is intended only for local development with
    unsigned test databases and requires ``SENTINEL_ALLOW_UNSIGNED_SIGNATURES=1``.
    Production callers must keep the default.
    """
    database = Path(signatures)
    if not require_signature:
        if not _unsigned_allowed():
            raise ValueError(
                "Unsigned signature databases are disabled. For local development only, "
                f"set {ALLOW_UNSIGNED_ENV}=1 together with --allow-unsigned-signatures."
            )
        return SignatureDatabase.load(database)

    explicit = Path(public_key) if public_key is not None else None
    if explicit is not None:
        if not explicit.is_file():
            raise ValueError(f"Trusted public key not found: {explicit}")
        candidates = [explicit]
    else:
        candidates = [c for c in public_key_candidates(home, database) if c.is_file()]

    if not candidates:
        raise ValueError(
            "No trusted Ed25519 public key found for the signature database; "
            f"set {PUBLIC_KEY_ENV}, add <home>/signing.pub, <home>/trusted_keys/*.pub, "
            "or place <signatures>.pub next to it"
        )

    for key in candidates:
        if verify_signatures_bundle(database, key):
            return SignatureDatabase.load(database)

    checked = ", ".join(str(key) for key in candidates[:5])
    if len(candidates) > 5:
        checked += ", ..."
    raise ValueError(
        f"Signature database is unsigned or was modified: {database} "
        f"(checked keys: {checked})"
    )


__all__ = [
    "ALLOW_UNSIGNED_ENV",
    "PUBLIC_KEY_ENV",
    "load_database",
    "public_key_candidates",
    "trusted_public_key",
]
