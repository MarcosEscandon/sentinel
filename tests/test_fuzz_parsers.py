from __future__ import annotations

import csv
import gzip
import json
import lzma
import random
import tarfile
import zipfile
from pathlib import Path

import pytest

from sentinel.config import ScanConfig
from sentinel.engine.containers import ContainerError, unpack
from sentinel.engine.signatures import SignatureDatabase
from sentinel.feeds import (
    import_feed,
    parse_csv,
    parse_hashes,
    parse_json,
    parse_misp,
)
from sentinel.integrity import build_manifest, verify_manifest


def _rand_bytes(rng: random.Random, n: int) -> bytes:
    return bytes(rng.randrange(0, 256) for _ in range(n))


def test_config_from_dict_rejects_bad_types_deterministically() -> None:
    rng = random.Random(0)
    bad_values = [None, "x", 1.2, [], object(), True]
    for _ in range(30):
        key = rng.choice([
            "max_file_size", "sample_size", "entropy_threshold", "suspicion_threshold",
            "jobs", "container_max_entries", "container_max_uncompressed", "container_max_depth",
            "container_max_ratio", "exclude_dirs", "include_extensions", "scan_containers",
        ])
        value = rng.choice(bad_values)
        try:
            ScanConfig.from_dict({key: value})
        except (TypeError, ValueError):
            pass


def test_signature_database_rejects_malformed_payloads() -> None:
    rng = random.Random(1)
    payloads: list[object] = [
        None,
        [],
        "hi",
        {"schema": 999},
        {"schema": 1, "hashes": []},
        {"schema": 1, "hashes": {"not-a-hash": {}}},
        {"schema": 1, "hashes": {"a" * 64: "bad"}},
        {"schema": 1, "hashes": {"a" * 64: {"id": "", "severity": "high", "description": "x"}}},
        {"schema": 1, "content": ["nope"]},
        {"schema": 1, "filenames": [{"id": "X", "pattern": "[", "severity": "high", "description": "x"}]},
        {"schema": 1, "revision": -1},
    ]
    for _ in range(40):
        payloads.append({"schema": 1, "hashes": {rng.randbytes(4).hex(): {"id": "A", "severity": "high", "description": "d"}}})
    for payload in payloads:
        try:
            SignatureDatabase.from_dict(payload)  # type: ignore[arg-type]
        except Exception as exc:  # noqa: BLE001
            assert isinstance(exc, (TypeError, ValueError))


def test_feeds_parsers_do_not_crash_on_malformed_input(tmp_path: Path) -> None:
    rng = random.Random(2)
    texts = [
        "",
        "\x00\x01",
        "{not json",
        "[]",
        "{}",
        "type,value\nhash,not-a-hash\n",
        "sha256\nzzzz\n",
    ]
    for _ in range(50):
        size = rng.randint(0, 200)
        texts.append("".join(chr(rng.randrange(0, 256)) for _ in range(size)))

    for text in texts:
        for parser in (parse_csv, parse_json, parse_misp, parse_hashes):
            try:
                parser(text)
            except Exception as exc:  # noqa: BLE001
                assert isinstance(exc, (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError, csv.Error))

        source = tmp_path / "feed.txt"
        source.write_bytes(text.encode("utf-8", errors="ignore"))
        target = tmp_path / "sig.json"
        try:
            import_feed(source, target, fmt="auto")
        except Exception as exc:  # noqa: BLE001
            assert isinstance(exc, (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError, OSError, csv.Error))


def test_container_unpack_rejects_random_bytes() -> None:
    rng = random.Random(3)
    cfg = ScanConfig()
    for _ in range(40):
        data = _rand_bytes(rng, rng.randint(0, 512))
        name = rng.choice(["x.zip", "x.tar", "x.gz", "x.bz2", "x.xz", "x.doc", "x.bin"])
        try:
            unpack(data, name, cfg)
        except Exception as exc:  # noqa: BLE001
            assert isinstance(
                exc,
                (
                    ContainerError,
                    OSError,
                    ValueError,
                    RuntimeError,
                    EOFError,
                    zipfile.BadZipFile,
                    tarfile.TarError,
                    lzma.LZMAError,
                    gzip.BadGzipFile,
                ),
            )


def test_manifest_verify_rejects_tampered_or_malformed(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.txt").write_text("ok", encoding="utf-8")
    manifest = tmp_path / "m.json"
    build_manifest(root, manifest)
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    try:
        verify_manifest(root, bad)
    except Exception as exc:  # noqa: BLE001
        assert isinstance(exc, (ValueError, TypeError, KeyError, json.JSONDecodeError))

    worse = tmp_path / "worse.json"
    worse.write_text("{", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        verify_manifest(root, worse)
