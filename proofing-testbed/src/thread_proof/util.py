"""Paths, hashing, and JSON helpers."""
from __future__ import annotations

import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path


def home() -> Path:
    """Locate the testbed data (schemas, policies, corpora, fixtures)."""
    env = os.environ.get("PROOFING_HOME")
    if env:
        return Path(env)
    here = Path(__file__).resolve().parent
    packaged = here / "_data"
    if (packaged / "schemas").is_dir():
        return packaged
    repo = here.parent.parent
    if (repo / "schemas").is_dir():
        return repo
    raise FileNotFoundError("testbed data not found; set PROOFING_HOME")


def data(*parts: str) -> Path:
    return home().joinpath(*parts)


def canonical(obj) -> bytes:
    """Canonical JSON: sorted keys, no whitespace, UTF-8.

    Matches RFC 8785 for the strings, integers, booleans, and short decimals
    this testbed hashes.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def digest(obj) -> str:
    return sha256(canonical(obj))


def file_sha256(path) -> str:
    return sha256(Path(path).read_bytes())


def load(path):
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as e:
            raise RuntimeError("PyYAML is required to read YAML tool cards") from e
        return yaml.safe_load(text)
    return json.loads(text)


def atomic_write_text(path, text: str, encoding: str = "utf-8") -> Path:
    """Write a file so readers never observe a truncated empty document.

    Path.write_text creates the destination first and then fills it. A waiter
    that only checks existence can read that empty window. Write a sibling
    temp file, fsync, then replace.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding=encoding) as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)
    return p


def dump(path, obj) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(p, json.dumps(obj, indent=2, sort_keys=False) + "\n")
    return p


def load_jsonl(path) -> list:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def dump_jsonl(path, rows) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")
    return p


@lru_cache(maxsize=None)
def schema(name: str):
    return load(data("schemas", name))


def rubric():
    return schema("benchmark-rubric.json")


def supply_checks():
    return schema("supply-chain-checks.json")["checks"]


def all_checks():
    return rubric()["deterministic_baseline"]["checks"] + supply_checks()


def profile(c: str, l: str) -> dict:
    return rubric()["cx_l_profiles"][c][l]
