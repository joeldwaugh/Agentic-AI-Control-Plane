"""Generic hashing and loading helpers, plus the Wardthread policy loader."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


def canonical(obj) -> bytes:
    """Canonical JSON: sorted keys, no whitespace, UTF-8.

    Matches RFC 8785 for the strings, integers, booleans, and short decimals
    this package hashes.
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


def policies_home() -> Path:
    """Locate Wardthread's packaged runtime and admission policies."""
    env = os.environ.get("THREAD_WARD_HOME")
    if env:
        root = Path(env)
        if (root / "policies").is_dir():
            return root / "policies"
        if (root / "runtime").is_dir():
            return root
        raise FileNotFoundError("Wardthread policies not found; set THREAD_WARD_HOME")
    here = Path(__file__).resolve().parent
    packaged = here / "_data" / "policies"
    if packaged.is_dir():
        return packaged
    repo = here.parent.parent
    if (repo / "policies").is_dir():
        return repo / "policies"
    raise FileNotFoundError("Wardthread policies not found; set THREAD_WARD_HOME")


def policy_data(*parts: str) -> Path:
    return policies_home().joinpath(*parts)
