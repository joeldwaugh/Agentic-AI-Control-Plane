"""Proofthread data loader. Generic hashing helpers come from thread_ward."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

try:
    from thread_ward.util import (  # noqa: F401
        atomic_write_text,
        canonical,
        digest,
        dump,
        dump_jsonl,
        file_sha256,
        load,
        load_jsonl,
        sha256,
    )
except ImportError:
    # The detonation container mounts only thread_ward/__init__.py and
    # thread_ward/thread.py. Keep local copies of the generic helpers so
    # Proofthread skilldet modules can still load files and write status.
    import hashlib
    import json

    def canonical(obj) -> bytes:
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


def home() -> Path:
    """Locate the testbed data (schemas, corpora, fixtures)."""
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
