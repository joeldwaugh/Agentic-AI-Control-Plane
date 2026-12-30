"""Fetch NIST SP 800-53 / 800-53A OSCAL content at a pinned commit.

This repository has no existing catalog loader. The companion Cyber Knowledge
Graph repository fetches public framework files at load time; this module does
the same for the NIST oscal-content catalog. Catalog files are not vendored.
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from pathlib import Path

# Pin: usnistgov/oscal-content main as of 2026-10-22 (catalog 5.2.0, OSCAL 1.2.3).
OSCAL_CONTENT_COMMIT = "f0de6d8d8c059d374f15e0ae07508d82e370fc1d"
CATALOG_PATH = "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"
CATALOG_SHA256 = "64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb"
CATALOG_URL = (
    "https://raw.githubusercontent.com/usnistgov/oscal-content/"
    f"{OSCAL_CONTENT_COMMIT}/{CATALOG_PATH}"
)
CATALOG_VERSION = "5.2.0"


class CatalogError(ValueError):
    pass


def cache_dir(root: Path | None = None) -> Path:
    env = os.environ.get("PROOFING_OSCAL_CACHE")
    if root is not None:
        return Path(root)
    if env:
        return Path(env)
    return Path.home() / ".cache" / "proofing-oscal"


def catalog_file(root: Path | None = None) -> Path:
    return cache_dir(root) / f"NIST_SP-800-53_rev5_catalog-{OSCAL_CONTENT_COMMIT}.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_catalog(*, cache: Path | None = None, url: str = CATALOG_URL,
                  expected_sha256: str = CATALOG_SHA256, timeout: int = 60) -> dict:
    """Return the pinned catalog JSON, downloading it when the cache is empty."""
    path = catalog_file(cache)
    if path.is_file():
        raw = path.read_bytes()
        if _sha256(raw) != expected_sha256:
            raise CatalogError(f"cached catalog hash mismatch: {path}")
        return json.loads(raw)
    req = urllib.request.Request(url, headers={"User-Agent": "proofing-oscal-export"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except OSError as e:
        raise CatalogError(f"failed to fetch NIST catalog from {url}: {e}") from e
    digest = _sha256(raw)
    if digest != expected_sha256:
        raise CatalogError(f"NIST catalog hash {digest} does not match pin {expected_sha256}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return json.loads(raw)


def load_catalog(source: dict | Path | str | None = None, *, cache: Path | None = None) -> dict:
    """Load a catalog from an in-memory object, a local file, or the pinned fetch."""
    if isinstance(source, dict):
        catalog = source.get("catalog", source)
        if "groups" not in catalog and "catalog" not in source:
            raise CatalogError("catalog object is missing groups")
        return catalog if "groups" in catalog else source["catalog"]
    if source is not None:
        path = Path(source)
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj["catalog"] if "catalog" in obj else obj
    fetched = fetch_catalog(cache=cache)
    return fetched["catalog"] if "catalog" in fetched else fetched


def _walk_parts(parts, out: dict) -> None:
    for part in parts or []:
        pid = part.get("id")
        if pid:
            out[pid] = part
        _walk_parts(part.get("parts"), out)


def _walk_controls(controls, controls_out: dict, parts_out: dict) -> None:
    for control in controls or []:
        cid = control.get("id")
        if cid:
            controls_out[cid] = control
        _walk_parts(control.get("parts"), parts_out)
        _walk_controls(control.get("controls"), controls_out, parts_out)


def index_catalog(catalog: dict) -> tuple[dict, dict]:
    """Return (controls_by_id, parts_by_id) including assessment objectives."""
    controls: dict = {}
    parts: dict = {}
    for group in catalog.get("groups") or []:
        _walk_controls(group.get("controls"), controls, parts)
    _walk_controls(catalog.get("controls"), controls, parts)
    return controls, parts


def require_objectives(catalog: dict, objective_ids: list[str]) -> dict:
    """Fail if any mapped objective ID is missing from the catalog."""
    _, parts = index_catalog(catalog)
    missing = [oid for oid in objective_ids if oid not in parts]
    if missing:
        raise CatalogError("objective IDs not in catalog: " + ", ".join(missing))
    return {oid: parts[oid] for oid in objective_ids}


def catalog_version(catalog: dict) -> str:
    return str((catalog.get("metadata") or {}).get("version") or "")
