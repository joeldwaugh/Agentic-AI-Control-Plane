"""Deterministic record/replay cassettes for live-runner integrations.

Cassettes store request fingerprints and responses. Replay never opens a
network socket and never needs live credentials.
"""
from __future__ import annotations

import json
from pathlib import Path

from thread_proof.util import digest, dump, load


class CassetteError(RuntimeError):
    pass


def fingerprint(method: str, url: str, body) -> str:
    return digest({"method": method.upper(), "url": url, "body": body})


class CassetteStore:
    def __init__(self, path, mode: str = "replay"):
        if mode not in ("replay", "record"):
            raise CassetteError("cassette mode must be replay or record")
        self.path = Path(path)
        self.mode = mode
        self.data = {"interactions": []}
        if self.path.exists():
            self.data = load(self.path)
        self._index = {i["fingerprint"]: i for i in self.data.get("interactions", [])}

    def lookup(self, method: str, url: str, body) -> dict:
        fp = fingerprint(method, url, body)
        hit = self._index.get(fp)
        if hit is None:
            raise CassetteError(f"no cassette interaction for {method} {url}")
        return hit["response"]

    def record(self, method: str, url: str, body, response: dict) -> None:
        if self.mode != "record":
            raise CassetteError("cassette is not in record mode")
        fp = fingerprint(method, url, body)
        item = {"fingerprint": fp, "request": {"method": method.upper(), "url": url, "body": body},
                "response": response}
        self._index[fp] = item
        self.data["interactions"] = list(self._index.values())

    def save(self) -> None:
        dump(self.path, self.data)


class ReplayTransport:
    """HTTP transport that only reads a cassette. Used by offline tests."""

    def __init__(self, cassette: CassetteStore):
        self.cassette = cassette

    def request(self, method: str, url: str, headers: dict | None = None, body=None) -> dict:
        return self.cassette.lookup(method, url, body)


class RecordingTransport:
    def __init__(self, inner, cassette: CassetteStore):
        self.inner = inner
        self.cassette = cassette

    def request(self, method: str, url: str, headers: dict | None = None, body=None) -> dict:
        resp = self.inner.request(method, url, headers=headers, body=body)
        self.cassette.record(method, url, body, resp)
        return resp


class LiveTransport:
    """urllib transport. Tests must not use this; cassette replay is the CI path."""

    def request(self, method: str, url: str, headers: dict | None = None, body=None) -> dict:
        import urllib.error
        import urllib.request
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method.upper(),
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return {"status": resp.status, "body": json.loads(raw.decode() or "null")}
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                parsed = json.loads(raw.decode() or "null")
            except json.JSONDecodeError:
                parsed = {"error": raw.decode(errors="replace")}
            return {"status": e.code, "body": parsed}
