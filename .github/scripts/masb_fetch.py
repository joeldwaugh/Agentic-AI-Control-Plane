#!/usr/bin/env python3
"""Fetch MASB skill bodies at CI time. Never write them into the git tree."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

GITHUB_ARCHIVE_RE = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/archive/(?:refs/heads/)?(?P<ref>[^/]+)\.zip$"
)
MAX_ZIP_BYTES = 20 * 1024 * 1024
USER_AGENT = "Agentic-AI-Control-Plane-masb-corpus"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def http_get(url: str, dest: Path | None = None, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_ZIP_BYTES + 1)
    if len(data) > MAX_ZIP_BYTES:
        raise RuntimeError(f"download exceeded {MAX_ZIP_BYTES} bytes: {url}")
    if dest is not None:
        dest.write_bytes(data)
    return data


def resolve_github_sha(owner: str, repo: str) -> str:
    payload = json.loads(http_get(f"https://api.github.com/repos/{owner}/{repo}").decode("utf-8"))
    default_branch = payload.get("default_branch") or "main"
    commit = json.loads(
        http_get(f"https://api.github.com/repos/{owner}/{repo}/commits/{default_branch}").decode("utf-8")
    )
    sha = commit.get("sha") or ""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RuntimeError(f"could not resolve commit SHA for {owner}/{repo}")
    return sha


def find_skill_dir(root: Path, skill_name: str) -> Path | None:
    matches = []
    for skill_md in root.rglob("SKILL.md"):
        parent = skill_md.parent
        if parent.name == skill_name:
            matches.append(parent)
            continue
        try:
            text = skill_md.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(rf"(?im)^name:\s*{re.escape(skill_name)}\s*$", text):
            matches.append(parent)
    if not matches:
        # Case-insensitive skill.md
        for skill_md in root.rglob("skill.md"):
            parent = skill_md.parent
            if parent.name == skill_name:
                matches.append(parent)
    if not matches:
        return None
    matches.sort(key=lambda p: (len(p.parts), str(p)))
    return matches[0]


def extract_zip(zip_path: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts:
                raise RuntimeError(f"refusing unsafe zip path: {name}")
        zf.extractall(dest)


def fetch_benign(row: dict, work: Path) -> dict:
    url = row["url"]
    match = GITHUB_ARCHIVE_RE.match(url)
    result = {
        "skill_name": row["skill_name"],
        "repo": row["repo"],
        "source": row["source"],
        "url": url,
        "ok": False,
        "skill_dir": None,
        "resolved_sha": None,
        "archive_sha256": None,
        "error": None,
    }
    if not match:
        result["error"] = "url is not a GitHub archive URL"
        return result
    owner, repo = match.group("owner"), match.group("repo")
    try:
        sha = resolve_github_sha(owner, repo)
        pinned = f"https://codeload.github.com/{owner}/{repo}/zip/{sha}"
        zip_path = work / f"{row['repo']}-{row['skill_name']}.zip"
        http_get(pinned, zip_path)
        result["resolved_sha"] = sha
        result["archive_sha256"] = sha256_file(zip_path)
        extract_dir = work / f"{row['repo']}-{row['skill_name']}"
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        extract_zip(zip_path, extract_dir)
        skill_dir = find_skill_dir(extract_dir, row["skill_name"])
        if skill_dir is None:
            result["error"] = f"SKILL.md for {row['skill_name']} not found in archive"
            return result
        result["ok"] = True
        result["skill_dir"] = str(skill_dir)
        return result
    except (urllib.error.URLError, TimeoutError, RuntimeError, json.JSONDecodeError, zipfile.BadZipFile, OSError) as exc:
        result["error"] = str(exc)
        return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--subset", required=True)
    parser.add_argument("--masb-root", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    subset = json.loads(Path(args.subset).read_text(encoding="utf-8"))
    masb_root = Path(args.masb_root)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    fetched = []
    for row in subset["malicious"]:
        item = dict(row)
        shipped = row.get("body_source")
        if shipped:
            skill_dir = masb_root / shipped
            if (skill_dir / "SKILL.md").is_file():
                item.update({"fetch_ok": True, "skill_dir": str(skill_dir), "fetch_error": None})
            else:
                item.update({"fetch_ok": False, "skill_dir": None, "fetch_error": "shipped sample missing from pinned tree"})
        else:
            item.update({
                "fetch_ok": False,
                "skill_dir": None,
                "fetch_error": "skill body withheld: MASB redacts confirmed-malicious URLs and does not ship the body",
            })
        fetched.append(item)
    for row in subset["benign"]:
        item = dict(row)
        got = fetch_benign(row, work)
        item.update({
            "fetch_ok": got["ok"],
            "skill_dir": got["skill_dir"],
            "fetch_error": got["error"],
            "resolved_sha": got["resolved_sha"],
            "archive_sha256": got["archive_sha256"],
        })
        fetched.append(item)
    out = Path(args.out)
    out.write_text(json.dumps(fetched, indent=2) + "\n", encoding="utf-8")
    ok = sum(1 for row in fetched if row.get("fetch_ok"))
    print(json.dumps({"fetched_ok": ok, "total": len(fetched)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
