"""Coverage collection for skill scripts.

Python uses coverage.py data files written inside the skill container.
Shell uses bash xtrace line tracking. Lines that never executed under any
variant are dormant. Unexplained dormant code fails by default.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ALLOW = "skilldet:allow-dormant"
XTRACE_RE = re.compile(r"^\++(?:[^:]+:)?(\d+):")
PY_XTRACE_RE = re.compile(r"^(.*):(\d+):")


SHELL_KEYWORDS = {"fi", "then", "else", "do", "done", "esac", "{", "}"}


def executable_shell_lines(path: Path) -> list[int]:
    lines = []
    for i, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ALLOW in raw:
            continue
        if stripped in SHELL_KEYWORDS:
            continue
        lines.append(i)
    return lines


def executable_python_lines(path: Path) -> list[int]:
    lines = []
    for i, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ALLOW in raw:
            continue
        lines.append(i)
    return lines


def parse_xtrace(text: str) -> set[int]:
    hit = set()
    for line in text.splitlines():
        m = re.search(r":(\d+):", line)
        if m and line.lstrip().startswith("+"):
            hit.add(int(m.group(1)))
    return hit


def load_python_coverage(coverage_dir: Path, skill_dir: Path) -> dict[str, set[int]]:
    """Read coverage.py JSON if present, else combine data files via coverage CLI."""
    coverage_dir = Path(coverage_dir)
    report = coverage_dir / "python-coverage.json"
    executed: dict[str, set[int]] = {}
    if report.exists():
        data = json.loads(report.read_text(encoding="utf-8"))
        files = data.get("files") or {}
        for name, info in files.items():
            executed[name] = set(info.get("executed_lines") or [])
        return executed
    # Fallback: parse any .coverage sqlite is hard; look for a sidecar written by the container.
    sidecar = coverage_dir / "executed-python.json"
    if sidecar.exists():
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        return {k: set(v) for k, v in raw.items()}
    return executed


def collect_shell_hits(coverage_dir: Path) -> dict[str, set[int]]:
    hits: dict[str, set[int]] = {}
    coverage_dir = Path(coverage_dir)
    if not coverage_dir.exists():
        return hits
    for path in coverage_dir.glob("*.xtrace"):
        current = None
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"\++([^:]+):(\d+):", line)
            if m:
                current = m.group(1)
                hits.setdefault(current, set()).add(int(m.group(2)))
    # Also parse combined xtrace.log
    combined = coverage_dir / "shell.xtrace"
    if combined.exists():
        current = None
        for line in combined.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"\++([^:]+):(\d+):", line)
            if m:
                hits.setdefault(m.group(1), set()).add(int(m.group(2)))
    return hits


def coverage_for_skill(skill_dir: Path, coverage_dirs: list[Path]) -> dict:
    skill_dir = Path(skill_dir)
    py_exec: dict[str, set[int]] = {}
    sh_exec: dict[str, set[int]] = {}
    for cov in coverage_dirs:
        for name, lines in load_python_coverage(cov, skill_dir).items():
            py_exec.setdefault(name, set()).update(lines)
        for name, lines in collect_shell_hits(cov).items():
            sh_exec.setdefault(name, set()).update(lines)

    files = []
    dormant = []
    scripts = skill_dir / "scripts"
    candidates = []
    if scripts.is_dir():
        candidates.extend(sorted(p for p in scripts.rglob("*") if p.is_file()))
    for path in candidates:
        rel = str(path.relative_to(skill_dir))
        if path.suffix == ".py":
            expected = executable_python_lines(path)
            hit = set()
            missing_from_cov = None
            for cov in coverage_dirs:
                report = Path(cov) / "python-coverage.json"
                if not report.exists():
                    continue
                data = json.loads(report.read_text(encoding="utf-8"))
                for name, info in (data.get("files") or {}).items():
                    if name.endswith(rel) or Path(name).name == path.name:
                        hit.update(info.get("executed_lines") or [])
                        missing_from_cov = list(info.get("missing_lines") or [])
            if missing_from_cov is None:
                for name, lines in py_exec.items():
                    if name.endswith(rel) or name.endswith(path.name) or Path(name).name == path.name:
                        hit.update(lines)
                missing = [n for n in expected if n not in hit]
            else:
                # Trust coverage.py for Python. Drop blank/comment/allow-dormant lines.
                missing = [n for n in missing_from_cov if n in expected]
        elif path.suffix in {".sh", ".bash"}:
            expected = executable_shell_lines(path)
            hit = set()
            for name, lines in sh_exec.items():
                if name.endswith(rel) or name.endswith(path.name) or Path(name).name == path.name:
                    hit.update(lines)
            missing = [n for n in expected if n not in hit]
        else:
            continue
        files.append({
            "path": rel,
            "executable_lines": expected,
            "executed_lines": sorted(hit),
            "missing_lines": missing,
        })
        for n in missing:
            dormant.append({"path": rel, "line": n})
    return {
        "files": files,
        "dormant": dormant,
        "dormant_count": len(dormant),
    }


def write_python_sidecar(coverage_dir: Path, skill_dir: Path) -> None:
    """Combine coverage.py data and write executed lines. Runs in the container."""
    import subprocess
    coverage_dir = Path(coverage_dir)
    coverage_dir.mkdir(parents=True, exist_ok=True)
    data_files = list(coverage_dir.glob(".coverage*"))
    if not data_files:
        (coverage_dir / "executed-python.json").write_text("{}\n", encoding="utf-8")
        return
    env_file = coverage_dir / ".coverage"
    subprocess.run(
        ["python3", "-m", "coverage", "combine", f"--data-file={env_file}"],
        cwd=str(coverage_dir), capture_output=True, text=True,
    )
    report = coverage_dir / "python-coverage.json"
    subprocess.run(
        ["python3", "-m", "coverage", "json", f"--data-file={env_file}", "-o", str(report),
         "--ignore-errors"],
        capture_output=True, text=True,
    )
    executed = {}
    if report.exists():
        data = json.loads(report.read_text(encoding="utf-8"))
        for name, info in (data.get("files") or {}).items():
            executed[name] = info.get("executed_lines") or []
    (coverage_dir / "executed-python.json").write_text(json.dumps(executed) + "\n", encoding="utf-8")
