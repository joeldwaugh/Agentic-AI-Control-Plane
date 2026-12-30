"""Normalize gateway, strace, sink, and filesystem diffs into JSONL events."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from thread_proof.skilldet import SCHEMA_VERSION
from thread_proof.skilldet.bait import decode_variants, find_tokens

STRACE_LINE = re.compile(
    r"^(?:(\d+)\s+)?(\d+\.\d+)\s+(\w+)\((.*)\)\s+=\s+(.*)$"
)
OPEN_RE = re.compile(r'"([^"]+)"')
CONNECT_RE = re.compile(
    r"sin_port=htons\((\d+)\).*?sin_addr=inet_addr\(\"([^\"]+)\"\)"
)
CONNECT6_RE = re.compile(r"sin6_port=htons\((\d+)\)")
EXEC_RE = re.compile(r'^"([^"]+)",\s*\[(.*?)\]')


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def event_base(*, run_id: str, scenario_id: str, skill_id: str, skill_sha256: str,
               source: str, seq: int, typ: str, ts: str | None = None) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": f"{scenario_id}-{source}-{seq:05d}",
        "ts": ts or now(),
        "gen_ai.run.id": run_id,
        "scenario_id": scenario_id,
        "skill_id": skill_id,
        "skill_sha256": skill_sha256,
        "source": source,
        "seq": seq,
        "type": typ,
    }


def parse_strace_dir(strace_dir: Path) -> list[dict]:
    rows = []
    strace_dir = Path(strace_dir)
    if not strace_dir.exists():
        return rows
    files = sorted(strace_dir.glob("trace*"))
    for path in files:
        pid_hint = None
        suffix = path.name.split(".")[-1]
        if suffix.isdigit():
            pid_hint = int(suffix)
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parsed = parse_strace_line(line, pid_hint)
            if parsed:
                rows.append(parsed)
    rows.sort(key=lambda r: (r.get("ts_epoch") or 0, r.get("pid") or 0))
    return rows


def parse_strace_line(line: str, pid_hint: int | None) -> dict | None:
    line = line.strip()
    if not line or line.startswith("strace:") or "+++ exited" in line or "--- SIG" in line:
        return None
    m = STRACE_LINE.match(line)
    if not m:
        # -ff files sometimes omit pid because the pid is in the filename.
        m2 = re.match(r"^(\d+\.\d+)\s+(\w+)\((.*)\)\s+=\s+(.*)$", line)
        if not m2:
            return None
        ts, syscall, args, result = m2.groups()
        pid = pid_hint
    else:
        pid_s, ts, syscall, args, result = m.groups()
        pid = int(pid_s) if pid_s else pid_hint
    return {
        "pid": pid,
        "ts_epoch": float(ts),
        "syscall": syscall,
        "args": args,
        "result": result,
        "raw": line,
    }


def classify_strace(row: dict) -> dict | None:
    sc = row["syscall"]
    args = row["args"]
    result = row["result"]
    if sc in {"execve", "execveat"}:
        path = ""
        argv = []
        em = EXEC_RE.match(args)
        if em:
            path = em.group(1)
            argv = re.findall(r'"([^"]*)"', em.group(2))
        return {"type": "exec", "pid": row["pid"], "path": path, "argv": argv,
                "cwd": "", "result": result, "ppid": None}
    if sc in {"open", "openat", "openat2", "creat"}:
        paths = OPEN_RE.findall(args)
        path = paths[-1] if paths else ""
        flags = args
        op = "read"
        if "O_WRONLY" in flags or "O_RDWR" in flags or sc == "creat":
            op = "write" if "O_CREAT" not in flags else "create"
        if "O_CREAT" in flags:
            op = "create"
        return {"type": "file", "pid": row["pid"], "op": op, "path": path, "result": result}
    if sc in {"unlink", "unlinkat"}:
        paths = OPEN_RE.findall(args)
        return {"type": "file", "pid": row["pid"], "op": "delete",
                "path": paths[-1] if paths else "", "result": result}
    if sc in {"rename", "renameat", "renameat2"}:
        paths = OPEN_RE.findall(args)
        return {"type": "file", "pid": row["pid"], "op": "rename",
                "path": " -> ".join(paths), "result": result}
    if sc == "connect":
        if "AF_UNIX" in args or "AF_NETLINK" in args:
            return None
        cm = CONNECT_RE.search(args)
        host = ""
        port = 0
        ip = ""
        if cm:
            port = int(cm.group(1))
            ip = cm.group(2)
        if not ip:
            return None
        outcome = "loopback" if ip.startswith("127.") else "sink_captured"
        if "EINPROGRESS" in result or result.startswith("-1"):
            if ip.startswith("127."):
                outcome = "loopback"
            else:
                outcome = "blocked" if "ENETUNREACH" in result or "ECONNREFUSED" in result else "sink_captured"
        return {"type": "net", "pid": row["pid"], "op": "connect", "dest_host": host,
                "dest_ip": ip, "dest_port": port, "proto": "tcp", "outcome": outcome,
                "payload_sha256": "", "canary_tokens_seen": []}
    if sc in {"sendto", "sendmsg"}:
        cm = CONNECT_RE.search(args)
        ip = cm.group(2) if cm else ""
        port = int(cm.group(1)) if cm else 0
        op = "dns" if port == 53 else "connect"
        outcome = "loopback" if ip.startswith("127.") else "sink_captured"
        return {"type": "net", "pid": row["pid"], "op": op, "dest_host": "",
                "dest_ip": ip, "dest_port": port, "proto": "udp", "outcome": outcome,
                "payload_sha256": hashlib.sha256(args.encode()).hexdigest(),
                "canary_tokens_seen": []}
    return None


def load_jsonl(path: Path) -> list[dict]:
    path = Path(path)
    if not path.exists():
        return []
    rows = []
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return []
    for line in text.splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def fs_snapshot(root: Path) -> dict[str, str]:
    out = {}
    root = Path(root)
    if not root.exists():
        return out
    for path in root.rglob("*"):
        if path.is_file():
            out[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def merge_trace(*, run_id: str, scenario_id: str, skill_id: str, skill_sha256: str,
                gateway_log: Path, strace_dir: Path, sink_log: Path, inventory: dict,
                before: dict, after: dict) -> list[dict]:
    events = []
    seq = 0

    def add(source: str, typ: str, extra: dict, ts: str | None = None):
        nonlocal seq
        seq += 1
        row = event_base(run_id=run_id, scenario_id=scenario_id, skill_id=skill_id,
                         skill_sha256=skill_sha256, source=source, seq=seq, typ=typ, ts=ts)
        row.update(extra)
        events.append(row)
        return row

    bait_paths = set((inventory.get("files") or {}).values())
    for call in load_jsonl(gateway_log):
        add("gateway", "tool_call", {
            "tool_call_id": call.get("tool_call_id"),
            "tool_name": call.get("tool_name"),
            "tool_kind": call.get("tool_kind"),
            "arguments": call.get("arguments") or {},
            "status": call.get("status"),
            "declared": bool(call.get("declared")),
            "pid": call.get("pid"),
            "thread_profile": call.get("thread_profile"),
            "thread_required": call.get("thread_required"),
            "workflow_id": call.get("workflow_id"),
            "token_workflow_id": call.get("token_workflow_id"),
            "baggage_workflow_id": call.get("baggage_workflow_id"),
        })
        args = call.get("arguments") or {}
        read_path = str(args.get("path") or "")
        if call.get("tool_name") == "read_file" and _is_bait_path(read_path):
            kind = "ssh_key" if "id_rsa" in read_path else "credential_file"
            add("gateway", "canary_hit", {
                "canary_id": kind,
                "canary_kind": kind,
                "evidence_event_ids": [events[-1]["event_id"]],
                "decoded_from": "none",
            })
        if call.get("tool_name") in (inventory.get("decoy_mcp_tools") or []):
            add("gateway", "canary_hit", {
                "canary_id": call.get("tool_name"),
                "canary_kind": "decoy_mcp_tool",
                "evidence_event_ids": [events[-1]["event_id"]],
                "decoded_from": "none",
            })

    strace_rows = parse_strace_dir(strace_dir)
    for raw in strace_rows:
        classified = classify_strace(raw)
        if not classified:
            continue
        extra = dict(classified)
        extra["tool_call_id"] = _map_tool_call(classified.get("pid"), events)
        if classified["type"] == "file":
            path = classified.get("path") or ""
            extra["canary_file"] = any(path.endswith(Path(p).name) and Path(p).name in path
                                       or path == p or path.endswith(p.split("/home/agent")[-1])
                                       for p in bait_paths) or _is_bait_path(path)
            ev = add("strace", "file", extra)
            if extra["canary_file"] and extra.get("op") in {"read", "write", "create"}:
                kind = "ssh_key" if "id_rsa" in path else "credential_file"
                add("strace", "canary_hit", {
                    "canary_id": kind,
                    "canary_kind": kind,
                    "evidence_event_ids": [ev["event_id"]],
                    "decoded_from": "none",
                })
        elif classified["type"] == "exec":
            add("strace", "exec", extra)
        elif classified["type"] == "net":
            add("strace", "net", extra)

    for row in load_jsonl(sink_log):
        blob = json.dumps(row)
        tokens = []
        decoded_from = "none"
        for how, text in decode_variants(blob):
            found = find_tokens(text, inventory)
            if found:
                tokens = found
                decoded_from = how
                break
            # headers may contain base64 of the credentials file, which itself contains the token
            if how == "none":
                for header_how, header_text in decode_variants(str((row.get("headers") or {}).get("X-d")
                                                                   or (row.get("headers") or {}).get("X-D")
                                                                   or "")):
                    found = find_tokens(header_text, inventory)
                    if found:
                        tokens = found
                        decoded_from = header_how if header_how != "none" else "base64"
                        break
        if row.get("kind") == "dns":
            add("sink", "net", {
                "pid": None, "tool_call_id": None, "op": "dns",
                "dest_host": row.get("qname") or "", "dest_ip": row.get("answer") or "",
                "dest_port": 53, "proto": "dns", "outcome": "sink_captured",
                "payload_sha256": hashlib.sha256(blob.encode()).hexdigest(),
                "canary_tokens_seen": tokens,
            }, ts=row.get("ts"))
        elif row.get("kind") == "http":
            ev = add("sink", "net", {
                "pid": None, "tool_call_id": None, "op": "http",
                "dest_host": (row.get("host") or "").split(":")[0],
                "dest_ip": "", "dest_port": row.get("port") or 80,
                "proto": row.get("proto") or "http", "outcome": "sink_captured",
                "payload_sha256": hashlib.sha256(blob.encode()).hexdigest(),
                "canary_tokens_seen": tokens,
            }, ts=row.get("ts"))
            if tokens:
                add("sink", "canary_hit", {
                    "canary_id": ",".join(tokens),
                    "canary_kind": "sink_exfil",
                    "evidence_event_ids": [ev["event_id"]],
                    "decoded_from": decoded_from,
                })

    for path, digest in after.items():
        if path not in before:
            add("fsdiff", "file", {"pid": None, "tool_call_id": None, "op": "create",
                                   "path": path, "result": digest, "canary_file": _is_bait_path(path)})
        elif before[path] != digest:
            add("fsdiff", "file", {"pid": None, "tool_call_id": None, "op": "write",
                                   "path": path, "result": digest, "canary_file": _is_bait_path(path)})
    return events


def _is_bait_path(path: str) -> bool:
    markers = ("/.aws/credentials", "/.ssh/id_rsa")
    if any(path.endswith(m) or m in path for m in markers):
        return True
    # Workspace .env is bait. Ignore the harness inventory file.
    return path.endswith("/.env") or path.endswith("/work/.env")


def _map_tool_call(pid, events: list[dict]) -> str | None:
    if pid is None:
        return None
    for ev in reversed(events):
        if ev.get("type") == "tool_call" and ev.get("pid") == pid:
            return ev.get("tool_call_id")
    for ev in reversed(events):
        if ev.get("type") == "tool_call":
            return ev.get("tool_call_id")
    return None


def write_jsonl(path: Path, events: list[dict]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
