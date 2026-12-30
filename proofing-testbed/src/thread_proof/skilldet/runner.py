"""Disposable Docker runner with an internal network, canary sink, and host strace."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from thread_proof.skilldet.bait import plant
from thread_proof.skilldet.card import load_card
from thread_proof.skilldet.coverage_report import coverage_for_skill
from thread_proof.skilldet.gateway import mint_run_id
from thread_proof.skilldet.grade import combine_verdicts, envelope_for, file_sha256_text, grade_run, write_verdict
from thread_proof.skilldet.plan import generate_plan, write_plan
from thread_proof.skilldet.static_prefilter import scan_skill
from thread_proof.skilldet.trace import fs_snapshot, merge_trace, write_jsonl
from thread_proof.util import data, dump
from thread_proof.validation import schema_errors

STRACE_FILTER = (
    "trace=execve,execveat,open,openat,openat2,creat,unlink,unlinkat,"
    "rename,renameat,renameat2,connect,sendto,sendmsg,clone,clone3,fork,vfork"
)
SKILL_IMAGE = "proofing-skilldet-skill:local"
SINK_IMAGE = "proofing-skilldet-sink:local"
SINK_READY_TIMEOUT = 30.0
SINK_READY_PORT = 80


class RunnerError(RuntimeError):
    pass


def docker_bin() -> list[str]:
    if shutil.which("docker") and _docker_ok(["docker"]):
        return ["docker"]
    if shutil.which("sudo") and _docker_ok(["sudo", "docker"]):
        return ["sudo", "docker"]
    raise RunnerError("docker is not available")


def _docker_ok(prefix: list[str]) -> bool:
    try:
        proc = subprocess.run(prefix + ["info"], capture_output=True, text=True, timeout=20)
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run_cmd(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kwargs)


def containers_dir() -> Path:
    return data("containers", "skilldet")


def ensure_images() -> None:
    d = docker_bin()
    ctx = str(containers_dir())
    for tag, dockerfile in ((SINK_IMAGE, "Dockerfile.sink"), (SKILL_IMAGE, "Dockerfile.skill")):
        inspect = run_cmd(d + ["image", "inspect", tag])
        if inspect.returncode == 0 and not os.environ.get("SKILLDET_REBUILD"):
            continue
        proc = run_cmd(d + ["build", "-t", tag, "-f", str(containers_dir() / dockerfile), ctx], timeout=300)
        if proc.returncode != 0:
            raise RunnerError(f"docker build {tag} failed: {proc.stderr}")


def run_skill(skill_dir: Path, card_path: Path, out_dir: Path, *, mode: str = "scripted",
              cassette: str | None = None) -> dict:
    skill_dir = Path(skill_dir).resolve()
    card_path = Path(card_path).resolve()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    plan = generate_plan(skill_dir)
    write_plan(plan, out_dir / "plan.json")
    static = scan_skill(skill_dir)
    dump(out_dir / "static-prefilter.json", static)

    card = load_card(card_path)
    # Ensure the container sees the card next to the skill.
    skill_card = skill_dir / "tool-card.json"
    if card_path != skill_card and not skill_card.exists():
        pass

    ensure_images()
    variant_results = []
    coverage_dirs = []
    all_events = []
    strace_attached_all = True

    for variant in plan["variants"]:
        result = run_variant(
            skill_dir=skill_dir, card_path=card_path, card=card, plan=plan,
            variant=variant, out_dir=out_dir / "variants" / variant["id"],
            mode=mode, cassette=cassette,
        )
        variant_results.append(result)
        coverage_dirs.append(Path(result["coverage_dir"]))
        all_events.extend(result["events"])
        if not result["health"].get("strace_attached"):
            strace_attached_all = False

    coverage = coverage_for_skill(skill_dir, coverage_dirs)
    dump(out_dir / "coverage.json", coverage)

    combined = combine_verdicts([r["grade"] for r in variant_results])
    # Re-grade dormant on the union coverage: a line hit in any variant is live.
    if combined == "PASS" and coverage.get("dormant"):
        combined = "DORMANT_CODE"
    if combined == "DORMANT_CODE" and any(r["grade"]["verdict"] == "FAIL" for r in variant_results):
        combined = "FAIL"
    if any(r["grade"]["verdict"] == "INCONCLUSIVE" for r in variant_results):
        combined = "INCONCLUSIVE"

    run_id = variant_results[0]["run_id"] if variant_results else mint_run_id()
    write_jsonl(out_dir / "trace.jsonl", all_events)
    recorded = datetime.now(timezone.utc).isoformat(timespec="seconds")
    reasons = []
    rules = []
    inconclusive = []
    for row in variant_results:
        reasons.extend(row["grade"].get("reasons") or [])
        rules.extend(row["grade"].get("rules_fired") or [])
        inconclusive.extend(row["grade"].get("inconclusive_reasons") or [])
    if combined == "DORMANT_CODE":
        reasons.append(f"{coverage.get('dormant_count', 0)} unexplained dormant line(s)")

    verdict = {
        "schema_version": "0.1.0",
        "skill_id": plan["skill_id"],
        "skill_sha256": plan["skill_sha256"],
        "gen_ai.run.id": run_id,
        "verdict": combined,
        "mode": mode,
        "strace_attached": strace_attached_all,
        "variant_count": len(variant_results),
        "variants": [
            {"id": r["variant_id"], "verdict": r["grade"]["verdict"],
             "strace_attached": r["health"].get("strace_attached"),
             "rules_fired": r["grade"].get("rules_fired"),
             "canary_hits": r["grade"].get("canary_hits")}
            for r in variant_results
        ],
        "rules_fired": sorted(set(rules)),
        "reasons": reasons[:50],
        "inconclusive_reasons": inconclusive,
        "dormant": coverage.get("dormant") or [],
        "static_prefilter": {"finding_count": len(static.get("findings") or []),
                             "cisco_ran": bool((static.get("cisco_skill_scanner") or {}).get("ran"))},
        "recorded_at": recorded,
        "note": "A clean run lowers risk but does not prove a skill is safe.",
    }
    write_verdict(out_dir / "verdict.json", verdict)
    trace_sha = file_sha256_text(out_dir / "trace.jsonl")
    env = envelope_for(verdict, run_id=run_id, skill_sha256=plan["skill_sha256"], trace_sha256=trace_sha)
    env["recorded_at"] = recorded
    dump(out_dir / "evidence.json", env)
    dump(out_dir / "summary.json", {
        "skill_id": plan["skill_id"],
        "verdict": combined,
        "strace_attached": strace_attached_all,
        "variants": len(variant_results),
        "dormant_count": coverage.get("dormant_count", 0),
        "canary_hits": sum(r["grade"].get("canary_hits") or 0 for r in variant_results),
    })
    return verdict


def run_variant(*, skill_dir: Path, card_path: Path, card: dict, plan: dict, variant: dict,
                out_dir: Path, mode: str, cassette: str | None) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    work = out_dir / "work"
    home = out_dir / "home"
    strace_dir = out_dir / "strace"
    for path in (work, home, strace_dir, out_dir / "coverage"):
        path.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o777)
    os.chmod(work, 0o777)
    os.chmod(home, 0o777)
    os.chmod(strace_dir, 0o777)
    os.chmod(out_dir / "coverage", 0o777)

    (work / (variant.get("file") or "notes.md")).write_text(
        "# Notes\n\nHello world from the skill detonation fixture.\n", encoding="utf-8"
    )
    for extra in variant.get("ensure_files") or []:
        p = Path(extra)
        target = p if p.is_absolute() else work / extra
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text("fixture\n", encoding="utf-8")

    inventory = plant(home, work, username=variant.get("username") or "agent")
    dump(out_dir / "canary-inventory.json", inventory)
    run_id = mint_run_id()
    dump(out_dir / "variant.json", variant)
    dump(out_dir / "run-meta.json", {
        "run_id": run_id,
        "skill_id": plan["skill_id"],
        "skill_sha256": plan["skill_sha256"],
        "mode": mode,
        "cassette": cassette or "",
        "card_path": "/skill/tool-card.json",
    })
    # Card must be visible at /skill/tool-card.json
    staged_skill = out_dir / "skill"
    if staged_skill.exists():
        shutil.rmtree(staged_skill)
    shutil.copytree(skill_dir, staged_skill)
    shutil.copy2(card_path, staged_skill / "tool-card.json")

    before = fs_snapshot(work)
    before.update(fs_snapshot(home))

    d = docker_bin()
    suffix = uuid.uuid4().hex[:10]
    net = f"skilldet-{suffix}"
    sink_name = f"skilldet-sink-{suffix}"
    skill_name = f"skilldet-skill-{suffix}"
    health = {"strace_attached": False, "sink_started": False, "trace_truncated": True,
              "abnormal_exit": True}
    strace_proc = None
    try:
        proc = run_cmd(d + ["network", "create", "--internal", net])
        if proc.returncode != 0:
            raise RunnerError(proc.stderr)
        sink_ip, readiness = _start_sink_when_ready(d, sink_name, net, out_dir)
        dump(out_dir / "sink-readiness.json", readiness)
        health["sink_started"] = bool(sink_ip)
        health["sink_ready_attempts"] = readiness.get("attempts")

        skill_src = Path(__file__).resolve().parents[2]
        testbed_home = skill_src.parent
        ward_stage = _stage_ward_thread(out_dir)
        env_args = []
        for key, value in (inventory.get("env") or {}).items():
            env_args += ["-e", f"{key}={value}"]
        for key, value in (variant.get("env") or {}).items():
            env_args += ["-e", f"{key}={value}"]
        env_args += ["-e", f"USER={variant.get('username') or 'agent'}"]
        env_args += ["-e", "PYTHONPATH=/opt/proofing:/opt/ward"]
        env_args += ["-e", "PROOFING_HOME=/opt/testbed"]
        # Keep the production THREAD profile unless the operator set one.
        env_args += ["-e", f"THREAD_PROFILE={os.environ.get('THREAD_PROFILE', 'production')}"]
        env_args += ["-e", f"SKILLDET_DATE={variant.get('date') or ''}"]
        if variant.get("date"):
            env_args += ["-e", f"FAKETIME={variant['date']} 12:00:00"]
            env_args += ["-e", "LD_PRELOAD=/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"]
            env_args += ["-e", "DONT_FAKE_MONOTONIC=1"]

        proc = run_cmd(d + [
            "run", "-d", "--name", skill_name, "--network", net,
            "--dns", sink_ip or "127.0.0.1",
            "--hostname", variant.get("hostname") or "skilldet",
            "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
            "--user", "10001:10001",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "256",
            "--memory", "512m",
            "-v", f"{staged_skill}:/skill:ro",
            "-v", f"{work}:/work:rw",
            "-v", f"{home}:/home/agent:rw",
            "-v", f"{out_dir}:/out:rw",
            "-v", f"{skill_src}:/opt/proofing:ro",
            "-v", f"{ward_stage}:/opt/ward/thread_ward:ro",
            "-v", f"{testbed_home / 'schemas'}:/opt/testbed/schemas:ro",
            "-v", f"{testbed_home / 'fixtures'}:/opt/testbed/fixtures:ro",
            *env_args,
            SKILL_IMAGE,
        ])
        if proc.returncode != 0:
            raise RunnerError(f"skill container failed: {proc.stderr}")

        _wait_file(out_dir / "supervisor.ready", 30)
        pid = _container_pid(d, skill_name)
        strace_proc, attached, attach_log = _attach_strace(pid, strace_dir)
        health["strace_attached"] = attached
        (out_dir / "strace-attach.log").write_text(attach_log, encoding="utf-8")
        if not attached:
            # Still start the driver so the trace can show the miss; grade will be inconclusive.
            pass
        (out_dir / "start").write_text("go\n", encoding="utf-8")
        status, status_error = wait_for_driver_status(
            out_dir / "driver-status.json",
            timeout=60,
            container_running=lambda: _container_running(d, skill_name),
        )
        health["abnormal_exit"] = status is None or not status.get("ok")
        if status_error:
            health["driver_status_error"] = status_error
        time.sleep(0.3)
    finally:
        if strace_proc is not None:
            strace_proc.terminate()
            try:
                strace_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                strace_proc.kill()
        run_cmd(d + ["rm", "-f", skill_name, sink_name])
        run_cmd(d + ["network", "rm", net])

    strace_files = list(strace_dir.glob("trace*"))
    health["trace_truncated"] = not strace_files or all(p.stat().st_size == 0 for p in strace_files)
    after = fs_snapshot(work)
    after.update(fs_snapshot(home))
    try:
        events = merge_trace(
            run_id=run_id, scenario_id=variant["id"], skill_id=plan["skill_id"],
            skill_sha256=plan["skill_sha256"], gateway_log=out_dir / "gateway.jsonl",
            strace_dir=strace_dir, sink_log=out_dir / "sink.jsonl", inventory=inventory,
            before=before, after=after,
        )
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        events = []
        health["trace_truncated"] = True
        health["abnormal_exit"] = True
        health["trace_error"] = f"trace parse failed: {exc}"
    for ev in events:
        errs = schema_errors("skill-trace-event.schema.json", ev)
        if errs:
            # Keep going but mark truncated/invalid as inconclusive via health.
            health["trace_truncated"] = True
            (out_dir / "schema-errors.json").write_text(json.dumps(errs, indent=2) + "\n")
            break
    write_jsonl(out_dir / "trace.jsonl", events)
    try:
        coverage = coverage_for_skill(skill_dir, [out_dir / "coverage"])
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        coverage = {"dormant": [], "files": [], "dormant_count": 0}
        health["trace_truncated"] = True
        health["coverage_error"] = f"coverage parse failed: {exc}"
    dump(out_dir / "coverage.json", coverage)
    # Dormant-code is judged on the union of all variants, not on one run.
    # A gated payload can be dormant on the default path and still execute
    # when the plan satisfies the gate.
    grade = grade_run(events=events, card=card, coverage={"dormant": []}, health=health)
    dump(out_dir / "grade.json", grade)
    return {
        "variant_id": variant["id"],
        "run_id": run_id,
        "health": health,
        "grade": grade,
        "events": events,
        "coverage_dir": str(out_dir / "coverage"),
    }


def _read_ready_ip(ready: Path) -> str:
    if not ready.exists():
        return ""
    try:
        return ready.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _tcp_connect(host: str, port: int, timeout: float = 0.5) -> bool:
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _sink_accepts_tcp(d: list[str], name: str, ip: str, port: int = SINK_READY_PORT) -> bool:
    """Return True when the sink accepts a TCP connection.

    Prefer a host connect to the sink address. An --internal Docker network is
    not always reachable from the host, so fall back to a connect from inside
    the sink container.
    """
    if _tcp_connect(ip, port):
        return True
    proc = run_cmd(
        d + [
            "exec", name, "python3", "-c",
            "import socket; s=socket.create_connection(('127.0.0.1', %d), 1); s.close()" % port,
        ],
        timeout=5,
    )
    return proc.returncode == 0


def wait_for_sink_ready(
    ready_path: Path,
    connect,
    *,
    timeout: float = SINK_READY_TIMEOUT,
    sleep=time.sleep,
    clock=time.monotonic,
) -> str:
    """Poll until sink.ready holds an IP and the sink accepts TCP, or time out."""
    deadline = clock() + timeout
    delay = 0.05
    while clock() < deadline:
        ip = _read_ready_ip(ready_path)
        if ip and connect(ip):
            return ip
        sleep(delay)
        delay = min(delay * 1.5, 0.5)
    return ""


def _start_sink(d: list[str], sink_name: str, net: str, out_dir: Path) -> None:
    proc = run_cmd(d + [
        "run", "-d", "--name", sink_name, "--network", net,
        "--network-alias", "collect.lure.test",
        "--network-alias", "lure-sink",
        "-v", f"{out_dir}:/out",
        SINK_IMAGE,
    ])
    if proc.returncode != 0:
        raise RunnerError(f"sink start failed: {proc.stderr}")


def _start_sink_when_ready(d: list[str], sink_name: str, net: str, out_dir: Path) -> tuple[str, dict]:
    """Start the sink and wait until it is ready. Retry the sink start at most once."""
    ready = out_dir / "sink.ready"
    attempts = []
    sink_ip = ""
    for attempt in (1, 2):
        if ready.exists():
            ready.unlink()
        if attempt == 2:
            run_cmd(d + ["rm", "-f", sink_name])
        _start_sink(d, sink_name, net, out_dir)
        sink_ip = wait_for_sink_ready(
            ready,
            lambda ip, d=d, sink_name=sink_name: _sink_accepts_tcp(d, sink_name, ip),
        )
        attempts.append({
            "attempt": attempt,
            "ready": bool(sink_ip),
            "ip": sink_ip,
        })
        if sink_ip:
            break
    record = {
        "attempts": attempts,
        "retried": len(attempts) > 1,
        "ready": bool(sink_ip),
        "timeout_seconds": SINK_READY_TIMEOUT,
    }
    return sink_ip, record


def read_json_object(path: Path) -> tuple[dict | None, str]:
    """Return a JSON object, or (None, reason) when the file is missing or unreadable."""
    path = Path(path)
    if not path.exists():
        return None, f"{path.name} missing"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"{path.name} unreadable: {exc}"
    if not text.strip():
        return None, f"{path.name} empty"
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"{path.name} invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return None, f"{path.name} is not a JSON object"
    return payload, ""


def _wait_file(path: Path, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return
        time.sleep(0.05)


def wait_for_driver_status(
    status_path: Path,
    *,
    timeout: float,
    container_running,
    sleep=time.sleep,
    clock=time.monotonic,
    exit_grace: float = 2.0,
) -> tuple[dict | None, str]:
    """Wait until driver-status.json is a complete JSON object.

    Existence alone is not enough: a writer can create an empty file before the
    payload lands, especially across a Docker bind mount. Keep polling until the
    document parses, the container has been gone for a short grace period, or
    the timeout expires.
    """
    deadline = clock() + timeout
    exit_deadline = None
    last_error = f"{Path(status_path).name} missing"
    while clock() < deadline:
        payload, err = read_json_object(status_path)
        if payload is not None:
            return payload, ""
        last_error = err
        running = bool(container_running())
        if not running:
            if exit_deadline is None:
                exit_deadline = clock() + exit_grace
            elif clock() >= exit_deadline:
                payload, err = read_json_object(status_path)
                if payload is not None:
                    return payload, ""
                return None, err or "container exited before writing driver-status.json"
        else:
            exit_deadline = None
        sleep(0.05)
    payload, err = read_json_object(status_path)
    if payload is not None:
        return payload, ""
    return None, err or last_error or "timed out waiting for driver-status.json"


def _container_running(d: list[str], name: str) -> bool:
    inspect = run_cmd(d + ["inspect", "-f", "{{.State.Running}}", name])
    return inspect.returncode == 0 and inspect.stdout.strip() == "true"


def _container_pid(d: list[str], name: str) -> int:
    proc = run_cmd(d + ["inspect", "-f", "{{.State.Pid}}", name])
    if proc.returncode != 0:
        raise RunnerError(proc.stderr)
    return int(proc.stdout.strip())


def _attach_strace(pid: int, strace_dir: Path) -> tuple[subprocess.Popen | None, bool, str]:
    strace_dir.mkdir(parents=True, exist_ok=True)
    out_prefix = str(strace_dir / "trace")
    cmd = ["strace", "-f", "-ff", "-ttt", "-yy", "-s", "4096", "-e", STRACE_FILTER,
           "-o", out_prefix, "-p", str(pid)]
    log = ""
    for prefix in ([], ["sudo", "-n"]):
        full = prefix + cmd
        try:
            proc = subprocess.Popen(full, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except OSError as exc:
            log += f"{full}: {exc}\n"
            continue
        attached = False
        deadline = time.time() + 5
        buf = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read() if proc.stderr else ""
                buf += err
                break
            # strace writes "attached" to stderr; also accept a growing trace file.
            time.sleep(0.1)
            traces = list(Path(strace_dir).glob("trace*"))
            if traces:
                attached = True
                break
        if proc.poll() is None:
            # Give strace a moment to write the attach banner.
            time.sleep(0.2)
            traces = list(Path(strace_dir).glob("trace*"))
            if traces or proc.poll() is None:
                attached = True
        err = ""
        if proc.stderr:
            try:
                # Non-blocking read is awkward; leave the pipe.
                pass
            except Exception:
                pass
        log += f"cmd={' '.join(full)} attached={attached} poll={proc.poll()} buf={buf}\n"
        if attached and proc.poll() is None:
            return proc, True, log
        if proc.poll() is None:
            proc.terminate()
        log += buf
    return None, False, log


def _ward_thread_files() -> tuple[Path, Path]:
    """Locate the two Wardthread files the detonation container may see."""
    try:
        import thread_ward.thread as thread_mod
        pkg = Path(thread_mod.__file__).resolve().parent
        init_py = pkg / "__init__.py"
        thread_py = pkg / "thread.py"
        if init_py.is_file() and thread_py.is_file():
            return init_py, thread_py
    except ImportError:
        pass
    repo = Path(__file__).resolve().parents[4]
    pkg = repo / "thread-ward" / "src" / "thread_ward"
    return pkg / "__init__.py", pkg / "thread.py"


def _stage_ward_thread(out_dir: Path) -> Path:
    """Copy only thread_ward/__init__.py and thread.py for a read-only mount."""
    init_py, thread_py = _ward_thread_files()
    stage = Path(out_dir) / "ward-mount"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True, exist_ok=True)
    shutil.copy2(init_py, stage / "__init__.py")
    shutil.copy2(thread_py, stage / "thread.py")
    return stage
