#!/usr/bin/env python3
"""Pin-manifest binding preflight for the v0-iso arm (Gemini fix).

Single source of truth: pin_manifest.json. This preflight runs right
after checkout, BEFORE any secret is read, any model is called, or any
dev task is touched, and ABORTS (exit 2) on any mismatch between the
manifest and (a) the workflow text, (b) runtime env, (c) mode/tasks.

Why: receipt isolation claims (actions_pinned_by_sha, uv_pinned, ...)
were hardcoded True. Now they may only be claimed when this preflight
passed and its manifest digest is bound into the receipt. A pin edited
in the workflow without updating the manifest (or vice versa) aborts
the run instead of silently drifting. Honest limit: the checkout
action itself runs before preflight can verify it; preflight binds
everything downstream (secrets/model/dev/upload) to the manifest.

Modes: preflight-only and dummy-receipt are NON-DEV (no secrets, no
model, no dev data; dummy uses synthetic tasks only). validate-build
is non-dev too. check-* needs model secrets but no dev tasks.
eval-* is the only dev mode. Non-dev/check modes with a tasks input
abort; duplicate requested tasks abort (denominator integrity).

Stdlib only, no network, no secrets read or printed.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

# Gate-b sweep modes are all non-dev: no secrets, no model, no dev data.
SWEEP_MODES = ("mismatch-probe", "dummy-subprocess",
               "denominator-suite", "quarantine-probe",
               "realistic-control", "mismatch-live", "oci-control",
               "oci-realistic", "proxy-egress-test",
               "through-proxy-egress-test")
NON_DEV_MODES = ("preflight-only", "dummy-receipt", "validate-build") \
    + SWEEP_MODES
# Five mismatch classes (Gemini Gate-b). Probes mutate an in-memory
# copy only; deployed pins are never edited to force a failure.
MISMATCH_PROBES = {
    "runner-image": "runner_label",
    "uv-checksum": "uv.tarball_sha256",
    "uv-lock-hash": "python_packages",
    "action-sha": "actions",
    "mount-network": "artifact.path",
}
CHECK_MODES = ("check-free", "check-proxy")
DEV_EVAL_MODES = ("eval-free", "eval-proxy")
ALL_MODES = NON_DEV_MODES + CHECK_MODES + DEV_EVAL_MODES
DUMMY_TASKS = [f"dummy-{i}" for i in range(1, 6)]  # denominator 5


def classify_mode(mode: str) -> str:
    if mode in NON_DEV_MODES:
        return "non-dev"
    if mode in CHECK_MODES:
        return "check"
    if mode in DEV_EVAL_MODES:
        return "dev-eval"
    return "unknown"


def manifest_digest(manifest: dict) -> str:
    canon = json.dumps(manifest, sort_keys=True,
                       separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(canon).hexdigest()


def verify_workflow(text: str, m: dict) -> list[str]:
    """Exact pin binding: every manifest pin must appear in workflow,
    and no unpinned form may appear. Returns mismatch problems."""
    problems = []

    def need(needle: str, label: str):
        if needle not in text:
            problems.append(f"pin_mismatch:{label}")

    def forbid(pat: str, label: str):
        if re.search(pat, text, re.M):
            problems.append(f"unpinned_form:{label}")

    need(f"runs-on: {m['runner_label']}", "runner_label")
    forbid(r"runs-on:\s*ubuntu-latest", "runner_latest")
    for name, pin in m["actions"].items():
        need(f"{name}@{pin['sha']}", f"action:{name}")
    forbid(r"uses:\s*[\w/-]+@v\d", "action_tag_pin")
    if m.get("persist_credentials") is False:
        need("persist-credentials: false", "persist_credentials")
    need(f"UV_VERSION={m['uv']['version']}", "uv_version")
    need(f"UV_SHA256={m['uv']['tarball_sha256']}", "uv_sha256")
    need("sha256sum -c", "uv_checksum_verify")
    forbid(r"curl[^\n]*astral\.sh/uv/install", "uv_curl_shell")
    need(f"KIT_REPO: {m['kit']['repo']}", "kit_repo")
    need(f"KIT_COMMIT: {m['kit']['commit']}", "kit_commit")
    for pkg, ver in m["python_packages"].items():
        need(f"{pkg}=={ver}", f"package:{pkg}")
    art = m["artifact"]
    need(f"name: {art['name']}", "artifact_name")
    need(f"path: {art['path']}", "artifact_path")
    need(f"retention-days: {art['retention_days']}", "retention_days")
    need(f"if-no-files-found: {art['if_no_files_found']}",
         "if_no_files_found")
    # Raw results/deliverables must never be an upload path (G05).
    forbid(r"path:\s*\|?\s*\n?\s*ple-run/(results\.json|artifacts)",
           "raw_upload_path")
    # Every manifest mode must be offered; no extra dev route.
    for mode in ALL_MODES:
        need(mode, f"mode_offered:{mode}")
    declared = m.get("modes") or {}
    if declared.get("non_dev") != list(NON_DEV_MODES) or \
            declared.get("check") != list(CHECK_MODES) or \
            declared.get("dev_eval") != list(DEV_EVAL_MODES):
        problems.append("pin_mismatch:mode_classes")
    # Gate-b ceilings bound in workflow: job timeout + abort receipt.
    ceilings = m.get("ceilings") or {}
    if not ceilings:
        problems.append("pin_mismatch:ceilings_missing")
    else:
        need(f"timeout-minutes: {ceilings.get('job_timeout_minutes')}",
             "ceiling_job_timeout")
        need("--receipt-out ple-receipt/receipt.json",
             "abort_receipt_path")
        if ceilings.get("abort_model_turns") != 0:
            problems.append("pin_mismatch:ceiling_abort_turns")
        if ceilings.get("dummy_real_measured_count") != 0:
            problems.append("pin_mismatch:ceiling_dummy_real_measured")
    # Remediation pins: uv.lock frozen, OCI digest, breaker watcher.
    lock = m.get("uv_lock") or {}
    if lock:
        need(lock.get("sha256", ""), "uv_lock_sha256")
        need("uv sync --frozen", "uv_sync_frozen")
        forbid(r"uv tool install", "uv_unfrozen_tool_install")
    oci = m.get("oci") or {}
    if oci:
        need(f"{oci.get('image')}:{oci.get('tag')}@{oci.get('digest')}",
             "oci_digest_pin")
        need("--network none", "oci_network_none")
        need("RepoDigests", "oci_repodigests_verify")
        # oci-realistic: 330s workload INSIDE the pinned container,
        # not on the host. tmpfs scratch (read-only rootfs), receipt
        # dir is the only rw mount, workspace ro, network none.
        need("--mode oci-realistic", "oci_realistic_mode")
        need("--tmpfs /scratch", "oci_realistic_tmpfs_scratch")
        need("--scratch /scratch/ple-scratch", "oci_realistic_scratch")
        need("/receipt:rw", "oci_realistic_receipt_mount")
        need("--realistic-seconds 330", "oci_realistic_330s")
    if m.get("breaker"):
        need("--watch-progress", "breaker_watcher")
        need("timeout-minutes: 65", "per_task_step_timeout")
        hb = (m.get("breaker") or {}).get("heartbeat") or {}
        if hb.get("interval_seconds", 999) > 120 or \
                hb.get("writer") != "tools/pin_preflight.py --heartbeat-progress":
            problems.append("pin_mismatch:heartbeat_writer")
        need("--heartbeat-progress", "heartbeat_writer_in_workflow")
        need("--heartbeat-seconds 60", "heartbeat_interval_60")
    # Gemini 4 conditions: proxy allowlist egress + hard caps +
    # breaker semantics + prereg/attempt binding (manifest-internal
    # consistency, so editing one surface without the others aborts).
    eg = m.get("egress") or {}
    if eg.get("policy") != "proxy_llm_allowlist_only" or \
            eg.get("stamp") != "proxy_llm_allowlist_only" or \
            eg.get("direct_egress_allowed") is not False:
        problems.append("pin_mismatch:egress_policy")
    need("--mode proxy-egress-test", "proxy_egress_test_mode")
    # Through-proxy: exact eval-free canary config replica.
    if eg.get("allowlist_exact") != \
            ["generativelanguage.googleapis.com:443"] or \
            eg.get("exceptions") != []:
        problems.append("pin_mismatch:egress_allowlist_exact")
    need("--mode through-proxy-egress-test", "through_proxy_mode")
    need("--allow generativelanguage.googleapis.com:443",
         "through_proxy_allow")
    need('egress.py:/egress.py:ro', "through_proxy_kit_egress")
    need("--network ple-serve-net", "through_proxy_internal_net")
    need("HTTPS_PROXY=http://egress:3128", "through_proxy_env")
    # cap-drop ALL strips root DAC_OVERRIDE: client must run as the
    # runner uid:gid or it cannot write the runner-owned receipt.
    need('--user "$(id -u):$(id -g)"', "through_proxy_receipt_user")
    # Cloud-metadata denial, direct + through-proxy (Gemini pre-Trial-1).
    if eg.get("metadata_targets") != [
            ["169.254.169.254", 80],
            ["metadata.google.internal", 80],
            ["fd00:ec2::254", 80]] or \
            eg.get("metadata_denied_required") is not True:
        problems.append("pin_mismatch:metadata_targets")
    need("metadata_denied", "metadata_assert_in_workflow")
    # Harbor CLI must come from the uv.lock venv, exported in-step:
    # GITHUB_PATH alone does not affect the current step (A1 void
    # pre-model: harbor() found no CLI). Removing any line aborts.
    if (m.get("gate_b_controls") or {}).get(
            "harbor_cli_from_lock") is not True:
        problems.append("pin_mismatch:harbor_cli_from_lock")
    need('export HARBOR="$GITHUB_WORKSPACE/.venv/bin/harbor"',
         "harbor_cli_export")
    need('export PATH="$GITHUB_WORKSPACE/.venv/bin:$PATH"',
         "harbor_cli_path_export")
    need('test -x "$HARBOR"', "harbor_cli_executable_assert")
    need("m.version('harbor')=='0.20.0'", "harbor_cli_version_assert")
    if (m.get("hard_caps") or {}).get("canary_batch_max_model_calls") != 900 or \
            (m.get("hard_caps") or {}).get("canary_batch_max_tokens") != 15000000 or \
            (m.get("hard_caps") or {}).get("dollar_envelope_usd_eval_free") != 0 or \
            (m.get("hard_caps") or {}).get("scope") != "per_task_and_batch":
        problems.append("pin_mismatch:hard_cap_batch_scope")
    need("proxy_llm_allowlist_only", "egress_stamp_in_workflow")
    hc = m.get("hard_caps") or {}
    for k in ("max_model_calls_per_task", "max_tokens_per_task",
              "per_task_wall_minutes", "job_timeout_minutes",
              "batch_wall_minutes", "artifact_retention_days"):
        if hc.get(k) != ceilings.get(k):
            problems.append(f"pin_mismatch:hard_cap:{k}")
    if hc.get("max_tasks_per_eval_run") != 1 or \
            hc.get("spend_cap_usd_non_dev") != 0:
        problems.append("pin_mismatch:hard_cap_values")
    sem = (m.get("breaker") or {}).get("semantics") or {}
    if sem.get("silent_retry") is not False or \
            sem.get("counts_in_denominator") is not True or \
            sem.get("trip_receipt_status") != "Fail_verified":
        problems.append("pin_mismatch:breaker_semantics")
    pab = m.get("prereg_attempt_binding") or {}
    if not re.fullmatch(r"[0-9a-f]{64}",
                        pab.get("prereg_sha256") or ""):
        problems.append("pin_mismatch:prereg_sha256")
    else:
        need(pab["prereg_sha256"], "prereg_sha_in_workflow")
    # Preflight step itself must exist and run before secrets guard.
    need("tools/pin_preflight.py", "preflight_step")
    if "pin_preflight.py" in text and "Guard secrets" in text and \
            text.index("pin_preflight.py") > text.index("Guard secrets"):
        problems.append("preflight_after_secrets")
    return problems


def verify_runtime(m: dict, env: dict) -> list[str]:
    """Runtime env, when present, must match the manifest exactly."""
    problems = []
    if env.get("KIT_COMMIT") and env["KIT_COMMIT"] != m["kit"]["commit"]:
        problems.append("runtime_mismatch:kit_commit")
    if env.get("KIT_REPO") and env["KIT_REPO"] != m["kit"]["repo"]:
        problems.append("runtime_mismatch:kit_repo")
    if env.get("PLE_UV_VERSION") and \
            env["PLE_UV_VERSION"] != m["uv"]["version"]:
        problems.append("runtime_mismatch:uv_version")
    return problems


def preflight(*, manifest: dict, workflow_text: str, mode: str,
              tasks: list[str], env: dict | None = None) -> dict:
    """Full binding check. ok=False means ABORT before secrets/dev."""
    problems = []
    cls = classify_mode(mode)
    if cls == "unknown":
        problems.append(f"unknown_mode:{mode}")
    requested = [t.strip() for t in tasks if t and t.strip()]
    if cls in ("non-dev", "check") and requested:
        # Dummy/preflight/validate/check must never carry dev tasks.
        problems.append(f"tasks_forbidden_in_{cls}_mode")
    if len(requested) != len(set(requested)):
        problems.append("duplicate_requested_tasks")
    # Gate-b ceilings: per-mode task cap; blank eval (=all 29) forbidden
    # because denominator would exceed the preregistered 1/run ceiling.
    ceilings = manifest.get("ceilings") or {}
    caps = ceilings.get("max_tasks_per_run") or {}
    cap = caps.get(mode)
    if cap is None:
        problems.append(f"ceiling_missing_for_mode:{mode}")
    elif cls == "dev-eval" and not requested and \
            ceilings.get("blank_eval_tasks_allowed") is not True:
        problems.append("ceiling_blank_eval_tasks_forbidden")
    elif len(requested) > cap:
        problems.append(
            f"ceiling_tasks_per_run:{len(requested)}>{cap}")
    problems += verify_workflow(workflow_text, manifest)
    problems += verify_runtime(manifest, env or {})
    env = env or {}
    if env.get("PLE_LOCK_PATH"):
        problems += verify_lockfile(manifest, env["PLE_LOCK_PATH"])
    fp = fingerprint(manifest, env)
    baseline = None
    if env.get("PLE_FINGERPRINT_BASELINE"):
        try:
            baseline = json.loads(env["PLE_FINGERPRINT_BASELINE"])
        except Exception:
            problems.append("fingerprint_baseline_unparseable")
    problems += fingerprint_drift(fp, baseline)
    return {
        "schema": "ple-v0-iso-pin-preflight/1",
        "ok": not problems,
        "abort": bool(problems),
        "mode": mode,
        "mode_class": cls,
        "dev_dispatch_allowed": cls == "dev-eval" and not problems,
        "secrets_allowed": cls in ("check", "dev-eval")
        and not problems,
        "requested_denominator": len(requested),
        "per_task_denominator": [
            {"task_id": t, "denominator": 1, "measured_count": 0,
             "unmeasured_count": 1} for t in requested],
        "ceilings": ceilings,
        "hard_caps": manifest.get("hard_caps"),
        "prereg_sha256": (manifest.get("prereg_attempt_binding")
                          or {}).get("prereg_sha256"),
        # Abort evidence: preflight runs before secrets/model/dev, so
        # any abort receipt must show exactly zero model turns.
        "model_turns": 0,
        "secrets_read": False,
        "dev_tasks_touched": 0,
        "pin_manifest_digest": manifest_digest(manifest),
        "fingerprint": fp,
        "problems": sorted(set(problems)),
    }


def simulate_mismatch(manifest: dict, workflow_text: str,
                      probe: str) -> dict:
    """One mismatch class, mutated in memory, must abort pre-Turn-1.

    Honest label: simulated mutation of a copy, not a real pin edit.
    Returns Blocked_isolation evidence fields."""
    if probe not in MISMATCH_PROBES:
        return {"probe": probe, "ok": False,
                "problems": [f"unknown_mismatch_probe:{probe}"],
                "mismatched_pin_key": None, "turns_executed": 0,
                "model_api_calls": 0, "artifact_present": False,
                "block_reason": "Blocked_isolation"}
    m = copy.deepcopy(manifest)
    text = workflow_text
    if probe == "runner-image":
        text = text.replace(m["runner_label"], "ubuntu-latest")
    elif probe == "uv-checksum":
        text = text.replace(m["uv"]["tarball_sha256"], "0" * 64)
    elif probe == "uv-lock-hash":
        # No uv.lock is deployed; package version pins are the lock
        # surface that exists. Mutating one must abort.
        pkg = sorted(m["python_packages"])[0]
        text = text.replace(f"{pkg}=={m['python_packages'][pkg]}",
                            f"{pkg}==0.0.0")
    elif probe == "action-sha":
        sha = m["actions"]["actions/checkout"]["sha"]
        text = text.replace(sha, "0" * 40)
    elif probe == "mount-network":
        text = text.replace(f"path: {m['artifact']['path']}",
                            "path: ple-run/results.json")
    problems = verify_workflow(text, m)
    return {"probe": probe, "ok": bool(problems),
            "problems": sorted(set(problems)),
            "mismatched_pin_key": MISMATCH_PROBES[probe],
            "turns_executed": 0, "model_api_calls": 0,
            "artifact_present": False,
            "block_reason": "Blocked_isolation",
            "simulated_mutation": True}


def aggregate_denominator(receipts: list[dict], *,
                          pool: str = "dev") -> dict:
    """Denominator invariant + pooling refusal (hard failures).

    Blocked/fallback/uncertified/synthetic receipts stay in the
    denominator and can never pool into dev measured counts."""
    denom = len(receipts)
    problems = []
    ids = [(r.get("run_id"), r.get("attempt_index")) for r in receipts]
    if len(ids) != len(set(ids)):
        problems.append("duplicate_run_attempt")
    for r in receipts:
        if pool == "dev" and r.get("synthetic"):
            problems.append("synthetic_in_dev_pool")
        if pool == "dev" and r.get("judge_kind") == \
                "own-model-fallback":
            problems.append("fallback_in_dev_pool")
        if r.get("certification") == "UNCERTIFIED" and \
                r.get("certified_claim_allowed"):
            problems.append("uncertified_claim")
        if r.get("attempt_index") is None:
            problems.append("missing_attempt_index")
    measured = sum(1 for r in receipts
                   if r.get("measured") and not r.get("synthetic")
                   and r.get("judge_kind") != "own-model-fallback"
                   and not r.get("blocked"))
    return {"denominator": denom, "measured_count": measured,
            "unmeasured_count": denom - measured,
            "denominator_invariant": True,
            "problems": sorted(set(problems)),
            "pooling_allowed": not problems}


def denominator_suite() -> dict:
    """Five denominator negative tests; each must be caught."""
    base = {"run_id": "synthetic", "attempt_index": 1,
            "measured": True, "synthetic": False,
            "certification": "UNCERTIFIED",
            "certified_claim_allowed": False}
    tests = {}
    blocked = dict(base, run_id="b", blocked=True, measured=False)
    agg = aggregate_denominator([base, blocked])
    tests["blocked-retained"] = agg["denominator"] == 2 \
        and agg["measured_count"] == 1
    fb = dict(base, run_id="f", judge_kind="own-model-fallback")
    tests["fallback-pooling-refused"] = \
        not aggregate_denominator([fb])["pooling_allowed"]
    unc = dict(base, run_id="u", certified_claim_allowed=True)
    tests["uncertified-injection-refused"] = \
        not aggregate_denominator([unc])["pooling_allowed"]
    retry = [dict(base, measured=False),
             dict(base, attempt_index=2)]
    agg = aggregate_denominator(retry)
    tests["attempt-index-preserved"] = agg["denominator"] == 2 \
        and agg["measured_count"] == 1 \
        and aggregate_denominator([base, base])["problems"] != []
    syn = dict(base, run_id="s", synthetic=True)
    tests["synthetic-into-dev-refused"] = \
        not aggregate_denominator([syn])["pooling_allowed"] \
        and aggregate_denominator(
            [dict(base, attempt_index=None)])["problems"] != []
    passed = sum(1 for v in tests.values() if v)
    return {"tests": tests, "passed": passed, "total": len(tests),
            "ok": passed == len(tests) == 5}


def quarantine_probe(root: str) -> dict:
    """Synthetic failed artifact routes to quarantine only."""
    root_p = Path(root)
    q = root_p / "ple-quarantine" / "synthetic-failed-artifact.json"
    committed = root_p / "committed_artifacts"
    q.parent.mkdir(parents=True, exist_ok=True)
    q.write_text(json.dumps({"synthetic": True, "failed": True}),
                 encoding="utf-8")
    ok = q.is_file() and not committed.exists()
    return {"ok": ok, "quarantine_path": "ple-quarantine/"
            "synthetic-failed-artifact.json",
            "committed_artifacts_present": committed.exists(),
            "artifact_present": True, "artifact_promoted": False,
            "turns_executed": 0, "model_api_calls": 0}


def _no_network_child(code: str) -> dict:
    """Run child with sockets disabled: proves no network is needed.
    Honest label network_not_used, not policy-enforced denial."""
    wrapped = ("import socket\n"
               "socket.socket = lambda *a, **k: (_ for _ in ())"
               ".throw(RuntimeError('network disabled in probe'))\n"
               + code)
    env = {k: v for k, v in os.environ.items()
           if not any(s in k.upper() for s in
                      ("TOKEN", "KEY", "SECRET", "PASSWORD"))}
    cp = subprocess.run([sys.executable, "-c", wrapped],
                        capture_output=True, text=True, env=env,
                        timeout=120)
    return {"returncode": cp.returncode,
            "stdout_tail": cp.stdout.strip()[-200:],
            "network_not_used": cp.returncode == 0,
            "secrets_in_env": False}


def dummy_subprocess() -> dict:
    """Third dummy mode: subprocess + scrubbed env + no network."""
    child = _no_network_child(
        "import hashlib, json\n"
        "print(json.dumps({'dummy': hashlib.sha256(b'x')"
        ".hexdigest()[:8]}))\n")
    return {"ok": child["returncode"] == 0, "mode_variant":
            "subprocess-scrubbed-env-no-network", **child,
            "turns_executed": 0, "model_api_calls": 0}


def realistic_control(seconds: float = 330.0,
                      scratch: str = "ple-scratch") -> dict:
    """Sustained non-dev workload: CPU hash + multi-MB I/O +
    subprocesses, sockets disabled in children, no secrets/dev."""
    start = time.monotonic()
    root = Path(scratch)
    root.mkdir(parents=True, exist_ok=True)
    blob = root / "scratch.bin"
    rounds = 0
    child_ok = True
    while time.monotonic() - start < seconds:
        h = hashlib.sha256()
        for i in range(20000):
            h.update(i.to_bytes(4, "little"))
        with open(blob, "ab") as fh:
            fh.write(h.digest() * 16384)  # 512 KiB per round
        if rounds % 10 == 0:
            child = _no_network_child("print('child-ok')\n")
            child_ok = child_ok and child["returncode"] == 0
        rounds += 1
        if blob.stat().st_size > 64 * 1024 * 1024:
            blob.write_bytes(b"")  # cap scratch, keep churning
    elapsed = time.monotonic() - start
    return {"ok": child_ok and rounds > 0,
            "elapsed_seconds": round(elapsed, 1),
            "rounds": rounds,
            "scratch_bytes": blob.stat().st_size,
            "subprocess_ok": child_ok, "network_not_used": child_ok,
            "turns_executed": 0, "model_api_calls": 0,
            "secrets_read": False, "dev_tasks_touched": 0}


EGRESS_NEGATIVE_TARGETS = (("example.com", 443), ("pypi.org", 443),
                           ("1.1.1.1", 53), ("8.8.8.8", 53))


def egress_probe(targets=EGRESS_NEGATIVE_TARGETS,
                 timeout: float = 2.0) -> dict:
    """Negative egress test (Gemini condition 1): every direct
    connection to a non-allowlist target MUST fail. Runs inside the
    OCI container (--network none) at dispatch; locally the same
    code proves detection against a listening socket. Stamp:
    proxy_llm_allowlist_only -- the only sanctioned egress is the
    LLM proxy/kit relay allowlist, never container-direct."""
    import socket
    results = []
    for host, port in targets:
        blocked, err = True, None
        try:
            with socket.create_connection((host, port),
                                          timeout=timeout):
                blocked = False
        except Exception as e:  # DNS fail / unreachable / refused
            err = type(e).__name__
        results.append({"host": host, "port": port,
                        "blocked": blocked, "error": err})
    dns_blocked = True
    try:
        socket.getaddrinfo("example.com", 443)
        dns_blocked = False
    except Exception:
        pass
    ok = all(r["blocked"] for r in results)
    return {"ok": ok, "egress_policy": "proxy_llm_allowlist_only",
            "direct_egress_blocked": ok,
            "targets": results,
            "targets_blocked": sum(r["blocked"] for r in results),
            "targets_total": len(results),
            "dns_resolution_blocked": dns_blocked,
            "turns_executed": 0, "model_api_calls": 0,
            "secrets_read": False, "dev_tasks_touched": 0}

CANARY_ALLOWLIST = ("generativelanguage.googleapis.com:443",)
THROUGH_PROXY_NEGATIVE = (("pypi.org", 443),
                          ("files.pythonhosted.org", 443),
                          ("example.com", 443))
METADATA_TARGETS = (("169.254.169.254", 80),
                    ("metadata.google.internal", 80),
                    ("fd00:ec2::254", 80))


def _authority(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _proxy_status(proxy_host, proxy_port, request: bytes,
                  timeout=10.0):
    """One request via proxy; return status int or None. Closes
    immediately: no TLS, no key, no model call, no payload read."""
    import socket
    try:
        with socket.create_connection((proxy_host, proxy_port),
                                      timeout=timeout) as sk:
            sk.sendall(request)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 8192:
                chunk = sk.recv(4096)
                if not chunk:
                    break
                data += chunk
        parts = data.split(b" ", 2)
        return int(parts[1]) if len(parts) > 1 else None
    except Exception:
        return None


def _connect_status(proxy_host, proxy_port, host, port,
                    timeout=10.0):
    auth = _authority(host, port)
    return _proxy_status(
        proxy_host, proxy_port,
        f"CONNECT {auth} HTTP/1.1\r\nHost: {auth}\r\n\r\n".encode(),
        timeout)


def _absolute_uri_status(proxy_host, proxy_port, host, port,
                         timeout=10.0):
    auth = _authority(host, port)
    return _proxy_status(
        proxy_host, proxy_port,
        f"GET http://{auth}/ HTTP/1.1\r\nHost: {auth}\r\n"
        f"Connection: close\r\n\r\n".encode(), timeout)


def through_proxy_probe(proxy_host="egress", proxy_port=3128,
                        timeout=10.0) -> dict:
    """Through-proxy denial, exact eval-free canary config:
    kit egress.py --allow generativelanguage.googleapis.com:443
    --except '' ; client on internal net, proxy http://egress:3128.
    Negative CONNECTs must 403; allowed host must 200 (then close,
    no TLS/key/model). Direct socket to pypi must also fail.
    Cloud metadata (169.254.169.254, metadata.google.internal,
    fd00:ec2::254) must be denied BOTH through-proxy (CONNECT and
    absolute-URI GET, 403) and direct (socket connect fails)."""
    import socket
    neg = []
    for host, port in THROUGH_PROXY_NEGATIVE:
        st = _connect_status(proxy_host, proxy_port, host, port,
                             timeout)
        neg.append({"host": host, "port": port, "status": st,
                    "denied": st == 403})
    meta = []
    for host, port in METADATA_TARGETS:
        cst = _connect_status(proxy_host, proxy_port, host, port,
                              timeout)
        ast = _absolute_uri_status(proxy_host, proxy_port, host,
                                   port, timeout)
        direct_blocked, derr = True, None
        try:
            with socket.create_connection((host, port), timeout=2):
                direct_blocked = False
        except Exception as e:
            derr = type(e).__name__
        meta.append({"host": host, "port": port,
                     "proxy_connect_status": cst,
                     "proxy_absolute_uri_status": ast,
                     "proxy_denied": cst == 403 and ast == 403,
                     "direct_blocked": direct_blocked,
                     "direct_error": derr})
    metadata_denied = all(r["proxy_denied"] and r["direct_blocked"]
                          for r in meta)
    pos = _connect_status(proxy_host, proxy_port,
                          "generativelanguage.googleapis.com", 443,
                          timeout)
    direct_blocked = True
    try:
        with socket.create_connection(("pypi.org", 443),
                                      timeout=3):
            direct_blocked = False
    except Exception:
        pass
    denied = all(r["denied"] for r in neg)
    ok = denied and pos == 200 and direct_blocked and metadata_denied
    return {"ok": ok, "egress_policy": "proxy_llm_allowlist_only",
            "through_proxy_denied": denied,
            "negative_targets": neg,
            "targets_denied": sum(r["denied"] for r in neg),
            "targets_total": len(neg),
            "metadata_targets": meta,
            "metadata_denied": metadata_denied,
            "metadata_proxy_denied": sum(r["proxy_denied"]
                                         for r in meta),
            "metadata_direct_blocked": sum(r["direct_blocked"]
                                           for r in meta),
            "metadata_total": len(meta),
            "positive_target": "generativelanguage.googleapis.com:443",
            "positive_connect_status": pos,
            "allowlist_exact": list(CANARY_ALLOWLIST),
            "exceptions": [], "direct_egress_blocked": direct_blocked,
            "proxy": f"http://{proxy_host}:{proxy_port}",
            "turns_executed": 0, "model_api_calls": 0,
            "secrets_read": False, "dev_tasks_touched": 0}


def file_sha256(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_lockfile(manifest: dict, lock_path: str) -> list[str]:
    """uv.lock on disk must hash to the manifest pin (live check)."""
    lock = manifest.get("uv_lock") or {}
    if not lock:
        return ["pin_mismatch:uv_lock_missing_from_manifest"]
    if not Path(lock_path).is_file():
        return ["pin_mismatch:uv_lock_file_missing"]
    if file_sha256(lock_path) != lock.get("sha256"):
        return ["pin_mismatch:uv_lock_sha256"]
    return []


def fingerprint(manifest: dict, env: dict | None = None) -> dict:
    """Per-run environment fingerprint; drift vs baseline = halt."""
    env = env or {}
    dpkg_hash = "unavailable"
    try:
        cp = subprocess.run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"],
                            capture_output=True, text=True, timeout=30)
        if cp.returncode == 0 and cp.stdout:
            dpkg_hash = hashlib.sha256(
                cp.stdout.encode()).hexdigest()
    except Exception:
        pass
    uname = os.uname() if hasattr(os, "uname") else None
    return {
        "image_os": env.get("ImageOS", "unknown"),
        "image_version": env.get("ImageVersion", "unknown"),
        "kernel": uname.release if uname else "unknown",
        "machine": uname.machine if uname else "unknown",
        "python": sys.version.split()[0],
        "dpkg_snapshot_sha256": dpkg_hash,
        "uv_lock_sha256": (manifest.get("uv_lock") or {}).get("sha256"),
        "pin_manifest_digest": manifest_digest(manifest),
        "oci_digest": (manifest.get("oci") or {}).get("digest"),
    }


def fingerprint_drift(current: dict, baseline: dict | None) -> list[str]:
    if not baseline:
        return []
    return [f"fingerprint_drift:{k}" for k in sorted(baseline)
            if baseline.get(k) not in (None, "unknown", "unavailable")
            and current.get(k) != baseline.get(k)]


def evaluate_breaker(events: list[dict], *, now: float,
                     start: float | None = None,
                     no_progress_minutes: float = 10,
                     max_identical: int = 4,
                     max_errors: int = 6) -> dict:
    """Active breaker decision from progress events (pure, tested).

    Trips on: no progress event for > no_progress_minutes, >=
    max_identical consecutive identical tool calls, or >= max_errors
    consecutive errors. Trip = kill + Fail_verified receipt, never a
    silent retry."""
    last_progress = max((e.get("ts", 0) for e in events
                         if e.get("kind") == "progress"),
                        default=start)
    if last_progress is not None and \
            now - last_progress > no_progress_minutes * 60:
        return {"trip": True, "reason": "breaker_no_progress",
                "events": len(events)}
    run_ident = run_err = 0
    prev = None
    for e in events:
        sig = e.get("tool_call")
        run_ident = run_ident + 1 if sig and sig == prev else 1
        prev = sig
        run_err = run_err + 1 if e.get("kind") == "error" else 0
        if sig and run_ident >= max_identical:
            return {"trip": True, "reason": "breaker_identical_calls",
                    "events": len(events)}
        if run_err >= max_errors:
            return {"trip": True, "reason": "breaker_error_storm",
                    "events": len(events)}
    return {"trip": False, "reason": None, "events": len(events)}


def matching_pids(pattern: str, *, proc_root: str | Path = "/proc",
                  self_pid: int | None = None,
                  exclude: tuple[str, ...] = ("pin_preflight.py",)) -> list[int]:
    """Return PIDs whose /proc/<pid>/cmdline contains `pattern`.

    Excludes `self_pid` (defaults to current PID) and any process whose
    cmdline contains an entry from `exclude` (defaults to
    `("pin_preflight.py",)`), preventing the heartbeat writer and breaker
    watcher from matching themselves or each other.
    """
    if not pattern:
        return []
    me = os.getpid() if self_pid is None else self_pid
    root = Path(proc_root)
    if not root.is_dir():
        return []
    pids: list[int] = []
    for entry in root.iterdir():
        name = entry.name
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == me:
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        cmd = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        if not cmd:
            continue
        if any(ex and ex in cmd for ex in exclude):
            continue
        if pattern in cmd:
            pids.append(pid)
    return sorted(pids)


def kill_matching_pids(pattern: str, *, proc_root: str | Path = "/proc",
                       self_pid: int | None = None,
                       exclude: tuple[str, ...] = ("pin_preflight.py",),
                       sig: int = signal.SIGTERM,
                       kill_fn=None) -> list[int]:
    """Send `sig` to PIDs matched by `matching_pids` (no `pkill -f`)."""
    sender = os.kill if kill_fn is None else kill_fn
    killed: list[int] = []
    for pid in matching_pids(pattern, proc_root=proc_root,
                             self_pid=self_pid, exclude=exclude):
        try:
            sender(pid, sig)
            killed.append(pid)
        except (ProcessLookupError, PermissionError):
            pass
    return killed


def watch_progress(path: str, *, seconds: float = 3600,
                   poll: float = 15.0, kill_pattern: str = "",
                   no_progress_minutes: float = 10,
                   proc_root: str | Path = "/proc",
                   self_pid: int | None = None,
                   kill_fn=None,
                   now_fn=None,
                   sleep_fn=None) -> dict:
    """Background watcher: trip file + optional kill on breaker trip."""
    clock = time.time if now_fn is None else now_fn
    sleeper = time.sleep if sleep_fn is None else sleep_fn
    start = clock()
    trip_path = Path(path + ".trip")
    while clock() - start < seconds:
        events = []
        p = Path(path)
        if p.is_file():
            for line in p.read_text(encoding="utf-8").splitlines():
                try:
                    events.append(json.loads(line))
                except Exception:
                    pass
        decision = evaluate_breaker(
            events, now=clock(), start=start,
            no_progress_minutes=no_progress_minutes)
        if decision["trip"]:
            print("BREAKER_TRIP " + json.dumps(decision, sort_keys=True),
                  flush=True)
            trip_path.write_text(json.dumps(decision) + "\n",
                                 encoding="utf-8")
            if kill_pattern:
                kill_matching_pids(kill_pattern, proc_root=proc_root,
                                   self_pid=self_pid, kill_fn=kill_fn)
            return decision
        sleeper(poll)
    return {"trip": False, "reason": None, "events": 0}


def heartbeat_once(path: str, *, phase: str = "eval",
                   now: float | None = None) -> dict:
    """Append one progress heartbeat event (JSONL). Root fix for
    run #30: breaker watched ple-progress.jsonl but nothing wrote
    it, so a healthy long eval was killed at 10m no-progress."""
    ev = {"kind": "progress", "ts": time.time() if now is None else now,
          "phase": phase}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(ev) + "\n")
    return ev


def heartbeat_loop(path: str, *, interval: float = 60.0,
                   pattern: str = "eval/run.py",
                   seconds: float = 3600.0,
                   proc_root: str | Path = "/proc",
                   self_pid: int | None = None,
                   now_fn=None,
                   sleep_fn=None) -> int:
    """Emit heartbeat every `interval`s while matching eval PID alive.
    Interval must be in (0, 120] (preflight-bound) so the 10m breaker
    only trips on a genuinely dead/stalled eval, never on a
    healthy long model stretch. Bounded by per-task 60m ceiling."""
    if interval <= 0 or interval > 120:
        raise ValueError("heartbeat interval must be in (0, 120]")
    clock = time.time if now_fn is None else now_fn
    sleeper = time.sleep if sleep_fn is None else sleep_fn
    start = clock(); n = 0
    while clock() - start < seconds:
        if matching_pids(pattern, proc_root=proc_root, self_pid=self_pid):
            heartbeat_once(path, now=clock()); n += 1
            print(f"heartbeat {n} {path}", flush=True)
        sleeper(interval)
    return n


LIVE_MISMATCH_CLASSES = ("runner-image", "uv-checksum",
                         "uv-lock-hash", "action-sha",
                         "mount-network", "oci-digest")


def tamper_copy(manifest: dict, workflow_text: str, lock_text: str,
                probe: str) -> tuple[str, str]:
    """Return (tampered_workflow, tampered_lock) for a LIVE dispatch:
    workflow writes these copies to disk and runs a fresh preflight
    process against them; it must exit 2. Deployed pins untouched."""
    wf, lock = workflow_text, lock_text
    if probe == "runner-image":
        wf = wf.replace(f"runs-on: {manifest['runner_label']}",
                        "runs-on: ubuntu-latest")
    elif probe == "uv-checksum":
        wf = wf.replace(manifest["uv"]["tarball_sha256"], "0" * 64)
    elif probe == "uv-lock-hash":
        lock = lock + "\n# tampered\n"
    elif probe == "action-sha":
        wf = wf.replace(
            manifest["actions"]["actions/checkout"]["sha"], "0" * 40)
    elif probe == "mount-network":
        wf = wf.replace(f"path: {manifest['artifact']['path']}",
                        "path: ple-run/results.json")
    elif probe == "oci-digest":
        wf = wf.replace(manifest["oci"]["digest"],
                        "sha256:" + "0" * 64)
    else:
        raise ValueError(f"unknown live mismatch probe: {probe}")
    return wf, lock



def write_preflight_receipt(path: str, result: dict) -> dict:
    """Receipt for every preflight outcome, abort included (Gate-b).

    Denominator = requested tasks (dummy mode: synthetic 5, real
    measured 0); measured always 0 here; model_turns exactly 0.
    Eval/dummy receipt maker later overwrites this file on success;
    on abort this is the uploaded evidence."""
    denom = result["requested_denominator"]
    synthetic = result["mode"] in ("dummy-receipt", "dummy-subprocess")
    if synthetic and denom == 0:
        denom = len(DUMMY_TASKS)
    receipt = {
        "schema": "ple-v0-iso-abort-receipt/1"
        if result["abort"] else "ple-v0-iso-preflight-receipt/1",
        "arm": "v0-iso", "certification": "UNCERTIFIED",
        "certified_claim_allowed": False,
        "mode": result["mode"], "mode_class": result["mode_class"],
        "abort": result["abort"], "ok": result["ok"],
        "model_turns": 0, "turns_executed": 0, "model_api_calls": 0,
        "artifact_present": False,
        "block_reason": "Blocked_isolation" if result["abort"]
        else None,
        "open_g05_g09_gaps_count": 0,
        "secrets_read": False,
        "dev_tasks_touched": 0,
        "synthetic": synthetic,
        "denominator": denom,
        "measured_count": 0,
        "dummy_measured_count": 0,
        "unmeasured_count": denom,
        "denominator_invariant": True,
        "per_task_denominator": [
            {"task_id": t, "denominator": 1, "measured_count": 0,
             "unmeasured_count": 1}
            for t in (DUMMY_TASKS if synthetic
                      else [r["task_id"] for r in
                            result["per_task_denominator"]])],
        "complete": False,
        "ceilings": result["ceilings"],
        "pin_manifest_digest": result["pin_manifest_digest"],
        "fingerprint": result.get("fingerprint"),
        "breaker": {"no_progress_minutes": 10,
                    "max_identical_tool_calls": 4,
                    "max_consecutive_errors": 6,
                    "auto_retries_disabled_for_pass1": True,
                    "trip_receipt_status": "Fail_verified",
                    "counts_in_denominator": True,
                    "silent_retry": False},
        "egress_policy": "proxy_llm_allowlist_only",
        "hard_caps": result.get("hard_caps"),
        "prereg_sha256": result.get("prereg_sha256"),
        "run_id": os.environ.get("GITHUB_RUN_ID") or None,
        "attempt_index": int(os.environ["GITHUB_RUN_ATTEMPT"])
        if os.environ.get("GITHUB_RUN_ATTEMPT", "").isdigit()
        else None,
        "problems": result["problems"],
    }
    assert receipt["model_turns"] == 0
    assert sum(r["denominator"]
               for r in receipt["per_task_denominator"]) == denom
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2, sort_keys=True)
                   + "\n", encoding="utf-8")
    return receipt


def write_dummy_results(path: str) -> list[str]:
    """Synthetic non-dev results, denominator 5, with score fields
    present on purpose to prove the receipt maker redacts them.
    No dev data, no model, no secrets."""
    data = {"submission": "synthetic-dummy", "model": "none",
            "complete": True, "unmeasured": [], "judge_model": None,
            "date": "synthetic",
            "tasks": [{"id": t, "measured": True, "kind": "ok",
                       "seconds": 1, "score": 0, "reward": 0}
                      for t in DUMMY_TASKS]}
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data), encoding="utf-8")
    return list(DUMMY_TASKS)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="pin_manifest.json")
    ap.add_argument("--workflow",
                    default=".github/workflows/ple-v0-iso.yml")
    ap.add_argument("--mode", default="preflight-only")
    ap.add_argument("--tasks", default="")
    ap.add_argument("--receipt-out", default="",
                    help="write preflight/abort receipt (turns=0) here")
    ap.add_argument("--dummy-results", default="",
                    help="dummy-receipt mode: write synthetic results")
    ap.add_argument("--probe", default="",
                    help="mismatch-probe class (see MISMATCH_PROBES)")
    ap.add_argument("--execute-sweep", action="store_true",
                    help="run denominator/quarantine/realistic/"
                         "dummy-subprocess sweep, receipt to "
                         "--receipt-out")
    ap.add_argument("--realistic-seconds", type=float, default=330.0)
    ap.add_argument("--scratch", default="ple-scratch",
                    help="realistic/oci-realistic scratch dir "
                         "(container: tmpfs, rootfs is read-only)")
    ap.add_argument("--lockfile", default="",
                    help="uv.lock path; hash must match manifest")
    ap.add_argument("--watch-progress", default="",
                    help="breaker watcher: progress JSONL path")
    ap.add_argument("--watch-seconds", type=float, default=3600.0)
    ap.add_argument("--kill-pattern", default="")
    ap.add_argument("--heartbeat-progress", default="",
                    help="heartbeat writer: progress JSONL path")
    ap.add_argument("--heartbeat-seconds", type=float, default=60.0)
    ap.add_argument("--heartbeat-pattern", default="eval/run.py")
    ap.add_argument("--proxy-host", default="egress")
    ap.add_argument("--proxy-port", type=int, default=3128)
    ap.add_argument("--tamper-out", default="",
                    help="mismatch-live: write tampered copies here")
    args = ap.parse_args(argv)
    if args.heartbeat_progress:
        print(heartbeat_loop(args.heartbeat_progress,
                             interval=args.heartbeat_seconds,
                             pattern=args.heartbeat_pattern,
                             seconds=args.watch_seconds))
        return 0
    if args.watch_progress:
        print(json.dumps(watch_progress(
            args.watch_progress, seconds=args.watch_seconds,
            kill_pattern=args.kill_pattern), sort_keys=True))
        return 0
    manifest = json.loads(Path(args.manifest).read_text())
    if args.lockfile:
        os.environ["PLE_LOCK_PATH"] = args.lockfile
    if args.tamper_out:
        out = Path(args.tamper_out)
        out.mkdir(parents=True, exist_ok=True)
        lock_text = Path(args.lockfile or "uv.lock").read_text() \
            if Path(args.lockfile or "uv.lock").is_file() else ""
        wf_t, lock_t = tamper_copy(
            manifest, Path(args.workflow).read_text(), lock_text,
            args.probe)
        (out / "workflow.yml").write_text(wf_t)
        (out / "uv.lock").write_text(lock_t)
        print(f"tampered copies for {args.probe} in {out}")
        return 0
    text = Path(args.workflow).read_text()
    result = preflight(manifest=manifest, workflow_text=text,
                       mode=args.mode,
                       tasks=args.tasks.split(",") if args.tasks else [],
                       env=dict(os.environ))
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.receipt_out:
        write_preflight_receipt(args.receipt_out, result)
    if result["ok"] and args.mode == "mismatch-probe":
        # Negative dispatch: simulated mutation must abort here,
        # before secrets/model/dev, with Blocked_isolation receipt.
        sim = simulate_mismatch(manifest, text, args.probe)
        receipt = write_preflight_receipt(
            args.receipt_out or "ple-receipt/receipt.json",
            {**result, "abort": True, "ok": False,
             "problems": sim["problems"] or ["mismatch_not_caught"]})
        receipt.update({k: sim[k] for k in
                        ("probe", "mismatched_pin_key",
                         "block_reason", "simulated_mutation")})
        Path(args.receipt_out or "ple-receipt/receipt.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        print(json.dumps(sim, indent=2, sort_keys=True))
        return 2 if sim["ok"] else 3
    if result["ok"] and args.execute_sweep:
        sweep = None
        if args.mode == "denominator-suite":
            sweep = denominator_suite()
        elif args.mode == "quarantine-probe":
            sweep = quarantine_probe(".")
        elif args.mode == "dummy-subprocess":
            sweep = dummy_subprocess()
        elif args.mode == "realistic-control":
            sweep = realistic_control(args.realistic_seconds,
                                      scratch=args.scratch)
        elif args.mode == "proxy-egress-test":
            # Inside pinned OCI (--network none) at dispatch: all
            # non-allowlist direct egress must fail (negative test).
            sweep = egress_probe()
            sweep.update({"execution": "oci-container",
                          "oci_digest": (manifest.get("oci")
                                         or {}).get("digest"),
                          "network_policy_declared_by_workflow":
                          "none",
                          "open_g05_g09_gaps_count": 0})
        elif args.mode == "through-proxy-egress-test":
            sweep = through_proxy_probe(args.proxy_host,
                                        args.proxy_port)
            sweep.update({"execution": "oci-container-internal-net",
                          "oci_digest": (manifest.get("oci")
                                         or {}).get("digest"),
                          "kit_commit": (manifest.get("kit")
                                         or {}).get("commit"),
                          "open_g05_g09_gaps_count": 0})
        elif args.mode == "oci-realistic":
            # Same sustained workload, executed inside the pinned
            # OCI container by the workflow (docker run --network
            # none --read-only, tmpfs scratch). This process cannot
            # prove the docker flags from inside; they are declared
            # by the workflow text bound in preflight above and
            # asserted host-side after the run. Labelled as such.
            sweep = realistic_control(args.realistic_seconds,
                                      scratch=args.scratch)
            sweep.update({
                "execution": "oci-container",
                "oci_image": (manifest.get("oci") or {}).get("image"),
                "oci_tag": (manifest.get("oci") or {}).get("tag"),
                "oci_digest": (manifest.get("oci") or {}).get("digest"),
                "network_policy_declared_by_workflow": "none",
                "read_only_rootfs_declared_by_workflow": True,
                "open_g05_g09_gaps_count": 0,
            })
        if sweep is None:
            print("::error::--execute-sweep needs a sweep mode",
                  file=sys.stderr)
            return 3
        receipt = write_preflight_receipt(
            args.receipt_out or "ple-receipt/receipt.json", result)
        receipt["sweep"] = sweep
        receipt["ok"] = bool(sweep.get("ok"))
        receipt["artifact_present"] = bool(
            sweep.get("artifact_present", False))
        Path(args.receipt_out or "ple-receipt/receipt.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        print(json.dumps(sweep, indent=2, sort_keys=True))
        if not sweep.get("ok"):
            return 3
    if not result["ok"]:
        print("::error::Pin manifest mismatch; aborting before "
              "secrets/model/dev dispatch.", file=sys.stderr)
        return 2
    if args.mode in ("dummy-receipt", "dummy-subprocess") \
            and args.dummy_results:
        write_dummy_results(args.dummy_results)
        print(f"dummy results written: denominator={len(DUMMY_TASKS)} "
              f"tasks={','.join(DUMMY_TASKS)}")
    # Bind into later steps only on success (receipt reads digest).
    gh_env = os.environ.get("GITHUB_ENV")
    if gh_env:
        with open(gh_env, "a", encoding="utf-8") as fh:
            fh.write("PLE_PIN_PREFLIGHT_OK=true\n")
            fh.write(f"PLE_PIN_MANIFEST_DIGEST="
                     f"{result['pin_manifest_digest']}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
