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
import subprocess
import sys
import time
from pathlib import Path

# Gate-b sweep modes are all non-dev: no secrets, no model, no dev data.
SWEEP_MODES = ("mismatch-probe", "dummy-subprocess",
               "denominator-suite", "quarantine-probe",
               "realistic-control")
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
        # Abort evidence: preflight runs before secrets/model/dev, so
        # any abort receipt must show exactly zero model turns.
        "model_turns": 0,
        "secrets_read": False,
        "dev_tasks_touched": 0,
        "pin_manifest_digest": manifest_digest(manifest),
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
    args = ap.parse_args(argv)
    manifest = json.loads(Path(args.manifest).read_text())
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
            sweep = realistic_control(args.realistic_seconds)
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
