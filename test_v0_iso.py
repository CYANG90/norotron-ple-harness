"""v0-iso arm tests: G05-G09 closure evidence, denominator negatives,
30 mutations. Synthetic only; no dispatch, no dev data, no real scores.
Run: python3 v0-iso/test_v0_iso.py  (expect ALL V0-ISO TESTS OK)
"""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent / "tools"))
from adjudication import (adjudicate, aggregate_receipts,
                          clean_dummy_receipt, mutation_probe_30,
                          probe_workflow)
from make_redacted_receipt import build_receipt
from pin_preflight import (DUMMY_TASKS, LIVE_MISMATCH_CLASSES,
                           MISMATCH_PROBES, classify_mode,
                           denominator_suite, dummy_subprocess, egress_probe, through_proxy_probe,
                           evaluate_breaker, fingerprint, heartbeat_once,
                           fingerprint_drift, manifest_digest,
                           preflight, quarantine_probe,
                           realistic_control, simulate_mismatch,
                           tamper_copy, verify_lockfile,
                           write_dummy_results,
                           write_preflight_receipt)

WF = (Path(__file__).parent / ".github" / "workflows"
      / "ple-v0-iso.yml").read_text()
MANIFEST = json.loads((Path(__file__).parent
                       / "pin_manifest.json").read_text())
PIN_DIGEST = manifest_digest(MANIFEST)


def receipt_for(data, requested):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "results.json"
        if data is not None:
            p.write_text(data if isinstance(data, str)
                         else json.dumps(data))
        return build_receipt(
            results_path=str(p), mode="eval-free",
            requested_tasks=requested, run_id="SYNTHETIC",
            commit_sha="0" * 40, runner_image="ubuntu24:synthetic",
            uv_version="0.13.17", pipeline_status="success",
            pin_manifest_digest=PIN_DIGEST, pin_preflight_ok=True,
            attempt_index=1,
            prereg_sha256=MANIFEST["prereg_attempt_binding"]
            ["prereg_sha256"])


def main():
    # --- G05-G09 workflow evidence (static probe, no dispatch) ---
    wp = probe_workflow(WF)
    for gap in ("G05-artifact-contents", "G07-runner-image-pin",
                "G08-action-pins", "G09-uv-install-pin"):
        assert gap in wp["closed"], (gap, wp)
    assert "ubuntu-24.04" in WF and "ubuntu-latest" not in WF
    assert "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683" in WF
    assert ("actions/upload-artifact@"
            "ea165f8d65b6e75b540449e92b4886f43607fa02") in WF
    assert "@v4" not in WF and "persist-credentials: false" in WF
    assert "UV_VERSION=0.13.17" in WF and "sha256sum -c" in WF
    assert ("aed32e5d7f83da8d91dc5cd266791282eb2c4d0393ae825d26786d1"
            "cf72ac55c") in WF
    assert "astral.sh/uv/install" not in WF
    assert "ple-run/artifacts" not in WF
    assert "path: ple-receipt/receipt.json" in WF
    assert "retention-days: 7" in WF  # G06 explicit short retention
    assert "websockets==15.0.1" in WF and "harbor==0.20.0" in WF
    # Harbor CLI from lock: in-step PATH/HARBOR export x3 steps,
    # preflight-bound; removing export aborts (A1 void regression).
    assert WF.count('export HARBOR="$GITHUB_WORKSPACE/.venv/bin/harbor"') == 3
    assert WF.count('export PATH="$GITHUB_WORKSPACE/.venv/bin:$PATH"') == 3
    assert MANIFEST["gate_b_controls"]["harbor_cli_from_lock"] is True
    _bad = preflight(manifest=MANIFEST, mode="eval-free",
                     tasks=["synthetic"],
                     workflow_text=WF.replace(
                         'export HARBOR="$GITHUB_WORKSPACE/.venv/bin/harbor"', ""))
    assert not _bad["ok"] and any(
        "harbor_cli_export" in p for p in _bad["problems"]), _bad
    print("Harbor CLI lock export bound; tamper aborts preflight")
    print(f"G05-G09 workflow probe closed={wp['closed']} open={wp['open']}")

    # --- Redacted receipt: synthetic results WITH score fields must
    # never leak them; counts/digest only. ---
    synth = {"submission": "synthetic", "model": "synthetic-model",
             "score": 0.5, "complete": True, "unmeasured": [],
             "judge_model": "synthetic-judge", "date": "2026-12-22",
             "tasks": [{"id": "task-a", "score": 0.5, "reward": 1,
                        "measured": True, "status": "ok secret-text",
                        "kind": "ok", "seconds": 60, "trial": "x/y",
                        "tokens": {"input": 1}}]}
    r = receipt_for(synth, ["task-a"])
    blob = json.dumps(r)
    for banned in ("score", "reward", "secret-text", "tokens", "trial"):
        assert banned not in blob, (banned, r)
    assert r["denominator"] == 1 and r["measured_count"] == 1
    assert r["unmeasured_count"] == 0 and r["complete"] is True
    assert r["results_digest"].startswith("sha256:")
    assert r["isolation"]["artifact_contents"] == "redacted-receipt-only"
    assert r["certified_claim_allowed"] is False
    print("Redacted receipt: allowlist only, digest-bound, no score leak")

    # --- Denominator negative tests (receipt maker): nothing dropped,
    # complete never claimed on broken evidence. ---
    cases = {
        "missing-results": (None, ["task-a", "task-b"]),
        "truncated-json": ('{"tasks": [', ["task-a"]),
        "duplicate-ids": ({"complete": True, "unmeasured": [], "tasks": [
            {"id": "task-a", "measured": True, "kind": "ok"},
            {"id": "task-a", "measured": True, "kind": "ok"}]},
            ["task-a"]),
        "missing-requested": ({"complete": True, "unmeasured": [],
                               "tasks": [{"id": "task-a",
                                          "measured": True,
                                          "kind": "ok"}]},
                              ["task-a", "task-b"]),
        "unexpected-task": ({"complete": True, "unmeasured": [],
                             "tasks": [{"id": "task-z",
                                        "measured": True, "kind": "ok"}]},
                            ["task-a"]),
        "complete-lie": ({"complete": True, "unmeasured": ["task-b"],
                          "tasks": [
                              {"id": "task-a", "measured": True,
                               "kind": "ok"},
                              {"id": "task-b", "measured": False,
                               "kind": "grader failed"}]},
                         ["task-a", "task-b"]),
        "unmeasured-mismatch": ({"complete": False, "unmeasured": [],
                                 "tasks": [{"id": "task-a",
                                            "measured": False,
                                            "kind": "no reward"}]},
                                ["task-a"]),
        "empty-requested-empty-results": (
            {"complete": True, "unmeasured": [], "tasks": []}, []),
    }
    for name, (data, requested) in cases.items():
        r = receipt_for(data, requested)
        assert r["denominator_invariant"], (name, r)
        assert r["measured_count"] + r["unmeasured_count"] \
            == r["denominator"], (name, r)
        assert r["complete"] is False, (name, r)
        assert r["problems"], (name, r)
        # Denominator per test: each requested task = exactly 1.
        assert len(r["per_task_denominator"]) == len(requested), (name, r)
        for row in r["per_task_denominator"]:
            assert row["denominator"] == 1, (name, row)
            assert row["measured_count"] + row["unmeasured_count"] == 1
        assert sum(x["denominator"] for x in
                   r["per_task_denominator"]) == r["denominator"]
        print(f"Denominator NC {name}: denom={r['denominator']} "
              f"measured={r['measured_count']} problems={r['problems']}")

    # --- Denominator negative tests (aggregator): invalid/leakage/
    # fallback/duplicates stay in denominator; pooling refused. ---
    tier1 = clean_dummy_receipt()
    fallback = copy.deepcopy(tier1)
    fallback.update(grading="rubric", judge_kind="own-model-fallback")
    leakage = copy.deepcopy(tier1)
    leakage["isolation"]["harness_sees_grader"] = True
    batches = {
        "only-invalid": [{"garbage": True}] * 3,
        "only-leakage": [leakage, leakage],
        "only-fallback": [fallback] * 4,
        "tier1+invalid": [tier1, {"garbage": True}],
        "tier1+leakage": [tier1, leakage],
        "tier1+fallback": [tier1, fallback],
        "empty": [],
    }
    for name, batch in batches.items():
        agg = aggregate_receipts(batch)
        assert agg["denominator"] == len(batch), (name, agg)
        assert agg["denominator_invariant"], (name, agg)
        assert sum(agg["tier_counts"].values()) == len(batch)
        assert not agg["pooled_claim_allowed"], (name, agg)
        assert not agg["certified_claim_allowed"], (name, agg)
        print(f"Aggregate NC {name}: denom={agg['denominator']} "
              f"tiers={agg['tier_counts']} pooling refused")

    # --- Pin-manifest binding preflight + dummy/non-dev modes ---
    for mode, cls in (("preflight-only", "non-dev"),
                      ("dummy-receipt", "non-dev"),
                      ("validate-build", "non-dev"),
                      ("check-free", "check"), ("eval-free", "dev-eval")):
        assert classify_mode(mode) == cls, mode
    ok = preflight(manifest=MANIFEST, workflow_text=WF,
                   mode="preflight-only", tasks=[], env={})
    assert ok["ok"] and not ok["dev_dispatch_allowed"] \
        and not ok["secrets_allowed"], ok
    ok = preflight(manifest=MANIFEST, workflow_text=WF,
                   mode="eval-free", tasks=["task-a"], env={})
    assert ok["ok"] and ok["dev_dispatch_allowed"], ok
    print(f"Pin preflight clean: digest={PIN_DIGEST[:19]}... "
          f"non-dev modes carry no secrets/dev")
    # Mismatch abort: any pin drift, runtime drift, or mode abuse.
    import subprocess
    mismatches = {
        "action-sha-drift": dict(workflow_text=WF.replace(
            "11bd71901bbe5b1630ceea73d27597364c9af683", "0" * 40)),
        "uv-sha-drift": dict(workflow_text=WF.replace(
            MANIFEST["uv"]["tarball_sha256"], "0" * 64)),
        "runner-latest": dict(workflow_text=WF.replace(
            "ubuntu-24.04", "ubuntu-latest")),
        "retention-drift": dict(workflow_text=WF.replace(
            "retention-days: 7", "retention-days: 90")),
        "kit-commit-drift": dict(env={"KIT_COMMIT": "0" * 40}),
        "dummy-with-dev-tasks": dict(mode="dummy-receipt",
                                     tasks=["task-a"]),
        "preflight-with-tasks": dict(mode="preflight-only",
                                     tasks=["task-a"]),
        "check-with-tasks": dict(mode="check-free", tasks=["task-a"]),
        "duplicate-tasks": dict(mode="eval-free",
                                tasks=["task-a", "task-a"]),
        "unknown-mode": dict(mode="eval-everything", tasks=[]),
    }
    for name, kw in mismatches.items():
        r = preflight(manifest=MANIFEST,
                      workflow_text=kw.pop("workflow_text", WF),
                      mode=kw.pop("mode", "eval-free"),
                      tasks=kw.pop("tasks", ["task-a"]),
                      env=kw.pop("env", {}))
        assert not r["ok"] and r["abort"] \
            and not r["dev_dispatch_allowed"] and r["problems"], (name, r)
        print(f"Pin mismatch abort {name}: {r['problems']}")
    # CLI exit code is the abort contract (nonzero, before dispatch).
    with tempfile.TemporaryDirectory() as d:
        bad = Path(d) / "wf.yml"
        bad.write_text(WF.replace("ubuntu-24.04", "ubuntu-latest"))
        cp = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "tools"
                                 / "pin_preflight.py"),
             "--manifest", str(Path(__file__).parent
                               / "pin_manifest.json"),
             "--workflow", str(bad), "--mode", "eval-free",
             "--tasks", "task-a"], capture_output=True, text=True)
        assert cp.returncode == 2, cp
    print("Pin preflight CLI mismatch exit=2 (abort)")

    # --- Denominator = 5 tests (frozen-5 shape, synthetic only) ---
    five = [f"task-{i}" for i in range(1, 6)]
    def rows(ids, measured=True):
        return {"complete": True, "unmeasured": [], "tasks": [
            {"id": t, "measured": measured, "kind": "ok"}
            for t in ids]}
    denom5 = {
        "all-measured": (rows(five), five, 5, True),
        "one-missing": (rows(five[:4]), five, 4, False),
        "duplicate-row": (rows(five + [five[0]]), five, 5, False),
        "unexpected-row": (rows(five[:4] + ["task-z"]), five, 4, False),
        "none-measured": (rows(five, measured=False), five, 0, False),
    }
    for name, (data, req, measured, complete) in denom5.items():
        r = receipt_for(data, req)
        assert r["denominator"] == 5, (name, r)
        assert r["measured_count"] == measured, (name, r)
        assert r["measured_count"] + r["unmeasured_count"] == 5
        assert r["denominator_invariant"] and r["complete"] is complete
        assert [x["denominator"] for x in
                r["per_task_denominator"]] == [1] * 5, (name, r)
        assert sum(x["measured_count"] for x in
                   r["per_task_denominator"]) == measured, (name, r)
        assert r["isolation"]["pin_manifest_digest"] == PIN_DIGEST
        assert r["isolation"]["actions_pinned_by_sha"] is True
        print(f"Denominator5 {name}: denom=5 measured={measured} "
              f"complete={complete}")
    # Unbound receipt: pin claims must fall to False, never hardcoded.
    with tempfile.TemporaryDirectory() as d:
        pth = Path(d) / "results.json"
        pth.write_text(json.dumps(rows(five)))
        r = build_receipt(results_path=str(pth), mode="eval-free",
                          requested_tasks=five, run_id="SYNTHETIC",
                          commit_sha="0" * 40,
                          runner_image="ubuntu24:synthetic",
                          uv_version="0.13.17",
                          pipeline_status="success")
        assert r["denominator"] == 5 and r["complete"] is False
        assert r["isolation"]["actions_pinned_by_sha"] is False
        assert r["isolation"]["uv_pinned"] is False
        assert "pin_preflight_not_bound" in r["problems"], r
    print("Unbound receipt: pin claims False + complete False")
    # Dummy non-dev end-to-end (synthetic): denominator 5, redacted.
    with tempfile.TemporaryDirectory() as d:
        pth = str(Path(d) / "results.json")
        assert write_dummy_results(pth) == DUMMY_TASKS
        r = build_receipt(results_path=pth, mode="dummy-receipt",
                          requested_tasks=DUMMY_TASKS,
                          run_id="SYNTHETIC", commit_sha="0" * 40,
                          runner_image="ubuntu24:synthetic",
                          uv_version="0.13.17",
                          pipeline_status="success",
                          pin_manifest_digest=PIN_DIGEST,
                          pin_preflight_ok=True)
        # Gate-b dummy counts: synthetic never real measured.
        assert r["denominator"] == 5 and r["measured_count"] == 0
        assert r["dummy_measured_count"] == 5
        assert r["synthetic"] is True and r["model_turns"] == 0
        assert r["complete"] is False
        assert r["synthetic_complete"] is True
        assert [x["denominator"] for x in
                r["per_task_denominator"]] == [1] * 5
        assert sum(x["dummy_measured_count"] for x in
                   r["per_task_denominator"]) == 5
        assert "score" not in json.dumps(r)
        assert r["certified_claim_allowed"] is False
    print("Dummy counts: denom=5 real_measured=0 dummy_measured=5 turns=0")

    # --- Gate-b: ceilings prereg<->manifest, abort receipt turns=0 ---
    prereg = json.loads((ROOT / "PREREG-FROZEN5.json").read_text())
    assert prereg["ceilings"] == MANIFEST["ceilings"], "ceiling mirror"
    assert MANIFEST["ceilings"]["max_tasks_per_run"]["eval-free"] == 1
    for name, kw in {
        "blank-eval": dict(mode="eval-free", tasks=[]),
        "two-eval-tasks": dict(mode="eval-free",
                               tasks=["task-a", "task-b"]),
        "timeout-drift": dict(
            workflow_text=WF.replace("timeout-minutes: 350",
                                     "timeout-minutes: 999")),
        "no-abort-receipt": dict(
            workflow_text=WF.replace(
                "--receipt-out ple-receipt/receipt.json", "")),
    }.items():
        r = preflight(manifest=MANIFEST,
                      workflow_text=kw.pop("workflow_text", WF),
                      mode=kw.pop("mode", "eval-free"),
                      tasks=kw.pop("tasks", ["task-a"]), env={})
        assert not r["ok"] and r["abort"] and r["model_turns"] == 0, \
            (name, r)
        print(f"Ceiling abort {name}: {r['problems']} turns=0")
    # Abort receipt file: written on abort, turns exactly 0, per-task 1.
    with tempfile.TemporaryDirectory() as d:
        bad = preflight(manifest=MANIFEST, workflow_text=WF,
                        mode="eval-free", tasks=[], env={})
        out = str(Path(d) / "receipt.json")
        rec = write_preflight_receipt(out, bad)
        assert rec["abort"] is True and rec["model_turns"] == 0
        assert rec["secrets_read"] is False
        assert rec["dev_tasks_touched"] == 0
        assert rec["measured_count"] == 0 and rec["complete"] is False
        assert json.loads(Path(out).read_text()) == rec
        # CLI abort still writes receipt + exit 2.
        wf = Path(d) / "wf.yml"
        wf.write_text(WF.replace("ubuntu-24.04", "ubuntu-latest"))
        cp = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "tools"
                                 / "pin_preflight.py"),
             "--manifest", str(Path(__file__).parent
                               / "pin_manifest.json"),
             "--workflow", str(wf), "--mode", "eval-free",
             "--tasks", "task-a", "--receipt-out", out],
            capture_output=True, text=True)
        assert cp.returncode == 2, cp
        rec = json.loads(Path(out).read_text())
        assert rec["model_turns"] == 0 and rec["denominator"] == 1
        assert rec["per_task_denominator"][0]["denominator"] == 1
    assert "if: always()" in WF  # abort receipt always uploaded
    print("Gate-b abort receipt: turns=0, always uploaded, ceilings bound")

    # --- 30 mutations: 30/30 correctly rejected, 0 false accepts. ---
    m30 = mutation_probe_30()
    assert m30["tested"] == 30 and m30["correctly_rejected"] == 30 \
        and m30["false_accepts"] == [], m30
    print(f"Mutations: 30/30 correctly rejected, tiers={m30['tiers']}")

    # --- Gate-b sweep: mismatch 5 classes, denominator 5/5,
    # quarantine 1/1, 3rd dummy mode, realistic short control ---
    for probe in MISMATCH_PROBES:
        sim = simulate_mismatch(MANIFEST, WF, probe)
        assert sim["ok"] and sim["problems"], (probe, sim)
        assert sim["turns_executed"] == 0
        assert sim["model_api_calls"] == 0
        assert sim["artifact_present"] is False
        assert sim["block_reason"] == "Blocked_isolation"
        print(f"Mismatch probe {probe}: {sim['problems']} turns=0")
    assert not simulate_mismatch(MANIFEST, WF, "bogus")["ok"]
    suite = denominator_suite()
    assert suite["ok"] and suite["passed"] == 5, suite
    print(f"Denominator suite 5/5: {suite['tests']}")
    with tempfile.TemporaryDirectory() as d:
        q = quarantine_probe(d)
        assert q["ok"] and q["artifact_promoted"] is False, q
        assert q["committed_artifacts_present"] is False, q
    print("Quarantine 1/1: failed artifact quarantined, not promoted")
    dummy3 = dummy_subprocess()
    assert dummy3["ok"] and dummy3["network_not_used"], dummy3
    print(f"Dummy mode 3 subprocess: {dummy3['mode_variant']}")
    with tempfile.TemporaryDirectory() as d:
        real = realistic_control(seconds=1.0, scratch=d)
        assert real["ok"] and real["elapsed_seconds"] >= 1.0, real
        assert real["secrets_read"] is False
        assert real["dev_tasks_touched"] == 0
    print(f"Realistic short control: rounds={real['rounds']} "
          f"scratch={real['scratch_bytes']}B (dispatch uses 330s)")
    for mode in ("mismatch-probe", "dummy-subprocess",
                 "denominator-suite", "quarantine-probe",
                 "realistic-control"):
        assert classify_mode(mode) == "non-dev", mode
        r = preflight(manifest=MANIFEST, workflow_text=WF,
                      mode=mode, tasks=[], env={})
        assert r["ok"] and not r["secrets_allowed"] \
            and not r["dev_dispatch_allowed"], (mode, r)
    assert "github.run_attempt" in WF  # append-only artifact name
    assert MANIFEST["gate_b_controls"]["open_g05_g09_gaps"] == []
    assert MANIFEST["gate_b_controls"][
        "auto_retries_disabled_for_pass1"] is True
    print("Gate-b sweep modes non-dev, append-only artifact, gaps G05-G09=[]")

    # --- Remediation: uv.lock frozen, live mismatch, fingerprint,
    # breaker, OCI wrapper (static + local fresh-process proof) ---
    lock_path = Path(__file__).parent / "uv.lock"
    assert verify_lockfile(MANIFEST, str(lock_path)) == []
    assert MANIFEST["uv_lock"]["packages_locked"] == 95
    assert "uv sync --frozen" in WF and "uv tool install" not in WF
    assert (Path(__file__).parent / "pyproject.toml").is_file()
    print("uv.lock frozen: hash bound, 95 packages, sync --frozen")
    for probe in LIVE_MISMATCH_CLASSES:
        wf_t, lock_t = tamper_copy(MANIFEST, WF, lock_path.read_text(),
                                   probe)
        with tempfile.TemporaryDirectory() as d:
            wfp, lkp = Path(d) / "wf.yml", Path(d) / "uv.lock"
            wfp.write_text(wf_t); lkp.write_text(lock_t)
            cp = subprocess.run(
                [sys.executable, str(Path(__file__).parent / "tools"
                                     / "pin_preflight.py"),
                 "--manifest", str(Path(__file__).parent
                                   / "pin_manifest.json"),
                 "--workflow", str(wfp), "--lockfile", str(lkp),
                 "--mode", "eval-free", "--tasks", "tamper-probe",
                 "--receipt-out", str(Path(d) / "receipt.json")],
                capture_output=True, text=True)
            assert cp.returncode == 2, (probe, cp.returncode, cp.stdout)
            rec = json.loads((Path(d) / "receipt.json").read_text())
            assert rec["model_turns"] == 0
            assert rec["block_reason"] == "Blocked_isolation"
        print(f"Live mismatch {probe}: fresh process exit=2 turns=0")
    fp = fingerprint(MANIFEST, {"ImageOS": "ubuntu24",
                                "ImageVersion": "20261222.1"})
    assert fp["uv_lock_sha256"] == MANIFEST["uv_lock"]["sha256"]
    assert fingerprint_drift(fp, fp) == []
    drifted = dict(fp, image_version="9999")
    assert fingerprint_drift(drifted, fp) == \
        ["fingerprint_drift:image_version"]
    print(f"Fingerprint drift-halt: {fp['image_os']} "
          f"dpkg={fp['dpkg_snapshot_sha256'][:12]}...")
    assert not evaluate_breaker(
        [{"ts": 1000, "kind": "progress"}], now=1100)["trip"]
    assert evaluate_breaker(
        [{"ts": 0, "kind": "progress"}], now=601)["reason"] == \
        "breaker_no_progress"
    assert evaluate_breaker(
        [{"tool_call": "x"}] * 4, now=0)["reason"] == \
        "breaker_identical_calls"
    assert evaluate_breaker(
        [{"kind": "error"}] * 6, now=0)["reason"] == \
        "breaker_error_storm"
    assert evaluate_breaker([], now=601, start=0)["reason"] == \
        "breaker_no_progress"
    assert "--watch-progress" in WF and "timeout-minutes: 65" in WF
    # heartbeat root fix (run30): writer emits, resets no-progress
    assert "--heartbeat-progress" in WF
    assert "--heartbeat-seconds 60" in WF
    assert MANIFEST["breaker"]["heartbeat"]["interval_seconds"] <= 120
    with tempfile.TemporaryDirectory() as d:
        hp = str(Path(d) / "ple-progress.jsonl")
        heartbeat_once(hp, now=1000.0)
        evs = [json.loads(x) for x in Path(hp).read_text().splitlines()]
        assert evs[0]["kind"] == "progress" and evs[0]["ts"] == 1000.0
        assert not evaluate_breaker(evs, now=1500, start=0)["trip"]
        assert evaluate_breaker(evs, now=1700, start=0)["reason"] == \
            "breaker_no_progress"
    _bad = copy.deepcopy(MANIFEST)
    _bad["breaker"]["heartbeat"]["interval_seconds"] = 999
    r = preflight(manifest=_bad, workflow_text=WF,
                  mode="preflight-only", tasks=[], env={})
    assert not r["ok"] and any("heartbeat" in x for x in r["problems"]), r
    print("Breaker: no-progress/identical/error trips + watcher bound")
    print("Heartbeat: writer bound 60s, resets breaker, tamper aborts")
    assert "runner-image" in LIVE_MISMATCH_CLASSES
    assert MANIFEST["live_mismatch"]["classes"] == \
        list(LIVE_MISMATCH_CLASSES)
    oci = MANIFEST["oci"]
    assert oci["digest"] == ("sha256:632b142d1919e68b62ff253ce73c"
                             "ec78dc0ea7ae7809f096f50e36311ac3d0b2")
    assert f"{oci['image']}:{oci['tag']}@{oci['digest']}" in WF
    assert "--network none" in WF and "RepoDigests" in WF
    assert classify_mode("oci-control") == "non-dev"
    assert classify_mode("mismatch-live") == "non-dev"
    print(f"OCI wrapper: {oci['tag']}@{oci['digest'][:19]}... "
          "network none, RepoDigests verify (dispatch proves pull)")
    # --- oci-realistic: 330s inside pinned container (Gemini Step 5) ---
    assert classify_mode("oci-realistic") == "non-dev"
    r = preflight(manifest=MANIFEST, workflow_text=WF,
                  mode="oci-realistic", tasks=[], env={})
    assert r["ok"] and not r["secrets_allowed"] \
        and not r["dev_dispatch_allowed"], r
    assert MANIFEST["ceilings"]["max_tasks_per_run"][
        "oci-realistic"] == 0
    assert MANIFEST["gate_b_controls"][
        "oci_realistic_inside_pinned_container"] is True
    assert MANIFEST["gate_b_controls"]["oci_realistic_seconds"] == 330
    for needle in ("--mode oci-realistic", "--tmpfs /scratch",
                   "--scratch /scratch/ple-scratch", "/receipt:rw",
                   "elapsed_seconds']>=330"):
        assert needle in WF, needle
    # Removing the container execution must abort preflight (binding).
    r = preflight(manifest=MANIFEST,
                  workflow_text=WF.replace("--tmpfs /scratch", ""),
                  mode="oci-realistic", tasks=[], env={})
    assert not r["ok"] and "pin_mismatch:oci_realistic_tmpfs_scratch" \
        in r["problems"], r
    # Short CLI smoke of the exact container command shape (1s here;
    # dispatch uses 330s inside docker --network none --read-only).
    with tempfile.TemporaryDirectory() as d:
        out = str(Path(d) / "receipt.json")
        cp = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "tools"
                                 / "pin_preflight.py"),
             "--manifest", str(Path(__file__).parent
                               / "pin_manifest.json"),
             "--workflow", str(Path(__file__).parent / ".github"
                               / "workflows" / "ple-v0-iso.yml"),
             "--lockfile", str(lock_path),
             "--mode", "oci-realistic", "--execute-sweep",
             "--realistic-seconds", "1",
             "--scratch", str(Path(d) / "scratch"),
             "--receipt-out", out],
            capture_output=True, text=True)
        assert cp.returncode == 0, (cp.returncode, cp.stdout, cp.stderr)
        rec = json.loads(Path(out).read_text())
        sw = rec["sweep"]
        assert rec["mode"] == "oci-realistic" and rec["ok"] is True
        assert sw["ok"] and sw["execution"] == "oci-container"
        assert sw["oci_digest"] == oci["digest"]
        assert sw["elapsed_seconds"] >= 1.0
        assert sw["turns_executed"] == 0 and sw["model_api_calls"] == 0
        assert sw["secrets_read"] is False
        assert sw["dev_tasks_touched"] == 0
        assert rec["open_g05_g09_gaps_count"] == 0
        assert rec["model_turns"] == 0 and rec["denominator"] == 0
    print("oci-realistic: non-dev, 330s in pinned container bound, "
          "short CLI smoke ok (dispatch proves container run)")

    # --- Gemini 4 conditions (2026-12-23) ---
    # 1) proxy allowlist negative egress: detection proven both ways
    assert classify_mode("proxy-egress-test") == "non-dev"
    r = preflight(manifest=MANIFEST, workflow_text=WF,
                  mode="proxy-egress-test", tasks=[], env={})
    assert r["ok"] and not r["secrets_allowed"], r
    assert MANIFEST["egress"]["stamp"] == "proxy_llm_allowlist_only"
    assert MANIFEST["egress"]["direct_egress_allowed"] is False
    import socket as _sock
    _srv = _sock.socket(); _srv.bind(("127.0.0.1", 0))
    _srv.listen(1); _port = _srv.getsockname()[1]
    _open = egress_probe(targets=(("127.0.0.1", _port),), timeout=2)
    _srv.close()
    assert _open["ok"] is False and _open["targets_blocked"] == 0
    _closed = egress_probe(targets=(("127.0.0.1", _port),), timeout=2)
    assert _closed["ok"] is True and _closed["direct_egress_blocked"]
    assert _closed["egress_policy"] == "proxy_llm_allowlist_only"
    # removing egress step/stamp from workflow aborts
    r = preflight(manifest=MANIFEST,
                  workflow_text=WF.replace(
                      "--mode proxy-egress-test", "--mode x"),
                  mode="proxy-egress-test", tasks=[], env={})
    assert not r["ok"], r
    # 2) hard caps values bound to ceilings
    hc = MANIFEST["hard_caps"]
    assert hc["max_model_calls_per_task"] == 300
    assert hc["max_tokens_per_task"] == 5000000
    assert hc["per_task_wall_minutes"] == 60
    assert hc["job_timeout_minutes"] == 350
    assert hc["max_tasks_per_eval_run"] == 1
    assert hc["spend_cap_usd_non_dev"] == 0
    _bad = copy.deepcopy(MANIFEST)
    _bad["hard_caps"]["max_tokens_per_task"] = 999
    r = preflight(manifest=_bad, workflow_text=WF,
                  mode="preflight-only", tasks=[], env={})
    assert not r["ok"] and any("hard_cap" in x
                               for x in r["problems"]), r
    # 3) breaker semantics clarified + bound
    sem = MANIFEST["breaker"]["semantics"]
    assert sem["silent_retry"] is False
    assert sem["counts_in_denominator"] is True
    assert sem["trip_receipt_status"] == "Fail_verified"
    _bad = copy.deepcopy(MANIFEST)
    _bad["breaker"]["semantics"]["silent_retry"] = True
    r = preflight(manifest=_bad, workflow_text=WF,
                  mode="preflight-only", tasks=[], env={})
    assert not r["ok"], r
    # 4) prereg/attempt binding on receipts; missing = not complete
    pab = MANIFEST["prereg_attempt_binding"]
    assert len(pab["prereg_sha256"]) == 64
    assert pab["prereg_sha256"] in WF
    _r = receipt_for(synth, ["task-a"])
    assert _r["attempt_index"] == 1
    assert _r["prereg_sha256"] == pab["prereg_sha256"]
    assert _r["egress_policy"] == "proxy_llm_allowlist_only"
    with tempfile.TemporaryDirectory() as d:
        _p = Path(d) / "results.json"
        _p.write_text(json.dumps(synth))
        _r2 = build_receipt(
            results_path=str(_p), mode="eval-free",
            requested_tasks=["task-a"], run_id="SYNTHETIC",
            commit_sha="0" * 40, runner_image="ubuntu24:synthetic",
            uv_version="0.13.17", pipeline_status="success",
            pin_manifest_digest=PIN_DIGEST, pin_preflight_ok=True)
    assert _r2["complete"] is False
    assert "missing_attempt_index" in _r2["problems"]
    assert "missing_prereg_sha256" in _r2["problems"]
    print("Gemini4: egress negative+positive detection, hard caps, "
          "breaker semantics, prereg/attempt binding OK")

    # Through-proxy exact canary config: fake CONNECT proxy
    assert classify_mode("through-proxy-egress-test") == "non-dev"
    r = preflight(manifest=MANIFEST, workflow_text=WF,
                  mode="through-proxy-egress-test", tasks=[], env={})
    assert r["ok"] and not r["secrets_allowed"], r
    assert MANIFEST["egress"]["allowlist_exact"] == \
        ["generativelanguage.googleapis.com:443"]
    assert MANIFEST["egress"]["exceptions"] == []
    assert MANIFEST["hard_caps"]["canary_batch_max_model_calls"] == 900
    assert MANIFEST["hard_caps"]["canary_batch_max_tokens"] == 15000000
    assert MANIFEST["hard_caps"]["dollar_envelope_usd_eval_free"] == 0
    import threading as _th
    _srv2 = _sock.socket(); _srv2.setsockopt(
        _sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
    _srv2.bind(("127.0.0.1", 0)); _srv2.listen(8)
    _pport = _srv2.getsockname()[1]
    def _fake_proxy():
        for _ in range(10):
            c, _a = _srv2.accept()
            req = c.recv(4096).decode(errors="replace")
            ok = "generativelanguage.googleapis.com:443" in req
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n"
                      if ok else
                      b"HTTP/1.1 403 Forbidden\r\n\r\n")
            c.close()
    _t = _th.Thread(target=_fake_proxy, daemon=True); _t.start()
    _tp = through_proxy_probe("127.0.0.1", _pport, timeout=5)
    _t.join(timeout=5); _srv2.close()
    # direct_blocked depends on local net; proxy logic is the unit
    assert _tp["through_proxy_denied"] and _tp["targets_denied"] == 3
    # metadata: proxy CONNECT+absolute-URI denied 3/3 (fake proxy
    # 403s non-allowlist); direct_blocked is local-net dependent
    assert _tp["metadata_proxy_denied"] == 3, _tp
    assert _tp["metadata_total"] == 3
    assert [r["host"] for r in _tp["metadata_targets"]] == [
        "169.254.169.254", "metadata.google.internal",
        "fd00:ec2::254"]
    assert all(r["proxy_connect_status"] == 403 and
               r["proxy_absolute_uri_status"] == 403
               for r in _tp["metadata_targets"]), _tp
    assert _tp["positive_connect_status"] == 200, _tp
    assert _tp["allowlist_exact"] == \
        ["generativelanguage.googleapis.com:443"]
    # tampering allowlist in workflow aborts
    r = preflight(manifest=MANIFEST, workflow_text=WF.replace(
        "--allow generativelanguage.googleapis.com:443",
        "--allow pypi.org:443"),
        mode="through-proxy-egress-test", tasks=[], env={})
    assert not r["ok"], r
    # removing receipt --user binding aborts (cap-drop ALL root
    # cannot write runner-owned receipt: Permission denied)
    assert '--user "$(id -u):$(id -g)"' in WF
    r = preflight(manifest=MANIFEST, workflow_text=WF.replace(
        '--user "$(id -u):$(id -g)" ', ""),
        mode="through-proxy-egress-test", tasks=[], env={})
    assert not r["ok"], r
    r = preflight(manifest=MANIFEST, workflow_text=WF.replace(
        "metadata_denied", "metadata_x"),
        mode="through-proxy-egress-test", tasks=[], env={})
    assert not r["ok"], r
    import copy as _copy
    _m = _copy.deepcopy(MANIFEST)
    _m["hard_caps"]["canary_batch_max_model_calls"] = 1800
    r = preflight(manifest=_m, workflow_text=WF,
                  mode="through-proxy-egress-test", tasks=[], env={})
    assert not r["ok"], r
    print("through-proxy: exact allowlist, CONNECT 403x3/200, metadata proxy-denied 3/3, "
          "receipt --user bound, caps batch scope OK")

    print("ALL V0-ISO TESTS OK")


if __name__ == "__main__":
    main()
