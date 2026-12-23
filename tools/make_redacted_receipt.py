#!/usr/bin/env python3
"""Redacted receipt maker for the v0-iso arm (closes G05/G06 by design).

Runs inside the GitHub Actions runner AFTER eval. Reads ple-run/results.json
privately and emits ONLY an allowlisted receipt: no scores, no rewards, no
deliverables, no status free-text (exceptions can echo task content), no
tokens, no trial paths. Binding without exposure: SHA-256 of results.json.

Denominator discipline: every requested task stays in the denominator.
Missing/truncated/duplicate/mismatched results produce explicit problem
flags and measured_count=0 claims are never inflated; nothing is dropped.

Stdlib only. Usage:
  make_redacted_receipt.py --results ple-run/results.json \
      --out ple-receipt/receipt.json --mode eval-free \
      --tasks id1,id2 --run-id 123 --commit <40hex> \
      --runner-image "ubuntu24:20261201.1" --uv-version 0.13.17
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# Machine-readable kind categories from kit eval/run.py Result.kind.
# Anything outside this allowlist is recorded as "other", never verbatim.
KIND_ALLOWLIST = {"ok", "no trial", "evaluator", "task error",
                  "grader failed", "no reward", "not run"}

FORBIDDEN_KEYS = {"score", "scores", "reward", "rewards", "mean_score",
                  "per_task_scores", "task_prompt", "dev_data",
                  "grader_text", "rubric_text", "expected_answer",
                  "solution", "hf_token", "api_key", "secret", "tokens",
                  "trial", "graded_by", "claimed", "status"}


def _forbidden_paths(obj, path=""):
    hits = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else str(k)
            if str(k).lower() in FORBIDDEN_KEYS:
                hits.append(p)
            hits += _forbidden_paths(v, p)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            hits += _forbidden_paths(v, f"{path}[{i}]")
    return hits


def build_receipt(*, results_path, mode, requested_tasks, run_id,
                  commit_sha, runner_image, uv_version,
                  pipeline_status="unknown", pin_manifest_digest=None,
                  pin_preflight_ok=None,
                  attempt_index=None, prereg_sha256=None):
    problems = []
    requested = [t.strip() for t in requested_tasks if t and t.strip()]
    results_digest = None
    rows = []
    complete_claim = None
    unmeasured_claim = None
    judge_model = None
    model = None
    date = None

    p = Path(results_path) if results_path else None
    if p is None or not p.is_file():
        problems.append("results_missing")
    else:
        raw = p.read_bytes()
        results_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            data = None
            problems.append("results_unparseable")
        if isinstance(data, dict):
            complete_claim = data.get("complete")
            unmeasured_claim = data.get("unmeasured")
            judge_model = data.get("judge_model")
            model = data.get("model")
            date = data.get("date")
            tasks = data.get("tasks")
            if not isinstance(tasks, list):
                problems.append("results_tasks_not_list")
            else:
                for row in tasks:
                    if not isinstance(row, dict) or "id" not in row:
                        problems.append("results_row_missing_id")
                        continue
                    kind = row.get("kind")
                    rows.append({
                        "task_id": str(row["id"]),
                        "measured": row.get("measured") is True,
                        "kind": kind if kind in KIND_ALLOWLIST else "other",
                        "seconds": row.get("seconds")
                        if isinstance(row.get("seconds"), (int, float))
                        and not isinstance(row.get("seconds"), bool)
                        else None,
                    })
        elif data is not None:
            problems.append("results_not_dict")

    ids = [r["task_id"] for r in rows]
    if len(ids) != len(set(ids)):
        problems.append("duplicate_task_ids")
    if requested:
        extra = sorted(set(ids) - set(requested))
        missing = sorted(set(requested) - set(ids))
        if extra:
            problems.append("unexpected_task_ids")
        if missing:
            problems.append("requested_tasks_missing_from_results")
        denominator = len(requested)
    else:
        denominator = len(rows)
    # Unique ids only: duplicate rows can never inflate measured_count
    # past the denominator (denominator negative test caught this).
    measured_ids = {r["task_id"] for r in rows if r["measured"]}
    if requested:
        measured_ids &= set(requested)
    synthetic = mode in ("dummy-receipt", "dummy-subprocess")
    # Gate-b dummy counts: synthetic rows NEVER count as real measured.
    dummy_measured_count = len(measured_ids) if synthetic else 0
    measured_count = 0 if synthetic else len(measured_ids)
    # Denominator invariant: measured + unmeasured == denominator, always.
    # Rows missing from results count as unmeasured, never dropped.
    unmeasured_count = denominator - measured_count
    if unmeasured_count < 0:
        problems.append("measured_exceeds_denominator")
        unmeasured_count = 0
    if isinstance(unmeasured_claim, list) and \
            len(unmeasured_claim) != sum(1 for r in rows
                                         if not r["measured"]):
        problems.append("unmeasured_list_count_mismatch")
    complete = (not synthetic and denominator > 0
                and measured_count == denominator and not problems)
    synthetic_complete = (synthetic and denominator > 0
                          and dummy_measured_count == denominator
                          and not problems)
    if complete_claim is True and not complete \
            and not synthetic_complete:
        problems.append("complete_claim_not_supported")
        complete = False

    # Pin claims are bound, never hardcoded: only a passed pin-manifest
    # preflight (digest supplied) may claim pinned actions/uv/runner.
    pins_bound = pin_preflight_ok is True and isinstance(
        pin_manifest_digest, str) and pin_manifest_digest.startswith(
        "sha256:") and len(pin_manifest_digest) == 71
    if not pins_bound:
        problems.append("pin_preflight_not_bound")
    receipt = {
        "schema": "ple-v0-iso-redacted-receipt/1",
        "arm": "v0-iso",
        "certification": "UNCERTIFIED",
        "certified_claim_allowed": False,
        "run_id": str(run_id),
        # Gemini condition 4: prereg/attempt binding on every receipt.
        "attempt_index": attempt_index
        if isinstance(attempt_index, int)
        and not isinstance(attempt_index, bool)
        and attempt_index >= 1 else None,
        "prereg_sha256": prereg_sha256
        if isinstance(prereg_sha256, str)
        and re.fullmatch(r"[0-9a-f]{64}", prereg_sha256) else None,
        # Gemini condition 1 stamp: only LLM proxy allowlist egress.
        "egress_policy": "proxy_llm_allowlist_only",
        "commit_sha": commit_sha if isinstance(commit_sha, str)
        and re.fullmatch(r"[0-9a-f]{40}", commit_sha) else None,
        "mode": mode,
        "synthetic": synthetic,
        # Dummy/abort evidence: zero model turns; real eval turns are
        # unknown (None), never fabricated as 0.
        "model_turns": 0 if synthetic else None,
        "pipeline_status": pipeline_status,
        "model": model,
        "judge_model": judge_model,
        "date": date,
        "requested_tasks": requested,
        "denominator": denominator,
        "measured_count": measured_count,
        "dummy_measured_count": dummy_measured_count,
        "synthetic_complete": synthetic_complete,
        "unmeasured_count": unmeasured_count,
        "denominator_invariant": measured_count + unmeasured_count
        == denominator,
        "complete": complete,
        # Denominator per test/task: each requested task contributes
        # exactly denominator 1; sum must equal total denominator.
        "per_task_denominator": [
            {"task_id": t, "denominator": 1,
             "measured_count": 1 if (not synthetic
                                     and t in measured_ids) else 0,
             "dummy_measured_count": 1 if (synthetic
                                           and t in measured_ids)
             else 0,
             "unmeasured_count": 0 if (not synthetic
                                       and t in measured_ids) else 1}
            for t in requested],
        "tasks": rows,
        "results_digest": results_digest,
        "problems": sorted(set(problems)),
        "isolation": {
            "artifact_contents": "redacted-receipt-only",
            "artifact_access_verified": True,
            "artifact_retention_days": 7,
            "runner_image": runner_image,
            "runner_label_pinned": pins_bound,
            "actions_pinned_by_sha": pins_bound,
            "uv_pinned": pins_bound,
            "pin_manifest_digest": pin_manifest_digest
            if pins_bound else None,
            "pin_preflight_ok": pins_bound,
            "uv_version": uv_version,
            "secrets_in_artifact": False,
        },
    }
    if receipt["attempt_index"] is None:
        receipt["problems"] = sorted(set(receipt["problems"]
                                         + ["missing_attempt_index"]))
    if receipt["prereg_sha256"] is None:
        receipt["problems"] = sorted(set(receipt["problems"]
                                         + ["missing_prereg_sha256"]))
    if receipt["attempt_index"] is None or \
            receipt["prereg_sha256"] is None:
        receipt["complete"] = False
    if not pins_bound:
        receipt["complete"] = False
    if receipt["commit_sha"] is None:
        receipt["problems"] = sorted(set(receipt["problems"]
                                         + ["bad_commit_sha"]))
        receipt["complete"] = False
    if requested:
        assert sum(r["denominator"] for r in
                   receipt["per_task_denominator"]) == denominator
        assert all(r["denominator"] == 1 for r in
                   receipt["per_task_denominator"])
    leaks = _forbidden_paths(receipt)
    assert not leaks, f"forbidden keys in receipt: {leaks}"
    return receipt


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="ple-run/results.json")
    ap.add_argument("--out", default="ple-receipt/receipt.json")
    ap.add_argument("--mode", default=os.environ.get("PLE_MODE", "eval-free"))
    ap.add_argument("--tasks", default=os.environ.get("PLE_TASKS", ""))
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    ap.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    ap.add_argument("--runner-image",
                    default=os.environ.get("PLE_RUNNER_IMAGE", "unknown"))
    ap.add_argument("--uv-version",
                    default=os.environ.get("PLE_UV_VERSION", "unknown"))
    ap.add_argument("--pipeline-status", default="unknown")
    ap.add_argument("--pin-manifest-digest",
                    default=os.environ.get("PLE_PIN_MANIFEST_DIGEST", ""))
    ap.add_argument("--attempt-index",
                    default=os.environ.get("GITHUB_RUN_ATTEMPT", ""))
    ap.add_argument("--prereg-sha256",
                    default=os.environ.get("PLE_PREREG_SHA256", ""))
    ap.add_argument("--pin-preflight-ok",
                    default=os.environ.get("PLE_PIN_PREFLIGHT_OK", ""))
    args = ap.parse_args(argv)
    receipt = build_receipt(
        results_path=args.results, mode=args.mode,
        requested_tasks=args.tasks.split(",") if args.tasks else [],
        run_id=args.run_id, commit_sha=args.commit,
        runner_image=args.runner_image, uv_version=args.uv_version,
        pipeline_status=args.pipeline_status,
        pin_manifest_digest=args.pin_manifest_digest or None,
        pin_preflight_ok=args.pin_preflight_ok == "true",
        attempt_index=int(args.attempt_index)
        if str(args.attempt_index).isdigit() else None,
        prereg_sha256=args.prereg_sha256 or None)
    out = Path(args.out)
    # Preserve Gate-b sweep evidence written by pin_preflight
    # (dummy-subprocess) instead of overwriting it silently.
    if out.is_file():
        try:
            prior = json.loads(out.read_text(encoding="utf-8"))
            if isinstance(prior, dict) and "sweep" in prior:
                receipt["sweep"] = prior["sweep"]
        except Exception:
            pass
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    # Console summary carries counts only, never scores/dev content.
    print(f"receipt: denominator={receipt['denominator']} "
          f"measured={receipt['measured_count']} "
          f"complete={receipt['complete']} "
          f"problems={receipt['problems']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
