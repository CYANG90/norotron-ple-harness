NO-GO

# GEMINI REVIEW VERDICT — A1 Redispatch Gate (`1d5fc158` + `1aafe77f`)

Date: 2026-12-23 CST
Scope: Redispatch of **A1 only** (`data-hall-device-takeoff`, `eval-free`, caps `300` calls / `5M` tokens / `60m` ceiling, `$0` free-tier envelope).
Commits reviewed: `1d5fc158e6d2455639dab306b6dd0ed6f2555ab2` and `1aafe77f8ad839a99123c2622c44a121a30047ac` on `CYANG90/norotron-ple-harness` (`main`).

## 1. Honest Classification of `run30` (A1 Attempt 2)
- **A1 b1**: Void pre-model (`harbor` not on `PATH`). Fixed in `e1ad4b0`.
- **A1 b2 (`run30`)**: **Void / infra-killed failure (second void)** — terminated at `10m36s`, `exit 130`. The 10m no-progress breaker killed the eval because nothing ever wrote `ple-progress.jsonl`. **No score**; remains immutable in the denominator (`counts_in_denominator=true`), never overwritten.

## 2. What Passed in `1d5fc158` + `1aafe77f`
- `pin_manifest.json` binds `breaker.heartbeat` (`interval_seconds=60 <= 120`, `writer="tools/pin_preflight.py --heartbeat-progress"`).
- `tools/pin_preflight.py` prints `BREAKER_TRIP <json>` before `pkill` and writes `.trip`.
- `.github/workflows/ple-v0-iso.yml` (`a1a9a562e6041cee9ec8c32aad5266966bd17b964ed395716090a8d26f069424`, `22695` bytes LF) starts both watcher and heartbeat writer and cleans them up with `trap 'kill $WATCH_PID $HB_PID 2>/dev/null || true' EXIT`.
- Preflight passes cleanly: `preflight-only` and `eval-free --tasks data-hall-device-takeoff` both return `ok=true, abort=false, problems=[]`, `pin_manifest_digest=sha256:836f0b7eecefb123b60a3aa26e55249fc7a28bbb46d59bcbd34362b24238961a`.
- Hard caps preserved (`300` calls / `5M` tokens / `60m` per-task ceiling, `65m` step timeout, `$0` `eval-free` envelope; `eval-proxy` remains blocked without a named dollar cap).
- `tests/test_norotron.py`, `tests/test_gemini_fixes.py`, `py_compile`, and secret/dev-data/score scan (`0` hits) passed.

## 3. Reasons for `NO-GO`
1. **Self-matching `pgrep -f` makes the heartbeat unconditional (effectively bypasses the 10m breaker)**:
   - `1aafe77f` launches: `pin_preflight.py --heartbeat-progress ... --heartbeat-pattern "eval/run.py" ... &`
   - `1d5fc158` `heartbeat_loop()` checks `pgrep -f "eval/run.py"`. Standard `pgrep -f` scans full command lines and matches **both** the heartbeat writer's own `--heartbeat-pattern eval/run.py` argv **and** the watcher's own `--kill-pattern eval/run.py` argv.
   - Result: `alive` is effectively always `True` regardless of whether `eval/run.py` is alive or progressing. If `eval/run.py` hangs, the 10m no-progress breaker will **never** trip — silently widening the effective stall window from `10m` to the `65m` step timeout (contradicting `HEARTBEAT-FIX.md`: *"Do NOT just raise threshold blindly; heartbeat is root fix."*).
2. **Host-wrapper heartbeat does not observe harness/model progress**:
   - Even if `pgrep` were fixed, checking whether `eval/run.py` exists only confirms process presence, not that `serve.py`/`taskbridge.py` inside Docker is alive or progressing.
3. **Identical-tool-call and error-storm breakers remain inactive**:
   - Neither `1d5fc158` nor `1aafe77f` instruments `serve.py`/`taskbridge.py` to emit `tool_call` or `kind="error"` events (acknowledged in `pin_manifest.json` `honest_limit`). A runaway identical-tool loop or API error storm will only stop at the `300`-call / `5M`-token governor or `65m` step timeout.
4. **Remote CI validation not yet run on `1aafe77f`**:
   - `preflight-only` workflow has not been dispatched on `ubuntu-24.04` (`gh` CLI not installed locally).

## 4. Risks
- **HIGH — Silent breaker bypass on hang**: Hung `eval/run.py` or deadlocked `serve` container burns the full `65m` step timeout instead of tripping at `10m` (still `$0` on `eval-free`, but burns wall time and quota).
- **MEDIUM — `pkill -f "eval/run.py"` self-match (pre-existing)**: If the breaker ever trips, `pkill -f` kills the watcher and heartbeat writer's own argvs (after printing `BREAKER_TRIP` and writing `.trip`).
- **MEDIUM — Blind loop/error-storm spend within task cap**: Without `tool_call`/`error` events, a stuck loop can consume up to `300` calls / `5M` tokens of free-tier quota before the governor wraps up.
- **LOW — `heartbeat_loop()` missing `interval <= 0` guard**: Checks `interval > 120` only (workflow currently hardcodes `60`).
- **LOW — `test_v0_iso.py` not self-contained**: Fails locally with `ModuleNotFoundError: No module named 'adjudication'` (pre-existing).

## 5. Concrete Paths to `OKAY` for A1 Redispatch
- **Path 1 (Preferred — true root fix)**: Replace the host-only `pgrep -f` heartbeat with the already double-verified in-harness emitter (`taskbridge.py` + `serve.py` + `stdout`-only `docker logs` pump + breaker non-masking + `verify_heartbeat()` bindings, staged in `heartbeat-fix-6files.zip`, SHA-256 `baf807f50910b72a04706bf432118bdc5563cb237f5dcbb6a846f6f104d40554`), re-run non-dev `validate-build` on `ubuntu-24.04`, then redispatch A1.
- **Path 2 (Minimal host-fix only)**: At minimum, pass the real `$EVAL_PID` (or `kill -0`) instead of `pgrep -f "eval/run.py"`, switch `kill_pattern` away from self-matching `eval/run.py`, guard `interval <= 0`, and confirm `preflight-only` on `ubuntu-24.04`.
- **Path 3 (Explicit CHIZZO waiver — A1 only)**: CHIZZO may explicitly accept the `65m` step ceiling + `300` calls / `5M` tokens governor as the sole stall guard for **one** `$0` `eval-free` A1 attempt (`data-hall-device-takeoff`), with real harness heartbeats required before Wave 1 / any scaling.

*No eval dispatched, no push, no spend, no submission, and no dev data, scores, or secrets accessed.*
