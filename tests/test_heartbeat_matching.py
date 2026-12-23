# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Self-match regression tests for Path 2 matching_pids/kill_matching_pids.

Stdlib-only (no adjudication dependency). Run:
    python3 tests/test_heartbeat_matching.py
"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import signal
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))

import pin_preflight  # noqa: E402


def _make_proc(root: pathlib.Path, entries: dict[int | str, bytes]) -> None:
    for pid, raw in entries.items():
        d = root / str(pid)
        d.mkdir(parents=True, exist_ok=True)
        if str(pid).isdigit():
            (d / "cmdline").write_bytes(raw)


def _cmdline(*parts: str) -> bytes:
    return b"\x00".join(p.encode("utf-8") for p in parts) + b"\x00"


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.t = start

    def now(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        self.t += dt


def test_matching_pids_excludes_self_and_pin_preflight():
    with tempfile.TemporaryDirectory() as td:
        proc = pathlib.Path(td)
        _make_proc(proc, {
            # Self PID even if cmdline contains pattern and not pin_preflight.py
            100: _cmdline("python3", "eval/run.py", "--self"),
            # Heartbeat writer containing --heartbeat-pattern eval/run.py
            101: _cmdline("python3", "/w/tools/pin_preflight.py",
                          "--heartbeat-progress", "/w/ple-progress.jsonl",
                          "--heartbeat-pattern", "eval/run.py"),
            # Watcher containing --kill-pattern eval/run.py
            102: _cmdline("python3", "/w/tools/pin_preflight.py",
                          "--watch-progress", "/w/ple-progress.jsonl",
                          "--kill-pattern", "eval/run.py"),
            # Real eval/run.py processes
            200: _cmdline("uv", "run", "--frozen", "python", "eval/run.py",
                          "/w/harness", "--tasks", "data-hall-device-takeoff"),
            201: _cmdline("python3", "eval/run.py", "--trials", "1"),
            # Unrelated process + empty cmdline + non-numeric /proc entry
            300: _cmdline("bash", "-c", "sleep 60"),
            301: b"",
            "self": b"",
            "net": b"",
        })
        assert pin_preflight.matching_pids(
            "eval/run.py", proc_root=proc, self_pid=100) == [200, 201]
        assert pin_preflight.matching_pids(
            "eval/run.py", proc_root=proc, self_pid=101) == [100, 200, 201]
        assert pin_preflight.matching_pids(
            "", proc_root=proc, self_pid=100) == []
        assert pin_preflight.matching_pids(
            "eval/run.py", proc_root=proc / "missing", self_pid=100) == []


def test_only_self_and_preflight_means_no_heartbeat_emitted():
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        proc = root / "proc"
        prog = root / "ple-progress.jsonl"
        _make_proc(proc, {
            10: _cmdline("python3", "tools/pin_preflight.py",
                         "--heartbeat-progress", str(prog),
                         "--heartbeat-pattern", "eval/run.py"),
            11: _cmdline("python3", "tools/pin_preflight.py",
                         "--watch-progress", str(prog),
                         "--kill-pattern", "eval/run.py"),
        })
        clk = FakeClock(1000.0)
        n = pin_preflight.heartbeat_loop(
            str(prog), interval=60.0, pattern="eval/run.py",
            seconds=300.0, proc_root=proc, self_pid=10,
            now_fn=clk.now, sleep_fn=clk.sleep,
        )
        assert n == 0, n
        assert not prog.exists(), "must not emit heartbeat on self/watcher only"

        # Now add a real eval/run.py PID: emits 5 heartbeats in 300s window.
        _make_proc(proc, {
            42: _cmdline("python3", "eval/run.py", "/w", "--tasks", "canary"),
        })
        clk2 = FakeClock(2000.0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            n2 = pin_preflight.heartbeat_loop(
                str(prog), interval=60.0, pattern="eval/run.py",
                seconds=300.0, proc_root=proc, self_pid=10,
                now_fn=clk2.now, sleep_fn=clk2.sleep,
            )
        assert n2 == 5, n2
        rows = [json.loads(ln) for ln in prog.read_text(encoding="utf-8").splitlines()]
        assert len(rows) == 5 and all(r["kind"] == "progress" for r in rows), rows


def test_heartbeat_interval_bounds():
    with tempfile.TemporaryDirectory() as td:
        prog = str(pathlib.Path(td) / "ple-progress.jsonl")
        for bad in (0, -1, -60, 121, 999):
            try:
                pin_preflight.heartbeat_loop(prog, interval=bad, seconds=1)
                raise AssertionError(f"expected ValueError for interval={bad}")
            except ValueError:
                pass


def test_kill_matching_pids_and_watcher_exclude_self_and_preflight():
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        proc = root / "proc"
        prog = root / "ple-progress.jsonl"
        _make_proc(proc, {
            10: _cmdline("python3", "tools/pin_preflight.py",
                         "--watch-progress", str(prog),
                         "--kill-pattern", "eval/run.py"),
            11: _cmdline("python3", "tools/pin_preflight.py",
                         "--heartbeat-progress", str(prog),
                         "--heartbeat-pattern", "eval/run.py"),
            55: _cmdline("python3", "eval/run.py", "/w", "--tasks", "t1"),
            56: _cmdline("python3", "eval/run.py", "/w", "--tasks", "t2"),
        })
        signaled: list[tuple[int, int]] = []

        def fake_kill(pid: int, sig: int) -> None:
            signaled.append((pid, sig))
            if pid == 56:
                raise ProcessLookupError(pid)

        clk = FakeClock(1000.0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            decision = pin_preflight.watch_progress(
                str(prog), seconds=900.0, poll=60.0,
                kill_pattern="eval/run.py", no_progress_minutes=10,
                proc_root=proc, self_pid=10, kill_fn=fake_kill,
                now_fn=clk.now, sleep_fn=clk.sleep,
            )
        assert decision["trip"] and decision["reason"] == "breaker_no_progress"
        assert "BREAKER_TRIP " in out.getvalue()
        assert pathlib.Path(str(prog) + ".trip").is_file()
        assert signaled == [(55, signal.SIGTERM), (56, signal.SIGTERM)], signaled
        # Neither self (10) nor heartbeat writer (11) signaled.
        assert 10 not in [p for p, _ in signaled]
        assert 11 not in [p for p, _ in signaled]


def test_no_pkill_or_pgrep_in_watcher_or_heartbeat():
    src = (REPO / "tools" / "pin_preflight.py").read_text(encoding="utf-8")
    assert '"pkill"' not in src and "'pkill'" not in src
    assert '"pgrep"' not in src and "'pgrep'" not in src


if __name__ == "__main__":
    test_matching_pids_excludes_self_and_pin_preflight()
    test_only_self_and_preflight_means_no_heartbeat_emitted()
    test_heartbeat_interval_bounds()
    test_kill_matching_pids_and_watcher_exclude_self_and_preflight()
    test_no_pkill_or_pgrep_in_watcher_or_heartbeat()
    print("ALL HEARTBEAT MATCHING TESTS OK")
