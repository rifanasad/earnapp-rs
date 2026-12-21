#!/usr/bin/env python3
"""Harness benchmark P0-P8 untuk earnappd di Termux memakai artefak CI.

Hanya memakai pustaka standar Python, /proc, readelf, dan earnappd-mock (mode test).
Tidak menyentuh layanan produksi dan tidak menulis data sensitif ke evidence.
"""

import argparse
import datetime
import fcntl
import json
import math
import os
import platform
import re
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT_TMP = os.environ.get("TMPDIR") or "/data/data/com.termux/files/usr/tmp"
CLK_TCK = os.sysconf("SC_CLK_TCK")
ALL_CASES = ["P0", "P1", "P2", "P3", "P3b", "P4", "P5", "P6", "P7", "P8"]


class BenchError(RuntimeError):
    pass


def log(message):
    print(f"[bench] {message}", flush=True)


def base_env(test_mode=False):
    env = {
        key: value
        for key, value in os.environ.items()
        if key
        not in (
            "EARNAPPD_TEST_MODE",
            "EARNAPPD_DATA_DIR",
            "EARNAPPD_LOG",
            "EARNAPPD_LOG_FORMAT",
        )
    }
    if test_mode:
        env["EARNAPPD_TEST_MODE"] = "1"
    return env


def percentile(sorted_values, p):
    if not sorted_values:
        return None
    rank = max(0, min(len(sorted_values) - 1, math.ceil(p / 100.0 * len(sorted_values)) - 1))
    return sorted_values[rank]


def summarize_ms(values):
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "min_ms": round(ordered[0], 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(float(percentile(ordered, 95)), 3),
        "max_ms": round(ordered[-1], 3),
    }


def read_events(path):
    try:
        text = Path(path).read_text()
    except OSError:
        return []
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            events.append(value)
    return events


def events_named(events, name):
    return [event for event in events if event.get("event") == name]


def read_proc(pid):
    sample = {"rss_kb": None, "cpu_ticks": None, "threads": None, "fds": None}
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    sample["rss_kb"] = int(line.split()[1])
                    break
    except (OSError, ValueError):
        pass
    try:
        data = Path(f"/proc/{pid}/stat").read_text()
        rest = data.rsplit(")", 1)[1].split()
        sample["cpu_ticks"] = int(rest[11]) + int(rest[12])
    except (OSError, IndexError, ValueError):
        pass
    try:
        sample["threads"] = len(os.listdir(f"/proc/{pid}/task"))
    except OSError:
        pass
    try:
        sample["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    return sample


def cpu_percent(ticks_delta, wall_seconds):
    if ticks_delta is None or wall_seconds <= 0:
        return None
    return round(ticks_delta / CLK_TCK / wall_seconds * 100.0, 4)


def write_nodes(data_dir, count):
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    path = data_dir / "nodes.txt"
    body = "".join(f"sdk-node-{index:032x}\n" for index in range(count))
    path.write_text(body)
    os.chmod(path, 0o600)


def lock_released(data_dir):
    path = Path(data_dir) / ".earnappd.lock"
    if not path.is_file():
        return {"lock_file": False, "released": False}
    with open(path, "rb") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"lock_file": True, "released": False}
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    return {"lock_file": True, "released": True}


def read_meta(data_dir):
    path = Path(data_dir) / "nodes_meta.json"
    try:
        meta = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return meta if isinstance(meta, dict) else None


def meta_registered_count(data_dir):
    meta = read_meta(data_dir)
    if not meta:
        return 0
    registered = meta.get("registered")
    return len(registered) if isinstance(registered, dict) else 0


def connected_routes(log_path):
    try:
        text = Path(log_path).read_text(errors="replace")
    except OSError:
        return []
    routes = []
    for line in text.splitlines():
        if "sesi kontrol terhubung" not in line:
            continue
        match = re.search(r"(?:^| )route=([^ ]+)", line)
        if match:
            routes.append(match.group(1))
    return routes


class Mock:
    def __init__(self, bin_dir, workdir, scenario, heartbeat=None):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.ca = self.workdir / "ca.pem"
        self.ready_path = self.workdir / "ready.json"
        self.events_path = self.workdir / "events.jsonl"
        args = [
            str(Path(bin_dir) / "earnappd-mock"),
            "--scenario",
            scenario,
            "--ca-out",
            str(self.ca),
            "--ready-out",
            str(self.ready_path),
            "--events",
            str(self.events_path),
        ]
        if heartbeat:
            args += ["--heartbeat", heartbeat]
        self._stdout = open(self.workdir / "mock.stdout", "wb")
        self._stderr = open(self.workdir / "mock.stderr", "wb")
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=self._stdout,
            stderr=self._stderr,
            env=base_env(),
        )
        self.ready = self._wait_ready()

    def _wait_ready(self):
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self.ready_path.is_file():
                try:
                    value = json.loads(self.ready_path.read_text())
                except json.JSONDecodeError:
                    value = None
                if isinstance(value, dict) and "control" in value:
                    return value
            if self.proc.poll() is not None:
                raise BenchError(f"mock berhenti sebelum siap (exit {self.proc.returncode})")
            time.sleep(0.02)
        raise BenchError("timeout menunggu ready mock")

    def events(self):
        return read_events(self.events_path)

    def wait_events(self, name, count, timeout):
        deadline = time.monotonic() + timeout
        while True:
            matched = events_named(self.events(), name)
            if len(matched) >= count:
                return matched
            if self.proc.poll() is not None:
                raise BenchError(f"mock berhenti saat menunggu {name}")
            if time.monotonic() >= deadline:
                raise BenchError(f"timeout menunggu {count} event {name} (ada {len(matched)})")
            time.sleep(0.05)

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        self._stdout.close()
        self._stderr.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class Runner:
    def __init__(self, bin_dir, workdir, data_dir, mock, mode, extra=()):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.stdout_path = self.workdir / "runner.stdout"
        self.stderr_path = self.workdir / "runner.stderr"
        ready = mock.ready
        args = [
            str(Path(bin_dir) / "earnappd"),
            "--data-dir",
            str(data_dir),
            "run",
            "--mode",
            mode,
            "--test-mode",
            "--test-control",
            f"127.0.0.1:{ready['control']}",
            "--test-register-host",
            f"127.0.0.1:{ready['api']}",
            "--test-config-url",
            f"https://localhost:{ready['api']}/sdk_config_webos.json",
            "--test-geo-url",
            f"https://localhost:{ready['api']}/geo",
            "--test-echo",
            f"127.0.0.1:{ready['echo']}",
            "--test-sni",
            "localhost",
            "--test-ca",
            str(mock.ca),
        ]
        if mode == "proxy":
            args += [
                "--test-proxy-source",
                f"https://localhost:{ready['api']}/proxies.txt",
            ]
        args += list(extra)
        self._stdout = open(self.stdout_path, "wb")
        self._stderr = open(self.stderr_path, "wb")
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=self._stdout,
            stderr=self._stderr,
            env=base_env(test_mode=True),
        )
        self._closed = False

    @property
    def pid(self):
        return self.proc.pid

    def alive(self):
        return self.proc.poll() is None

    def signal(self, name="TERM"):
        os.kill(self.proc.pid, signal.SIGTERM if name == "TERM" else signal.SIGINT)

    def wait_exit(self, timeout):
        started = time.monotonic()
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            self.proc.kill()
            self.proc.wait()
            raise BenchError(f"runner tidak keluar dalam {timeout}s") from error
        elapsed_ms = (time.monotonic() - started) * 1000.0
        self._close_files()
        return code, round(elapsed_ms, 3)

    def stderr_tail(self, limit=1200):
        try:
            text = self.stderr_path.read_text(errors="replace")
        except OSError:
            return ""
        return text[-limit:]

    def _close_files(self):
        if not self._closed:
            self._stdout.close()
            self._stderr.close()
            self._closed = True

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._close_files()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.cleanup()
        return False


def cmd_help(bin_dir):
    return [str(Path(bin_dir) / "earnappd"), "--help"]


def run_capture(args, timeout=30.0, env=None):
    started = time.monotonic_ns()
    proc = subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env if env is not None else base_env(),
    )
    elapsed_ms = (time.monotonic_ns() - started) / 1e6
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def parse_readelf(path):
    info = {"interpreter": None, "needed": []}
    try:
        program = subprocess.run(
            ["readelf", "-l", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            env=base_env(),
        ).stdout
        for line in program.splitlines():
            if "interpreter" in line:
                if "interpreter:" in line:
                    value = line.split("interpreter:", 1)[1].strip().rstrip("]").strip()
                    if value:
                        info["interpreter"] = value
                        break
                match = re.search(r"\[(.+?)\]", line)
                if match:
                    info["interpreter"] = match.group(1)
        dynamic = subprocess.run(
            ["readelf", "-d", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            env=base_env(),
        ).stdout
        info["needed"] = re.findall(r"\(NEEDED\).*?\[(.+?)\]", dynamic)
    except (OSError, subprocess.SubprocessError):
        pass
    return info


def sha256_file(path):
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def case_p0(ctx):
    result = {"ok": True, "binaries": {}}
    for name in ("earnappd", "earnappd-mock"):
        path = ctx["bin_dir"] / name
        entry = {
            "path": str(path),
            "size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
        entry.update(parse_readelf(path))
        result["binaries"][name] = entry
    earnappd = result["binaries"]["earnappd"]
    code, stdout, stderr, _ = run_capture([str(ctx["bin_dir"] / "earnappd"), "version"], timeout=15)
    result["version_exit_code"] = code
    result["version"] = stdout.strip()
    result["version_stderr"] = stderr.strip()[:300]
    match = re.search(r"\(([0-9a-f]{7,40})\)", stdout)
    result["commit"] = match.group(1) if match else None
    result["size_budget_bytes"] = 2_621_440
    result["size_within_budget"] = earnappd["size_bytes"] <= 2_621_440
    if code != 0 or not result["size_within_budget"]:
        result["ok"] = False
    return result


def case_p1(ctx):
    data_dir = ctx["work"] / "p1-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    binary = str(ctx["bin_dir"] / "earnappd")
    cases = {
        "help": [binary, "--help"],
        "version": [binary, "version"],
        "dry_run": [binary, "--data-dir", str(data_dir), "run", "--mode", "direct", "--dry-run"],
    }
    env = base_env()
    result = {"ok": True, "warmup": 5, "samples": 30, "cases": {}}
    for name, args in cases.items():
        for _ in range(5):
            code, _, _, _ = run_capture(args, timeout=15, env=env)
            if code != 0:
                raise BenchError(f"pemanasan {name} exit {code}")
        timings = []
        codes = set()
        for _ in range(30):
            code, _, _, elapsed_ms = run_capture(args, timeout=15, env=env)
            codes.add(code)
            timings.append(elapsed_ms)
        summary = summarize_ms(timings)
        summary["exit_codes"] = sorted(codes)
        budget = 50.0 if name in ("help", "version") else None
        summary["median_budget_ms"] = budget
        summary["within_budget"] = budget is None or summary["median_ms"] < budget
        result["cases"][name] = summary
        if codes != {0} or not summary["within_budget"]:
            result["ok"] = False
    return result


def sample_until_event(runner, mock, event_name, timeout, interval=0.05):
    deadline = time.monotonic() + timeout
    samples = []
    started = time.monotonic()
    while time.monotonic() < deadline:
        matched = events_named(mock.events(), event_name)
        if matched:
            samples.append({"t_ms": round((time.monotonic() - started) * 1000.0, 2), **read_proc(runner.pid)})
            return matched[0], samples, round((time.monotonic() - started) * 1000.0, 2)
        if not runner.alive():
            raise BenchError(f"runner berhenti sebelum {event_name}: {runner.stderr_tail()}")
        samples.append({"t_ms": round((time.monotonic() - started) * 1000.0, 2), **read_proc(runner.pid)})
        time.sleep(interval)
    raise BenchError(f"timeout menunggu event {event_name}")


def case_p2(ctx):
    seconds = ctx["p2_seconds"]
    case_dir = ctx["work"] / "p2"
    with Mock(ctx["bin_dir"], case_dir / "mock", "idle_worker") as mock:
        data = case_dir / "data"
        write_nodes(data, 25)
        with Runner(
            ctx["bin_dir"],
            case_dir / "runner",
            data,
            mock,
            "direct",
            ["--nodes", str(data / "nodes.txt")],
        ) as runner:
            mock.wait_events("control_worker_session", 25, 45)
            time.sleep(0.3)
            started = time.monotonic()
            deadline = started + seconds
            samples = []
            while time.monotonic() < deadline:
                if not runner.alive():
                    raise BenchError(f"runner mati saat idle: {runner.stderr_tail()}")
                samples.append(
                    {
                        "t_ms": round((time.monotonic() - started) * 1000.0, 2),
                        **read_proc(runner.pid),
                    }
                )
                time.sleep(max(0.0, min(1.0, deadline - time.monotonic())))
            elapsed = time.monotonic() - started
            rss = [s["rss_kb"] for s in samples if s["rss_kb"] is not None]
            threads = [s["threads"] for s in samples if s["threads"] is not None]
            fds = [s["fds"] for s in samples if s["fds"] is not None]
            first_ticks = next((s["cpu_ticks"] for s in samples if s["cpu_ticks"] is not None), None)
            last_ticks = next(
                (s["cpu_ticks"] for s in reversed(samples) if s["cpu_ticks"] is not None), None
            )
            tick_window = (
                samples[-1]["t_ms"] / 1000.0 - samples[0]["t_ms"] / 1000.0 if len(samples) > 1 else 0
            )
            ticks_delta = (
                last_ticks - first_ticks
                if first_ticks is not None and last_ticks is not None
                else None
            )
            sessions = len(events_named(mock.events(), "control_worker_session"))
            connect_requests = len(events_named(mock.events(), "connect_requested"))
            tunnels = any(
                bool(event.get("details", {}).get("ok"))
                for event in events_named(mock.events(), "agent_tun_open")
            )
            runner.signal("TERM")
            code, shutdown_ms = runner.wait_exit(12)
            registered = meta_registered_count(data)
            result = {
                "ok": code == 0
                and bool(rss)
                and sessions == 25
                and connect_requests == 0
                and not tunnels
                and registered == 25,
                "scenario": "idle_worker",
                "workers": 25,
                "worker_sessions": sessions,
                "connect_requests": connect_requests,
                "tunnels": 1 if tunnels else 0,
                "seconds_requested": seconds,
                "seconds_actual": round(elapsed, 2),
                "samples": len(samples),
                "rss_kb": {
                    "start": rss[0] if rss else None,
                    "median": round(statistics.median(rss), 1) if rss else None,
                    "peak": max(rss) if rss else None,
                },
                "cpu_percent_one_core": cpu_percent(ticks_delta, tick_window),
                "cpu_ticks_delta": ticks_delta,
                "threads": {
                    "start": threads[0] if threads else None,
                    "peak": max(threads) if threads else None,
                    "end": threads[-1] if threads else None,
                },
                "fds": {
                    "start": fds[0] if fds else None,
                    "peak": max(fds) if fds else None,
                    "end": fds[-1] if fds else None,
                },
                "exit_code": code,
                "shutdown_ms": shutdown_ms,
                "nodes_registered": registered,
                "lock": lock_released(data),
            }
            if not result["lock"]["released"]:
                result["ok"] = False
            if result["rss_kb"]["peak"] is not None and result["rss_kb"]["peak"] > 15 * 1024:
                result["rss_within_budget"] = False
            else:
                result["rss_within_budget"] = True
            return result


def case_p3(ctx):
    case_dir = ctx["work"] / "p3"
    pcq = {
        "pcq_frames": "16",
        "pcq_bytes": "262144",
        "pcq_tunnel_bytes": "1048576",
        "pcq_max_streams": "64",
    }
    extra = [
        "--pcq-frames",
        pcq["pcq_frames"],
        "--pcq-bytes",
        pcq["pcq_bytes"],
        "--pcq-tunnel-bytes",
        pcq["pcq_tunnel_bytes"],
        "--pcq-max-streams",
        pcq["pcq_max_streams"],
    ]
    with Mock(ctx["bin_dir"], case_dir / "mock", "stream_bench") as mock:
        data = case_dir / "data"
        write_nodes(data, 1)
        with Runner(ctx["bin_dir"], case_dir / "runner", data, mock, "direct", extra) as runner:
            event, samples, elapsed_ms = sample_until_event(
                runner, mock, "stream_bench_result", 120
            )
            details = event.get("details", {})
            rss = [s["rss_kb"] for s in samples if s["rss_kb"] is not None]
            ticks = [s["cpu_ticks"] for s in samples if s["cpu_ticks"] is not None]
            ticks_delta = (ticks[-1] - ticks[0]) if len(ticks) > 1 else None
            elapsed_s = details.get("elapsed_ms", 0) / 1000.0
            sent = details.get("sent_bytes", 0)
            throughput = round(sent / elapsed_s / (1024 * 1024), 3) if elapsed_s > 0 else None
            runner.signal("TERM")
            code, shutdown_ms = runner.wait_exit(12)
            result = {
                "ok": bool(details.get("ok")) and code == 0,
                "scenario": "stream_bench",
                "pcq": pcq,
                "streams": details.get("streams"),
                "rounds": details.get("rounds"),
                "chunk_bytes": details.get("chunk_bytes"),
                "sent_bytes": sent,
                "received_bytes": details.get("received_bytes"),
                "mismatches": details.get("mismatches"),
                "elapsed_ms": details.get("elapsed_ms"),
                "throughput_mib_s": throughput,
                "latency_us": {"p50": details.get("p50_us"), "p95": details.get("p95_us")},
                "latency_samples": details.get("samples"),
                "wall_ms": elapsed_ms,
                "rss_kb": {
                    "start": rss[0] if rss else None,
                    "peak": max(rss) if rss else None,
                },
                "cpu_percent_one_core": cpu_percent(ticks_delta, elapsed_ms / 1000.0),
                "exit_code": code,
                "shutdown_ms": shutdown_ms,
            }
            if details.get("mismatches"):
                result["ok"] = False
            return result


def case_p3b(ctx):
    case_dir = ctx["work"] / "p3b"
    pcq = {
        "pcq_frames": "16",
        "pcq_bytes": "262144",
        "pcq_tunnel_bytes": "1048576",
        "pcq_max_streams": "64",
    }
    extra = [
        "--pcq-frames",
        pcq["pcq_frames"],
        "--pcq-bytes",
        pcq["pcq_bytes"],
        "--pcq-tunnel-bytes",
        pcq["pcq_tunnel_bytes"],
        "--pcq-max-streams",
        pcq["pcq_max_streams"],
    ]
    with Mock(ctx["bin_dir"], case_dir / "mock", "slow_stream") as mock:
        data = case_dir / "data"
        write_nodes(data, 1)
        with Runner(ctx["bin_dir"], case_dir / "runner", data, mock, "direct", extra) as runner:
            event, samples, elapsed_ms = sample_until_event(runner, mock, "slow_result", 90)
            details = event.get("details", {})
            rss = [s["rss_kb"] for s in samples if s["rss_kb"] is not None]
            ticks = [s["cpu_ticks"] for s in samples if s["cpu_ticks"] is not None]
            ticks_delta = (ticks[-1] - ticks[0]) if len(ticks) > 1 else None
            runner.signal("TERM")
            code, shutdown_ms = runner.wait_exit(12)
            expected = 2_097_152
            result = {
                "ok": bool(details.get("ok"))
                and code == 0
                and details.get("sent") == expected
                and details.get("received") == expected,
                "scenario": "slow_stream",
                "pcq": pcq,
                "sent_bytes": details.get("sent"),
                "received_bytes": details.get("received"),
                "wall_ms": elapsed_ms,
                "rss_kb": {
                    "start": rss[0] if rss else None,
                    "peak": max(rss) if rss else None,
                },
                "cpu_percent_one_core": cpu_percent(ticks_delta, elapsed_ms / 1000.0),
                "exit_code": code,
                "shutdown_ms": shutdown_ms,
            }
            return result


def gap_ms(moment):
    return round((time.monotonic() - moment) * 1000.0, 3)


def case_p4(ctx):
    case_dir = ctx["work"] / "p4"
    with Mock(ctx["bin_dir"], case_dir / "mock", "heartbeat_cadence", heartbeat="5s") as mock:
        data = case_dir / "data"
        write_nodes(data, 1)
        with Runner(ctx["bin_dir"], case_dir / "runner", data, mock, "direct") as runner:
            first = mock.wait_events("heartbeat_received", 1, 40)[0]
            first_sample = read_proc(runner.pid)
            first_at = time.monotonic()
            events = mock.wait_events("heartbeat_received", 6, 60)
            last_sample = read_proc(runner.pid)
            wall_s = time.monotonic() - first_at
            ticks_delta = (
                last_sample["cpu_ticks"] - first_sample["cpu_ticks"]
                if last_sample["cpu_ticks"] is not None and first_sample["cpu_ticks"] is not None
                else None
            )
            stamps = [e.get("ts_ms", 0) for e in events]
            intervals = [b - a for a, b in zip(stamps, stamps[1:])]
            deviations = [abs(d - 5000) for d in intervals]
            runner.signal("TERM")
            code, shutdown_ms = runner.wait_exit(12)
            result = {
                "ok": code == 0 and len(intervals) == 5 and max(deviations) < 3000,
                "scenario": "heartbeat_cadence",
                "heartbeat_config": "5s",
                "count": len(events),
                "first_ts_ms": first.get("ts_ms"),
                "intervals_ms": intervals,
                "mean_interval_ms": round(statistics.mean(intervals), 2) if intervals else None,
                "min_interval_ms": min(intervals) if intervals else None,
                "max_interval_ms": max(intervals) if intervals else None,
                "jitter_range_ms": (max(intervals) - min(intervals)) if intervals else None,
                "deviation_from_5000_ms": {
                    "mean": round(statistics.mean(deviations), 2) if deviations else None,
                    "max": max(deviations) if deviations else None,
                },
                "cpu_percent_one_core": cpu_percent(ticks_delta, wall_s),
                "exit_code": code,
                "shutdown_ms": shutdown_ms,
            }
            return result


def case_p5(ctx):
    trials = []
    errors = []
    for index in range(ctx["p5_trials"]):
        case_dir = ctx["work"] / f"p5-{index}"
        try:
            with Mock(ctx["bin_dir"], case_dir / "mock", "abrupt_close") as mock:
                data = case_dir / "data"
                write_nodes(data, 1)
                with Runner(ctx["bin_dir"], case_dir / "runner", data, mock, "direct") as runner:
                    dropped = mock.wait_events("abrupt_drop", 1, 25)[0]
                    sessions = mock.wait_events("control_worker_session", 2, 25)
                    second = next(
                        event
                        for event in sessions
                        if event.get("details", {}).get("session") == 1
                    )
                    reconnect_ms = second["ts_ms"] - dropped["ts_ms"]
                    alive = runner.alive()
                    runner.signal("TERM")
                    code, shutdown_ms = runner.wait_exit(12)
                    trials.append(
                        {
                            "reconnect_ms": reconnect_ms,
                            "alive_after_reconnect": alive,
                            "exit_code": code,
                            "shutdown_ms": shutdown_ms,
                        }
                    )
        except (BenchError, OSError, subprocess.SubprocessError) as error:
            errors.append(f"trial {index}: {error}")
    values = [trial["reconnect_ms"] for trial in trials]
    ok = (
        not errors
        and len(trials) == ctx["p5_trials"]
        and all(trial["exit_code"] == 0 for trial in trials)
        and all(trial["alive_after_reconnect"] for trial in trials)
    )
    result = {
        "ok": ok,
        "scenario": "abrupt_close",
        "trials_requested": ctx["p5_trials"],
        "trials_completed": len(trials),
        "reconnect_ms": summarize_ms(values) if values else None,
        "trials": trials,
        "errors": errors,
    }
    return result


def rotated_route(runner, banned):
    routes = connected_routes(runner.stderr_path)
    if len(routes) < 2 or not banned:
        return None
    latest = routes[-1]
    if latest == routes[0]:
        return None
    if any(entry in latest for entry in banned):
        return None
    return latest


def case_p6(ctx):
    trials = []
    errors = []
    for index in range(ctx["p6_trials"]):
        case_dir = ctx["work"] / f"p6-{index}"
        try:
            with Mock(ctx["bin_dir"], case_dir / "mock", "decline_and_rotate") as mock:
                data = case_dir / "data"
                write_nodes(data, 1)
                with Runner(ctx["bin_dir"], case_dir / "runner", data, mock, "proxy") as runner:
                    sent = mock.wait_events("decline_sent", 1, 45)[0]
                    sessions = mock.wait_events("control_worker_session", 2, 25)
                    second = next(
                        event
                        for event in sessions
                        if event.get("details", {}).get("session") == 1
                    )
                    rotate_ms = second["ts_ms"] - sent["ts_ms"]
                    done = mock.wait_events("agent_done", 1, 30)[0]
                    agent_ok = bool(done.get("details", {}).get("ok"))
                    banned_file = data / "proxies_banned.txt"
                    banned = []
                    banned_mode = None
                    if banned_file.is_file():
                        banned_mode = oct(stat.S_IMODE(banned_file.stat().st_mode))
                        banned = [
                            line.strip().split("#", 1)[0]
                            for line in banned_file.read_text().splitlines()
                            if line.strip()
                        ]
                    route = None
                    deadline = time.monotonic() + 12.0
                    while time.monotonic() < deadline:
                        candidate = rotated_route(runner, banned)
                        if candidate:
                            route = candidate
                            break
                        time.sleep(0.1)
                    runner.signal("TERM")
                    code, shutdown_ms = runner.wait_exit(12)
                    rotated_ok = route is not None
                    trials.append(
                        {
                            "rotate_ms": rotate_ms,
                            "agent_done_ok": agent_ok,
                            "banned_count": len(banned),
                            "banned_mode": banned_mode,
                            "rotated_to_other_exit": rotated_ok,
                            "exit_code": code,
                            "shutdown_ms": shutdown_ms,
                        }
                    )
        except (BenchError, OSError, subprocess.SubprocessError) as error:
            errors.append(f"trial {index}: {error}")
    values = [trial["rotate_ms"] for trial in trials]
    ok = (
        not errors
        and len(trials) == ctx["p6_trials"]
        and all(
            trial["exit_code"] == 0
            and trial["agent_done_ok"]
            and trial["banned_count"] == 1
            and trial["banned_mode"] == "0o600"
            and trial["rotated_to_other_exit"]
            for trial in trials
        )
    )
    result = {
        "ok": ok,
        "scenario": "decline_and_rotate",
        "trials_requested": ctx["p6_trials"],
        "trials_completed": len(trials),
        "rotate_ms": summarize_ms(values) if values else None,
        "trials": trials,
        "errors": errors,
    }
    return result


def case_p7(ctx):
    results = {}
    case_dir = ctx["work"] / "p7-idle"
    with Mock(ctx["bin_dir"], case_dir / "mock", "idle_worker") as mock:
        data = case_dir / "data"
        write_nodes(data, 1)
        with Runner(ctx["bin_dir"], case_dir / "runner", data, mock, "direct") as runner:
            mock.wait_events("control_worker_session", 1, 25)
            runner.signal("TERM")
            code, shutdown_ms = runner.wait_exit(12)
            results["idle"] = {
                "exit_code": code,
                "shutdown_ms": shutdown_ms,
                "nodes_registered": meta_registered_count(data),
                "control_logged": bool(connected_routes(runner.stderr_path)),
                "lock": lock_released(data),
            }
    case_dir = ctx["work"] / "p7-tunnel"
    with Mock(ctx["bin_dir"], case_dir / "mock", "slow_stream") as mock:
        data = case_dir / "data"
        write_nodes(data, 1)
        with Runner(ctx["bin_dir"], case_dir / "runner", data, mock, "direct") as runner:
            opened = mock.wait_events("agent_tun_open", 1, 30)[0]
            tun_ok = bool(opened.get("details", {}).get("ok"))
            runner.signal("TERM")
            code, shutdown_ms = runner.wait_exit(12)
            results["tunnel_active"] = {
                "tunnel_open": tun_ok,
                "exit_code": code,
                "shutdown_ms": shutdown_ms,
                "nodes_registered": meta_registered_count(data),
                "control_logged": bool(connected_routes(runner.stderr_path)),
                "lock": lock_released(data),
            }
    ok = all(
        entry["exit_code"] == 0
        and entry["nodes_registered"] >= 1
        and entry["control_logged"]
        and entry["lock"]["released"]
        and entry["shutdown_ms"] <= 12_000
        for entry in results.values()
    ) and results["tunnel_active"]["tunnel_open"]
    return {"ok": ok, "cases": results}


def case_p8(ctx):
    case_dir = ctx["work"] / "p8"
    with Mock(ctx["bin_dir"], case_dir / "mock", "happy_path") as mock:
        ready = mock.ready
        candidates = case_dir / "candidates.txt"
        lines = [
            f"http://127.0.0.1:{ready['proxy_http']}",
            f"socks5://127.0.0.1:{ready['proxy_socks']}",
        ]
        host = 2
        port = 1
        while len(lines) < 1000:
            lines.append(f"http://127.0.0.{host}:{port}")
            port += 1
            if port > 4:
                port = 1
                host += 1
        candidates.write_text("\n".join(lines) + "\n")
        data_dir = case_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        base = [
            str(ctx["bin_dir"] / "earnappd"),
            "--data-dir",
            str(data_dir),
            "probe",
            "--test-mode",
            "--test-ca",
            str(mock.ca),
            "--test-control",
            f"127.0.0.1:{ready['control']}",
            "--test-echo",
            f"127.0.0.1:{ready['echo']}",
            "--test-geo-url",
            f"https://localhost:{ready['api']}/geo",
            "--test-sni",
            "localhost",
            "--proxy-file",
            str(candidates),
            "--json",
        ]
        env = base_env(test_mode=True)
        parse_timings = []
        parse_errors = set()
        for index in range(11):
            code, stdout, _, elapsed_ms = run_capture(
                base + ["--limit", "0", "--timeout", "1s", "--concurrency", "32"],
                timeout=30,
                env=env,
            )
            if index == 0:
                continue
            if code != 4:
                raise BenchError(f"probe --limit 0 exit {code}, seharusnya 4")
            try:
                report = json.loads(stdout)
                parse_errors.add(report.get("parse_errors"))
            except json.JSONDecodeError as error:
                raise BenchError("probe --limit 0 tidak mengeluarkan JSON") from error
            parse_timings.append(elapsed_ms)
        accepts_before = len(
            [
                event
                for event in events_named(mock.events(), "accept_service")
                if event.get("details", {}).get("service") in ("proxy_http", "proxy_socks")
            ]
        )
        runs = []
        for _ in range(3):
            args = base + ["--limit", "1000", "--timeout", "1s", "--concurrency", "32"]
            started = time.monotonic()
            proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            samples = []
            while proc.poll() is None:
                samples.append(read_proc(proc.pid))
                time.sleep(0.02)
            stdout, stderr = proc.communicate()
            wall_ms = (time.monotonic() - started) * 1000.0
            rss = [s["rss_kb"] for s in samples if s["rss_kb"] is not None]
            ticks = [s["cpu_ticks"] for s in samples if s["cpu_ticks"] is not None]
            ticks_delta = (ticks[-1] - ticks[0]) if len(ticks) > 1 else None
            try:
                report = json.loads(stdout)
            except json.JSONDecodeError:
                report = {"raw_stdout": stdout[:300], "stderr": stderr[:300]}
            runs.append(
                {
                    "exit_code": proc.returncode,
                    "wall_ms": round(wall_ms, 3),
                    "rss_kb_start": rss[0] if rss else None,
                    "rss_kb_peak": max(rss) if rss else None,
                    "cpu_percent_one_core": cpu_percent(ticks_delta, wall_ms / 1000.0),
                    "report": report,
                }
            )
        accepts_after = len(
            [
                event
                for event in events_named(mock.events(), "accept_service")
                if event.get("details", {}).get("service") in ("proxy_http", "proxy_socks")
            ]
        )
        last_report = runs[-1]["report"] if runs else {}
        ok = (
            len(runs) == 3
            and parse_errors == {0}
            and all(run["exit_code"] == 0 for run in runs)
            and last_report.get("candidates") == 1000
            and last_report.get("eligible") == 2
            and last_report.get("parse_errors") == 0
        )
        return {
            "ok": ok,
            "scenario": "happy_path",
            "candidates": 1000,
            "synthetic_unreachable": 998,
            "real_mock_proxies": 2,
            "concurrency": 32,
            "timeout": "1s",
            "parse_only": {
                "samples": len(parse_timings),
                "note": "probe --limit 0: parse seluruh file 1000 baris + startup, tanpa probe",
                **summarize_ms(parse_timings),
            },
            "parse_errors": sorted(parse_errors),
            "probe_runs": runs,
            "mock_proxy_accepts": accepts_after - accepts_before,
        }


CASE_FUNCS = {
    "P0": case_p0,
    "P1": case_p1,
    "P2": case_p2,
    "P3": case_p3,
    "P3b": case_p3b,
    "P4": case_p4,
    "P5": case_p5,
    "P6": case_p6,
    "P7": case_p7,
    "P8": case_p8,
}


def device_info():
    info = {
        "machine": platform.machine(),
        "system": platform.system(),
        "release": platform.release(),
        "python": platform.python_version(),
    }
    for prop, key in (
        ("ro.build.version.release", "android_release"),
        ("ro.build.version.sdk", "android_sdk"),
        ("ro.product.model", "model"),
        ("ro.product.device", "device"),
    ):
        try:
            value = subprocess.run(
                ["getprop", prop],
                capture_output=True,
                text=True,
                timeout=5,
                env=base_env(),
            ).stdout.strip()
            if value:
                info[key] = value
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        battery = subprocess.run(
            ["termux-battery-status"],
            capture_output=True,
            text=True,
            timeout=5,
            env=base_env(),
        ).stdout
        parsed = json.loads(battery)
        info["battery"] = {
            "percentage": parsed.get("percentage"),
            "temperature": parsed.get("temperature"),
            "status": parsed.get("status"),
        }
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass
    return info


def git_commit(repo):
    try:
        return subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            env=base_env(),
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def main():
    parser = argparse.ArgumentParser(description="Benchmark P0-P8 earnappd di Termux")
    parser.add_argument("--bin-dir", required=True, help="direktori earnappd dan earnappd-mock")
    parser.add_argument("--out", required=True, help="jalur evidence JSON")
    parser.add_argument("--p2-seconds", type=float, default=600.0)
    parser.add_argument("--p5-trials", type=int, default=20)
    parser.add_argument("--p6-trials", type=int, default=10)
    parser.add_argument(
        "--only",
        default=",".join(ALL_CASES),
        help="daftar kasus dipisah koma, mis. P0,P1",
    )
    args = parser.parse_args()

    bin_dir = Path(args.bin_dir).resolve()
    out_path = Path(args.out).resolve()
    selected = [item.strip() for item in args.only.split(",") if item.strip()]
    for name in selected:
        if name not in ALL_CASES:
            parser.error(f"kasus tidak dikenal: {name}")
    if "P3" in selected and "P3b" not in selected:
        selected.insert(selected.index("P3") + 1, "P3b")
    if not (bin_dir / "earnappd").is_file() or not (bin_dir / "earnappd-mock").is_file():
        parser.error("--bin-dir harus memuat earnappd dan earnappd-mock")

    if args.p2_seconds < 5:
        parser.error("--p2-seconds minimal 5")
    if args.p5_trials < 1 or args.p6_trials < 1:
        parser.error("jumlah trial minimal 1")

    root = Path(tempfile.mkdtemp(prefix="earnapp-bench.", dir=ROOT_TMP))
    log(f"direktori kerja sementara: {root}")
    ctx = {
        "bin_dir": bin_dir,
        "work": root,
        "p2_seconds": args.p2_seconds,
        "p5_trials": args.p5_trials,
        "p6_trials": args.p6_trials,
    }
    results = {}
    try:
        for name in selected:
            log(f"mulai {name}")
            started = time.monotonic()
            try:
                outcome = CASE_FUNCS[name](ctx)
            except BenchError as error:
                outcome = {"ok": False, "error": str(error)}
            except Exception as error:  # catat kegagalan tak terduga ke evidence
                outcome = {"ok": False, "error": f"{type(error).__name__}: {error}"}
            outcome["wall_ms"] = round((time.monotonic() - started) * 1000.0, 1)
            results[name] = outcome
            log(f"selesai {name}: ok={outcome.get('ok')} ({outcome['wall_ms']} ms)")
    finally:
        shutil.rmtree(root, ignore_errors=True)

    p0 = results.get("P0", {})
    evidence = {
        "schema": 1,
        "kind": "perf-termux",
        "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "date": time.strftime("%Y%m%d"),
        "git_head": git_commit(Path(__file__).resolve().parent.parent),
        "binary": {
            "version": p0.get("version"),
            "commit": p0.get("commit"),
            "earnappd_size_bytes": p0.get("binaries", {})
            .get("earnappd", {})
            .get("size_bytes"),
            "earnappd_sha256": p0.get("binaries", {}).get("earnappd", {}).get("sha256"),
        },
        "device": device_info(),
        "method": {
            "clock": "time.monotonic_ns untuk CLI, ts_ms event mock (epoch ms) untuk reconnect/heartbeat",
            "percentile": "nearest-rank",
            "rss": "/proc/<pid>/status VmRSS",
            "cpu": "/proc/<pid>/stat utime+stime dibagi CLK_TCK dan wall-clock (persen satu inti)",
            "mock": "earnappd-mock mode test, 127.0.0.1, tanpa layanan produksi",
        },
        "results": results,
        "summary": {
            "cases": sorted(results.keys()),
            "passed": sorted(k for k, v in results.items() if v.get("ok")),
            "failed": sorted(k for k, v in results.items() if not v.get("ok")),
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n")
    log(f"evidence ditulis: {out_path}")
    failed = evidence["summary"]["failed"]
    if failed:
        log(f"kasus gagal: {', '.join(failed)}")
        return 1
    log("semua kasus lulus")
    return 0


if __name__ == "__main__":
    sys.exit(main())
