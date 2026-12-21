#!/usr/bin/env python3
"""Bukti PCQ/NPE untuk earnappd di Termux memakai artefak CI dan mock test-mode.

Mencakup: dry-run konfigurasi default/eksplisit, validasi flag invalid (exit 2),
stream_bench default dan non-default, slow_stream default, serta slow_stream dengan
budget ingress kecil yang harus overflow secara fail-closed.
"""

import argparse
import datetime
import importlib.util
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT_TMP = "/data/data/com.termux/files/usr/tmp"


def load_bench():
    path = Path(__file__).with_name("bench-termux.py")
    spec = importlib.util.spec_from_file_location("bench_termux", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("tidak dapat memuat bench-termux.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bt = load_bench()

DEFAULT_PCQ = {"frames": 16, "bytes": 262144, "tunnel_bytes": 1048576, "max_streams": 64}


def pcq_flags(values):
    return [
        "--pcq-frames",
        str(values["frames"]),
        "--pcq-bytes",
        str(values["bytes"]),
        "--pcq-tunnel-bytes",
        str(values["tunnel_bytes"]),
        "--pcq-max-streams",
        str(values["max_streams"]),
    ]


def dry_run(binary, data_dir, extra):
    args = [
        str(binary),
        "--data-dir",
        str(data_dir),
        "run",
        "--mode",
        "direct",
        "--dry-run",
    ] + extra
    code, stdout, stderr, elapsed_ms = bt.run_capture(args, timeout=20)
    plan = None
    try:
        plan = json.loads(stdout)
    except json.JSONDecodeError:
        plan = None
    return {
        "exit_code": code,
        "elapsed_ms": round(elapsed_ms, 3),
        "plan": plan,
        "stderr": stderr.strip()[:300],
    }


def stream_case(bin_dir, work, name, scenario, event_name, pcq, timeout):
    case_dir = work / name
    with bt.Mock(bin_dir, case_dir / "mock", scenario) as mock:
        data = case_dir / "data"
        bt.write_nodes(data, 1)
        with bt.Runner(bin_dir, case_dir / "daemon", data, mock, "direct", pcq_flags(pcq)) as daemon:
            event, samples, elapsed_ms = bt.sample_until_event(daemon, mock, event_name, timeout)
            details = event.get("details", {})
            alive_after = daemon.alive()
            rss = [sample["rss_kb"] for sample in samples if sample["rss_kb"] is not None]
            ticks = [sample["cpu_ticks"] for sample in samples if sample["cpu_ticks"] is not None]
            ticks_delta = (ticks[-1] - ticks[0]) if len(ticks) > 1 else None
            daemon.signal("TERM")
            code, shutdown_ms = daemon.wait_exit(12)
            return {
                "scenario": scenario,
                "pcq": pcq,
                "details": details,
                "alive_after_event": alive_after,
                "wall_ms": round(elapsed_ms, 3),
                "rss_kb_peak": max(rss) if rss else None,
                "cpu_percent_one_core": bt.cpu_percent(ticks_delta, elapsed_ms / 1000.0),
                "exit_code": code,
                "shutdown_ms": shutdown_ms,
            }


def main():
    parser = argparse.ArgumentParser(description="Bukti PCQ/NPE earnappd")
    parser.add_argument("--bin-dir", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    bin_dir = Path(args.bin_dir).resolve()
    binary = bin_dir / "earnappd"
    if not binary.is_file() or not (bin_dir / "earnappd-mock").is_file():
        parser.error("--bin-dir harus memuat earnappd dan earnappd-mock")

    root = Path(tempfile.mkdtemp(prefix="earnapp-pcq.", dir=ROOT_TMP))
    try:
        data_dir = root / "data"
        bt.write_nodes(data_dir, 1)

        code, stdout, _, _ = bt.run_capture([str(binary), "version"], timeout=15)
        version = stdout.strip() if code == 0 else None

        default_plan = dry_run(binary, data_dir, [])
        explicit_pcq = {
            "frames": 8,
            "bytes": 65536,
            "tunnel_bytes": 131072,
            "max_streams": 32,
        }
        explicit_plan = dry_run(binary, data_dir, pcq_flags(explicit_pcq))

        invalid_cases = {
            "frames_0": ["--pcq-frames", "0"],
            "frames_1025": ["--pcq-frames", "1025"],
            "bytes_4095": ["--pcq-bytes", "4095"],
            "tunnel_bytes_kurang_dari_bytes": [
                "--pcq-bytes",
                "262144",
                "--pcq-tunnel-bytes",
                "131072",
            ],
            "max_streams_0": ["--pcq-max-streams", "0"],
            "max_streams_1025": ["--pcq-max-streams", "1025"],
            "bukan_angka": ["--pcq-frames", "abc"],
        }
        invalid = {}
        for case, extra in invalid_cases.items():
            outcome = dry_run(binary, data_dir, extra)
            outcome.pop("plan", None)
            invalid[case] = outcome

        bench_default = stream_case(
            bin_dir,
            root,
            "bench-default",
            "stream_bench",
            "stream_bench_result",
            DEFAULT_PCQ,
            120,
        )
        slow_default = stream_case(
            bin_dir,
            root,
            "slow-default",
            "slow_stream",
            "slow_result",
            DEFAULT_PCQ,
            90,
        )
        safe_custom = {"frames": 8, "bytes": 65536, "tunnel_bytes": 131072, "max_streams": 64}
        slow_custom = stream_case(
            bin_dir,
            root,
            "slow-custom",
            "slow_stream",
            "slow_result",
            safe_custom,
            90,
        )
        overflow_pcq = {"frames": 4, "bytes": 16384, "tunnel_bytes": 32768, "max_streams": 64}
        overflow = stream_case(
            bin_dir,
            root,
            "slow-overflow",
            "slow_stream",
            "slow_result",
            overflow_pcq,
            45,
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)

    checks = {
        "version_ok": bool(version),
        "default_plan_pcq": (default_plan.get("plan") or {}).get("pcq") == DEFAULT_PCQ,
        "explicit_plan_pcq": (explicit_plan.get("plan") or {}).get("pcq") == explicit_pcq,
        "invalid_rejected_exit_2": all(item["exit_code"] == 2 for item in invalid.values()),
        "stream_bench_default_ok": bool(bench_default["details"].get("ok"))
        and bench_default["details"].get("mismatches") == 0
        and bench_default["details"].get("streams") == 64
        and bench_default["details"].get("sent_bytes") == 8 * 64 * 16_384
        and bench_default["details"].get("received_bytes") == 8 * 64 * 16_384
        and bench_default["exit_code"] == 0,
        "slow_default_ok": bool(slow_default["details"].get("ok"))
        and slow_default["details"].get("sent") == 2_097_152
        and slow_default["details"].get("received") == 2_097_152
        and slow_default["exit_code"] == 0,
        "slow_custom_ok": bool(slow_custom["details"].get("ok"))
        and slow_custom["details"].get("received") == 2_097_152
        and slow_custom["exit_code"] == 0,
        "overflow_fail_closed": overflow["details"].get("ok") is False
        and isinstance(overflow["details"].get("received"), int)
        and overflow["details"]["received"] < 2_097_152
        and overflow["alive_after_event"] is True
        and overflow["exit_code"] == 0,
    }

    evidence = {
        "schema": 1,
        "kind": "pcq-npe-termux",
        "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "date": time.strftime("%Y%m%d"),
        "binary": {
            "version": version,
            "size_bytes": binary.stat().st_size,
            "sha256": bt.sha256_file(binary),
        },
        "default_pcq": DEFAULT_PCQ,
        "dry_run": {
            "default": default_plan,
            "explicit": explicit_plan,
            "invalid": invalid,
        },
        "mock_cases": {
            "stream_bench_default": bench_default,
            "slow_stream_default": slow_default,
            "slow_stream_custom_8_65536_131072": slow_custom,
            "slow_stream_overflow_4_16384_32768": overflow,
        },
        "checks": checks,
        "ok": all(checks.values()),
        "notes": (
            "slow_stream mengirim 4x16 KiB per batch (64 KiB) ke stream vfd 1. Budget ingress "
            "16384 byte membuat push ditolak dan stream ditutup (fail-closed, peer diberi fin "
            "dan tun_destroy); daemon tetap hidup. Budget default 256 KiB tidak terpengaruh. "
            "stream_bench memakai 64 stream x 16 KiB x 8 ronde = 8 MiB."
        ),
        "sanitization": "Tidak ada UUID, kredensial, atau alamat layanan nyata; semua via loopback mock.",
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"ok": evidence["ok"], "checks": checks}, ensure_ascii=False))
    return 0 if evidence["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
