"""
tests/test_fanotify_stage12.py
===============================
Comprehensive unit & integration tests for:
  - Option B C fanotify kernel sensor binary (`collector/fanotify_sensor`)
  - Python `FanotifyMonitor` wrapper & `PRE_OPEN_PERM` -> JournalVault control loop
  - `QueueJoiner` kernel-attributed `pid_source="fanotify"` pass-through
  - `PipelineBridge` `--sensor fanotify` integration & False-Positive `ALLOW_PID` resume
  - Stage 12 workloads, `inotify` vs `fanotify` ablation, parameter sweep & SVG charts
"""

import json
import os
import queue
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collector.fanotify_monitor import FanotifyMonitor
from collector.process_monitor import ProcessMonitor
from collector.queue_joiner import QueueJoiner
from collector.main import build_arg_parser
from dashboard.backend.pipeline_bridge import PipelineBridge
from src.stage_10_enforcer import Enforcer, JournalVault, Verdict
from src.stage_12_eval import (
    BENIGN_WORKLOADS,
    RANSOMWARE_WORKLOADS,
    Stage12Config,
    populate_eval_corpus,
    run_full_stage12,
    run_single_workload_eval,
    verify_corpus_integrity,
)
from src.stage_9_containment.containment_engine import ContainmentEngine

SENSOR_BIN = PROJECT_ROOT / "collector" / "fanotify_sensor"


def _has_fanotify_cap() -> bool:
    if sys.platform != "linux" or not Path("/mnt/user_home").is_dir():
        return False
    mp = subprocess.run(["mountpoint", "-q", "/mnt/user_home"])
    if mp.returncode != 0:
        return False
    if os.geteuid() == 0:
        return True
    getcap_bin = shutil.which("getcap") or "/usr/sbin/getcap"
    if Path(getcap_bin).exists() and SENSOR_BIN.is_file():
        res = subprocess.run(
            [getcap_bin, str(SENSOR_BIN)], capture_output=True, text=True
        )
        if "cap_sys_admin" in (res.stdout or ""):
            return True
    return False


# ── Mock C Sensor Script (unprivileged IPC verification) ─────────────────

_MOCK_SENSOR_PY = r"""
import json, sys, time

print(json.dumps({"operation": "SENSOR_READY", "mount": sys.argv[1] if len(sys.argv) > 1 else "/tmp"}), flush=True)
target_file = sys.argv[2]
print(json.dumps({
    "operation": "PRE_OPEN_PERM",
    "pid": 4242,
    "seq": 1,
    "file_path": target_file,
    "timestamp": time.time(),
    "pid_source": "fanotify",
}), flush=True)

verdict_line = sys.stdin.readline().strip()
print(json.dumps({
    "operation": "FILE_MODIFY",
    "pid": 4242,
    "file_path": target_file,
    "dest_path": None,
    "file_size": 12,
    "bytes_delta": 12,
    "timestamp": time.time(),
    "pid_source": "fanotify",
    "ack": verdict_line,
}), flush=True)

# Now emit a blocked PRE_OPEN_PERM after receiving DENY_PID or ALLOW/QUIT
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "DENY_PID 4242":
        print(json.dumps({
            "operation": "PRE_OPEN_PERM",
            "pid": 4242,
            "seq": 2,
            "file_path": target_file,
            "timestamp": time.time(),
            "pid_source": "fanotify",
        }), flush=True)
    elif cmd == "QUIT":
        break
"""


# ── 1. C Binary & CLI Tests ──────────────────────────────────────────────


@pytest.mark.skipif(sys.platform != "linux", reason="fanotify C binary is Linux-only")
def test_fanotify_c_binary_compiled_and_help():
    assert SENSOR_BIN.is_file(), f"Compiled binary missing: {SENSOR_BIN}"
    res = subprocess.run(
        [str(SENSOR_BIN), "--help"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert res.returncode == 0
    combined_help = (res.stdout or "") + (res.stderr or "")
    assert "--mount" in combined_help
    assert "--sync-perm" in combined_help


def test_collector_cli_sensor_flags():
    parser = build_arg_parser()
    args = parser.parse_args(["--sensor", "fanotify", "--mount", "/mnt/user_home"])
    assert args.sensor == "fanotify"
    assert args.mount == "/mnt/user_home"

    default_args = parser.parse_args([])
    assert default_args.sensor is None


@pytest.mark.skipif(not _has_fanotify_cap(), reason="Requires root/CAP_SYS_ADMIN and mounted /mnt/user_home")
def test_live_kernel_fanotify_smoke(tmp_path):
    probe = Path("/mnt/user_home") / f".smoke_probe_{os.getpid()}.txt"
    expected = b"CLEAN_PRE_OPEN_PLAINTEXT_KERNEL_CHECK"
    probe.write_bytes(expected)
    captured = []
    timings = []

    def on_pre_open(path: str, pid: int) -> bool:
        if os.path.realpath(path) == os.path.realpath(str(probe)):
            t0 = time.perf_counter()
            captured.append((pid, Path(path).read_bytes()))
            timings.append(time.perf_counter() - t0)
        return True

    q: queue.Queue = queue.Queue()
    mon = FanotifyMonitor(mount_path="/mnt/user_home", sync_perm=True, on_pre_open=on_pre_open)
    mon.start(q, wait_ready_sec=3.0)
    try:
        assert mon.is_alive()
        proc = subprocess.Popen([
            sys.executable, "-c",
            f"with open({str(probe)!r}, 'r+b') as f: f.write(b'CIPHERTEXT_OVERWRITE')",
        ])
        proc.wait(timeout=5.0)
        assert proc.returncode == 0
        assert len(captured) >= 1
        assert captured[0][1] == expected
        assert timings[0] < 0.05, f"PRE_OPEN_PERM safe-PID read took {timings[0]:.3f}s (possible deadlock)"
    finally:
        mon.stop()
        probe.unlink(missing_ok=True)


# ── 2. FanotifyMonitor Wrapper & Pre-Open Vault Integration ──────────────


def test_fanotify_monitor_pre_open_snapshot_and_deny_pid(tmp_path):
    mock_script = tmp_path / "mock_sensor.py"
    mock_script.write_text(_MOCK_SENSOR_PY, encoding="utf-8")

    victim = tmp_path / "victim.docx"
    victim.write_bytes(b"CLEAN_PLAINTEXT_V1")

    vault = JournalVault(vault_dir=str(tmp_path / "vault"))
    pre_open_calls = []

    def on_pre_open(path: str, pid: int) -> bool:
        pre_open_calls.append((path, pid))
        vault.snapshot(path, pid)
        return True

    q: queue.Queue = queue.Queue()
    mon = FanotifyMonitor(
        mount_path=str(tmp_path),
        sync_perm=True,
        on_pre_open=on_pre_open,
        sensor_cmd=[sys.executable, str(mock_script), str(tmp_path), str(victim)],
    )
    mon.start(q, wait_ready_sec=3.0)
    try:
        evt = q.get(timeout=3.0)
        assert evt["operation"] == "FILE_MODIFY"
        assert evt["pid"] == 4242
        assert evt["pid_source"] == "fanotify"
        assert len(pre_open_calls) == 1
        # Verify JournalVault captured plaintext prior to write
        entries = vault.entries(4242)
        assert len(entries) == 1

        # Arm FAN_DENY for PID 4242 and confirm sequential deny increments counter
        mon.block_pid(4242)
        deadline = time.time() + 2.0
        while mon.total_denied < 1 and time.time() < deadline:
            time.sleep(0.05)
        assert mon.total_denied >= 1
    finally:
        mon.stop()


# ── 3. QueueJoiner Kernel PID Attribution ────────────────────────────────


def test_queue_joiner_preserves_kernel_fanotify_pid(tmp_path):
    raw_q: queue.Queue = queue.Queue()
    pm = ProcessMonitor(poll_interval_sec=0.5, hash_timeout_sec=1.0)
    received = []
    joiner = QueueJoiner(
        raw_queue=raw_q,
        process_monitor=pm,
        db_writer=None,
        on_event_callback=lambda e: received.append(e),
    )
    pm.start()
    joiner.start()
    try:
        live_pid = os.getpid()
        raw_q.put({
            "operation": "FILE_MODIFY",
            "pid": live_pid,
            "pid_source": "fanotify",
            "file_path": str(tmp_path / "doc.pdf"),
            "timestamp": time.time(),
            "file_size": 100,
            "bytes_delta": 100,
        })
        deadline = time.time() + 2.0
        while not received and time.time() < deadline:
            time.sleep(0.02)
        assert len(received) == 1
        ev = received[0]
        assert ev["pid"] == live_pid
        assert ev["context"]["exe_path"] != "UNKNOWN"
    finally:
        joiner.stop()
        pm.stop()


# ── 4. PipelineBridge Fanotify Mode ──────────────────────────────────────


def test_pipeline_bridge_fanotify_mode_hooks(tmp_path):
    mock_script = tmp_path / "bridge_sensor.py"
    mock_script.write_text(
        "import json, sys, time\n"
        "print(json.dumps({'operation': 'SENSOR_READY'}), flush=True)\n"
        "for line in sys.stdin:\n"
        "    if line.strip() == 'QUIT': break\n",
        encoding="utf-8",
    )
    ws = MagicMock()
    ws.client_count = 0

    user_file = tmp_path / "notes.txt"
    user_file.write_bytes(b"Important notes content")

    bridge = PipelineBridge(
        watch_paths=[str(tmp_path)],
        ws_manager=ws,
        sandbox_dir=tmp_path,
        sensor="fanotify",
        fanotify_mount=str(tmp_path),
        sensor_cmd=[sys.executable, str(mock_script)],
        vault_dir=str(tmp_path / "vault"),
    )
    assert bridge.sensor_mode == "fanotify"
    assert isinstance(bridge.file_monitor, FanotifyMonitor)

    stats = bridge.get_pipeline_stats()
    assert stats["stage_1"]["sensor_mode"] == "fanotify"
    assert stats["stage_1"]["fanotify_mount"] == str(tmp_path.resolve())

    # Pre-open handler should snapshot clean file via Enforcer and return True
    test_pid = 995555
    try:
        allowed = bridge._on_fanotify_pre_open(str(user_file), test_pid)
        assert allowed is True
        entries = bridge.vault.entries(test_pid)
        assert any(
            os.path.realpath(e.original_path) == os.path.realpath(str(user_file))
            for e in entries
        )

        # Contained PID must receive False (FAN_DENY)
        bridge._contained_pids[test_pid] = {"pid": test_pid}
        assert bridge._on_fanotify_pre_open(str(user_file), test_pid) is False
    finally:
        bridge.vault.purge(test_pid)
        bridge.vault.purge(5555)


# ── 5. Stage 12 Corpus, Ablation & Artifact Outputs ──────────────────────


def test_stage12_fanotify_beats_inotify_recovery_and_zero_fpr():
    from lineage.rarity_engine import RarityEngine
    rarity = RarityEngine()
    # Prove unlisted compressor binaries are NOT whitelisted in safe_transitions
    assert "unlisted_gzip_packer" not in rarity.safe_transitions.get("python3", [])
    assert "unlisted_zip_packer" not in rarity.safe_transitions.get("python3", [])

    for wl in BENIGN_WORKLOADS:
        # At tuned operating point (lambda=0.005, beta=20.0, gamma=0.25) from Stage 12 ablation,
        # even completely unlisted high-entropy compressors trigger 0 false positives.
        res = run_single_workload_eval(
            sensor="fanotify", workload=wl, corpus_size=50,
            decay_lambda=0.005, beta=20.0, gamma=0.25,
        )
        assert res.false_positive is False, f"False positive triggered on benign {wl} (min_trust={res.min_trust})"
        assert res.byte_recovery_rate == 1.0

    for wl in RANSOMWARE_WORKLOADS:
        res_ino = run_single_workload_eval(sensor="inotify", workload=wl, corpus_size=16)
        res_fan = run_single_workload_eval(sensor="fanotify", workload=wl, corpus_size=16)
        assert res_ino.detected is True
        assert res_fan.detected is True
        assert res_fan.byte_recovery_rate == 1.0
        assert res_fan.byte_recovery_rate > res_ino.byte_recovery_rate
        assert res_fan.sacrificial_files <= res_ino.sacrificial_files


def test_stage12_live_mode_fails_loudly_without_mount(tmp_path):
    with pytest.raises(RuntimeError, match="NOT a mounted|requires Linux"):
        run_single_workload_eval(
            sensor="fanotify",
            workload="lockbit",
            corpus_size=8,
            live=True,
            mount_path=str(tmp_path),
        )


def test_stage12_full_runner_outputs(tmp_path):
    out_dir = tmp_path / "stage12_out"
    cfg = Stage12Config(
        output_dir=str(out_dir),
        corpus_size=20,
        trials=2,
        lambdas=(0.01,),
        betas=(15.0,),
        gammas=(0.5,),
    )
    summary = run_full_stage12(cfg)
    assert summary["evaluation_mode"] == "controlled_benchmark"
    fan = summary["sensor_summary"]["fanotify"]
    assert fan["f1"] == 1.0
    assert fan["fpr"] == 0.0
    assert fan["mean_byte_recovery_rate"] == 1.0
    assert "p95_latency_ms" in fan and "p99_latency_ms" in fan
    assert "std_latency_ms" in fan and fan["trials"] == 2

    assert (out_dir / "ablation_summary.json").is_file()
    assert (out_dir / "sensor_comparison.csv").is_file()
    assert (out_dir / "param_sweep.csv").is_file()
    assert (out_dir / "figures" / "sensor_recovery_comparison.svg").is_file()
    assert (out_dir / "figures" / "param_ablation_heatmap.svg").is_file()
    assert (out_dir / "figures" / "latency_vs_f1.svg").is_file()


def test_dynamic_multi_os_sensor_and_containment_selection(tmp_path):
    """
    Verify dynamic multi-OS sensor selection & host-native containment:
      - On non-Linux (Windows) or unprivileged Linux without mount, 'auto' and
        'fanotify' (with fallback) cleanly resolve to 'inotify' (watchdog).
      - PipelineBridge enables real OS containment on both Windows & Linux
        unless ARDS_DRY_RUN=1 is explicitly set.
    """
    from collector.fanotify_monitor import resolve_sensor_mode

    assert resolve_sensor_mode("inotify") == "inotify"
    if sys.platform != "linux":
        assert resolve_sensor_mode("auto") == "inotify"
        assert resolve_sensor_mode("fanotify", allow_fallback=True) == "inotify"
    else:
        assert resolve_sensor_mode("auto", mount_path=str(tmp_path / "nonexistent")) == "inotify"

    ws = MagicMock()
    ws.client_count = 0
    bridge = PipelineBridge(
        watch_paths=[str(tmp_path)],
        ws_manager=ws,
        sandbox_dir=tmp_path,
        sensor="auto",
        vault_dir=str(tmp_path / "vault"),
    )
    assert bridge.sensor_mode in ("inotify", "fanotify")
    assert bridge.enforcer.dry_run is False
    assert bridge.containment_engine.freezer.dry_run is False
    stats = bridge.get_pipeline_stats()
    assert "observer_backend" in stats["stage_1"]
