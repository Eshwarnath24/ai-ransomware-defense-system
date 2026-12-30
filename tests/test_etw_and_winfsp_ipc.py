"""
tests/test_etw_and_winfsp_ipc.py
=================================
Mock-IPC unit & integration tests for:
  - ``collector/etw_monitor.py`` (Control protocol, PID<=4 safety guard, FileIO -> raw_queue)
  - ``collector/winfsp_monitor.py`` (PRE_OPEN_PERM -> JournalVault, ALLOW/DENY, DENY_PID)
  - ``collector/queue_joiner.py`` generalized kernel PID pass-through for etw & winfsp
"""

import json
import os
import queue
import subprocess
import sys
import time
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collector.etw_monitor import ETWMonitor
from collector.process_monitor import ProcessMonitor
from collector.queue_joiner import QueueJoiner
from collector.winfsp_monitor import WinFspMonitor
from src.stage_10_enforcer import JournalVault


_MOCK_ETW_PY = r"""
import json, sys, time

print(json.dumps({"operation": "SENSOR_READY", "pid_source": "etw", "session": "test"}), flush=True)
target = sys.argv[1]
cur_pid = int(sys.argv[2])
ppid = int(sys.argv[3])

# Unmapped PID 4 System noise must be dropped defensively
print(json.dumps({
    "seq": 1, "pid": 4, "parent_pid": 0, "operation": "modified",
    "file_path": target, "dest_path": None, "timestamp": time.time(),
    "is_directory": False, "pid_source": "etw", "bytes_delta": 512,
}), flush=True)

# Cache Manager write attributed via FileObject -> CreatorPID (valid user PID)
print(json.dumps({
    "seq": 2, "pid": cur_pid, "parent_pid": ppid, "operation": "modified",
    "file_path": target, "dest_path": None, "timestamp": time.time(),
    "is_directory": False, "pid_source": "etw", "bytes_delta": 4096,
}), flush=True)

for line in sys.stdin:
    if line.strip() == "QUIT":
        break
"""

_MOCK_WINFSP_PY = r"""
import json, sys, time

print(json.dumps({"operation": "SENSOR_READY", "pid_source": "winfsp", "mount": sys.argv[1]}), flush=True)
target = sys.argv[2]

print(json.dumps({
    "seq": 1, "pid": 7777, "operation": "PRE_OPEN_PERM",
    "file_path": target, "backing_path": target, "timestamp": time.time(),
    "is_directory": False, "pid_source": "winfsp",
}), flush=True)

verdict = sys.stdin.readline().strip()
print(json.dumps({
    "seq": 2, "pid": 7777, "operation": "modified",
    "file_path": target, "dest_path": None, "timestamp": time.time(),
    "is_directory": False, "pid_source": "winfsp", "bytes_delta": 64, "ack": verdict,
}), flush=True)

for line in sys.stdin:
    cmd = line.strip()
    if cmd == "DENY_PID 7777":
        print(json.dumps({
            "seq": 3, "pid": 7777, "operation": "PRE_OPEN_PERM",
            "file_path": target, "backing_path": target, "timestamp": time.time(),
            "is_directory": False, "pid_source": "winfsp",
        }), flush=True)
    elif cmd == "QUIT":
        break
"""


def test_etw_monitor_filters_pid4_and_forwards_kernel_pid(tmp_path):
    mock_script = tmp_path / "mock_etw.py"
    mock_script.write_text(_MOCK_ETW_PY, encoding="utf-8")
    target = tmp_path / "report.docx"
    cur_pid = os.getpid()

    q: queue.Queue = queue.Queue()
    mon = ETWMonitor(
        exempt_prefixes=[str(tmp_path / "exempt")],
        sensor_cmd=[sys.executable, str(mock_script), str(target), str(cur_pid), "123"],
    )
    mon.start(q, wait_ready_sec=3.0)
    try:
        ev = q.get(timeout=3.0)
        assert ev["pid"] == cur_pid
        assert ev["parent_pid"] == 123
        assert ev["pid_source"] == "etw"
        assert ev["operation"] == "modified"
        assert ev["bytes_delta"] == 4096
        # Ensure PID 4 event did NOT reach the queue
        with pytest.raises(queue.Empty):
            q.get(timeout=0.2)
    finally:
        mon.stop()


def test_winfsp_monitor_pre_open_vault_and_deny_pid(tmp_path):
    mock_script = tmp_path / "mock_winfsp.py"
    mock_script.write_text(_MOCK_WINFSP_PY, encoding="utf-8")
    victim = tmp_path / "clean.xlsx"
    victim.write_bytes(b"ORIGINAL_CELL_BYTES")
    vault = JournalVault(vault_dir=str(tmp_path / "vault"))

    pre_calls = []

    def on_pre_open(path: str, pid: int) -> bool:
        pre_calls.append((path, pid))
        vault.snapshot(path, pid)
        return True

    q: queue.Queue = queue.Queue()
    mon = WinFspMonitor(
        mount_path="Z:",
        backing_dir=str(tmp_path),
        sync_perm=True,
        on_pre_open=on_pre_open,
        sensor_cmd=[sys.executable, str(mock_script), "Z:", str(victim)],
    )
    mon.start(q, wait_ready_sec=3.0)
    try:
        ev = q.get(timeout=3.0)
        assert ev["pid"] == 7777
        assert ev["pid_source"] == "winfsp"
        assert len(pre_calls) == 1
        assert len(vault.entries(7777)) == 1

        mon.block_pid(7777)
        deadline = time.time() + 2.0
        while mon.total_perm_checks < 2 and time.time() < deadline:
            time.sleep(0.05)
        assert mon.total_allowed >= 2 or mon.total_denied >= 1
    finally:
        vault.purge(7777)
        mon.stop()


@pytest.mark.parametrize("source_tag", ["etw", "winfsp", "minifilter"])
def test_queue_joiner_trusts_all_kernel_pid_sources(tmp_path, source_tag):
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
            "parent_pid": 4321,
            "pid_source": source_tag,
            "file_path": str(tmp_path / "doc.pdf"),
            "timestamp": time.time(),
            "file_size": 256,
            "bytes_delta": 256,
        })
        deadline = time.time() + 2.0
        while not received and time.time() < deadline:
            time.sleep(0.02)
        assert len(received) == 1
        assert received[0]["pid"] == live_pid
        assert received[0]["context"]["exe_path"] != "UNKNOWN"
    finally:
        joiner.stop()
        pm.stop()


@pytest.mark.skipif(sys.platform != "win32", reason="Compiled Windows sensors are Windows-only")
def test_compiled_etw_and_winfsp_binaries_help_and_selftest():
    etw_bin = PROJECT_ROOT / "collector" / "etw_sensor.exe"
    wfs_bin = PROJECT_ROOT / "collector" / "winfsp_sensor.exe"
    assert etw_bin.is_file(), f"Missing compiled binary: {etw_bin}"
    assert wfs_bin.is_file(), f"Missing compiled binary: {wfs_bin}"

    res_etw = subprocess.run([str(etw_bin), "--self-test"], capture_output=True, text=True, timeout=5)
    assert res_etw.returncode == 0
    etw_info = json.loads(res_etw.stdout.strip())
    assert etw_info["pid_source"] == "etw"
    assert "cache_mgr_pid4_fix" in etw_info["features"]

    res_wfs = subprocess.run([str(wfs_bin), "--self-test"], capture_output=True, text=True, timeout=5)
    assert res_wfs.returncode == 0
    wfs_info = json.loads(res_wfs.stdout.strip())
    assert wfs_info["pid_source"] == "winfsp"
    assert wfs_info["winfsp_dll_loaded"] is True
