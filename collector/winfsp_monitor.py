"""
collector/winfsp_monitor.py
===========================
Python subprocess wrapper for ``collector/winfsp_sensor.exe``.

Provides Linux-fanotify-equivalent synchronous ``PRE_OPEN_PERM`` callbacks on
Windows using WinFsp passthrough interception:
  - Invokes ``on_pre_open(path, pid)`` synchronously before write/rename/delete
    hits the underlying NTFS backing store, replying ``ALLOW <seq>`` or ``DENY <seq>``.
  - Supports dynamic ``block_pid(pid)`` -> ``DENY_PID <pid>`` and
    ``allow_pid(pid)`` -> ``ALLOW_PID <pid>`` plus ``add_safe_pid(pid)``.
  - Compatible with ``FanotifyMonitor``'s queue schema and Stage 10 pre-open vaulting.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from collector.sensor_resolver import _find_native_binary

logger = logging.getLogger(__name__)


class WinFspMonitor:
    """Subprocess controller for ``collector/winfsp_sensor.exe``."""

    def __init__(
        self,
        mount_path: str,
        backing_dir: Optional[str] = None,
        sync_perm: bool = True,
        perm_timeout_ms: int = 5000,
        on_pre_open: Optional[Callable[[str, int], bool]] = None,
        sensor_cmd: Optional[List[str]] = None,
        on_drop: Optional[Callable[[], None]] = None,
        **_ignored: Any,
    ) -> None:
        self.mount_path = mount_path
        self.backing_dir = backing_dir
        self.sync_perm = bool(sync_perm)
        self.perm_timeout_ms = int(perm_timeout_ms)
        self.on_pre_open = on_pre_open
        self._sensor_cmd_override = list(sensor_cmd) if sensor_cmd else None
        self.on_drop = on_drop

        self._raw_queue: Optional[queue.Queue] = None
        self._proc: Optional[subprocess.Popen] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None
        self._stdin_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._got_ready: bool = False
        self._safe_pids: set = {os.getpid()}

        self.total_events: int = 0
        self.total_perm_checks: int = 0
        self.total_allowed: int = 0
        self.total_denied: int = 0
        self.total_dropped: int = 0
        self.pid_source: str = "winfsp"
        self.backend_name: str = "WinFsp Pre-Write Proxy (FUSE-Win)"

    def _build_cmd(self) -> List[str]:
        if self._sensor_cmd_override:
            return list(self._sensor_cmd_override)
        binary = _find_native_binary(("winfsp_sensor.exe",))
        if binary is None or not binary.is_file():
            raise FileNotFoundError(
                "Compiled WinFsp sensor binary 'winfsp_sensor.exe' not found under collector/."
            )
        if not self.backing_dir:
            raise ValueError("backing_dir must be configured when launching winfsp_sensor.exe")
        cmd = [
            str(binary),
            "--backing",
            str(self.backing_dir),
            "--mount",
            str(self.mount_path),
            "--perm-timeout-ms",
            str(self.perm_timeout_ms),
        ]
        if self.sync_perm:
            cmd.append("--sync-perm")
        return cmd

    def _send_cmd(self, line: str) -> bool:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            return False
        with self._stdin_lock:
            try:
                proc.stdin.write(line + "\n")
                proc.stdin.flush()
                return True
            except Exception:
                return False

    def add_safe_pid(self, pid: int) -> None:
        if pid <= 0:
            return
        self._safe_pids.add(int(pid))
        self._send_cmd(f"ADD_SAFE_PID {int(pid)}")

    def block_pid(self, pid: int) -> None:
        if pid > 0:
            self._send_cmd(f"DENY_PID {int(pid)}")

    def allow_pid(self, pid: int) -> None:
        if pid > 0:
            self._send_cmd(f"ALLOW_PID {int(pid)}")

    def unblock_pid(self, pid: int) -> None:
        """Alias matching FanotifyMonitor.unblock_pid()."""
        self.allow_pid(pid)

    def start(self, raw_queue: queue.Queue, wait_ready_sec: float = 5.0) -> None:
        if self.is_alive():
            return
        self._raw_queue = raw_queue
        self._stop_event.clear()
        self._ready_event.clear()
        self._got_ready = False

        cmd = self._build_cmd()
        logger.info("[WinFspMonitor] Starting sensor: %s", " ".join(cmd))
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=creationflags,
        )

        self._reader_thread = threading.Thread(
            target=self._read_stdout_loop,
            name="winfsp-stdout-reader",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._read_stderr_loop,
            name="winfsp-stderr-reader",
            daemon=True,
        )
        self._reader_thread.start()
        self._stderr_thread.start()

        if not self._ready_event.wait(timeout=wait_ready_sec) or not self._got_ready or not self.is_alive():
            rc = self._proc.poll() if self._proc is not None else None
            self.stop()
            raise RuntimeError(
                f"WinFsp sensor failed to initialize (exit={rc}). "
                "Verify WinFsp runtime installation and backing/mount paths."
            )

        for spid in list(self._safe_pids):
            self._send_cmd(f"ADD_SAFE_PID {spid}")

    def _read_stderr_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            for line in proc.stderr:
                if self._stop_event.is_set():
                    break
                msg = line.strip()
                if msg:
                    logger.warning("[winfsp_sensor stderr] %s", msg)
        except Exception:
            pass

    def _read_stdout_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for raw_line in proc.stdout:
                if self._stop_event.is_set():
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug("[WinFspMonitor] Ignoring non-JSON line: %s", line[:120])
                    continue

                op = str(ev.get("operation", ""))
                if op == "SENSOR_READY":
                    if ev.get("mount"):
                        self.mount_path = str(ev["mount"])
                    self._got_ready = True
                    self._ready_event.set()
                    continue

                if op == "PRE_OPEN_PERM":
                    seq = int(ev.get("seq") or 0)
                    pid = int(ev.get("pid") or -1)
                    # Prefer backing_path for safe direct snapshot read when available
                    snap_target = str(ev.get("backing_path") or ev.get("file_path") or "")
                    self.total_perm_checks += 1
                    allow = True
                    if self.on_pre_open is not None:
                        try:
                            allow = bool(self.on_pre_open(snap_target, pid))
                        except Exception as exc:
                            logger.warning("[WinFspMonitor] on_pre_open error: %s", exc)
                            allow = True
                    if allow:
                        self.total_allowed += 1
                        self._send_cmd(f"ALLOW {seq}")
                    else:
                        self.total_denied += 1
                        self._send_cmd(f"DENY {seq}")
                    continue

                if op == "OPEN_PERM_DENIED":
                    self.total_denied += 1
                    continue

                pid = int(ev.get("pid") or -1)
                if pid <= 0:
                    continue

                raw_dict: Dict[str, Any] = {
                    "operation": op,
                    "file_path": ev.get("file_path", ""),
                    "dest_path": ev.get("dest_path"),
                    "timestamp": float(ev.get("timestamp") or time.time()),
                    "is_directory": bool(ev.get("is_directory", False)),
                    "pid": pid,
                    "pid_source": ev.get("pid_source") or "winfsp",
                    "bytes_delta": int(ev.get("bytes_delta") or 0),
                }
                if self._raw_queue is not None:
                    try:
                        self._raw_queue.put_nowait(raw_dict)
                        self.total_events += 1
                    except queue.Full:
                        self.total_dropped += 1
                        if self.on_drop is not None:
                            try:
                                self.on_drop()
                            except Exception:
                                pass
        except Exception as exc:
            if not self._stop_event.is_set():
                logger.warning("[WinFspMonitor] Reader loop error: %s", exc)
        finally:
            self._ready_event.set()

    def stop(self) -> None:
        self._stop_event.set()
        proc = self._proc
        if proc is not None and proc.poll() is None:
            self._send_cmd("QUIT")
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if self._reader_thread is not None and self._reader_thread.is_alive():
            self._reader_thread.join(timeout=1.0)
        if self._stderr_thread is not None and self._stderr_thread.is_alive():
            self._stderr_thread.join(timeout=1.0)
        if proc is not None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
        self._proc = None

    def is_alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def get_stats(self) -> Dict[str, Any]:
        return {
            "sensor_mode": "winfsp",
            "mount_path": self.mount_path,
            "backing_dir": self.backing_dir,
            "alive": self.is_alive(),
            "total_events": self.total_events,
            "total_perm_checks": self.total_perm_checks,
            "total_allowed": self.total_allowed,
            "total_denied": self.total_denied,
            "total_dropped": self.total_dropped,
        }
