"""
collector/etw_monitor.py
========================
Python subprocess wrapper for the compiled Windows native ETW sensor
(``collector/etw_sensor.exe``).

Mirrors the lifecycle and queue output contract of ``FanotifyMonitor``:
  - Emits raw event dicts onto ``raw_queue`` with ``pid_source="etw"`` and
    optional kernel ``parent_pid`` / ``bytes_delta`` metadata.
  - Sends ``SELF_PID <pid>`` and ``EXEMPT_PREFIX <path>`` dynamically to filter
    collector, Python backend, and vault noise inside C++ before IPC.
  - Never fabricates or hardcodes events; fails loudly if the binary is absent
    or cannot start without Administrator privileges.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from collector.sensor_resolver import _find_native_binary

logger = logging.getLogger(__name__)


class ETWMonitor:
    """Subprocess controller for ``collector/etw_sensor.exe``."""

    def __init__(
        self,
        session_name: str = "ARDS_ETW_FileMonitor",
        exempt_prefixes: Optional[Iterable[str]] = None,
        coalesce_ms: int = 50,
        flush_ms: int = 50,
        sensor_cmd: Optional[List[str]] = None,
        on_drop: Optional[Callable[[], None]] = None,
        **_ignored: Any,
    ) -> None:
        self.session_name = session_name
        self.exempt_prefixes = list(exempt_prefixes or [])
        self.coalesce_ms = int(coalesce_ms)
        self.flush_ms = int(flush_ms)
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
        self.total_dropped: int = 0
        self.pid_source: str = "etw"
        self.backend_name: str = "Windows ETW Native (Kernel-File + Process)"

    def _build_cmd(self) -> List[str]:
        if self._sensor_cmd_override:
            return list(self._sensor_cmd_override)
        binary = _find_native_binary(("etw_sensor.exe",))
        if binary is None or not binary.is_file():
            raise FileNotFoundError(
                "Compiled ETW sensor binary 'etw_sensor.exe' not found under collector/."
            )
        cmd = [
            str(binary),
            "--session",
            self.session_name,
            "--coalesce-ms",
            str(self.coalesce_ms),
            "--flush-ms",
            str(self.flush_ms),
        ]
        for pref in self.exempt_prefixes:
            if pref:
                cmd.extend(["--exempt", str(pref)])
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

    def add_exempt_prefix(self, path_prefix: str) -> None:
        if path_prefix:
            self.exempt_prefixes.append(path_prefix)
            self._send_cmd(f"EXEMPT_PREFIX {path_prefix}")

    def start(self, raw_queue: queue.Queue, wait_ready_sec: float = 5.0) -> None:
        if self.is_alive():
            return
        self._raw_queue = raw_queue
        self._stop_event.clear()
        self._ready_event.clear()
        self._got_ready = False

        cmd = self._build_cmd()
        logger.info("[ETWMonitor] Starting sensor: %s", " ".join(cmd))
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
            name="etw-stdout-reader",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._read_stderr_loop,
            name="etw-stderr-reader",
            daemon=True,
        )
        self._reader_thread.start()
        self._stderr_thread.start()

        if not self._ready_event.wait(timeout=wait_ready_sec) or not self._got_ready or not self.is_alive():
            rc = self._proc.poll() if self._proc is not None else None
            self.stop()
            raise RuntimeError(
                f"ETW sensor failed to initialize (exit={rc}). "
                "Verify Administrator privileges and etw_sensor.exe build."
            )

        for spid in list(self._safe_pids):
            self._send_cmd(f"SELF_PID {spid}")
        for pref in list(self.exempt_prefixes):
            self._send_cmd(f"EXEMPT_PREFIX {pref}")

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
                    logger.warning("[etw_sensor stderr] %s", msg)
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
                    logger.debug("[ETWMonitor] Ignoring non-JSON line: %s", line[:120])
                    continue

                op = str(ev.get("operation", ""))
                if op == "SENSOR_READY":
                    self._got_ready = True
                    self._ready_event.set()
                    continue

                pid = int(ev.get("pid") or -1)
                if pid <= 4:
                    # Extra defensive guard: ignore unattributed kernel/System PID 4
                    continue

                raw_dict: Dict[str, Any] = {
                    "operation": op,
                    "file_path": ev.get("file_path", ""),
                    "dest_path": ev.get("dest_path"),
                    "timestamp": float(ev.get("timestamp") or time.time()),
                    "is_directory": bool(ev.get("is_directory", False)),
                    "pid": pid,
                    "parent_pid": int(ev.get("parent_pid") or -1),
                    "pid_source": ev.get("pid_source") or "etw",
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
                logger.warning("[ETWMonitor] Reader loop error: %s", exc)
        finally:
            self._ready_event.set()

    def stop(self) -> None:
        self._stop_event.set()
        proc = self._proc
        if proc is not None and proc.poll() is None:
            self._send_cmd("QUIT")
            try:
                proc.wait(timeout=2.0)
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
            "sensor_mode": "etw",
            "session_name": self.session_name,
            "alive": self.is_alive(),
            "total_events": self.total_events,
            "total_dropped": self.total_dropped,
        }
