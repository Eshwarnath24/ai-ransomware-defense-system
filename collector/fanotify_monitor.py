"""
collector/fanotify_monitor.py
==============================
Stage 1 — Python Wrapper for Linux Kernel fanotify Sensor (Option B)

Drop-in replacement for FileMonitor when `--sensor fanotify` is active.
Launches the compiled C binary (`collector/fanotify_sensor`), streams
kernel-level filesystem events (`FAN_OPEN_PERM`, `FAN_CLOSE_WRITE`,
`FAN_CREATE`, `FAN_DELETE`, `FAN_RENAME`) into `raw_event_queue`, and
exposes synchronous pre-write snapshotting + kernel `FAN_DENY` controls.
"""

import json
import logging
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_SENSOR_BIN = Path(__file__).resolve().parent / "fanotify_sensor"


def is_fanotify_available(mount_path: str = "/mnt/user_home") -> tuple[bool, str]:
    """
    Check whether kernel ``fanotify`` monitoring can run in the current host environment.

    Returns ``(available, reason)``. Fails safely on Windows, uncompiled Linux
    hosts, non-existent mount points, or unprivileged shells without ``CAP_SYS_ADMIN``.
    """
    if sys.platform != "linux":
        return False, f"fanotify is Linux-only (current platform: {sys.platform})"
    if not _DEFAULT_SENSOR_BIN.is_file():
        return False, f"fanotify_sensor binary not built ({_DEFAULT_SENSOR_BIN})"
    mount = Path(mount_path).expanduser()
    if not mount.is_dir():
        return False, f"fanotify mount directory does not exist ({mount})"
    if not os.path.ismount(str(mount)):
        return False, f"fanotify path is not a mounted filesystem ({mount})"
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True, "running as root"
    getcap_bin = shutil.which("getcap") or "/usr/sbin/getcap"
    if Path(getcap_bin).exists():
        try:
            res = subprocess.run(
                [getcap_bin, str(_DEFAULT_SENSOR_BIN)],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if "cap_sys_admin" in (res.stdout or "").lower():
                return True, "CAP_SYS_ADMIN capability present"
        except Exception:
            pass
    return False, "requires root or CAP_SYS_ADMIN on collector/fanotify_sensor"


def resolve_sensor_mode(
    requested: str = "auto",
    mount_path: str = "/mnt/user_home",
    allow_fallback: bool = True,
    winfsp_mount: Optional[str] = None,
    winfsp_backing_dir: Optional[str] = None,
    minifilter_port: Optional[str] = None,
) -> str:
    """
    Dynamically resolve the Stage 1 filesystem sensor for Windows or Linux.

    Delegates to ``collector.sensor_resolver.resolve_active_sensor()`` across
    native capabilities:
      - Linux   : ``fanotify`` -> ``inotify``
      - Windows : ``minifilter`` -> ``winfsp`` -> ``etw`` -> ``inotify`` (Win32 2MB watchdog)
    """
    from collector.sensor_resolver import resolve_active_sensor

    req_norm = (requested or "auto").strip().lower()
    if req_norm not in ("auto", "inotify", "watchdog", "fanotify", "etw", "winfsp", "minifilter"):
        logger.warning("[Sensor] Unknown sensor mode %r; defaulting to 'inotify'", requested)
        return "inotify"

    res = resolve_active_sensor(
        requested=req_norm,
        mount_path=mount_path,
        winfsp_mount=winfsp_mount,
        winfsp_backing_dir=winfsp_backing_dir,
        minifilter_port=minifilter_port,
        allow_fallback=allow_fallback,
    )
    if res.fallback_from:
        logger.warning(
            "[Sensor] %s requested but unavailable (%s); falling back to '%s'",
            res.fallback_from,
            res.reason,
            res.sensor_mode,
        )
    else:
        logger.info("[Sensor] Resolved sensor mode '%s' (%s)", res.sensor_mode, res.reason)
    return res.sensor_mode


class FanotifyMonitor:
    """
    Manages the C `fanotify_sensor` subprocess and forwards kernel events
    into Stage 1's `raw_event_queue`.

    Parameters
    ----------
    mount_path : str
        Mounted filesystem root to watch (e.g. ``/mnt/user_home``).
    sync_perm : bool
        If True, requests synchronous `PRE_OPEN_PERM` gating so
        ``on_pre_open`` can capture a pre-write snapshot before ``FAN_ALLOW``.
    perm_timeout_ms : int
        Fail-open timeout (ms) in C sensor for synchronous permission checks.
    vault_dir : str, optional
        Vault path prefix ignored by the C sensor to prevent feedback loops.
    on_pre_open : callable, optional
        ``on_pre_open(file_path: str, pid: int) -> bool`` invoked before
        replying ``ALLOW`` on ``PRE_OPEN_PERM``. Returning ``False`` sends
        ``DENY`` (``EPERM``).
    sensor_cmd : list of str, optional
        Custom command override (for unit testing without root).
    """

    def __init__(
        self,
        mount_path: str = "/mnt/user_home",
        sync_perm: bool = True,
        perm_timeout_ms: int = 200,
        vault_dir: Optional[str] = None,
        on_pre_open: Optional[Callable[[str, int], bool]] = None,
        sensor_cmd: Optional[List[str]] = None,
    ) -> None:
        self._mount_path = str(Path(mount_path).expanduser().resolve())
        self._sync_perm = sync_perm
        self._perm_timeout_ms = perm_timeout_ms
        self._vault_dir = str(Path(vault_dir).resolve()) if vault_dir else ""
        self._on_pre_open = on_pre_open
        self._sensor_cmd = sensor_cmd

        self._proc: Optional[subprocess.Popen] = None
        self._queue: Optional[queue.Queue] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None
        self._write_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()

        self._blocked_pids: set = set()
        self.total_events: int = 0
        self.total_pre_opens: int = 0
        self.total_denied: int = 0

    def _build_cmd(self) -> List[str]:
        if self._sensor_cmd is not None:
            return list(self._sensor_cmd)
        if not _DEFAULT_SENSOR_BIN.is_file():
            raise RuntimeError(
                f"[FanotifyMonitor] Binary not found: {_DEFAULT_SENSOR_BIN}. "
                "Compile it with: make -C collector"
            )
        cmd = [
            str(_DEFAULT_SENSOR_BIN),
            "--mount",
            self._mount_path,
            "--allow-pid",
            str(os.getpid()),
            "--perm-timeout-ms",
            str(self._perm_timeout_ms),
        ]
        if self._sync_perm:
            cmd.append("--sync-perm")
        if self._vault_dir:
            cmd.extend(["--vault-dir", self._vault_dir])
        return cmd

    def start(self, event_queue: queue.Queue, wait_ready_sec: float = 2.0) -> None:
        """Launch the C fanotify sensor and start the stdout reader thread."""
        self._queue = event_queue
        self._stop_event.clear()
        self._ready_event.clear()

        cmd = self._build_cmd()
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        self._reader_thread = threading.Thread(
            target=self._read_loop,
            name="FanotifyReader",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._stderr_loop,
            name="FanotifyStderr",
            daemon=True,
        )
        self._reader_thread.start()
        self._stderr_thread.start()

        if wait_ready_sec > 0:
            self._ready_event.wait(timeout=wait_ready_sec)
            if self._proc.poll() is not None and not self._ready_event.is_set():
                rc = self._proc.returncode
                raise RuntimeError(
                    f"[FanotifyMonitor] fanotify_sensor exited early (rc={rc}). "
                    "Ensure CAP_SYS_ADMIN / sudo and that the mount point exists."
                )

        logger.info(
            "[FanotifyMonitor] Started on %s (sync_perm=%s, pid=%s)",
            self._mount_path,
            self._sync_perm,
            self._proc.pid if self._proc else None,
        )

    def stop(self, timeout: float = 3.0) -> None:
        """Signal the sensor subprocess to exit cleanly and reap it."""
        self._stop_event.set()
        self._send_cmd("QUIT")
        if self._proc is not None:
            try:
                self._proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait()
        if self._reader_thread and self._reader_thread.is_alive():
            self._reader_thread.join(timeout=1.0)
        logger.info(
            "[FanotifyMonitor] Stopped. Events=%d PreOpens=%d Denied=%d",
            self.total_events,
            self.total_pre_opens,
            self.total_denied,
        )

    def block_pid(self, pid: int) -> None:
        """Instruct the kernel sensor to reply FAN_DENY on all new opens by *pid*."""
        if pid <= 0:
            return
        with self._write_lock:
            self._blocked_pids.add(pid)
        self._send_cmd(f"DENY_PID {pid}")
        logger.info("[FanotifyMonitor] Kernel FAN_DENY armed for PID=%d", pid)

    def unblock_pid(self, pid: int) -> None:
        """Remove *pid* from the kernel FAN_DENY blocklist (False Positive resume)."""
        if pid <= 0:
            return
        with self._write_lock:
            self._blocked_pids.discard(pid)
        self._send_cmd(f"ALLOW_PID {pid}")
        logger.info("[FanotifyMonitor] Kernel FAN_DENY cleared for PID=%d", pid)

    def add_safe_pid(self, pid: int) -> None:
        """Add *pid* to the sensor's microsecond FAN_ALLOW fast-path."""
        if pid > 0:
            self._send_cmd(f"ADD_SAFE_PID {pid}")

    def _send_cmd(self, line: str) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            return
        with self._write_lock:
            try:
                proc.stdin.write(line + "\n")
                proc.stdin.flush()
            except OSError:
                pass

    def _read_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        for raw_line in proc.stdout:
            if self._stop_event.is_set():
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                logger.debug("[FanotifyMonitor] Non-JSON line: %s", line)
                continue
            self._handle_sensor_event(evt)

    def _stderr_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        for err_line in proc.stderr:
            txt = err_line.strip()
            if txt:
                logger.warning("[fanotify_sensor] %s", txt)

    def _handle_sensor_event(self, evt: Dict[str, Any]) -> None:
        op = evt.get("operation", "")
        pid = int(evt.get("pid", -1))
        seq = evt.get("seq", 0)
        file_path = evt.get("file_path", "")

        if op == "SENSOR_READY":
            self._ready_event.set()
            return

        if op == "OPEN_PERM_DENIED":
            self.total_denied += 1
            return

        if op == "PRE_OPEN_PERM":
            self.total_pre_opens += 1
            with self._write_lock:
                is_blocked = pid in self._blocked_pids
            if is_blocked:
                self._send_cmd(f"DENY {seq}")
                self.total_denied += 1
                return
            allow = True
            if self._on_pre_open is not None and file_path:
                try:
                    allow = bool(self._on_pre_open(file_path, pid))
                except Exception as exc:
                    logger.debug("[FanotifyMonitor] on_pre_open error: %s", exc)
                    allow = True
            if allow:
                self._send_cmd(f"ALLOW {seq}")
            else:
                self._send_cmd(f"DENY {seq}")
                self.total_denied += 1
            return

        if op == "OPEN_PERM":
            return

        # Forward CLOSE_WRITE ("modified"), CREATE ("created"), DELETE ("deleted"), RENAME ("moved")
        raw_event: Dict[str, Any] = {
            "file_path": file_path,
            "operation": op,
            "tid": pid if pid > 0 else 0,
            "pid": pid,
            "pid_source": "fanotify",
            "timestamp": evt.get("timestamp", int(time.time() * 1000)),
            "dest_path": evt.get("dest_path"),
            "is_directory": bool(evt.get("is_directory", False)),
        }
        self.total_events += 1
        if self._queue is not None:
            try:
                self._queue.put_nowait(raw_event)
            except queue.Full:
                logger.warning("[FanotifyMonitor] Event queue full — dropping %s @ %s", op, file_path)

    @property
    def monitored_paths(self) -> List[str]:
        return [self._mount_path]

    def is_alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None
