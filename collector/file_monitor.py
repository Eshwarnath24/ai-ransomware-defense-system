"""
collector/file_monitor.py
==========================
Stage 1 — Async File Interception

Architecture Doc requirements (Stage 1 Key Implementations):
  "Utilizes watchdog.Observer (leveraging Linux inotify or Windows
   ReadDirectoryChangesW) to capture file operations (create, modify,
   rename, delete)."

Algorithmic Steps (from Architecture Doc):
  Step 1: Initialize asynchronous thread-safe event queue Q.
  Step 2: Register kernel file watchdogs on monitored volume paths.
  Step 3: On event e_i — extract file_path, operation_type, thread_id,
          high-resolution timestamp (t_ms).
  Step 4: Enqueue raw event dict into Q (PID join happens in queue_joiner).

Design decisions:
  - Uses watchdog.Observer which internally selects the best OS backend:
      Windows  → WindowsApiObserver  (ReadDirectoryChangesW)
      Linux    → InotifyObserver     (inotify)
  - Raw events are enqueued immediately (NO blocking I/O in handler).
  - High-resolution timestamp uses time.perf_counter_ns() anchored to
    time.time() for a wall-clock millisecond timestamp.
  - The handler captures threading.get_ident() as the TID since watchdog
    does not expose the OS-level TID of the triggering process.
"""

import logging
import os
import queue
import sys
import threading
import time
from pathlib import Path
from typing import Dict, Any, List, Optional, Set, Tuple

import psutil
from watchdog.observers import Observer
from watchdog.events import (
    FileSystemEventHandler,
    FileCreatedEvent,
    FileModifiedEvent,
    FileDeletedEvent,
    FileMovedEvent,
)

logger = logging.getLogger(__name__)

# Top-level OS directories exempted from whole-system monitoring (noise / self-deadlock / watch limits)
_WIN_EXEMPT_ROOT_DIRS: Set[str] = {
    "windows", "program files", "program files (x86)", "programdata",
    "$recycle.bin", "system volume information", "recovery", "perflogs",
    "config.msi", "msocache", "intel", "amd", "nvidia", "boot", "efi",
    "onedrivetemp", "windows.old", "documents and settings",
}
_WIN_EXEMPT_USER_DIRS: Set[str] = {
    "appdata", "application data", "local settings", "cookies",
    "nethood", "printhood", "recent", "sendto", "templates",
    "intelgraphicsprofiles", "ansel",
}
_LINUX_EXEMPT_ROOT_DIRS: Set[str] = {
    "proc", "sys", "dev", "run", "boot", "lib", "lib64", "lib32", "libx32",
    "usr", "bin", "sbin", "snap", "var", "tmp", "etc", "lost+found", "root", "cdrom",
}
_ALWAYS_EXEMPT_SUBSTRS: Tuple[str, ...] = (
    "/.vault",
    "/.restore_",
    "/mitigation_vault/",
    "/downloads/antigravity/",
    "/.git/",
    "/__pycache__/",
    "/.pytest_cache/",
    "/telemetry.db",
    "/logs/stage1.log",
)
_OS_NOISE_SUBSTRS: Tuple[str, ...] = (
    "/windows/",
    "/program files/",
    "/program files (x86)/",
    "/programdata/",
    "/$recycle.bin/",
    "/system volume information/",
    "/recovery/",
    "/perflogs/",
    "/appdata/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/run/",
    "/usr/",
    "/var/",
    "/boot/",
    "/snap/",
    "/lib/",
    "/lib64/",
    "/.cache/",
    "/.local/",
    "/.config/",
    "/.antigravity/",
    "/.gemini/",
    "/.vscode/",
    "/node_modules/",
    "/.venv/",
)
_OS_NOISE_BASENAMES: Set[str] = {
    "pagefile.sys", "hiberfil.sys", "swapfile.sys", "ntuser.dat",
    "desktop.ini", "thumbs.db", "iconcache.db",
}


def is_exempt_os_path(path: str, exempt_os_paths: bool = True) -> bool:
    """Return True if *path* is an internal defense artifact or exempt OS/runtime noise path."""
    norm = path.lower().replace("\\", "/")
    if norm.endswith("/mitigation_vault") or norm.endswith("/.vault"):
        return True
    if any(tok in norm for tok in _ALWAYS_EXEMPT_SUBSTRS):
        return True
    if not exempt_os_paths:
        return False

    base = os.path.basename(norm)
    if base in _OS_NOISE_BASENAMES or base.endswith((".etl", ".evtx", ".blf", ".regtrans-ms", ".crdownload", ".part")):
        return True
    if base.startswith("ntuser.dat"):
        return True
    if any(tok in norm for tok in _OS_NOISE_SUBSTRS):
        return True
    return False


def discover_system_watch_paths() -> Tuple[List[str], List[str]]:
    """
    Dynamically discover system-wide user & data paths for Windows or Linux
    while exempting core OS/kernel/cache directories.

    Returns
    -------
    (recursive_paths, shallow_paths)
        ``recursive_paths`` are watched with ``recursive=True``;
        ``shallow_paths`` (e.g., ``C:\\``, ``C:\\Users\\<user>``, ``/``, ``/home/<user>``)
        are watched with ``recursive=False`` so direct file drops are captured
        without walking exempt OS subtrees.
    """
    recursive_paths: List[str] = []
    shallow_paths: List[str] = []
    seen_rec: Set[str] = set()
    seen_shal: Set[str] = set()

    def _add_rec(p: Path) -> None:
        try:
            rp = str(p.resolve())
        except OSError:
            rp = str(p)
        if p.is_dir() and rp not in seen_rec:
            seen_rec.add(rp)
            recursive_paths.append(rp)

    def _add_shal(p: Path) -> None:
        try:
            rp = str(p.resolve())
        except OSError:
            rp = str(p)
        if p.is_dir() and rp not in seen_shal:
            seen_shal.add(rp)
            shallow_paths.append(rp)

    if sys.platform == "win32":
        sys_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/").lower()
        drives: List[Path] = []
        try:
            for part in psutil.disk_partitions(all=False):
                opts = (part.opts or "").lower()
                if "cdrom" in opts or not part.mountpoint:
                    continue
                drives.append(Path(part.mountpoint))
        except Exception:
            pass
        if not drives:
            drives = [Path(f"{sys_drive.upper()}\\")]

        for drive in drives:
            drive_root_str = str(drive).rstrip("\\/").lower()
            if drive_root_str == sys_drive:
                _add_shal(drive)
                try:
                    for entry in os.scandir(drive):
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        name_l = entry.name.lower()
                        if name_l in _WIN_EXEMPT_ROOT_DIRS or name_l.startswith((".", "$")):
                            continue
                        if name_l == "users":
                            users_dir = Path(entry.path)
                            _add_shal(users_dir)
                            try:
                                for u_entry in os.scandir(users_dir):
                                    if not u_entry.is_dir(follow_symlinks=False):
                                        continue
                                    uname_l = u_entry.name.lower()
                                    if uname_l in ("all users", "default", "default user"):
                                        continue
                                    user_home = Path(u_entry.path)
                                    _add_shal(user_home)
                                    try:
                                        for sub in os.scandir(user_home):
                                            if not sub.is_dir(follow_symlinks=False):
                                                continue
                                            sub_l = sub.name.lower()
                                            if sub_l in _WIN_EXEMPT_USER_DIRS or sub_l.startswith("."):
                                                continue
                                            _add_rec(Path(sub.path))
                                    except (PermissionError, OSError):
                                        pass
                            except (PermissionError, OSError):
                                pass
                        else:
                            _add_rec(Path(entry.path))
                except (PermissionError, OSError):
                    pass
            else:
                _add_rec(drive)
    else:
        root = Path("/")
        _add_shal(root)
        try:
            for entry in os.scandir(root):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                name_l = entry.name.lower()
                if name_l in _LINUX_EXEMPT_ROOT_DIRS or name_l.startswith("."):
                    continue
                if name_l == "home":
                    home_root = Path(entry.path)
                    _add_shal(home_root)
                    try:
                        for u_entry in os.scandir(home_root):
                            if not u_entry.is_dir(follow_symlinks=False):
                                continue
                            user_home = Path(u_entry.path)
                            _add_shal(user_home)
                            try:
                                for sub in os.scandir(user_home):
                                    if not sub.is_dir(follow_symlinks=False):
                                        continue
                                    sub_l = sub.name.lower()
                                    if sub_l.startswith(".") or sub_l in ("snap", "node_modules", "__pycache__", "appdata"):
                                        continue
                                    _add_rec(Path(sub.path))
                            except (PermissionError, OSError):
                                pass
                    except (PermissionError, OSError):
                        pass
                else:
                    _add_rec(Path(entry.path))
        except (PermissionError, OSError):
            pass

        # Also include any non-exempt mounted volumes under /mnt or /media
        try:
            for part in psutil.disk_partitions(all=False):
                mp = Path(part.mountpoint)
                parts = mp.parts
                if len(parts) >= 2 and parts[1].lower() not in _LINUX_EXEMPT_ROOT_DIRS and mp != root:
                    if not any(str(mp).startswith(r + os.sep) or str(mp) == r for r in recursive_paths):
                        _add_rec(mp)
        except Exception:
            pass

    if not recursive_paths and not shallow_paths:
        _add_rec(Path.home())

    return recursive_paths, shallow_paths


# ─── Timestamp Helper ─────────────────────────────────────────────────────────

# Anchor point: compute the wall-clock offset once at import time.
_PERF_EPOCH_NS: int = time.perf_counter_ns()
_WALL_EPOCH_MS: float = time.time() * 1000.0  # Unix ms at anchor


def _now_ms() -> int:
    """
    Return a high-resolution Unix timestamp in milliseconds.

    Uses perf_counter_ns (monotonic, sub-ms resolution) anchored to the
    system wall clock captured at module import time.
    """
    elapsed_ms = (time.perf_counter_ns() - _PERF_EPOCH_NS) / 1_000_000.0
    return int(_WALL_EPOCH_MS + elapsed_ms)


# ─── Event Handler ────────────────────────────────────────────────────────────

class _RansomwareFileEventHandler(FileSystemEventHandler):
    """
    Watchdog event handler that captures file system events and enqueues them.

    All methods must return as fast as possible — no I/O, no blocking calls.
    Includes a sliding deduplication filter to eliminate Windows ReadDirectoryChangesW
    event spam (e.g. 2-4 identical FILE_MODIFY events within 50ms for a single write).
    """

    def __init__(
        self,
        event_queue: queue.Queue,
        dedup_window_ms: int = 50,
        exempt_os_paths: bool = False,
        on_new_dir: Optional[Any] = None,
    ):
        super().__init__()
        self._queue = event_queue
        self._dedup_window_ms = dedup_window_ms
        self._exempt_os_paths = exempt_os_paths
        self._on_new_dir = on_new_dir
        self._recent_events: Dict[tuple, int] = {}
        self._lock = threading.Lock()
        self._clean_counter = 0

    def on_created(self, event: FileCreatedEvent) -> None:
        if event.is_directory and self._on_new_dir is not None:
            try:
                self._on_new_dir(event.src_path)
            except Exception:
                pass
        self._enqueue(event.src_path, "created", is_directory=event.is_directory)

    def on_modified(self, event: FileModifiedEvent) -> None:
        self._enqueue(event.src_path, "modified", is_directory=event.is_directory)

    def on_deleted(self, event: FileDeletedEvent) -> None:
        self._enqueue(event.src_path, "deleted", is_directory=event.is_directory)

    def on_moved(self, event: FileMovedEvent) -> None:
        if event.is_directory and self._on_new_dir is not None:
            try:
                self._on_new_dir(event.dest_path)
            except Exception:
                pass
        self._enqueue(event.src_path, "moved", dest_path=event.dest_path, is_directory=event.is_directory)

    def _enqueue(
        self,
        file_path: str,
        operation: str,
        dest_path: Optional[str] = None,
        is_directory: bool = False,
    ) -> None:
        """
        Build a minimal raw event dict and non-blockingly put it in the queue.
        Applies sliding window deduplication to prevent Windows event spam.
        """
        now = _now_ms()
        if is_directory and operation == "modified":
            return
        if is_exempt_os_path(file_path, exempt_os_paths=self._exempt_os_paths):
            return
        if dest_path and is_exempt_os_path(dest_path, exempt_os_paths=self._exempt_os_paths):
            return

        norm_path = file_path.lower().replace("\\", "/")
        dedup_key = (norm_path, operation)

        with self._lock:
            last_ts = self._recent_events.get(dedup_key, 0)
            if (now - last_ts) < self._dedup_window_ms:
                # Duplicate event within deduplication window — drop it!
                return
            self._recent_events[dedup_key] = now

            # Periodic cleanup of old keys (every 500 events) to keep dict small
            self._clean_counter += 1
            if self._clean_counter > 500:
                self._clean_counter = 0
                cutoff = now - 1000  # Remove keys older than 1 second
                self._recent_events = {
                    k: v for k, v in self._recent_events.items() if v > cutoff
                }

        raw_event: Dict[str, Any] = {
            "file_path":    file_path,
            "operation":    operation,
            "tid":          threading.get_ident(),
            "timestamp":    now,
            "dest_path":    dest_path,
            "is_directory": is_directory,
        }

        try:
            self._queue.put_nowait(raw_event)
        except queue.Full:
            logger.warning(
                f"[FileMonitor] Event queue full — dropping event: "
                f"{operation} @ {file_path}"
            )


# ─── File Monitor ─────────────────────────────────────────────────────────────

class FileMonitor:
    """
    Manages one or more watchdog.Observer watches on configured paths.

    Usage:
        fm = FileMonitor(paths=["C:/Users/kalya/Downloads"], recursive=True)
        fm.start(event_queue)
        # ... running ...
        fm.stop()
    """

    def __init__(
        self,
        paths: List[str],
        recursive: bool = True,
        dedup_window_ms: int = 50,
        shallow_paths: Optional[List[str]] = None,
        exempt_os_paths: bool = False,
        dynamic_subdir_watch: bool = False,
        buffer_bytes: int = 2 * 1024 * 1024,
    ):
        self._paths = [str(Path(p).expanduser().resolve()) for p in paths]
        self._shallow_paths = [
            str(Path(p).expanduser().resolve()) for p in (shallow_paths or [])
        ]
        self._recursive = recursive
        self._dedup_window_ms = dedup_window_ms
        self._exempt_os_paths = exempt_os_paths
        self._dynamic_subdir_watch = dynamic_subdir_watch
        self._buffer_bytes = max(65536, int(buffer_bytes))
        self._observer: Optional[Observer] = None
        self._handler:  Optional[_RansomwareFileEventHandler] = None
        self._watched_recursive: Set[str] = set()
        self._watch_lock = threading.Lock()

    def _on_new_directory(self, dir_path: str) -> None:
        """Dynamically watch newly created non-exempt user directories."""
        if not self._observer or not self._handler or not self._dynamic_subdir_watch:
            return
        try:
            p = Path(dir_path).resolve()
            if not p.is_dir() or is_exempt_os_path(str(p), exempt_os_paths=self._exempt_os_paths):
                return
            name_l = p.name.lower()
            if (
                name_l.startswith((".", "$"))
                or name_l in _WIN_EXEMPT_ROOT_DIRS
                or name_l in _WIN_EXEMPT_USER_DIRS
                or name_l in _LINUX_EXEMPT_ROOT_DIRS
            ):
                return
            rp = str(p)
            with self._watch_lock:
                # Skip if already watched or already under an existing recursive watch
                if rp in self._watched_recursive or any(
                    rp.startswith(existing.rstrip("\\/") + os.sep) for existing in self._watched_recursive
                ):
                    return
                self._observer.schedule(self._handler, rp, recursive=True)
                self._watched_recursive.add(rp)
                logger.info("[FileMonitor] Dynamically attached recursive watch: %s", rp)
        except Exception:
            pass

    def start(self, event_queue: queue.Queue) -> None:
        """
        Register watchdog watches on all configured paths and start the observer.
        """
        if sys.platform == "win32":
            try:
                from watchdog.observers import winapi as _wd_winapi  # type: ignore

                target_buf = min(self._buffer_bytes, 4 * 1024 * 1024)
                if getattr(_wd_winapi, "BUFFER_SIZE", 0) < target_buf:
                    _wd_winapi.BUFFER_SIZE = target_buf
                    logger.info(
                        "[FileMonitor] Upgraded Win32 ReadDirectoryChangesW buffer to %d bytes",
                        target_buf,
                    )
            except Exception as exc:
                logger.debug("[FileMonitor] Could not adjust Win32 buffer size: %s", exc)

        self._handler = _RansomwareFileEventHandler(
            event_queue,
            dedup_window_ms=self._dedup_window_ms,
            exempt_os_paths=self._exempt_os_paths,
            on_new_dir=self._on_new_directory if self._dynamic_subdir_watch else None,
        )
        self._observer = Observer()
        self._watched_recursive.clear()

        valid_paths: List[str] = []
        for path in self._paths:
            p = Path(path)
            try:
                if not p.exists():
                    p.mkdir(parents=True, exist_ok=True)
                self._observer.schedule(self._handler, str(p), recursive=self._recursive)
                rp = str(p)
                if self._recursive:
                    self._watched_recursive.add(rp)
                valid_paths.append(rp)
                logger.info(f"[FileMonitor] Watching path: {p} (recursive={self._recursive})")
            except Exception as exc:
                logger.warning(f"[FileMonitor] Could not watch path {p}: {exc}")

        for path in self._shallow_paths:
            p = Path(path)
            try:
                if not p.is_dir():
                    continue
                self._observer.schedule(self._handler, str(p), recursive=False)
                valid_paths.append(str(p))
                logger.info(f"[FileMonitor] Watching parent path: {p} (recursive=False)")
            except Exception as exc:
                logger.warning(f"[FileMonitor] Could not watch parent path {p}: {exc}")

        if not valid_paths:
            raise RuntimeError(
                "[FileMonitor] No valid paths to monitor. "
                "Check your config.yaml monitor.paths entries."
            )

        self._observer.start()
        logger.info(
            f"[FileMonitor] Observer started on {len(valid_paths)} path(s). "
            f"Backend: {type(self._observer).__name__}"
        )

    def stop(self) -> None:
        """Stop the watchdog observer and wait for its thread to exit."""
        if self._observer:
            logger.info("[FileMonitor] Stopping observer...")
            self._observer.stop()
            self._observer.join()
            logger.info("[FileMonitor] Observer stopped.")

    @property
    def monitored_paths(self) -> List[str]:
        """Return the resolved list of paths being monitored."""
        return list(self._paths) + list(self._shallow_paths)

    def is_alive(self) -> bool:
        """Returns True if the observer thread is currently running."""
        return self._observer is not None and self._observer.is_alive()
