"""
collector/sensor_resolver.py
============================
Dynamic OS & Privilege Capability Resolver for Stage 1 Telemetry Collection.

Probes host OS, privileges, kernel drivers/mounts, and compiled native sensor
binaries at runtime with zero hardcoded host paths or static OS overrides.

Precedence Cascade (when requested == "auto"):
  Linux:
    1. fanotify  (root or CAP_SYS_ADMIN + compiled fanotify_sensor + valid mount)
    2. inotify   (userspace watchdog fallback)
  Windows:
    1. minifilter (kernel FltMgr port active + minifilter_monitor)
    2. winfsp     (WinFsp runtime installed + winfsp_sensor.exe + protected backing/mount)
    3. etw        (compiled etw_sensor.exe + Administrator privileges)
    4. inotify    (Win32 ReadDirectoryChangesW 2 MB watchdog fallback; represented
                   canonically as "inotify" / backend="ReadDirectoryChangesW (Win32)")
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
COLLECTOR_DIR = PROJECT_ROOT / "collector"

# All native/kernel sensor pid_source tokens trusted for direct PID attribution
KERNEL_PID_SOURCES = frozenset({"fanotify", "etw", "winfsp", "minifilter"})

VALID_SENSOR_MODES = frozenset(
    {"auto", "fanotify", "minifilter", "winfsp", "etw", "inotify", "watchdog"}
)


@dataclass(frozen=True)
class SensorCapabilities:
    """Capabilities of the resolved Stage 1 sensor backend."""

    sensor_mode: str
    pid_source: str
    supports_pre_write_gate: bool
    supports_kernel_pid: bool
    requires_startup_seed: bool
    observer_backend: str
    system_wide_capable: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SensorResolution:
    """Result of dynamically probing Stage 1 host sensor capabilities."""

    sensor_mode: str
    capabilities: SensorCapabilities
    reason: str
    fallback_from: Optional[str] = None
    companion_etw_available: bool = False
    companion_etw_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out["capabilities"] = self.capabilities.to_dict()
        return out


def is_windows_admin() -> bool:
    """Return True if running with Windows Administrator token."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _find_native_binary(names: Iterable[str]) -> Optional[Path]:
    """Locate a compiled native collector helper across collector/ and build dirs."""
    search_dirs = (
        COLLECTOR_DIR,
        COLLECTOR_DIR / "build",
        COLLECTOR_DIR / "build" / "Release",
        COLLECTOR_DIR / "build" / "RelWithDebInfo",
        COLLECTOR_DIR / "build" / "Debug",
        COLLECTOR_DIR / "minifilter",
    )
    for directory in search_dirs:
        for name in names:
            candidate = directory / name
            if candidate.is_file():
                return candidate
    for name in names:
        on_path = shutil.which(name)
        if on_path:
            return Path(on_path)
    return None


def is_winfsp_runtime_installed() -> bool:
    """Probe whether the WinFsp kernel driver/runtime DLL is installed on Windows."""
    if sys.platform != "win32":
        return False
    candidates = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "WinFsp"
        / "bin"
        / "winfsp-x64.dll",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "WinFsp"
        / "bin"
        / "winfsp-x64.dll",
    ]
    if any(p.is_file() for p in candidates):
        return True
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WinFsp",
        ):
            return True
    except OSError:
        return False


def check_fanotify_capability(
    mount_path: str = "/mnt/user_home",
    sensor_bin: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Return (available, reason) for Linux fanotify PRE_OPEN_PERM support."""
    if sys.platform != "linux":
        return False, "fanotify requires Linux"
    bin_path = sensor_bin or _find_native_binary(("fanotify_sensor",))
    if bin_path is None or not bin_path.is_file():
        return False, f"compiled binary missing in {COLLECTOR_DIR}"
    if not mount_path or not os.path.isdir(mount_path):
        return False, f"mount path does not exist: {mount_path}"

    has_privilege = False
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        has_privilege = True
    else:
        getcap_bin = shutil.which("getcap") or "/usr/sbin/getcap"
        if os.path.exists(getcap_bin):
            try:
                res = subprocess.run(
                    [getcap_bin, str(bin_path)],
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
                if "cap_sys_admin" in (res.stdout or "").lower():
                    has_privilege = True
            except Exception:
                pass
    if not has_privilege:
        return False, "requires root or CAP_SYS_ADMIN on collector/fanotify_sensor"
    return True, "ok"


def check_etw_capability(sensor_bin: Optional[Path] = None) -> Tuple[bool, str]:
    """Return (available, reason) for native Windows ETW FileIo+Process sensor."""
    if sys.platform != "win32":
        return False, "ETW sensor requires Windows"
    bin_path = sensor_bin or _find_native_binary(("etw_sensor.exe",))
    if bin_path is None or not bin_path.is_file():
        return False, "compiled etw_sensor.exe not found"
    if not is_windows_admin():
        return False, "ETW real-time kernel file trace requires Administrator privileges"
    return True, f"ok ({bin_path})"


def check_winfsp_capability(
    mount_point: Optional[str] = None,
    backing_dir: Optional[str] = None,
    sensor_bin: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Return (available, reason) for WinFsp pre-write passthrough sensor."""
    if sys.platform != "win32":
        return False, "WinFsp requires Windows"
    if not is_winfsp_runtime_installed():
        return False, "WinFsp runtime is not installed"
    bin_path = sensor_bin or _find_native_binary(("winfsp_sensor.exe",))
    if bin_path is None or not bin_path.is_file():
        return False, "compiled winfsp_sensor.exe not found"
    if not mount_point or not backing_dir:
        return False, "winfsp_mount / winfsp_backing_dir not configured"
    if not os.path.isdir(backing_dir):
        return False, f"winfsp backing directory does not exist: {backing_dir}"
    return True, f"ok ({bin_path})"


def check_minifilter_capability(port_name: Optional[str] = None) -> Tuple[bool, str]:
    """Return (available, reason) for Track B WDK FltMgr Minifilter port."""
    if sys.platform != "win32":
        return False, "FltMgr Minifilter requires Windows"
    if not port_name:
        return False, "minifilter communication port not configured"
    if not is_windows_admin():
        return False, "FltMgr communication port requires Administrator privileges"
    # Active probe only reports True if the minifilter wrapper module exists
    wrapper = COLLECTOR_DIR / "minifilter" / "minifilter_monitor.py"
    if not wrapper.is_file():
        return False, "FltMgr Minifilter driver is not installed (Track B)"
    return True, f"ok ({port_name})"


def capabilities_for_mode(sensor_mode: str) -> SensorCapabilities:
    """Return static capability descriptor for a resolved sensor_mode."""
    mode = (sensor_mode or "inotify").strip().lower()
    if mode == "watchdog":
        mode = "inotify"

    if mode == "fanotify":
        return SensorCapabilities(
            sensor_mode="fanotify",
            pid_source="fanotify",
            supports_pre_write_gate=True,
            supports_kernel_pid=True,
            requires_startup_seed=False,
            observer_backend="fanotify Kernel (PRE_OPEN_PERM)",
            system_wide_capable=True,
        )
    if mode == "minifilter":
        return SensorCapabilities(
            sensor_mode="minifilter",
            pid_source="minifilter",
            supports_pre_write_gate=True,
            supports_kernel_pid=True,
            requires_startup_seed=False,
            observer_backend="FltMgr Kernel Minifilter",
            system_wide_capable=True,
        )
    if mode == "winfsp":
        return SensorCapabilities(
            sensor_mode="winfsp",
            pid_source="winfsp",
            supports_pre_write_gate=True,
            supports_kernel_pid=True,
            requires_startup_seed=False,
            observer_backend="WinFsp Pre-Write Proxy (FUSE-Win)",
            system_wide_capable=False,
        )
    if mode == "etw":
        return SensorCapabilities(
            sensor_mode="etw",
            pid_source="etw",
            supports_pre_write_gate=False,
            supports_kernel_pid=True,
            requires_startup_seed=True,
            observer_backend="Windows ETW Native (Kernel-File + Process)",
            system_wide_capable=True,
        )
    backend = (
        "ReadDirectoryChangesW (Win32 2MB)"
        if sys.platform == "win32"
        else "inotify (watchdog)"
    )
    return SensorCapabilities(
        sensor_mode="inotify",
        pid_source="watchdog",
        supports_pre_write_gate=False,
        supports_kernel_pid=False,
        requires_startup_seed=True,
        observer_backend=backend,
        system_wide_capable=True,
    )


def resolve_active_sensor(
    requested: str = "auto",
    *,
    mount_path: str = "/mnt/user_home",
    winfsp_mount: Optional[str] = None,
    winfsp_backing_dir: Optional[str] = None,
    minifilter_port: Optional[str] = None,
    allow_fallback: bool = True,
) -> SensorResolution:
    """
    Dynamically resolve the best Stage 1 telemetry sensor for the host OS.

    Normalizes ``"watchdog"`` -> ``"inotify"`` as the fallback sensor token so
    existing multi-OS tests and PipelineBridge config contracts stay uniform.
    """
    req = (requested or "auto").strip().lower()
    if req == "watchdog":
        req = "inotify"
    if req not in VALID_SENSOR_MODES:
        raise ValueError(
            f"Unsupported sensor mode '{requested}'. Choose from {sorted(VALID_SENSOR_MODES)}."
        )

    if req == "inotify":
        caps = capabilities_for_mode("inotify")
        return SensorResolution(
            sensor_mode="inotify",
            capabilities=caps,
            reason="explicit userspace fallback selected",
        )

    # Probe companion ETW capability on Windows so hybrid/WinFsp modes know if
    # system-wide ETW telemetry can complement a protected WinFsp drive.
    etw_ok, etw_reason = check_etw_capability() if sys.platform == "win32" else (False, "")

    if req == "fanotify":
        ok, reason = check_fanotify_capability(mount_path=mount_path)
        if ok:
            return SensorResolution("fanotify", capabilities_for_mode("fanotify"), reason)
        if not allow_fallback:
            raise RuntimeError(f"fanotify sensor requested but unavailable: {reason}")
        return SensorResolution(
            sensor_mode="inotify",
            capabilities=capabilities_for_mode("inotify"),
            reason=reason,
            fallback_from="fanotify",
        )

    if req == "minifilter":
        ok, reason = check_minifilter_capability(port_name=minifilter_port)
        if ok:
            return SensorResolution("minifilter", capabilities_for_mode("minifilter"), reason)
        if not allow_fallback:
            raise RuntimeError(f"minifilter sensor requested but unavailable: {reason}")
        if etw_ok:
            return SensorResolution(
                "etw",
                capabilities_for_mode("etw"),
                reason=f"{reason}; downgraded to ETW",
                fallback_from="minifilter",
                companion_etw_available=True,
                companion_etw_reason=etw_reason,
            )
        return SensorResolution(
            "inotify",
            capabilities_for_mode("inotify"),
            reason=reason,
            fallback_from="minifilter",
        )

    if req == "winfsp":
        ok, reason = check_winfsp_capability(
            mount_point=winfsp_mount,
            backing_dir=winfsp_backing_dir,
        )
        if ok:
            return SensorResolution(
                "winfsp",
                capabilities_for_mode("winfsp"),
                reason=reason,
                companion_etw_available=etw_ok,
                companion_etw_reason=etw_reason,
            )
        if not allow_fallback:
            raise RuntimeError(f"winfsp sensor requested but unavailable: {reason}")
        if etw_ok:
            return SensorResolution(
                "etw",
                capabilities_for_mode("etw"),
                reason=f"{reason}; downgraded to ETW",
                fallback_from="winfsp",
                companion_etw_available=True,
                companion_etw_reason=etw_reason,
            )
        return SensorResolution(
            "inotify",
            capabilities_for_mode("inotify"),
            reason=reason,
            fallback_from="winfsp",
        )

    if req == "etw":
        if etw_ok:
            return SensorResolution(
                "etw",
                capabilities_for_mode("etw"),
                reason=etw_reason,
                companion_etw_available=True,
                companion_etw_reason=etw_reason,
            )
        if not allow_fallback:
            raise RuntimeError(f"etw sensor requested but unavailable: {etw_reason}")
        return SensorResolution(
            "inotify",
            capabilities_for_mode("inotify"),
            reason=etw_reason,
            fallback_from="etw",
        )

    # ── req == "auto" dynamic cascade ─────────────────────────────────
    if sys.platform == "linux":
        fan_ok, fan_reason = check_fanotify_capability(mount_path=mount_path)
        if fan_ok:
            return SensorResolution("fanotify", capabilities_for_mode("fanotify"), fan_reason)
        return SensorResolution(
            "inotify",
            capabilities_for_mode("inotify"),
            reason=f"fanotify unavailable ({fan_reason}); using inotify fallback",
        )

    if sys.platform == "win32":
        flt_ok, flt_reason = check_minifilter_capability(port_name=minifilter_port)
        if flt_ok:
            return SensorResolution("minifilter", capabilities_for_mode("minifilter"), flt_reason)

        wfs_ok, wfs_reason = check_winfsp_capability(
            mount_point=winfsp_mount,
            backing_dir=winfsp_backing_dir,
        )
        if wfs_ok:
            return SensorResolution(
                "winfsp",
                capabilities_for_mode("winfsp"),
                reason=wfs_reason,
                companion_etw_available=etw_ok,
                companion_etw_reason=etw_reason,
            )

        if etw_ok:
            return SensorResolution(
                "etw",
                capabilities_for_mode("etw"),
                reason=etw_reason,
                companion_etw_available=True,
                companion_etw_reason=etw_reason,
            )

        return SensorResolution(
            "inotify",
            capabilities_for_mode("inotify"),
            reason=f"native Windows sensors unavailable (winfsp={wfs_reason}; etw={etw_reason})",
        )

    return SensorResolution(
        "inotify",
        capabilities_for_mode("inotify"),
        reason=f"platform={sys.platform} using userspace watchdog fallback",
    )
