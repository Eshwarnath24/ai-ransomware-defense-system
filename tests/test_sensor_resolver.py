"""
tests/test_sensor_resolver.py
==============================
Tests for Stage 1 dynamic cross-OS sensor capability resolution
(``collector/sensor_resolver.py``).
"""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collector.sensor_resolver import (
    KERNEL_PID_SOURCES,
    capabilities_for_mode,
    resolve_active_sensor,
)


def test_kernel_pid_sources_contains_all_native_sensors():
    assert KERNEL_PID_SOURCES == {"fanotify", "etw", "winfsp", "minifilter"}


def test_explicit_inotify_or_watchdog_resolves_to_inotify():
    res1 = resolve_active_sensor("inotify")
    res2 = resolve_active_sensor("watchdog")
    assert res1.sensor_mode == "inotify"
    assert res2.sensor_mode == "inotify"
    assert res1.capabilities.supports_pre_write_gate is False
    assert res1.capabilities.supports_kernel_pid is False
    assert res1.capabilities.requires_startup_seed is True


def test_invalid_sensor_raises():
    with pytest.raises(ValueError, match="Unsupported sensor mode"):
        resolve_active_sensor("magic_sensor")


def test_windows_auto_cascade_minifilter_to_winfsp_to_etw_to_watchdog():
    with patch("collector.sensor_resolver.sys.platform", "win32"):
        # 1. All native sensors ready -> picks minifilter first
        with (
            patch("collector.sensor_resolver.check_minifilter_capability", return_value=(True, "ok")),
            patch("collector.sensor_resolver.check_winfsp_capability", return_value=(True, "ok")),
            patch("collector.sensor_resolver.check_etw_capability", return_value=(True, "ok")),
        ):
            r = resolve_active_sensor("auto", minifilter_port="\\ArdsPort")
            assert r.sensor_mode == "minifilter"
            assert r.capabilities.supports_pre_write_gate is True
            assert r.capabilities.requires_startup_seed is False

        # 2. Minifilter absent, WinFsp + ETW ready -> picks winfsp + reports companion ETW
        with (
            patch("collector.sensor_resolver.check_minifilter_capability", return_value=(False, "absent")),
            patch("collector.sensor_resolver.check_winfsp_capability", return_value=(True, "ok")),
            patch("collector.sensor_resolver.check_etw_capability", return_value=(True, "ok")),
        ):
            r = resolve_active_sensor("auto", winfsp_mount="Z:", winfsp_backing_dir="C:/backing")
            assert r.sensor_mode == "winfsp"
            assert r.capabilities.supports_pre_write_gate is True
            assert r.capabilities.supports_kernel_pid is True
            assert r.companion_etw_available is True

        # 3. Only ETW ready (Admin) -> picks etw
        with (
            patch("collector.sensor_resolver.check_minifilter_capability", return_value=(False, "absent")),
            patch("collector.sensor_resolver.check_winfsp_capability", return_value=(False, "not mounted")),
            patch("collector.sensor_resolver.check_etw_capability", return_value=(True, "ok")),
        ):
            r = resolve_active_sensor("auto")
            assert r.sensor_mode == "etw"
            assert r.capabilities.supports_pre_write_gate is False
            assert r.capabilities.supports_kernel_pid is True
            assert r.capabilities.requires_startup_seed is True

        # 4. Non-Admin without compiled sensors -> cleanly falls back to watchdog ("inotify")
        with (
            patch("collector.sensor_resolver.check_minifilter_capability", return_value=(False, "no")),
            patch("collector.sensor_resolver.check_winfsp_capability", return_value=(False, "no")),
            patch("collector.sensor_resolver.check_etw_capability", return_value=(False, "no admin")),
        ):
            r = resolve_active_sensor("auto")
            assert r.sensor_mode == "inotify"
            assert r.capabilities.supports_kernel_pid is False


def test_strict_no_fallback_raises_when_unavailable():
    with (
        patch("collector.sensor_resolver.check_etw_capability", return_value=(False, "no admin")),
        patch("collector.sensor_resolver.check_winfsp_capability", return_value=(False, "no binary")),
    ):
        with pytest.raises(RuntimeError, match="etw sensor requested"):
            resolve_active_sensor("etw", allow_fallback=False)
        with pytest.raises(RuntimeError, match="winfsp sensor requested"):
            resolve_active_sensor("winfsp", allow_fallback=False)


def test_capabilities_descriptor_lookup():
    caps_etw = capabilities_for_mode("etw")
    assert caps_etw.pid_source == "etw"
    assert caps_etw.system_wide_capable is True
    caps_wfs = capabilities_for_mode("winfsp")
    assert caps_wfs.pid_source == "winfsp"
    assert caps_wfs.supports_pre_write_gate is True
