"""
dashboard/backend/pipeline_bridge.py
=======================================
Bridges existing Stages 1-10 Python modules to WebSocket and REST output.

This is integration glue — all underlying stage logic stays untouched.
The bridge wraps:
  - Stage 1: FileMonitor / ProcessMonitor / QueueJoiner
  - Stage 2: RarityEngine (parent-child S_rel scoring)
  - Stage 3: DBRGManager (Time-Decaying Edge Weight graph)
  - Stage 4: FeatureExtractor
  - Stage 5: AnomalyScorer (IF + OC-SVM)
  - Stage 6: ThreatFusion (IntentDrift & threat tier)
  - Stage 7: TrustEvolution (adaptive trust decay & risk state machine)
  - Stage 8: AttackEngine / SandboxManager (on-demand simulated attacks)
  - Stage 9: ContainmentEngine (Edmonds-Karp min-cut + process freeze)
  - Stage 10: Enforcer (write-ahead JournalVault + ACLs + selective rollback)
"""

import asyncio
import hashlib
import json
import logging
import os
import platform
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collector.file_monitor import FileMonitor, is_exempt_os_path
from collector.fanotify_monitor import FanotifyMonitor, resolve_sensor_mode
from collector.sensor_resolver import capabilities_for_mode, check_etw_capability
from collector.etw_monitor import ETWMonitor
from collector.winfsp_monitor import WinFspMonitor
from collector.process_monitor import ProcessMonitor
from collector.queue_joiner import QueueJoiner
from lineage.rarity_engine import RarityEngine
from src.stage_3_dbrg.dbrg_manager import DBRGManager
from src.stage_4_features.feature_extractor import FeatureExtractor
from src.stage_5_anomaly.anomaly_scorer import AnomalyScorer
from src.stage_6_fusion.threat_fusion import ThreatFusion
from src.stage_7_trust import TrustEvolution
from src.stage_9_containment import ContainmentEngine
from src.stage_10_enforcer import Enforcer, JournalVault, Stage10Config, Verdict
from src.stage_8_harness.real_attack_worker import (
    DEFAULT_EXCLUDED_DIRS,
    DEFAULT_EXCLUDED_SUFFIXES,
)
from src.stage_8_harness.sandbox_manager import SandboxManager

logger = logging.getLogger(__name__)


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class PipelineBridge:
    """
    Runs the full Stages 1-10 pipeline in background threads and broadcasts
    results to WebSocket clients via the WebSocketManager.

    Parameters
    ----------
    watch_paths : list of str
        Directories to monitor for file I/O events.
    ws_manager : WebSocketManager
        The WebSocket connection pool to broadcast events to.
    """

    def __init__(
        self,
        watch_paths: List[str],
        ws_manager,
        sandbox_dir: Optional[Path] = None,
        sensor: str = "inotify",
        fanotify_mount: Optional[str] = None,
        fanotify_sync_perm: bool = True,
        sensor_cmd: Optional[List[str]] = None,
        vault_dir: Optional[str] = None,
        shallow_watch_paths: Optional[List[str]] = None,
        exempt_os_paths: bool = False,
        system_wide: bool = False,
        winfsp_backing_dir: Optional[str] = None,
        etw_session_name: str = "ARDS_ETW_FileMonitor",
        enable_companion_etw: bool = False,
        fallback_buffer_bytes: int = 2 * 1024 * 1024,
    ):
        self.ws_manager = ws_manager
        self.watch_paths = watch_paths
        self.shallow_watch_paths = shallow_watch_paths or []
        self.exempt_os_paths = exempt_os_paths
        self.system_wide = system_wide
        if sandbox_dir is not None:
            self.sandbox_dir = sandbox_dir.resolve()
        else:
            try:
                self.sandbox_dir = (Path.home() / "Downloads").resolve()
                self.sandbox_dir.mkdir(parents=True, exist_ok=True)
            except (PermissionError, OSError):
                self.sandbox_dir = (PROJECT_ROOT / "monitored_test_dir").resolve()
                self.sandbox_dir.mkdir(parents=True, exist_ok=True)

        # ── Stage 2: Lineage Rarity Engine ──
        try:
            self.rarity: Optional[RarityEngine] = RarityEngine()
        except Exception:
            self.rarity = None

        # ── Stage 3: DBRG Graph ──
        self.dbrg = DBRGManager(decay_lambda=0.01)

        # ── Stage 4: Feature Extraction ──
        self.extractor = FeatureExtractor(dbrg_manager=self.dbrg)

        # ── Stage 5: Anomaly Scoring ──
        self.scorer = AnomalyScorer(
            model_dir=str(PROJECT_ROOT / "models")
        )

        # ── Stage 6: Threat Fusion ──
        self.fusion = ThreatFusion()

        # ── Stage 7: Trust State Evolution ──
        self.trust_evolution = TrustEvolution()

        # ── Stage 9 & 10: Real OS Containment (Windows & Linux) ──
        # Executes real kernel freeze (SIGSTOP on POSIX / NtSuspendProcess on Windows),
        # real process termination (SIGKILL / TerminateProcess), and real ACL write-locks
        # strictly within allowed_roots, unless ARDS_DRY_RUN=1 is explicitly set.
        _dry_env = os.environ.get("ARDS_DRY_RUN", "").strip().lower()
        enforce_dry_run = _dry_env in ("1", "true", "yes")
        self.containment_engine = ContainmentEngine(dry_run=enforce_dry_run)

        # Visible deterministic vault directory (explicit override, config.yaml, or project root)
        if vault_dir is not None:
            vault_path = Path(vault_dir)
            if not vault_path.is_absolute():
                vault_path = PROJECT_ROOT / vault_path
        else:
            cfg_path = PROJECT_ROOT / "config.yaml"
            s10_cfg = Stage10Config.from_yaml(str(cfg_path)) if cfg_path.is_file() else Stage10Config()
            raw_vault = Path(s10_cfg.vault_dir) if s10_cfg.vault_dir else (PROJECT_ROOT / "mitigation_vault")
            vault_path = raw_vault if raw_vault.is_absolute() else (PROJECT_ROOT / raw_vault)
        self._vault_dir = str(vault_path.resolve())
        self.vault = JournalVault(
            vault_dir=self._vault_dir,
            evict_under_pressure=True,
        )
        raw_sensor = (sensor or "auto").strip().lower()
        if raw_sensor not in ("auto", "inotify", "watchdog", "fanotify", "winfsp", "etw", "minifilter"):
            raise ValueError(f"Unsupported sensor mode: {sensor}")
        if raw_sensor == "watchdog":
            raw_sensor = "inotify"

        self.fanotify_mount = str(
            Path(fanotify_mount or self.sandbox_dir).expanduser().resolve()
        )
        self.winfsp_mount = str(fanotify_mount) if raw_sensor == "winfsp" and fanotify_mount else ""
        self.winfsp_backing_dir = (
            str(Path(winfsp_backing_dir).expanduser().resolve())
            if winfsp_backing_dir
            else str(self.sandbox_dir)
        )
        self.etw_session_name = etw_session_name
        self.enable_companion_etw = bool(enable_companion_etw)

        # Preserve explicit test sensor_cmd overrides for unit tests
        if raw_sensor in ("fanotify", "winfsp", "etw") and sensor_cmd is not None:
            self.sensor_mode = raw_sensor
        else:
            self.sensor_mode = resolve_sensor_mode(
                raw_sensor,
                mount_path=self.fanotify_mount,
                winfsp_mount=self.winfsp_mount or None,
                winfsp_backing_dir=winfsp_backing_dir,
                allow_fallback=True,
            )
        self.sensor_capabilities = capabilities_for_mode(self.sensor_mode)
        self.fanotify_sync_perm = bool(fanotify_sync_perm)

        allowed_roots: List[str] = []
        for root_candidate in [str(self.sandbox_dir), *self.watch_paths]:
            rp = str(Path(root_candidate).expanduser().resolve())
            if rp not in allowed_roots:
                allowed_roots.append(rp)
        home_dir = str(Path.home().resolve())
        if home_dir not in allowed_roots:
            allowed_roots.append(home_dir)
        if self.sensor_mode == "fanotify" and self.fanotify_mount not in allowed_roots:
            allowed_roots.append(self.fanotify_mount)
        if self.sensor_mode == "winfsp":
            for extra in (self.winfsp_mount or fanotify_mount, self.winfsp_backing_dir):
                if extra and extra not in allowed_roots:
                    allowed_roots.append(str(extra))

        self.enforcer = Enforcer(
            containment_engine=self.containment_engine,
            trust_evolution=self.trust_evolution,
            vault=self.vault,
            dry_run=enforce_dry_run,
            always_on=True,
            allowed_roots=allowed_roots,
            rollback_dry_run=False,
        )

        # Track containment, attacks, and resolutions
        self._contained_pids: Dict[int, Dict[str, Any]] = {}
        self._resolved_malicious_pids: set = set()
        self._pending_resolutions: Dict[int, Dict[str, Any]] = {}
        self._attack_sessions: Dict[str, Dict[str, Any]] = {}
        self._pid_to_attack_id: Dict[int, str] = {}
        self._resolution_history: List[Dict[str, Any]] = []
        self._attack_counter = 0
        self._suppress_setup_until: float = 0.0

        # ── Stage 1: Telemetry Collection ──
        self.raw_queue = queue.Queue(maxsize=10000)
        self.companion_etw_monitor: Optional[ETWMonitor] = None
        if self.sensor_mode == "fanotify":
            self.file_monitor = FanotifyMonitor(
                mount_path=self.fanotify_mount,
                sync_perm=self.fanotify_sync_perm,
                vault_dir=self._vault_dir,
                on_pre_open=self._on_fanotify_pre_open,
                sensor_cmd=sensor_cmd,
            )
        elif self.sensor_mode == "winfsp":
            wfs_mount_arg = str(fanotify_mount or self.sandbox_dir)
            self.file_monitor = WinFspMonitor(
                mount_path=wfs_mount_arg,
                backing_dir=self.winfsp_backing_dir,
                sync_perm=self.fanotify_sync_perm,
                on_pre_open=self._on_fanotify_pre_open,
                sensor_cmd=sensor_cmd,
            )
            if self.enable_companion_etw and sensor_cmd is None and check_etw_capability()[0]:
                self.companion_etw_monitor = ETWMonitor(
                    session_name=self.etw_session_name,
                    exempt_prefixes=[self._vault_dir, wfs_mount_arg, self.winfsp_backing_dir],
                )
        elif self.sensor_mode == "etw":
            self.file_monitor = ETWMonitor(
                session_name=self.etw_session_name,
                exempt_prefixes=[self._vault_dir],
                sensor_cmd=sensor_cmd,
            )
        else:
            self.file_monitor = FileMonitor(
                paths=watch_paths,
                recursive=True,
                shallow_paths=self.shallow_watch_paths,
                exempt_os_paths=self.exempt_os_paths,
                dynamic_subdir_watch=self.system_wide,
                buffer_bytes=fallback_buffer_bytes,
            )
        self.process_monitor = ProcessMonitor(
            poll_interval_sec=1.0, hash_timeout_sec=2.0
        )
        self.queue_joiner = None

        # Internal state
        self._event_count = 0
        self._lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._running = False
        self._stop_event = threading.Event()
        self._janitor_thread: Optional[threading.Thread] = None
        self._high_risk_pids: set = set()

        # Recent events buffer for REST API queries
        self._recent_events: List[Dict[str, Any]] = []
        self._max_recent = 50

    def _broadcast(self, payload: Dict[str, Any]) -> None:
        """Broadcast a JSON payload to all connected WebSocket clients."""
        if self._loop and self.ws_manager.client_count > 0:
            asyncio.run_coroutine_threadsafe(
                self.ws_manager.broadcast(json.dumps(payload, default=str)),
                self._loop,
            )

    def _compute_s_rel(self, ecar_event: dict, fv: dict) -> float:
        """Compute Stage 2 lineage rarity score S_rel if RarityEngine is available."""
        if self.rarity is None:
            return float(fv.get("S_rel", 0.0))
        context = ecar_event.get("context", {})
        parent = context.get("parent_exe", "")
        child = context.get("exe_path", "")
        if parent and child:
            s_rel = float(self.rarity.calculate_s_rel(parent, child))
            fv["S_rel"] = s_rel
            return s_rel
        return float(fv.get("S_rel", 0.0))

    def _protected_vault_pids(self) -> List[int]:
        """Return PIDs whose vault snapshots must NEVER be evicted under pressure/TTL."""
        with self._lock:
            return list(
                set(self._contained_pids.keys())
                | set(self._pending_resolutions.keys())
                | set(self._high_risk_pids)
            )

    def _vault_janitor_loop(self) -> None:
        """Periodically evict expired/exited benign PID blobs from disk."""
        import psutil
        while not self._stop_event.wait(timeout=10.0):
            try:
                self.vault.evict_stale(
                    max_age_sec=60.0,
                    protected_pids=self._protected_vault_pids(),
                    is_pid_alive=psutil.pid_exists,
                    exited_grace_sec=10.0,
                )
            except Exception as exc:
                logger.debug("[PipelineBridge] Vault janitor error: %s", exc)

    def _canonical_enforcer_path(self, path: str) -> str:
        """Translate virtual WinFsp mount paths (e.g. Z:\\foo) to NTFS backing paths."""
        if not path or self.sensor_mode != "winfsp":
            return path
        clean = path[4:] if path.startswith("\\\\?\\") else path
        mount = (self.winfsp_mount or self.fanotify_mount or "").rstrip("\\/")
        backing = (self.winfsp_backing_dir or "").rstrip("\\/")
        if mount and backing:
            nc = os.path.normcase(clean)
            nm = os.path.normcase(mount)
            if nc == nm or nc.startswith(nm + os.sep) or nc.startswith(nm + "/"):
                rel = clean[len(mount):].lstrip("\\/")
                return str(Path(backing) / rel)
        return clean

    def _on_fanotify_pre_open(self, file_path: str, pid: int) -> bool:
        """
        Synchronous Stage 10 pre-open handler for ``fanotify`` ``PRE_OPEN_PERM``.

        Returns False to issue kernel ``FAN_DENY`` (EPERM) if the PID is already
        contained/malicious; otherwise captures a live first-copy-wins pre-write
        snapshot in ``JournalVault`` before returning True (``FAN_ALLOW``).
        """
        if pid in self._contained_pids or pid in self._resolved_malicious_pids:
            return False
        if pid <= 1 or pid == os.getpid() or pid == os.getppid():
            return True
        enforcer_path = self._canonical_enforcer_path(file_path)
        if self._vault_dir and (file_path.startswith(self._vault_dir) or enforcer_path.startswith(self._vault_dir)):
            return True
        if is_exempt_os_path(enforcer_path, exempt_os_paths=self.exempt_os_paths):
            return True
        try:
            if os.path.isfile(enforcer_path):
                self.enforcer.before_write(
                    enforcer_path,
                    pid,
                    protected_pids=self._protected_vault_pids(),
                )
        except Exception as exc:
            logger.debug("[PipelineBridge] pre-open snapshot skipped for %s: %s", file_path, exc)
        return True

    def _seed_baseline_vault(self) -> None:
        """Capture clean baseline pre-images of user files (capped at 50% of vault quota)."""
        try:
            seed_dirs: List[Path] = []
            # When WinFsp is active it already takes live synchronous pre-write
            # copy-on-open snapshots on Z:\ — skip Z:\ here so the entire 256 MB
            # startup budget protects ~/Downloads, ~/Documents, and ~/Desktop
            # for companion ETW coverage outside Z:\.
            if self.sensor_mode != "winfsp":
                seed_dirs.append(self.sandbox_dir)
            for folder in ("Downloads", "Documents", "Desktop"):
                cand = (Path.home() / folder).resolve()
                if cand.is_dir() and cand not in seed_dirs:
                    seed_dirs.append(cand)

            baseline_budget = max(1, self.vault.max_vault_bytes // 2)
            count = 0
            for sdir in seed_dirs:
                sm = SandboxManager(
                    sandbox_dir=sdir,
                    exclude_dir_names=DEFAULT_EXCLUDED_DIRS,
                    exclude_suffixes=DEFAULT_EXCLUDED_SUFFIXES,
                    max_file_bytes=25 * 1024 * 1024,
                )
                for target in sm.get_target_files():
                    if self.vault._total_bytes >= baseline_budget:
                        logger.info(
                            "[PipelineBridge] Baseline seed reached 50%% budget (%d bytes); reserving remainder for live PIDs.",
                            self.vault._total_bytes,
                        )
                        return
                    if self.enforcer.capture_baseline(str(target)) is not None:
                        count += 1
            logger.info("[PipelineBridge] Seeded %d baseline snapshots in %s", count, self._vault_dir)
        except Exception as exc:
            logger.warning("[PipelineBridge] Baseline seed error: %s", exc)

    def _on_ecar_event(self, ecar_event: dict):
        """
        Callback invoked by QueueJoiner for each enriched eCAR event.
        Runs the full Stage 2 → 3 → 4 → 5 → 6 → 7 → 9 → 10 pipeline and broadcasts.
        """
        try:
            pid = ecar_event.get("pid", -1)
            if pid == os.getpid() or pid in self._resolved_malicious_pids:
                return

            # Suppress internal victim-setup events when provisioning demo_victims/
            if time.time() < self._suppress_setup_until and pid <= 0:
                return

            context = ecar_event.get("context", {})
            operation = ecar_event.get("operation", "")
            raw_obj = ecar_event.get("objectID", "")
            file_path = raw_obj[5:] if raw_obj.startswith("file:") else raw_obj
            dest_path = context.get("dest_path")
            exe_path = context.get("exe_path", "UNKNOWN")

            # Safety-net exemption filter (mirrors C++ etw_sensor.cpp exemptions).
            # Never skip cross-boundary moves where the destination is a user path.
            if self.exempt_os_paths and file_path and is_exempt_os_path(file_path, exempt_os_paths=True):
                if not dest_path or is_exempt_os_path(dest_path, exempt_os_paths=True):
                    return

            # ──── Stage 3: Update DBRG graph ────
            self.dbrg.process_event(ecar_event)

            # ──── Stage 4: Extract feature vector ────
            fv = self.extractor.extract_features(ecar_event)
            if fv is None:
                return

            # ──── Stage 2: Populate Rarity score before Fusion ────
            self._compute_s_rel(ecar_event, fv)

            # ──── Stage 5: Anomaly scoring ────
            anomaly_result = self.scorer.score(fv)

            # ──── Stage 6: Threat fusion ────
            fusion_result = self.fusion.fuse(fv, anomaly_result)

            # ──── Stage 7 → 9 → 10: Trust evolution, baseline vault & containment ────
            trust_result = None
            contain_record = None
            enforce_record = None
            try:
                fusion_result_for_trust = dict(fusion_result)
                fusion_result_for_trust["pid"] = pid
                trust_result = self.trust_evolution.evolve(fusion_result_for_trust)
                self.enforcer.on_trust_update(trust_result)

                s_entropy = fv.get("S_entropy", 0.0)
                trust_val = trust_result.get("trust", 100.0)
                if pid > 0:
                    with self._lock:
                        if trust_val < 60.0:
                            self._high_risk_pids.add(pid)
                        else:
                            self._high_risk_pids.discard(pid)
                ransom_exts = (".locked", ".WNCRY", ".encrypted")
                ransom_notes = ("Restore-My-Files.txt", "@Please_Read_Me@.txt", "README_RESTORE_FILES.txt")
                is_ransom_artifact = any(
                    str(p).endswith(ext) for p in (file_path, dest_path or "") for ext in ransom_exts
                ) or os.path.basename(file_path) in ransom_notes

                if pid > 0:
                    enf_fp = self._canonical_enforcer_path(file_path)
                    enf_dest = self._canonical_enforcer_path(dest_path) if dest_path else None
                    if (
                        operation in ("FILE_CREATE", "FILE_MODIFY")
                        and trust_val >= 60.0
                        and s_entropy < 0.85
                        and not is_ransom_artifact
                    ):
                        self.enforcer.capture_baseline(enf_fp)
                    elif operation in ("FILE_MODIFY", "FILE_MOVE") or is_ransom_artifact:
                        self.enforcer.bind_baseline(enf_fp, pid)
                        if operation == "FILE_MOVE" and enf_dest:
                            self.enforcer.note_rename(pid, enf_fp, enf_dest)
                    elif operation == "FILE_CREATE" and (trust_val < 100.0 or is_ransom_artifact or s_entropy >= 0.85):
                        self.enforcer.note_created(pid, enf_fp)

                # Update linked UI attack session if this real PID belongs to one
                attack_id = self._pid_to_attack_id.get(pid)
                session = self._attack_sessions.get(attack_id) if attack_id else None
                if session is not None and (operation in ("FILE_MODIFY", "FILE_MOVE") or is_ransom_artifact):
                    session["files_encrypted"] = session.get("files_encrypted", 0) + 1

                exe_lower = exe_path.lower()
                min_sys_pid = 4 if sys.platform == "win32" else 1
                is_protected_proc = (
                    pid <= min_sys_pid
                    or pid == os.getpid()
                    or pid == os.getppid()
                    or "antigravity" in exe_lower
                )

                if (
                    trust_result.get("should_contain")
                    and not is_protected_proc
                    and pid not in self._contained_pids
                ):
                    related_descendants = self._collect_descendant_pids(pid)
                    if hasattr(self.file_monitor, "block_pid"):
                        self.file_monitor.block_pid(pid)
                        for child_pid in related_descendants:
                            self.file_monitor.block_pid(child_pid)
                    contain_record = self.containment_engine.contain(
                        pid=pid,
                        dbrg_graph=self.dbrg.get_graph_snapshot(),
                        trust_state=trust_result,
                    )
                    for child_pid in related_descendants:
                        try:
                            self.containment_engine.freezer.freeze(
                                child_pid, reason=f"MULTI_HOP_CHILD_OF_{pid}"
                            )
                        except Exception:
                            pass
                    enforce_record = self.enforcer.enforce(contain_record)
                    exe_name = os.path.basename(exe_path)
                    info = {
                        "pid": pid,
                        "related_pids": related_descendants,
                        "attack_id": attack_id,
                        "profile": session.get("profile") if session else "live_os_process",
                        "exe_name": exe_name,
                        "status": "PENDING_RESOLUTION",
                        "trust": round(trust_result["trust"], 2),
                        "risk_tier": trust_result["risk_tier"],
                        "cut_edges": len(contain_record.cut_edges),
                        "cut_value": round(contain_record.cut_value, 2),
                        "isolated_files": len(contain_record.isolated_files),
                        "acl_revoked": len(enforce_record.acl_records) if enforce_record else 0,
                        "latency_ms": round(contain_record.latency_ms, 3),
                        "process_state": self.containment_engine.freezer.get_state(pid).value,
                        "files_encrypted_before_freeze": session.get("files_encrypted") if session else len(contain_record.isolated_files),
                        "total_victim_files": session.get("total_files") if session else len(contain_record.isolated_files),
                        "timestamp": time.time(),
                    }
                    with self._lock:
                        self._contained_pids[pid] = {
                            **info,
                            "contain_record": contain_record,
                            "enforce_record": enforce_record,
                        }
                        self._pending_resolutions[pid] = info

                    if session is not None:
                        session["containment_triggered"] = True
                        session["detection_triggered"] = True
                        session["detection_at"] = session.get("files_encrypted", 1)
                        session["status"] = "CONTAINED"

                    self._broadcast({
                        "type": "containment_event",
                        "data": info,
                        "server_time": time.time(),
                    })

                    # Auto-Mitigate Demo mode: wait briefly so UI shows FROZEN state,
                    # then trigger Stage 10 resolution automatically.
                    auto_resolve = session.get("auto_resolve") if session else None
                    if auto_resolve and auto_resolve.upper() in ("MALICIOUS", "FALSE_POSITIVE"):
                        def _auto_resolve_later(target_pid=pid, verdict_val=auto_resolve.upper()):
                            time.sleep(1.2)
                            self.resolve_threat(target_pid, verdict_val)
                        threading.Thread(
                            target=_auto_resolve_later, daemon=True, name=f"auto-resolve-{pid}"
                        ).start()
            except Exception as e:
                logger.debug("[PipelineBridge] Stage 7-10 processing error: %s", e)

            with self._lock:
                self._event_count += 1
                event_id = self._event_count

            # ──── Build per-stage WebSocket message ────
            ws_message = self._build_ws_message(
                event_id,
                ecar_event,
                fv,
                anomaly_result,
                fusion_result,
                trust_result=trust_result,
                contain_record=contain_record,
                enforce_record=enforce_record,
            )

            # Store in recent buffer
            with self._lock:
                self._recent_events.insert(0, ws_message)
                if len(self._recent_events) > self._max_recent:
                    self._recent_events = self._recent_events[:self._max_recent]

            # Push to all connected browser clients
            self._broadcast(ws_message)

        except Exception as e:
            logger.debug("[PipelineBridge] Event processing error: %s", e)

    def _build_ws_message(
        self,
        event_id: int,
        ecar: dict,
        fv: dict,
        anomaly: dict,
        fusion: dict,
        trust_result: Optional[dict] = None,
        contain_record=None,
        enforce_record=None,
    ) -> Dict[str, Any]:
        """Build a structured WebSocket message with all stage data."""
        context = ecar.get("context", {})
        file_path_raw = ecar.get("objectID", "")
        file_path = file_path_raw[5:] if file_path_raw.startswith("file:") else file_path_raw
        pid = ecar.get("pid", -1)

        vault_stats = self.vault.stats()

        return {
            "type": "pipeline_event",
            "event_id": event_id,
            "server_time": time.time(),

            # ── Stage 1: Raw telemetry ──
            "stage_1": {
                "pid": pid,
                "operation": ecar.get("operation", ""),
                "file_path": file_path,
                "file_name": os.path.basename(file_path),
                "exe_path": context.get("exe_path", "UNKNOWN"),
                "exe_name": os.path.basename(context.get("exe_path", "UNKNOWN")),
                "principal": ecar.get("principal", ""),
                "timestamp_ms": ecar.get("timestamp", 0),
                "sha256": context.get("sha256", ""),
            },

            # ── Stage 2: Lineage ──
            "stage_2": {
                "ppid": context.get("ppid", -1),
                "parent_exe": context.get("parent_exe", ""),
                "parent_exe_name": os.path.basename(
                    context.get("parent_exe", "UNKNOWN")
                ),
                "S_rel": fv.get("S_rel", 0.0),
            },

            # ── Stage 3: DBRG graph summary ──
            "stage_3": {
                "graph_nodes": self.dbrg.get_node_count(),
                "graph_edges": self.dbrg.get_edge_count(),
                "events_processed": self.dbrg.events_processed,
            },

            # ── Stage 4: Feature vector ──
            "stage_4": {
                "S_entropy": fv.get("S_entropy", 0.0),
                "S_ETD": fv.get("S_ETD", 0.0),
                "S_dist": fv.get("S_dist", 0.0),
                "S_dev": fv.get("S_dev", 0.0),
                "S_stab": fv.get("S_stab", 0.0),
                "lambda_norm": fv.get("lambda_norm", 0.0),
                "branching_n": fv.get("branching_n", 0.0),
                "is_superheated": fv.get("is_superheated", False),
                "entropy_raw": fv.get("entropy_raw", 0.0),
                "hist_variance": fv.get("hist_variance", 0.0),
                "hist_kurtosis": fv.get("hist_kurtosis", 0.0),
            },

            # ── Stage 5: Anomaly scoring ──
            "stage_5": {
                "anomaly_score": anomaly.get("anomaly_score", 0.0),
                "isolation_score": anomaly.get("isolation_score"),
                "svm_score": anomaly.get("svm_score"),
                "confidence": anomaly.get("confidence", 0.0),
                "scoring_mode": anomaly.get("scoring_mode", "heuristic"),
                "risk_tier": anomaly.get("risk_tier", "SAFE"),
                "is_anomaly": anomaly.get("is_anomaly", False),
            },

            # ── Stage 6: Threat fusion ──
            "stage_6": {
                "S_composite": fusion.get("S_composite", 0.0),
                "IntentDrift": fusion.get("IntentDrift", 0.0),
                "drift_rate": fusion.get("drift_rate", 0.0),
                "threat_tier": fusion.get("threat_tier", "BENIGN"),
                "signals": fusion.get("signals", {}),
                "weights": fusion.get("weights", {}),
                "is_first_observation": fusion.get("is_first_observation", True),
            },

            # ── Stage 7: Trust evolution ──
            "stage_7": {
                "trust": round(trust_result.get("trust", 100.0), 2),
                "delta_trust": round(trust_result.get("delta_trust", 0.0), 2),
                "risk_tier": trust_result.get("risk_tier", "SAFE"),
                "should_contain": trust_result.get("should_contain", False),
                "prewarm_journal": trust_result.get("prewarm_journal", False),
                "escalated": trust_result.get("escalated", False),
                "sampling_multiplier": trust_result.get("sampling_multiplier", 1.0),
            } if trust_result else {
                "trust": None,
                "risk_tier": None,
                "should_contain": False,
            },

            # ── Stage 9: Containment ──
            "stage_9": {
                "contained": True,
                "pid": pid,
                "cut_edges": len(contain_record.cut_edges),
                "cut_value": round(contain_record.cut_value, 2),
                "isolated_files": len(contain_record.isolated_files),
                "freeze_latency_ms": round(contain_record.latency_ms, 3),
                "process_state": self.containment_engine.freezer.get_state(pid).value,
            } if contain_record else {"contained": False},

            # ── Stage 10: Enforcement ──
            "stage_10": {
                "enforced": True,
                "acl_revoked": len(enforce_record.acl_records) if enforce_record else 0,
                "vault_snapshots": vault_stats.get("total_snapshots", 0),
                "pending_resolution": True,
            } if enforce_record else {
                "enforced": False,
                "vault_snapshots": vault_stats.get("total_snapshots", 0),
                "pending_resolution": bool(self._pending_resolutions),
            },
        }

    # ── Lifecycle ────────────────────────────────────────────────────────

    def start(self, loop: asyncio.AbstractEventLoop):
        """Start the live pipeline in background threads."""
        self._loop = loop
        self._running = True

        for p in self.watch_paths:
            Path(p).mkdir(parents=True, exist_ok=True)

        self.process_monitor.start()

        self.queue_joiner = QueueJoiner(
            raw_queue=self.raw_queue,
            process_monitor=self.process_monitor,
            db_writer=None,
            on_event_callback=self._on_ecar_event,
        )

        self._stop_event.clear()
        self.file_monitor.start(self.raw_queue)
        if self.companion_etw_monitor is not None:
            try:
                self.companion_etw_monitor.start(self.raw_queue)
            except Exception as exc:
                logger.warning("[PipelineBridge] Companion ETW start failed cleanly (%s); continuing.", exc)
                self.companion_etw_monitor = None
        self.queue_joiner.start()

        self._janitor_thread = threading.Thread(
            target=self._vault_janitor_loop, daemon=True, name="vault-janitor"
        )
        self._janitor_thread.start()

        if self.sensor_capabilities.requires_startup_seed or self.companion_etw_monitor is not None:
            threading.Thread(
                target=self._seed_baseline_vault, daemon=True, name="vault-seed"
            ).start()

        logger.info(
            "[PipelineBridge] Pipeline started (sensor=%s, pre_write_gate=%s). Watching: %s | Vault: %s",
            self.sensor_mode,
            self.sensor_capabilities.supports_pre_write_gate,
            self.fanotify_mount if self.sensor_mode in ("fanotify", "winfsp") else self.watch_paths,
            self._vault_dir,
        )

    def stop(self):
        """Gracefully stop all pipeline threads and terminate any running attack subprocess."""
        self._running = False
        self._stop_event.set()
        if self._janitor_thread is not None and self._janitor_thread.is_alive():
            self._janitor_thread.join(timeout=2.0)
        try:
            self.file_monitor.stop()
        except Exception:
            pass
        if self.companion_etw_monitor is not None:
            try:
                self.companion_etw_monitor.stop()
            except Exception:
                pass
        try:
            self.process_monitor.stop()
        except Exception:
            pass
        try:
            if self.queue_joiner:
                self.queue_joiner.stop()
        except Exception:
            pass

        # Terminate any lingering attack subprocesses without touching user Downloads files
        for session in list(self._attack_sessions.values()):
            proc = session.get("proc")
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except Exception:
                    pass

        logger.info("[PipelineBridge] Pipeline stopped.")

    # ── REST API Data Providers ──────────────────────────────────────────

    def get_graph_json(self) -> Dict[str, Any]:
        """
        Serialize the DBRG graph for Cytoscape/Canvas rendering in the frontend.
        Returns {nodes: [...], edges: [...]}.
        """
        snapshot = self.dbrg.get_graph_snapshot()
        nodes = []
        for node_id, attrs in snapshot.nodes(data=True):
            node_type = attrs.get("node_type", "unknown")
            if node_type == "process":
                label = os.path.basename(attrs.get("exe_path", "unknown"))
                pid = attrs.get("pid", "?")
                label = f"{label} (PID {pid})"
            else:
                label = os.path.basename(attrs.get("file_path", node_id))

            nodes.append({
                "data": {
                    "id": node_id,
                    "label": label,
                    "type": node_type,
                    "pid": attrs.get("pid"),
                    "exe_path": attrs.get("exe_path"),
                    "file_path": attrs.get("file_path"),
                }
            })

        edges = []
        for src, tgt, attrs in snapshot.edges(data=True):
            edges.append({
                "data": {
                    "id": f"{src}__{tgt}",
                    "source": src,
                    "target": tgt,
                    "weight": round(attrs.get("weight", 1.0), 4),
                    "op_count": attrs.get("event_count", attrs.get("op_count", 1)),
                    "last_seen": attrs.get("last_seen"),
                }
            })

        return {"nodes": nodes, "edges": edges}

    def get_pipeline_stats(self) -> Dict[str, Any]:
        """Aggregate statistics from all pipeline stages."""
        scorer_stats = self.scorer.get_stats()
        fusion_stats = self.fusion.get_stats()
        trust_stats = self.trust_evolution.get_stats()
        enforcer_stats = self.enforcer.get_stats()

        return {
            "stage_1": {
                "sensor_mode": self.sensor_mode,
                "observer_backend": (
                    f"{self.sensor_capabilities.observer_backend} + Companion ETW"
                    if self.companion_etw_monitor is not None
                    else self.sensor_capabilities.observer_backend
                ),
                "capabilities": self.sensor_capabilities.to_dict(),
                "companion_etw_active": self.companion_etw_monitor is not None,
                "system_wide": self.system_wide,
                "watch_summary": (
                    f"System-Wide ({len(self.watch_paths) + len(self.shallow_watch_paths)} roots, OS paths exempt)"
                    if self.system_wide
                    else (self.watch_paths[0] if self.watch_paths else "—")
                ),
                "fanotify_mount": self.fanotify_mount if self.sensor_mode in ("fanotify", "winfsp") else None,
                "total_events_processed": self._event_count,
                "watch_paths": self.watch_paths,
                "os_platform": platform.system(),
                "hostname": platform.node(),
                "vm_hostname": platform.node(),
            },
            "stage_3": {
                "graph_nodes": self.dbrg.get_node_count(),
                "graph_edges": self.dbrg.get_edge_count(),
                "events_ingested": self.dbrg.events_processed,
            },
            "stage_5": {
                "scoring_mode": scorer_stats.get("scoring_mode", "heuristic"),
                "is_ml_mode": scorer_stats.get("is_ml_mode", False),
                "total_scored": scorer_stats.get("total_scored", 0),
                "total_anomalies": scorer_stats.get("total_anomalies", 0),
                "anomaly_rate": scorer_stats.get("anomaly_rate", 0.0),
            },
            "stage_6": {
                "total_fused": fusion_stats.get("total_fused", 0),
                "total_benign": fusion_stats.get("total_benign", 0),
                "total_elevated": fusion_stats.get("total_elevated", 0),
                "total_high": fusion_stats.get("total_high", 0),
                "total_critical": fusion_stats.get("total_critical", 0),
                "critical_rate": fusion_stats.get("critical_rate", 0.0),
                "pids_tracked": fusion_stats.get("pids_tracked", 0),
            },
            "stage_7": {
                "trust_engine_active": True,
                "pids_tracked": trust_stats.get("pids_tracked", 0),
                "total_evolved": trust_stats.get("total_evolved", 0),
                "containment_triggers": trust_stats.get("total_containment_triggers", 0),
            },
            "stage_9": {
                "containment_engine_active": True,
                "total_contained": self.containment_engine.total_containments,
                "total_releases": self.containment_engine.total_releases,
                "active_contained": len(self._contained_pids),
                "dry_run": self.containment_engine.freezer.dry_run,
            },
            "stage_10": {
                "enforcer_active": True,
                "pending_resolutions": len(self._pending_resolutions),
                "total_enforcements": enforcer_stats.get("total_enforcements", 0),
                "total_resolutions": enforcer_stats.get("total_resolutions", 0),
                "resolved_malicious": enforcer_stats.get("resolved_malicious", 0),
                "resolved_false_positive": enforcer_stats.get("resolved_false_positive", 0),
                "vault_snapshots": enforcer_stats.get("vault", {}).get("total_snapshots", 0),
                "vault_dir": self._vault_dir,
                "dry_run": self.enforcer.dry_run,
            },
            "ws_clients": self.ws_manager.client_count,
        }

    def get_recent_events(
        self, limit: int = 50, tier_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Return recent pipeline events, optionally filtered by tier."""
        with self._lock:
            events = self._recent_events[:limit]

        if tier_filter:
            tier_upper = tier_filter.upper()
            events = [
                e for e in events
                if e.get("stage_6", {}).get("threat_tier") == tier_upper
            ]

        return events

    # ── Threat Resolution (Stage 10) ─────────────────────────────────────

    def _verify_and_cleanup_session(
        self, pid: int, verdict: Verdict, rollback_report=None
    ) -> Dict[str, Any]:
        """Verify pre-attack SHA-256 hashes on restored/untouched files."""
        attack_id = self._pid_to_attack_id.get(pid)
        session = self._attack_sessions.get(attack_id) if attack_id else None
        if not session:
            if rollback_report is not None:
                fv_list = []
                for r in rollback_report.results:
                    fv_list.append({
                        "file": os.path.basename(r.original_path),
                        "status": "RESTORED" if r.success else "LOST",
                        "sha256_match": r.sha256_ok,
                        "sha256_prefix": "verified" if r.sha256_ok else "mismatch",
                    })
                return {
                    "profile": "live_os_process",
                    "total_victim_files": rollback_report.total,
                    "files_restored_verified": rollback_report.restored,
                    "files_protected_untouched": 0,
                    "files_lost": rollback_report.failed,
                    "zero_data_loss": rollback_report.zero_loss,
                    "file_verification": fv_list,
                }
            return {}

        pre_hashes: Dict[str, str] = session.get("pre_hashes", {})
        sandbox_dir = Path(session["sandbox_dir"]) if session.get("sandbox_dir") else None

        restored_paths = set()
        if rollback_report is not None:
            for r in rollback_report.results:
                if r.success:
                    restored_paths.add(os.path.realpath(r.original_path))

        files_lost = 0
        files_restored_verified = 0
        files_protected_untouched = 0
        file_verification: List[Dict[str, Any]] = []

        if verdict == Verdict.MALICIOUS and pre_hashes:
            for orig_str, expected_sha in pre_hashes.items():
                orig_path = Path(orig_str)
                try:
                    rel_name = (
                        str(orig_path.relative_to(sandbox_dir)).replace("\\", "/")
                        if sandbox_dir
                        else orig_path.name
                    )
                except ValueError:
                    rel_name = orig_path.name

                was_restored = os.path.realpath(orig_str) in restored_paths
                if orig_path.exists():
                    try:
                        actual_sha = _sha256_file(orig_path)
                        matched = actual_sha == expected_sha
                    except OSError:
                        actual_sha = ""
                        matched = False
                else:
                    actual_sha = ""
                    matched = False

                if not matched:
                    files_lost += 1
                    status = "LOST"
                elif was_restored:
                    files_restored_verified += 1
                    status = "RESTORED"
                else:
                    files_protected_untouched += 1
                    status = "PROTECTED_UNTOUCHED"

                file_verification.append({
                    "file": rel_name,
                    "status": status,
                    "sha256_match": matched,
                    "sha256_prefix": expected_sha[:12],
                })

        # Erase the temporary write-ahead journal backup from the temp vault after use
        try:
            self.vault.purge(pid)
        except Exception as exc:
            logger.warning("[PipelineBridge] Vault purge failed: %s", exc)

        session["status"] = f"RESOLVED_{verdict.value}"
        session["resolved_at"] = time.time()

        return {
            "attack_id": attack_id,
            "profile": session.get("profile"),
            "total_victim_files": len(pre_hashes),
            "files_restored_verified": files_restored_verified,
            "files_protected_untouched": files_protected_untouched,
            "files_lost": files_lost,
            "zero_data_loss": files_lost == 0,
            "file_verification": file_verification,
        }

    def _collect_descendant_pids(self, pid: int) -> List[int]:
        """Collect safe-guarded descendant PIDs from live OS tree and DBRG lineage."""
        min_sys_pid = 4 if sys.platform == "win32" else 1
        own_pid = os.getpid()
        parent_pid = os.getppid()
        found: set = set()
        try:
            import psutil
            if psutil.pid_exists(pid):
                for child in psutil.Process(pid).children(recursive=True):
                    if child.pid > min_sys_pid and child.pid not in (pid, own_pid, parent_pid):
                        found.add(int(child.pid))
        except Exception:
            pass
        try:
            import networkx as nx
            g = self.dbrg.get_graph_snapshot()
            src = f"pid:{pid}"
            if g.has_node(src):
                for node in nx.descendants(g, src):
                    if isinstance(node, str) and node.startswith("pid:") and node[4:].isdigit():
                        cpid = int(node[4:])
                        if cpid > min_sys_pid and cpid not in (pid, own_pid, parent_pid):
                            found.add(cpid)
        except Exception:
            pass
        return sorted(found)

    def resolve_threat(self, pid: int, verdict_str: str) -> Dict[str, Any]:
        """
        Resolve a contained threat by PID with a given verdict.
        Returns resolution data including rollback report and SHA-256 verification.
        """
        with self._lock:
            if pid not in self._contained_pids:
                return {"error": f"PID {pid} is not currently pending containment"}
            tracked_related = list(self._contained_pids[pid].get("related_pids") or [])

        try:
            verdict = Verdict(verdict_str.upper())
        except ValueError:
            return {"error": f"Invalid verdict: {verdict_str}. Use MALICIOUS or FALSE_POSITIVE"}

        # Sync dynamically attached watch roots (e.g., newly created root folders) before rollback
        if self.system_wide and isinstance(self.file_monitor, FileMonitor):
            roots = list(self.enforcer.allowed_roots or [])
            for rp in self.file_monitor._watched_recursive:
                if rp not in roots:
                    roots.append(rp)
            self.enforcer.allowed_roots = roots

        related_pids = (
            sorted(set(tracked_related) | set(self._collect_descendant_pids(pid)))
            if verdict == Verdict.MALICIOUS
            else []
        )
        resolution = self.enforcer.resolve(pid, verdict, related_pids=related_pids)
        if not resolution.success and resolution.error:
            return {"error": resolution.error}

        # Reap terminated attack subprocess if this PID was spawned by launch_attack
        attack_id = self._pid_to_attack_id.get(pid)
        session = self._attack_sessions.get(attack_id) if attack_id else None
        if verdict == Verdict.MALICIOUS:
            self._resolved_malicious_pids.add(pid)
            self.process_monitor.forget_pid(pid)
            for rpid in related_pids:
                self._resolved_malicious_pids.add(rpid)
                self.process_monitor.forget_pid(rpid)
                try:
                    self.vault.purge(rpid)
                except Exception:
                    pass
            if session and session.get("proc") is not None:
                try:
                    session["proc"].wait(timeout=2.0)
                except Exception:
                    pass

        verification = self._verify_and_cleanup_session(
            pid, verdict, rollback_report=resolution.rollback_report
        )

        result: Dict[str, Any] = {
            "pid": pid,
            "verdict": verdict.value,
            "success": resolution.success,
            "duration_ms": round(resolution.duration_ms, 2),
            "steps": list(resolution.steps),
            "process_state": self.containment_engine.freezer.get_state(pid).value,
            "timestamp": time.time(),
            **verification,
        }

        if verdict == Verdict.MALICIOUS and resolution.rollback_report is not None:
            rb = resolution.rollback_report
            zero_loss = verification.get("zero_data_loss", rb.failed == 0)
            result["rollback"] = {
                "restored": rb.restored,
                "total": rb.total,
                "failed": rb.failed,
                "deleted_artifacts": rb.deleted_artifacts,
                "duration_ms": round(rb.duration_ms, 2),
                "zero_data_loss": zero_loss,
            }

        if verdict == Verdict.FALSE_POSITIVE:
            if hasattr(self.file_monitor, "unblock_pid"):
                self.file_monitor.unblock_pid(pid)
            self.fusion.sigmoid.reset_pid(pid)
            result["acl_restored"] = resolution.acl_restored
            result["trust_reset"] = resolution.trust_reset or {"pid": pid, "trust": 100.0, "risk_tier": "SAFE"}
            result["drift_reset"] = {"pid": pid, "IntentDrift": 0.0, "drift_rate": 0.0, "threat_tier": "BENIGN"}

        with self._lock:
            self._contained_pids.pop(pid, None)
            self._pending_resolutions.pop(pid, None)
            self._high_risk_pids.discard(pid)
            self._resolution_history.insert(0, result)
            self._resolution_history = self._resolution_history[:20]

        self._broadcast({
            "type": "resolution_event",
            "pid": pid,
            "verdict": verdict.value,
            "resolution": result,
            "server_time": time.time(),
        })

        return result

    def get_containment_status(self) -> Dict[str, Any]:
        """Return current containment state, latest metrics, and resolution history."""
        with self._lock:
            contained = {
                str(pid): {
                    k: v
                    for k, v in info.items()
                    if k not in ("contain_record", "enforce_record")
                }
                for pid, info in self._contained_pids.items()
            }
            pending = {
                str(pid): info
                for pid, info in self._pending_resolutions.items()
            }
            history = list(self._resolution_history[:10])

        return {
            "contained_pids": contained,
            "pending_resolutions": pending,
            "total_contained": self.containment_engine.total_containments,
            "total_pending": len(pending),
            "pending_count": len(pending),
            "recent_resolutions": history,
            "enforcer_stats": self.enforcer.get_stats(),
        }

    # ── Benign Workload Simulation (Stage 1 Live OS Telemetry) ───────────

    def simulate_benign(self, num_files: int = 5) -> Dict[str, Any]:
        """
        Create and update benign low-entropy workspace files in sandbox_dir
        via an isolated child process so Stage 1 FileMonitor + QueueJoiner
        captures a real external PID flowing cleanly through Stages 1-7
        as BENIGN / SAFE.
        """
        watch_dir = self.sandbox_dir
        watch_dir.mkdir(parents=True, exist_ok=True)
        benign_dir = watch_dir / "benign_activity"
        benign_dir.mkdir(parents=True, exist_ok=True)

        script = (
            "import pathlib, time, sys\n"
            "bdir = pathlib.Path(sys.argv[1])\n"
            "n = int(sys.argv[2])\n"
            "for i in range(n):\n"
            "    fpath = bdir / f'report_draft_{i + 1}.txt'\n"
            "    content = (\n"
            "        f'Quarterly Engineering Status Report #{i + 1}\\n'\n"
            "        'Status: Normal workspace document save.\\n'\n"
            "        'All modules operating within nominal thresholds.\\n'\n"
            "    ) * 12\n"
            "    fpath.write_text(content, encoding='utf-8')\n"
            "    time.sleep(0.2)\n"
            "time.sleep(1.5)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script, str(benign_dir), str(num_files)],
            cwd=str(benign_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        threading.Thread(
            target=proc.wait, daemon=True, name=f"benign-reap-{proc.pid}"
        ).start()
        return {
            "status": "STARTED",
            "pid": proc.pid,
            "num_files": num_files,
            "watch_dir": str(watch_dir),
        }

    # ── Stage 8 Attack Simulation ────────────────────────────────────────

    def launch_attack(
        self,
        profile_name: str = "lockbit",
        num_files: int = 13,
        auto_resolve: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Launch a REAL standalone OS subprocess attacker inside the VM's Downloads
        directory (protecting IDE folders and large archives).

        Unlike synthetic thread simulations, no callbacks bypass the pipeline:
        events flow 100% through Stage 1 (FileMonitor inotify + QueueJoiner) ->
        Stages 2-7 -> Stage 9 (real SIGSTOP) -> Stage 10 (chmod + SIGKILL / SIGCONT
        + RollbackEngine from mitigation_vault).
        """
        from src.stage_8_harness.attack_profiles import get_profile

        try:
            profile = get_profile(profile_name)
        except Exception:
            return {"error": f"Unknown profile: {profile_name}"}

        downloads_dir = self.sandbox_dir
        downloads_dir.mkdir(parents=True, exist_ok=True)

        # Lift any leftover ACL revocations from earlier resolved/dead PIDs so
        # restored user/demo files remain writable across consecutive demos.
        for old_pid in list(self.enforcer.acl._pid_paths.keys()):
            if old_pid not in self._contained_pids:
                try:
                    self.enforcer.acl.restore_all(old_pid)
                except Exception:
                    pass

        # Clean leftover attack artifacts from prior runs (strictly skipping protected dirs)
        protected_root_names = {d.lower() for d in DEFAULT_EXCLUDED_DIRS}
        for ext in (".locked", ".WNCRY", ".encrypted"):
            for artifact in downloads_dir.rglob(f"*{ext}"):
                if any(p.lower() in protected_root_names for p in artifact.relative_to(downloads_dir).parts):
                    continue
                try:
                    artifact.unlink()
                except OSError:
                    pass
        for note_name in ("Restore-My-Files.txt", "@Please_Read_Me@.txt", "README_RESTORE_FILES.txt"):
            for note in downloads_dir.rglob(note_name):
                if any(p.lower() in protected_root_names for p in note.relative_to(downloads_dir).parts):
                    continue
                try:
                    note.unlink()
                except OSError:
                    pass

        sandbox = SandboxManager(
            sandbox_dir=downloads_dir,
            exclude_dir_names=DEFAULT_EXCLUDED_DIRS,
            exclude_suffixes=DEFAULT_EXCLUDED_SUFFIXES,
            max_file_bytes=25 * 1024 * 1024,
        )

        # Ensure enough safe victim files exist (creating filler files inside
        # demo_victims/ only if Downloads has fewer than target_count files).
        target_count = max(num_files, 10)
        existing_targets = sandbox.get_target_files()
        if len(existing_targets) < target_count:
            self._suppress_setup_until = time.time() + 1.5
            needed = target_count - len(existing_targets)
            filler_sandbox = SandboxManager(sandbox_dir=downloads_dir / "demo_victims")
            filler_sandbox.setup(num_files=max(needed, 10))
            time.sleep(0.15)
            self._suppress_setup_until = 0.0
            existing_targets = sandbox.get_target_files()

        target_files = existing_targets[:target_count]
        total_files = len(target_files)

        # Capture pre-attack SHA-256 ground truth AND refresh clean baseline vault
        pre_hashes: Dict[str, str] = {}
        for target_path in target_files:
            try:
                pre_hashes[str(target_path)] = _sha256_file(target_path)
                self.enforcer.capture_baseline(str(target_path))
            except OSError:
                pass

        with self._lock:
            self._attack_counter += 1
            attack_num = self._attack_counter
            attack_id = f"attack_{attack_num}"

        sub_env = os.environ.copy()
        sub_env["PYTHONPATH"] = str(PROJECT_ROOT)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "src.stage_8_harness.real_attack_worker",
                "--target-dir",
                str(downloads_dir),
                "--profile",
                profile_name,
                "--num-files",
                str(total_files),
            ],
            cwd=str(PROJECT_ROOT),
            env=sub_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        attack_pid = proc.pid
        self.vault.purge(attack_pid)

        session: Dict[str, Any] = {
            "attack_id": attack_id,
            "profile": profile_name,
            "profile_display": profile.name,
            "pid": attack_pid,
            "proc": proc,
            "num_files": total_files,
            "total_files": total_files,
            "auto_resolve": auto_resolve,
            "status": "RUNNING",
            "started_at": time.time(),
            "sandbox_dir": str(downloads_dir),
            "pre_hashes": pre_hashes,
            "events": [],
            "files_encrypted": 0,
            "detection_triggered": False,
            "containment_triggered": False,
            "detection_at": None,
            "error": None,
        }
        with self._lock:
            self._attack_sessions[attack_id] = session
            self._pid_to_attack_id[attack_pid] = attack_id

        self._broadcast({
            "type": "attack_event",
            "event": "started",
            "attack_id": attack_id,
            "profile": profile_name,
            "profile_display": profile.name,
            "pid": attack_pid,
            "total_files": total_files,
            "files_encrypted": 0,
            "status": "RUNNING",
            "server_time": time.time(),
        })

        def _watch_subprocess():
            try:
                rc = proc.wait()
                # POSIX SIGKILL returns -9; Windows TerminateProcess returns 1
                expected_kill = (
                    rc in (0, -9, -15)
                    or (sys.platform == "win32" and attack_pid in self._resolved_malicious_pids)
                )
                if not expected_kill and proc.stderr is not None:
                    err_txt = proc.stderr.read().decode("utf-8", errors="replace").strip()
                    if err_txt:
                        logger.warning("[PipelineBridge] Attack worker (PID=%d) exited rc=%d: %s", attack_pid, rc, err_txt)
                if not session.get("containment_triggered"):
                    session["status"] = "COMPLETED"
                session["finished_at"] = time.time()
                self._broadcast({
                    "type": "attack_event",
                    "event": "complete",
                    "attack_id": attack_id,
                    "profile": profile_name,
                    "profile_display": profile.name,
                    "pid": attack_pid,
                    "files_encrypted": session["files_encrypted"],
                    "total_files": total_files,
                    "detection_at": session["detection_at"],
                    "containment_triggered": session["containment_triggered"],
                    "status": session["status"],
                    "server_time": time.time(),
                })
            except Exception as exc:
                logger.debug("[PipelineBridge] Subprocess watcher error: %s", exc)

        threading.Thread(
            target=_watch_subprocess, daemon=True, name=f"watch-atk-{attack_pid}"
        ).start()

        return {
            "attack_id": attack_id,
            "profile": profile_name,
            "profile_display": profile.name,
            "pid": attack_pid,
            "num_files": total_files,
            "auto_resolve": auto_resolve,
            "status": "RUNNING",
            "target_dir": str(downloads_dir),
            "vault_dir": self._vault_dir,
        }

    def get_attack_status(self, attack_id: str) -> Dict[str, Any]:
        """Return the current status of an attack session."""
        session = self._attack_sessions.get(attack_id)
        if session is None:
            return {"error": f"Unknown attack_id: {attack_id}"}

        return {
            "attack_id": session["attack_id"],
            "profile": session["profile"],
            "profile_display": session.get("profile_display"),
            "pid": session["pid"],
            "status": session["status"],
            "files_encrypted": session["files_encrypted"],
            "total_files": session["total_files"],
            "detection_at": session["detection_at"],
            "detection_triggered": session["detection_triggered"],
            "containment_triggered": session["containment_triggered"],
            "events_count": len(session["events"]),
            "started_at": session.get("started_at"),
            "finished_at": session.get("finished_at"),
            "error": session.get("error"),
        }
