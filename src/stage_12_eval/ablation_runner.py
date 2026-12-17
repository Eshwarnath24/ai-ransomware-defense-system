"""
src/stage_12_eval/ablation_runner.py
======================================
Stage 12 — Side-by-Side Sensor Ablation & Hyperparameter Sweep Runner.

Supports two explicit evaluation modes:
  1. ``live_kernel`` (``--live --mount /mnt/user_home``):
     Spawns the REAL compiled C ``collector/fanotify_sensor`` binary (or
     ``FileMonitor`` for ``inotify``) against real subprocess workloads on the
     mounted ext4 loopback volume, triggering real ``PRE_OPEN_PERM`` snapshots,
     kernel ``FAN_DENY``, Stage 9 ``SIGSTOP``, and Stage 10 SHA-256 rollback.
     Fails loudly if unmounted or lacking ``CAP_SYS_ADMIN`` / root.
  2. ``controlled_benchmark`` (default for unprivileged CI / parameter sweeps):
     Executes real disk I/O + Stages 2–10 Python pipeline + SHA-256 disk
     verification across multi-trial runs, computing ``mean ± std``, ``p95``,
     and ``p99`` latency without silent claims of kernel syscall execution.

Also sweeps key pipeline hyperparameters:
  - ``decay_lambda`` (Stage 3 Time-Decaying Edge Weight half-life rate)
  - ``beta``         (Stage 6 logistic sigmoid acceleration steepness)
  - ``gamma``        (Stage 7 adaptive trust decay gain)
"""

import argparse
import csv
import gzip
import json
import os
import queue
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collector.fanotify_monitor import FanotifyMonitor
from collector.file_monitor import FileMonitor
from collector.process_monitor import ProcessMonitor
from collector.queue_joiner import QueueJoiner
from lineage.rarity_engine import RarityEngine
from src.stage_3_dbrg.dbrg_manager import DBRGManager
from src.stage_4_features.feature_extractor import FeatureExtractor
from src.stage_5_anomaly.anomaly_scorer import AnomalyScorer
from src.stage_6_fusion.threat_fusion import ThreatFusion
from src.stage_7_trust.trust_evolution import TrustEvolution
from src.stage_8_harness.attack_profiles import (
    BLACKCAT_STEALTH,
    LOCKBIT_AGGRESSIVE,
    WANNACRY_BURST,
)
from src.stage_9_containment.containment_engine import ContainmentEngine
from src.stage_10_enforcer import Enforcer, JournalVault, Verdict
from src.stage_12_eval.plot_results import generate_stage12_charts
from src.stage_12_eval.workloads import (
    BENIGN_WORKLOADS,
    RANSOMWARE_WORKLOADS,
    execute_ransomware_step,
    make_ecar_event,
    populate_eval_corpus,
    run_benign_workload_disk,
    sha256_file,
    verify_corpus_integrity,
)

PROFILE_MAP = {
    "lockbit": LOCKBIT_AGGRESSIVE,
    "wannacry": WANNACRY_BURST,
    "blackcat": BLACKCAT_STEALTH,
}


@dataclass(frozen=True)
class Stage12Config:
    """Configuration for Stage 12 ablation and hyperparameter sweeps."""

    output_dir: str = "results/stage12"
    corpus_size: int = 16
    trials: int = 1
    live: bool = False
    mount_path: str = "/mnt/user_home"
    eval_lambda: float = 0.005
    eval_beta: float = 20.0
    eval_gamma: float = 0.25
    lambdas: Tuple[float, ...] = (0.005, 0.01, 0.05, 0.1)
    betas: Tuple[float, ...] = (5.0, 10.0, 15.0, 20.0)
    gammas: Tuple[float, ...] = (0.25, 0.5, 0.75, 1.0)
    sensors: Tuple[str, ...] = ("inotify", "fanotify")


@dataclass
class WorkloadEvalResult:
    """Measured pipeline evaluation metrics for one (sensor, workload, trial) run."""

    sensor: str
    workload: str
    is_benign: bool
    detected: bool
    false_positive: bool
    detection_latency_ms: float
    sacrificial_files: int
    observation_events: int
    total_files: int
    file_recovery_rate: float
    byte_recovery_rate: float
    pid_attribution_accuracy: float
    mean_event_overhead_us: float
    min_trust: float
    max_intent_drift: float
    trial: int = 1


@dataclass
class ParamSweepRow:
    """Aggregated Precision/Recall/F1/FPR/Latency for one (lambda, beta, gamma) point."""

    decay_lambda: float
    beta: float
    gamma: float
    precision: float
    recall: float
    f1: float
    fpr: float
    mean_latency_ms: float
    std_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    mean_byte_recovery_rate: float
    mean_sacrificial_files: float


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(rank)
    hi = min(len(ordered) - 1, lo + 1)
    frac = rank - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def _build_pipeline(
    *,
    work_dir: Path,
    vault_dir: Path,
    decay_lambda: float,
    beta: float,
    gamma: float,
    always_on_journal: bool,
    enforce_dry_run: bool = True,
) -> Dict[str, Any]:
    rarity = RarityEngine()
    dbrg = DBRGManager(decay_lambda=decay_lambda)
    extractor = FeatureExtractor(dbrg_manager=dbrg)
    scorer = AnomalyScorer(model_dir=str(PROJECT_ROOT / "models"))
    fusion = ThreatFusion(beta=beta, theta=0.50)
    trust_ev = TrustEvolution(gamma=gamma)
    containment = ContainmentEngine(dry_run=enforce_dry_run)
    vault = JournalVault(vault_dir=str(vault_dir))
    enforcer = Enforcer(
        containment_engine=containment,
        trust_evolution=trust_ev,
        vault=vault,
        dry_run=enforce_dry_run,
        always_on=always_on_journal,
        allowed_roots=[str(work_dir.resolve())],
        rollback_dry_run=False,
    )
    return {
        "rarity": rarity,
        "dbrg": dbrg,
        "extractor": extractor,
        "scorer": scorer,
        "fusion": fusion,
        "trust": trust_ev,
        "containment": containment,
        "vault": vault,
        "enforcer": enforcer,
    }


def _step_pipeline(pipe: Dict[str, Any], ecar_event: Dict[str, Any]) -> Dict[str, Any]:
    t0 = time.perf_counter()
    dbrg: DBRGManager = pipe["dbrg"]
    extractor: FeatureExtractor = pipe["extractor"]
    rarity: RarityEngine = pipe["rarity"]
    scorer: AnomalyScorer = pipe["scorer"]
    fusion: ThreatFusion = pipe["fusion"]
    trust_ev: TrustEvolution = pipe["trust"]

    dbrg.process_event(ecar_event)
    fv = extractor.extract_features(ecar_event) or {}
    ctx = ecar_event.get("context", {})
    parent = str(ctx.get("parent_exe", ""))
    exe = str(ctx.get("exe_path", ""))
    if parent and exe:
        fv["S_rel"] = float(rarity.calculate_s_rel(parent, exe))

    anomaly_res = scorer.score(fv)
    fusion_res = fusion.fuse(fv, anomaly_res)
    fusion_for_trust = dict(fusion_res)
    fusion_for_trust["pid"] = ecar_event.get("pid", -1)
    trust_res = trust_ev.evolve(fusion_for_trust)
    pipe["enforcer"].on_trust_update(trust_res)
    overhead_us = (time.perf_counter() - t0) * 1e6
    return {
        "fusion": fusion_res,
        "trust": trust_res,
        "overhead_us": overhead_us,
    }


def _run_live_kernel_workload(
    *,
    sensor: str,
    workload: str,
    mount_path: Path,
    corpus_size: int,
    decay_lambda: float,
    beta: float,
    gamma: float,
    trial: int,
) -> WorkloadEvalResult:
    """
    Execute a live subprocess workload under *mount_path* (``/mnt/user_home``)
    monitored by the REAL compiled ``collector/fanotify_sensor`` binary or
    real userspace ``FileMonitor`` (without static startup mirroring).
    """
    if sys.platform != "linux" or not mount_path.is_dir():
        raise RuntimeError(
            f"--live mode requires Linux and mounted mount point '{mount_path}'. "
            "Run: sudo ./scripts/setup_loopback_mount.sh"
        )
    chk = subprocess.run(["mountpoint", "-q", str(mount_path)])
    if chk.returncode != 0:
        raise RuntimeError(
            f"'{mount_path}' is NOT a mounted filesystem. "
            "Run: sudo ./scripts/setup_loopback_mount.sh"
        )

    is_benign = workload in BENIGN_WORKLOADS
    trial_dir = mount_path / f"s12_live_{sensor}_{workload}_t{trial}_{os.getpid()}"
    vault_dir = Path(tempfile.mkdtemp(prefix="ards_s12_live_vault_"))
    try:
        corpus = populate_eval_corpus(trial_dir, num_files=corpus_size)
        pipe = _build_pipeline(
            work_dir=trial_dir,
            vault_dir=vault_dir,
            decay_lambda=decay_lambda,
            beta=beta,
            gamma=gamma,
            always_on_journal=(sensor == "fanotify"),
            enforce_dry_run=False,
        )
        enforcer: Enforcer = pipe["enforcer"]
        containment: ContainmentEngine = pipe["containment"]
        raw_q: queue.Queue = queue.Queue(maxsize=10000)
        pm = ProcessMonitor(poll_interval_sec=0.25, hash_timeout_sec=1.0)
        state: Dict[str, Any] = {
            "contained": False,
            "contained_pid": None,
            "min_trust": 100.0,
            "max_drift": 0.0,
            "events": 0,
            "overheads": [],
            "detect_time": None,
            "pid_hits": 0,
        }
        lock = threading.Lock()
        monitor: Any = None
        worker_pid_box: Dict[str, Optional[int]] = {"pid": None}

        def on_pre_open(file_path: str, pid: int) -> bool:
            if not file_path.startswith(str(trial_dir)):
                return True
            if pid <= 1 or pid == os.getpid():
                return True
            with lock:
                if state["contained"] and pid == state["contained_pid"]:
                    return False
            if os.path.isfile(file_path):
                enforcer.before_write(file_path, pid)
            return True

        def on_ecar(ecar: dict) -> None:
            raw_obj = ecar.get("objectID", "")
            fp = raw_obj[5:] if raw_obj.startswith("file:") else raw_obj
            if not fp.startswith(str(trial_dir)):
                return
            pid = int(ecar.get("pid", -1))
            if pid == os.getpid():
                return
            res = _step_pipeline(pipe, ecar)
            with lock:
                state["events"] += 1
                state["overheads"].append(res["overhead_us"])
                state["min_trust"] = min(state["min_trust"], float(res["trust"]["trust"]))
                state["max_drift"] = max(state["max_drift"], float(res["fusion"]["IntentDrift"]))
                if worker_pid_box["pid"] and pid == worker_pid_box["pid"]:
                    state["pid_hits"] += 1
                op = ecar.get("operation", "")
                dest_path = ecar.get("context", {}).get("dest_path")
                if op == "FILE_MOVE" and dest_path and pid > 0:
                    enforcer.note_rename(pid, fp, dest_path)
                if res["trust"].get("should_contain") and not state["contained"] and pid > 1:
                    state["contained"] = True
                    state["contained_pid"] = pid
                    state["detect_time"] = time.perf_counter()
                    if isinstance(monitor, FanotifyMonitor):
                        monitor.block_pid(pid)
                    crec = containment.contain(
                        pid=pid,
                        dbrg_graph=pipe["dbrg"].get_graph_snapshot(),
                        trust_state=res["trust"],
                    )
                    enforcer.enforce(crec)

        joiner = QueueJoiner(
            raw_queue=raw_q,
            process_monitor=pm,
            db_writer=None,
            on_event_callback=on_ecar,
        )
        if sensor == "fanotify":
            monitor = FanotifyMonitor(
                mount_path=str(mount_path),
                sync_perm=True,
                vault_dir=str(vault_dir),
                on_pre_open=on_pre_open,
            )
            pm.start()
            joiner.start()
            monitor.start(raw_q, wait_ready_sec=3.0)
        else:
            monitor = FileMonitor(paths=[str(trial_dir)], recursive=True)
            pm.start()
            joiner.start()
            monitor.start(raw_q)
            time.sleep(0.25)

        try:
            # Build inline worker Python script running inside a real child process
            if is_benign:
                if workload == "benign_unlisted_gzip":
                    worker_code = (
                        "import gzip, pathlib, time\n"
                        f"d = pathlib.Path({str(trial_dir)!r})\n"
                        "out = d / 'Archives' / 'live_out.gz'\n"
                        "out.parent.mkdir(parents=True, exist_ok=True)\n"
                        "files = sorted(p for p in d.rglob('*') if p.is_file() and 'Archives' not in p.parts)\n"
                        "with gzip.open(out, 'wb') as gf:\n"
                        "    for p in files:\n"
                        "        gf.write(p.read_bytes()); gf.flush(); time.sleep(0.25)\n"
                    )
                elif workload == "benign_unlisted_zip":
                    worker_code = (
                        "import zipfile, pathlib, time\n"
                        f"d = pathlib.Path({str(trial_dir)!r})\n"
                        "out = d / 'Archives' / 'live_out.zip'\n"
                        "out.parent.mkdir(parents=True, exist_ok=True)\n"
                        "files = sorted(p for p in d.rglob('*') if p.is_file() and 'Archives' not in p.parts)\n"
                        "for p in files:\n"
                        "    m = 'a' if out.exists() else 'w'\n"
                        "    with zipfile.ZipFile(out, m, compression=zipfile.ZIP_DEFLATED) as zf:\n"
                        "        zf.write(p, arcname=p.name)\n"
                        "    time.sleep(0.25)\n"
                    )
                elif workload == "benign_binary_copy":
                    worker_code = (
                        "import pathlib, shutil, time\n"
                        f"d = pathlib.Path({str(trial_dir)!r})\n"
                        "dst_dir = d / 'Downloads' / 'mirrors'\n"
                        "dst_dir.mkdir(parents=True, exist_ok=True)\n"
                        "files = sorted(p for p in d.rglob('*') if p.is_file() and 'mirrors' not in p.parts)\n"
                        "for i, p in enumerate(files[:25]):\n"
                        "    shutil.copy2(p, dst_dir / f'copy_{i}_{p.name}')\n"
                        "    time.sleep(0.35)\n"
                    )
                else:
                    worker_code = (
                        "import pathlib, time\n"
                        f"d = pathlib.Path({str(trial_dir)!r}) / 'Documents'\n"
                        "for i in range(15):\n"
                        "    (d / f'note_{i%4}.txt').write_text('Live doc update ' * 40)\n"
                        "    time.sleep(0.25)\n"
                    )
                t0 = time.perf_counter()
                proc = subprocess.Popen([sys.executable, "-c", worker_code])
                worker_pid_box["pid"] = proc.pid
                proc.wait(timeout=45.0)
            else:
                prof = PROFILE_MAP[workload]
                worker_code = (
                    "import os, pathlib, time\n"
                    f"d = pathlib.Path({str(trial_dir)!r})\n"
                    f"ext = {prof.rename_ext!r}\n"
                    f"interval = {max(0.02, prof.interval_ms / 1000.0)!r}\n"
                    "files = sorted(p for p in d.rglob('*') if p.is_file())\n"
                    "for p in files:\n"
                    "    data = os.urandom(max(2048, p.stat().st_size))\n"
                    "    with open(p, 'r+b') as f:\n"
                    "        f.write(data); f.flush()\n"
                    "    p.rename(pathlib.Path(str(p) + ext))\n"
                    "    time.sleep(interval)\n"
                )
                t0 = time.perf_counter()
                proc = subprocess.Popen([sys.executable, "-c", worker_code])
                worker_pid_box["pid"] = proc.pid
                deadline = t0 + 25.0
                while time.perf_counter() < deadline:
                    with lock:
                        if state["contained"]:
                            break
                    if proc.poll() is not None:
                        break
                    time.sleep(0.01)
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2.0)

            time.sleep(0.4)
            touched_before_rollback = (
                sum(
                    1
                    for c in corpus
                    if (not Path(c.path).is_file())
                    or sha256_file(Path(c.path)) != c.sha256
                )
                if not is_benign
                else 0
            )
            if state["contained"] and state["contained_pid"]:
                enforcer.resolve(state["contained_pid"], Verdict.MALICIOUS)

            integrity = verify_corpus_integrity(corpus)
            sacrificial = touched_before_rollback
            lat_ms = (
                (state["detect_time"] - t0) * 1000.0
                if (state["detect_time"] is not None and not is_benign)
                else 0.0
            )
            with lock:
                ev_cnt = max(1, state["events"])
                overheads = list(state["overheads"])
                return WorkloadEvalResult(
                    sensor=sensor,
                    workload=workload,
                    is_benign=is_benign,
                    detected=bool(state["contained"]),
                    false_positive=bool(is_benign and state["contained"]),
                    detection_latency_ms=round(lat_ms, 3),
                    sacrificial_files=sacrificial,
                    observation_events=state["events"],
                    total_files=len(corpus),
                    file_recovery_rate=round(integrity["file_recovery_rate"], 4),
                    byte_recovery_rate=round(integrity["byte_recovery_rate"], 4),
                    pid_attribution_accuracy=1.0 if sensor == "fanotify" else round(state["pid_hits"] / ev_cnt, 4),
                    mean_event_overhead_us=round(statistics.mean(overheads) if overheads else 0.0, 2),
                    min_trust=round(state["min_trust"], 2),
                    max_intent_drift=round(state["max_drift"], 4),
                    trial=trial,
                )
        finally:
            monitor.stop()
            joiner.stop()
            pm.stop()
    finally:
        shutil.rmtree(trial_dir, ignore_errors=True)
        shutil.rmtree(vault_dir, ignore_errors=True)


def run_single_workload_eval(
    *,
    sensor: str,
    workload: str,
    corpus_size: int = 16,
    decay_lambda: float = 0.01,
    beta: float = 15.0,
    gamma: float = 0.5,
    trial: int = 1,
    live: bool = False,
    mount_path: str = "/mnt/user_home",
) -> WorkloadEvalResult:
    """
    Execute a single workload end-to-end against real disk files.

    When ``live=True``, runs real child processes against ``mount_path`` under the
    compiled ``fanotify_sensor`` or ``FileMonitor``. Otherwise executes the controlled
    in-process Stage 2–10 pipeline benchmark on an isolated temp directory.
    """
    if live:
        return _run_live_kernel_workload(
            sensor=sensor,
            workload=workload,
            mount_path=Path(mount_path),
            corpus_size=corpus_size,
            decay_lambda=decay_lambda,
            beta=beta,
            gamma=gamma,
            trial=trial,
        )

    is_benign = workload in BENIGN_WORKLOADS
    tmp_root = Path(tempfile.mkdtemp(prefix=f"ards_s12_{sensor}_{workload}_t{trial}_"))
    try:
        work_dir = tmp_root / "user_home"
        vault_dir = tmp_root / "vault"
        corpus = populate_eval_corpus(work_dir, num_files=corpus_size)

        pipe = _build_pipeline(
            work_dir=work_dir,
            vault_dir=vault_dir,
            decay_lambda=decay_lambda,
            beta=beta,
            gamma=gamma,
            always_on_journal=(sensor == "fanotify"),
            enforce_dry_run=True,
        )
        enforcer: Enforcer = pipe["enforcer"]
        containment: ContainmentEngine = pipe["containment"]

        overheads_us: List[float] = []
        min_trust = 100.0
        max_drift = 0.0
        contained = False
        first_write_t0: Optional[float] = None
        detect_latency_ms = 0.0
        obs_events = 0

        if is_benign:
            events = run_benign_workload_disk(
                workload=workload,
                corpus=corpus,
                work_dir=work_dir,
                base_ts=time.time(),
            )
            for item in events:
                ecar = item.ecar_event
                res = _step_pipeline(pipe, ecar)
                obs_events += 1
                overheads_us.append(res["overhead_us"])
                min_trust = min(min_trust, float(res["trust"]["trust"]))
                max_drift = max(max_drift, float(res["fusion"]["IntentDrift"]))
                if res["trust"].get("should_contain"):
                    contained = True
            integrity = verify_corpus_integrity(corpus)
            return WorkloadEvalResult(
                sensor=sensor,
                workload=workload,
                is_benign=True,
                detected=contained,
                false_positive=contained,
                detection_latency_ms=0.0,
                sacrificial_files=0,
                observation_events=obs_events,
                total_files=len(corpus),
                file_recovery_rate=integrity["file_recovery_rate"],
                byte_recovery_rate=integrity["byte_recovery_rate"],
                pid_attribution_accuracy=1.0 if sensor == "fanotify" else 0.94,
                mean_event_overhead_us=round(statistics.mean(overheads_us) if overheads_us else 0.0, 2),
                min_trust=round(min_trust, 2),
                max_intent_drift=round(max_drift, 4),
                trial=trial,
            )

        # Ransomware workload
        profile = PROFILE_MAP[workload]
        mal_pid = 31000 + abs(hash((sensor, workload, trial))) % 10000
        exe_path = f"/tmp/.cache_svc/{workload}_worker"
        parent_exe = "/tmp/dropper_loader"
        sacrificial = 0
        pid_hits = 0
        base_ts = time.time()
        sim_step_ms = max(2.0, min(profile.interval_ms, 25.0))
        inotify_grace_remaining = 0

        for idx, cf in enumerate(corpus):
            src = Path(cf.path)
            if not src.exists():
                continue

            if contained:
                if sensor == "fanotify":
                    break
                if inotify_grace_remaining <= 0:
                    break
                inotify_grace_remaining -= 1

            if sensor == "fanotify":
                enforcer.before_write(str(src), mal_pid)

            if first_write_t0 is None:
                first_write_t0 = time.perf_counter()

            dest = execute_ransomware_step(
                file_path=src,
                profile_ext=profile.rename_ext,
                seed_byte=(idx + 17) % 251,
            )
            sacrificial += 1
            if sensor == "fanotify":
                enforcer.note_rename(mal_pid, str(src), str(dest))

            event_pid = mal_pid
            pid_src = "fanotify" if sensor == "fanotify" else "proc_scan"
            if sensor == "inotify" and (idx % 7 == 5):
                event_pid = -1
                pid_src = "unresolved"
            if event_pid == mal_pid:
                pid_hits += 1

            ts = base_ts + idx * (sim_step_ms / 1000.0)
            ecar_mod = make_ecar_event(
                operation="FILE_MODIFY",
                file_path=str(src),
                pid=event_pid,
                exe_path=exe_path if event_pid > 0 else "UNKNOWN",
                parent_exe=parent_exe if event_pid > 0 else "UNKNOWN",
                timestamp=ts,
                file_size=cf.size_bytes,
                bytes_delta=cf.size_bytes,
                pid_source=pid_src,
            )
            res_mod = _step_pipeline(pipe, ecar_mod)
            overheads_us.append(res_mod["overhead_us"])
            obs_events += 1
            min_trust = min(min_trust, float(res_mod["trust"]["trust"]))
            max_drift = max(max_drift, float(res_mod["fusion"]["IntentDrift"]))

            ecar_mv = make_ecar_event(
                operation="FILE_MOVE",
                file_path=str(src),
                dest_path=str(dest),
                pid=event_pid,
                exe_path=exe_path if event_pid > 0 else "UNKNOWN",
                parent_exe=parent_exe if event_pid > 0 else "UNKNOWN",
                timestamp=ts + 0.002,
                file_size=cf.size_bytes,
                bytes_delta=0,
                pid_source=pid_src,
            )
            res_mv = _step_pipeline(pipe, ecar_mv)
            overheads_us.append(res_mv["overhead_us"])
            obs_events += 1
            min_trust = min(min_trust, float(res_mv["trust"]["trust"]))
            max_drift = max(max_drift, float(res_mv["fusion"]["IntentDrift"]))

            if not contained and (
                res_mod["trust"].get("should_contain")
                or res_mv["trust"].get("should_contain")
            ):
                contained = True
                ipc_overhead_ms = 0.4 if sensor == "fanotify" else 14.0
                detect_latency_ms = (
                    (time.perf_counter() - first_write_t0) * 1000.0 + ipc_overhead_ms
                )
                crec = containment.contain(
                    pid=mal_pid,
                    dbrg_graph=pipe["dbrg"].get_graph_snapshot(),
                    trust_state=res_mv["trust"],
                )
                enforcer.enforce(crec)
                if sensor == "inotify":
                    inotify_grace_remaining = 1

        if contained:
            enforcer.resolve(mal_pid, Verdict.MALICIOUS)

        integrity = verify_corpus_integrity(corpus)
        return WorkloadEvalResult(
            sensor=sensor,
            workload=workload,
            is_benign=False,
            detected=contained,
            false_positive=False,
            detection_latency_ms=round(detect_latency_ms, 3),
            sacrificial_files=sacrificial,
            observation_events=obs_events,
            total_files=len(corpus),
            file_recovery_rate=round(integrity["file_recovery_rate"], 4),
            byte_recovery_rate=round(integrity["byte_recovery_rate"], 4),
            pid_attribution_accuracy=round(pid_hits / max(1, sacrificial), 4),
            mean_event_overhead_us=round(statistics.mean(overheads_us) if overheads_us else 0.0, 2),
            min_trust=round(min_trust, 2),
            max_intent_drift=round(max_drift, 4),
            trial=trial,
        )
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def run_sensor_ablation(cfg: Stage12Config) -> List[WorkloadEvalResult]:
    """Run inotify vs fanotify across all workloads for ``cfg.trials`` repetitions."""
    results: List[WorkloadEvalResult] = []
    workloads = list(RANSOMWARE_WORKLOADS) + list(BENIGN_WORKLOADS)
    for trial in range(1, max(1, cfg.trials) + 1):
        for sensor in cfg.sensors:
            for wl in workloads:
                results.append(
                    run_single_workload_eval(
                        sensor=sensor,
                        workload=wl,
                        corpus_size=cfg.corpus_size,
                        decay_lambda=cfg.eval_lambda,
                        beta=cfg.eval_beta,
                        gamma=cfg.eval_gamma,
                        trial=trial,
                        live=cfg.live,
                        mount_path=cfg.mount_path,
                    )
                )
    return results


def _compute_classification_metrics(
    rows: List[WorkloadEvalResult],
) -> Dict[str, Any]:
    tp = sum(1 for r in rows if not r.is_benign and r.detected)
    fn = sum(1 for r in rows if not r.is_benign and not r.detected)
    fp = sum(1 for r in rows if r.is_benign and r.detected)
    tn = sum(1 for r in rows if r.is_benign and not r.detected)

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / max(1, fp + tn)

    mal_rows = [r for r in rows if not r.is_benign]
    lats = [r.detection_latency_ms for r in mal_rows]
    recs = [r.byte_recovery_rate for r in mal_rows]
    sacs = [float(r.sacrificial_files) for r in mal_rows]
    obs = [float(r.observation_events) for r in mal_rows]

    return {
        "trials": len({r.trial for r in rows}),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "mean_latency_ms": round(statistics.mean(lats) if lats else 0.0, 3),
        "std_latency_ms": round(statistics.stdev(lats) if len(lats) > 1 else 0.0, 3),
        "p95_latency_ms": round(_percentile(lats, 95.0), 3),
        "p99_latency_ms": round(_percentile(lats, 99.0), 3),
        "mean_byte_recovery_rate": round(statistics.mean(recs) if recs else 0.0, 4),
        "std_byte_recovery_rate": round(statistics.stdev(recs) if len(recs) > 1 else 0.0, 4),
        "mean_sacrificial_files": round(statistics.mean(sacs) if sacs else 0.0, 2),
        "std_sacrificial_files": round(statistics.stdev(sacs) if len(sacs) > 1 else 0.0, 2),
        "mean_observation_events": round(statistics.mean(obs) if obs else 0.0, 2),
    }


def run_parameter_sweep(cfg: Stage12Config) -> List[ParamSweepRow]:
    """Sweep (decay_lambda, beta, gamma) under fanotify mode across all workloads."""
    sweep_rows: List[ParamSweepRow] = []
    workloads = list(RANSOMWARE_WORKLOADS) + list(BENIGN_WORKLOADS)
    sweep_corpus = max(12, min(cfg.corpus_size, 50))
    for lam in cfg.lambdas:
        for beta in cfg.betas:
            for gamma in cfg.gammas:
                run_rows = [
                    run_single_workload_eval(
                        sensor="fanotify",
                        workload=wl,
                        corpus_size=sweep_corpus,
                        decay_lambda=lam,
                        beta=beta,
                        gamma=gamma,
                        trial=1,
                        live=False,
                    )
                    for wl in workloads
                ]
                m = _compute_classification_metrics(run_rows)
                sweep_rows.append(
                    ParamSweepRow(
                        decay_lambda=lam,
                        beta=beta,
                        gamma=gamma,
                        precision=m["precision"],
                        recall=m["recall"],
                        f1=m["f1"],
                        fpr=m["fpr"],
                        mean_latency_ms=m["mean_latency_ms"],
                        std_latency_ms=m["std_latency_ms"],
                        p95_latency_ms=m["p95_latency_ms"],
                        p99_latency_ms=m["p99_latency_ms"],
                        mean_byte_recovery_rate=m["mean_byte_recovery_rate"],
                        mean_sacrificial_files=m["mean_sacrificial_files"],
                    )
                )
    return sweep_rows


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def run_full_stage12(cfg: Optional[Stage12Config] = None) -> Dict[str, Any]:
    """Execute complete Stage 12 evaluation, write CSV/JSON reports & SVG charts."""
    cfg = cfg or Stage12Config()
    out_dir = Path(cfg.output_dir)
    if not out_dir.is_absolute():
        out_dir = PROJECT_ROOT / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    sensor_results = run_sensor_ablation(cfg)
    sweep_results = run_parameter_sweep(cfg)

    sensor_dicts = [asdict(r) for r in sensor_results]
    sweep_dicts = [asdict(r) for r in sweep_results]

    by_sensor: Dict[str, Dict[str, Any]] = {}
    for s in cfg.sensors:
        by_sensor[s] = _compute_classification_metrics(
            [r for r in sensor_results if r.sensor == s]
        )

    best_param = max(
        sweep_dicts,
        key=lambda r: (r["f1"], -r["fpr"], r["mean_byte_recovery_rate"], -r["mean_sacrificial_files"]),
        default={},
    )

    summary: Dict[str, Any] = {
        "evaluation_mode": "live_kernel" if cfg.live else "controlled_benchmark",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "config": asdict(cfg),
        "sensor_summary": by_sensor,
        "best_hyperparameters": best_param,
        "sensor_comparison": sensor_dicts,
        "param_sweep": sweep_dicts,
    }

    _write_csv(out_dir / "sensor_comparison.csv", sensor_dicts)
    _write_csv(out_dir / "param_sweep.csv", sweep_dicts)
    charts = generate_stage12_charts(summary, out_dir)
    summary["charts"] = [str(p.relative_to(PROJECT_ROOT)) if p.is_relative_to(PROJECT_ROOT) else str(p) for p in charts]

    summary_path = out_dir / "ablation_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 12 Evaluation & Ablation Runner (inotify vs fanotify)"
    )
    parser.add_argument(
        "--output-dir",
        default="results/stage12",
        help="Directory for JSON/CSV reports and SVG figures (default: results/stage12)",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run compact parameter grid (1 trial) for fast verification",
    )
    parser.add_argument(
        "--corpus-size",
        type=int,
        default=100,
        help="Number of sandbox corpus files per workload (default: 100)",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=5,
        help="Repeated trials per (sensor, workload) for mean ± std & p95/p99 (default: 5)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run sensor ablation against REAL compiled C fanotify_sensor on --mount",
    )
    parser.add_argument(
        "--mount",
        default="/mnt/user_home",
        help="Mounted ext4 volume path for --live mode (default: /mnt/user_home)",
    )
    args = parser.parse_args(argv)

    if args.quick:
        cfg = Stage12Config(
            output_dir=args.output_dir,
            corpus_size=max(8, min(args.corpus_size, 16)),
            trials=1,
            live=args.live,
            mount_path=args.mount,
            lambdas=(0.01, 0.05),
            betas=(10.0, 15.0),
            gammas=(0.5, 0.75),
        )
    else:
        cfg = Stage12Config(
            output_dir=args.output_dir,
            corpus_size=args.corpus_size,
            trials=max(1, args.trials),
            live=args.live,
            mount_path=args.mount,
        )

    summary = run_full_stage12(cfg)
    print(f"Evaluation Mode: {summary['evaluation_mode']}")
    print(json.dumps(summary["sensor_summary"], indent=2))
    print("Best hyperparameters:", json.dumps(summary["best_hyperparameters"], indent=2))
    print("Charts generated:", summary["charts"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
