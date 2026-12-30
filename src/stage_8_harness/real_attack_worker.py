"""
src/stage_8_harness/real_attack_worker.py
==========================================
Standalone OS subprocess attacker launched by Stage 11 (or CLI) to perform
real filesystem encryption inside the VM's Downloads directory.

Unlike an in-process thread, this runs in its own OS process with a genuine
Linux/Windows PID so Stage 1 (FileMonitor + QueueJoiner), Stage 2-7,
Stage 9 (real SIGSTOP), and Stage 10 (real chmod + SIGKILL / SIGCONT)
operate authentically end-to-end without any hardcoded callbacks.
"""

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.stage_8_harness.attack_engine import AttackEngine
from src.stage_8_harness.attack_profiles import AttackProfile, get_profile
from src.stage_8_harness.sandbox_manager import SandboxManager


DEFAULT_EXCLUDED_DIRS = {
    "antigravity",
    "mitigation_vault",
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
}
DEFAULT_EXCLUDED_SUFFIXES = {
    ".gz",
    ".xz",
    ".bz2",
    ".tar",
    ".deb",
    ".rpm",
    ".iso",
    ".vmdk",
    ".vdi",
    ".appimage",
}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Real OS subprocess ransomware simulator for VM demo"
    )
    parser.add_argument("--target-dir", required=True, help="Target root directory")
    parser.add_argument(
        "--profile",
        default="lockbit",
        choices=["lockbit", "wannacry", "blackcat", "intermittent", "partial", "multihop", "proctree"],
        help="Ransomware behavior profile",
    )
    parser.add_argument(
        "--num-files",
        type=int,
        default=13,
        help="Maximum number of files to encrypt",
    )
    parser.add_argument(
        "--startup-delay-ms",
        type=int,
        default=600,
        help="Brief startup delay so Stage 1 ProcessMonitor/QueueJoiner observes spawn",
    )
    parser.add_argument(
        "--pace-ms",
        type=int,
        default=150,
        help="Minimum per-batch delay (ms) so OS SIGSTOP halts mid-attack",
    )
    parser.add_argument(
        "--hop-depth",
        type=int,
        default=0,
        help="Internal depth counter for MultiHop-ProcTree child worker chains",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Starting file slice index inside target list",
    )
    args = parser.parse_args()

    target_dir = Path(args.target_dir).resolve()
    base_profile = get_profile(args.profile)

    # Use batch_size=1 and paced interval in real-OS subprocess mode so Stage 1
    # kernel/userspace + Stage 9 containment halts the process mid-attack rather
    # than letting a 20ms burst finish before enforcement arrives.
    effective_interval = max(base_profile.interval_ms, args.pace_ms)
    profile = AttackProfile(
        name=base_profile.name,
        interval_ms=effective_interval,
        batch_size=1,
        rename_ext=base_profile.rename_ext,
        drop_ransom_note=base_profile.drop_ransom_note,
        note_filename=base_profile.note_filename,
        note_content=base_profile.note_content,
        partial_block_bytes=base_profile.partial_block_bytes,
        partial_stride_bytes=base_profile.partial_stride_bytes,
        multi_hop_depth=base_profile.multi_hop_depth,
    )

    sandbox = SandboxManager(
        sandbox_dir=target_dir,
        exclude_dir_names=DEFAULT_EXCLUDED_DIRS,
        exclude_suffixes=DEFAULT_EXCLUDED_SUFFIXES,
        max_file_bytes=25 * 1024 * 1024,
    )
    all_targets = sandbox.get_target_files()
    if args.num_files > 0:
        end_idx = args.offset + args.num_files
        targets = all_targets[args.offset : end_idx]
    else:
        targets = all_targets[args.offset :]

    # If multi_hop_depth > 1, fork a real child OS worker hop first so Stage 2
    # lineage and Stage 9 GraphCutEngine observe a true P0 -> P1 -> P2 process tree.
    child_proc = None
    max_depth = base_profile.multi_hop_depth
    if max_depth > 1 and args.hop_depth < (max_depth - 1) and len(targets) > 1:
        split_at = max(1, len(targets) // 2)
        my_targets = targets[:split_at]
        child_offset = args.offset + split_at
        child_count = len(targets) - split_at
        targets = my_targets
        child_cmd = [
            sys.executable,
            __file__,
            "--target-dir",
            str(target_dir),
            "--profile",
            args.profile,
            "--num-files",
            str(child_count),
            "--offset",
            str(child_offset),
            "--startup-delay-ms",
            str(min(args.startup_delay_ms, 200)),
            "--pace-ms",
            str(args.pace_ms),
            "--hop-depth",
            str(args.hop_depth + 1),
        ]
        child_proc = subprocess.Popen(child_cmd)

    sandbox._is_setup = True
    sandbox._created_files = list(targets)

    # Override get_target_files on this instance to respect the cap
    sandbox.get_target_files = lambda: list(targets)  # type: ignore[method-assign]

    if args.startup_delay_ms > 0:
        time.sleep(args.startup_delay_ms / 1000.0)

    engine = AttackEngine(sandbox=sandbox, profile=profile)
    engine.execute()

    if child_proc is not None:
        try:
            child_proc.wait(timeout=30.0)
        except Exception:
            pass


if __name__ == "__main__":
    main()
