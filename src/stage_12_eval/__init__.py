"""
src/stage_12_eval
=================
Stage 12 — Evaluation, Ablation & Benchmarking Suite for BIRF.

Provides reproducible ransomware + benign high-entropy workloads, side-by-side
``inotify`` vs. ``fanotify`` sensor ablation (without static startup mirroring),
hyperparameter sensitivity sweeps (TDEW ``lambda``, Sigmoid ``beta``, Trust ``gamma``),
and standalone SVG figure generation for research evaluation.
"""

from src.stage_12_eval.workloads import (
    BENIGN_WORKLOADS,
    EVASIVE_WORKLOADS,
    RANSOMWARE_WORKLOADS,
    CorpusFile,
    WorkloadEvent,
    populate_eval_corpus,
    verify_corpus_integrity,
)
from src.stage_12_eval.ablation_runner import (
    BaselineEvalRow,
    Stage12Config,
    SystemOverheadRow,
    WorkloadEvalResult,
    ParamSweepRow,
    run_baseline_comparison,
    run_single_workload_eval,
    run_sensor_ablation,
    run_parameter_sweep,
    run_system_overhead_benchmark,
    run_full_stage12,
)
from src.stage_12_eval.plot_results import generate_stage12_charts

__all__ = [
    "BENIGN_WORKLOADS",
    "EVASIVE_WORKLOADS",
    "RANSOMWARE_WORKLOADS",
    "CorpusFile",
    "WorkloadEvent",
    "populate_eval_corpus",
    "verify_corpus_integrity",
    "BaselineEvalRow",
    "Stage12Config",
    "SystemOverheadRow",
    "WorkloadEvalResult",
    "ParamSweepRow",
    "run_baseline_comparison",
    "run_single_workload_eval",
    "run_sensor_ablation",
    "run_parameter_sweep",
    "run_system_overhead_benchmark",
    "run_full_stage12",
    "generate_stage12_charts",
]
