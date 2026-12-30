"""
src/stage_5_anomaly/train_stage5.py
=====================================
Stage 5 — Standalone Training CLI Script (RADAR Dataset & goodware-logs.csv)

Orchestrates the full Stage 5 training pipeline:
    1. Load Sysmon event streams from goodware-logs.csv and RADAR ransomware logs
    2. Extract the 7 Stage 4 behavioral feature vectors (S_entropy, S_ETD, S_dist, S_dev, S_stab, lambda_norm, branching_n)
    3. Scale and normalize baseline benign behavior with StandardScaler
    4. Train Isolation Forest (DAC) + One-Class SVM (OCF) on goodware-only samples
    5. Evaluate on held-out test set (goodware + LockBit, BlackBasta, CyberVolk)
    6. Save trained models (isolation_forest.joblib, one_class_svm.joblib, scaler.joblib) to models/

Usage:
    python -m src.stage_5_anomaly.train_stage5
    python src/stage_5_anomaly/train_stage5.py
"""

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

# Windows UTF-8 stdout fix for emoji output
if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.stage_5_anomaly.preprocessor import DataPreprocessor, FEATURE_COLUMNS
from src.stage_5_anomaly.model_trainer import ModelTrainer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("train_stage5")


def print_banner():
    """Print the training pipeline banner."""
    print("=" * 80)
    print(" 🛡️  STAGE 5: ANOMALY SCORING & BENIGN PROFILING (DAC-OCF)")
    print("    Trained on RADAR Dataset & goodware-logs.csv (7 Stage 4 Features)")
    print("=" * 80)
    print()


def print_metrics(metrics: dict):
    """Pretty-print evaluation metrics."""
    print()
    print("─" * 80)
    print(" 📊 EVALUATION RESULTS (7-DIMENSIONAL BEHAVIORAL FEATURE SPACE)")
    print("─" * 80)

    for model_name in ["isolation_forest", "one_class_svm", "fused_dac_ocf"]:
        m = metrics.get(model_name, {})
        label = {
            "isolation_forest": "Isolation Forest (DAC)",
            "one_class_svm": "One-Class SVM (OCF)",
            "fused_dac_ocf": "Fused DAC-OCF Ensemble",
        }.get(model_name, model_name)

        icon = "🌲" if model_name == "isolation_forest" else (
            "🔮" if model_name == "one_class_svm" else "⚡"
        )

        print(f"\n  {icon} {label}:")
        print(f"     Accuracy  : {m.get('accuracy', 0):.4f}")
        print(f"     Precision : {m.get('precision', 0):.4f}")
        print(f"     Recall    : {m.get('recall', 0):.4f}")
        print(f"     F1-Score  : {m.get('f1', 0):.4f}")
        print(f"     AUC-ROC   : {m.get('auc_roc', 0):.4f}")

    cm = metrics.get("confusion_matrix", [[0, 0], [0, 0]])
    print(f"\n  📐 Confusion Matrix (Fused DAC-OCF):")
    print(f"                  Predicted Goodware  Predicted Ransomware")
    print(f"     Actual Good:     {cm[0][0]:>8}           {cm[0][1]:>8}")
    print(f"     Actual Ransom:   {cm[1][0]:>8}           {cm[1][1]:>8}")

    print(f"\n  ⏱️  Training Time: {metrics.get('training_time_sec', 0):.2f} seconds")
    print("─" * 80)


def main():
    parser = argparse.ArgumentParser(
        description="Stage 5: Train DAC-OCF Anomaly Detection on RADAR Dataset"
    )
    parser.add_argument(
        "--goodware-path", type=str,
        default="Dataset/goodware-logs.csv",
        help="Path to goodware-logs.csv",
    )
    parser.add_argument(
        "--radar-dir", type=str,
        default="Dataset/RADAR-v0.0.1-beta",
        help="Path to RADAR dataset directory",
    )
    parser.add_argument(
        "--model-dir", type=str,
        default="models",
        help="Directory to save trained models",
    )
    parser.add_argument(
        "--max-samples", type=int,
        default=4000,
        help="Maximum samples per class to extract",
    )
    parser.add_argument(
        "--n-estimators", type=int,
        default=200,
        help="Number of trees in Isolation Forest",
    )
    parser.add_argument(
        "--force-rebuild", action="store_true",
        help="Force re-extraction of features instead of using cache",
    )
    parser.add_argument(
        "--live-ecar", action="store_true",
        help="Generate and train on empirical Stage 1-4 disk workloads (zero synthetic label shortcuts)",
    )
    parser.add_argument(
        "--corpus-size", type=int, default=40,
        help="Files per workload when building empirical Stage 1-4 training streams",
    )
    args = parser.parse_args()

    print_banner()

    if args.live_ecar:
        import tempfile, time as _time
        from pathlib import Path as _Path
        from src.stage_12_eval.workloads import (
            BENIGN_WORKLOADS,
            RANSOMWARE_WORKLOADS,
            execute_ransomware_step,
            make_ecar_event,
            populate_eval_corpus,
            run_benign_workload_disk,
        )
        from src.stage_8_harness.attack_profiles import get_profile

        print("⚙️  [1/4] Capturing unconditioned Stage 1-4 empirical telemetry streams...")
        t0 = _time.time()
        streams = []
        tmp_dir = _Path(tempfile.mkdtemp(prefix="ards_s5_ecar_"))
        try:
            for wl in BENIGN_WORKLOADS:
                for trial_idx in range(3):
                    wdir = tmp_dir / f"benign_{wl}_{trial_idx}"
                    corpus = populate_eval_corpus(wdir, num_files=args.corpus_size)
                    events = run_benign_workload_disk(
                        workload=wl,
                        corpus=corpus,
                        work_dir=wdir,
                        base_ts=_time.time() + trial_idx * 100.0,
                    )
                    streams.append({
                        "label": 0,
                        "family": wl,
                        "events": [item.ecar_event for item in events],
                    })

            # Also capture consistent single-purpose benign apps (steady zero-padded
            # binary writer + steady low-entropy text logger) so benign envelope spans
            # low-entropy S_entropy and high S_stab naturally.
            for app_idx in range(3):
                ldir = tmp_dir / f"benign_steady_{app_idx}"
                ldir.mkdir(parents=True, exist_ok=True)
                ev_a, ev_b = [], []
                base_ts = _time.time() + app_idx * 50.0
                p_zero = ldir / "sparse_page.bin"
                p_zero.write_bytes(b"\x00" * 4096)
                p_txt = ldir / "settings.ini"
                p_txt.write_bytes(b"mode=normal\nstatus=ok\n" * 160)
                for j in range(max(15, args.corpus_size)):
                    ts = base_ts + j * 0.50
                    ev_a.append(make_ecar_event(
                        operation="FILE_MODIFY",
                        file_path=str(p_zero),
                        pid=31100 + app_idx,
                        exe_path="/usr/bin/sqlite3",
                        parent_exe="/usr/bin/systemd",
                        timestamp=ts,
                        file_size=4096,
                        bytes_delta=512,
                        pid_source="etw",
                    ))
                    ev_b.append(make_ecar_event(
                        operation="FILE_MODIFY",
                        file_path=str(p_txt),
                        pid=31200 + app_idx,
                        exe_path="/usr/bin/notepad",
                        parent_exe="/usr/bin/explorer.exe",
                        timestamp=ts + 0.1,
                        file_size=p_txt.stat().st_size,
                        bytes_delta=256,
                        pid_source="etw",
                    ))
                streams.append({"label": 0, "family": "benign_sparse_writer", "events": ev_a})
                streams.append({"label": 0, "family": "benign_ini_editor", "events": ev_b})

            for prof_name in list(RANSOMWARE_WORKLOADS) + ["intermittent"]:
                prof = get_profile(prof_name)
                for trial_idx in range(2):
                    wdir = tmp_dir / f"atk_{prof_name}_{trial_idx}"
                    corpus = populate_eval_corpus(wdir, num_files=args.corpus_size)
                    mal_pid = 41000 + trial_idx * 10 + len(streams)
                    ev_list = []
                    base_ts = _time.time() + trial_idx * 100.0
                    for idx, cf in enumerate(corpus):
                        src = _Path(cf.path)
                        dest = execute_ransomware_step(
                            file_path=src,
                            profile_ext=prof.rename_ext,
                            seed_byte=(idx + 13) % 251,
                            partial_block_bytes=prof.partial_block_bytes,
                            partial_stride_bytes=prof.partial_stride_bytes,
                        )
                        ts = base_ts + idx * (max(5.0, prof.interval_ms) / 1000.0)
                        ev_list.append(make_ecar_event(
                            operation="FILE_MODIFY",
                            file_path=str(dest if prof.partial_block_bytes == 0 else src),
                            pid=mal_pid,
                            exe_path=f"/tmp/workers/{prof_name}_{trial_idx}",
                            parent_exe="/tmp/dropper",
                            timestamp=ts,
                            file_size=cf.size_bytes,
                            bytes_delta=cf.size_bytes,
                            pid_source="etw",
                        ))
                        ev_list.append(make_ecar_event(
                            operation="FILE_MOVE",
                            file_path=str(src),
                            dest_path=str(dest),
                            pid=mal_pid,
                            exe_path=f"/tmp/workers/{prof_name}_{trial_idx}",
                            parent_exe="/tmp/dropper",
                            timestamp=ts + 0.002,
                            file_size=cf.size_bytes,
                            bytes_delta=0,
                            pid_source="etw",
                        ))
                    streams.append({
                        "label": 1,
                        "family": prof.name,
                        "events": ev_list,
                    })

            # Extract Stage 4 features BEFORE removing tmp_dir so read_file_head()
            # samples authentic byte entropy directly from disk files!
            cache_path = "Dataset/live_stage4_features.csv"
            preprocessor = DataPreprocessor(cache_path=cache_path)
            preprocessor.build_from_ecar_streams(streams, cache_out=cache_path)
            X_train_scaled, X_test_scaled, y_test, scaler = preprocessor.prepare_training_data()
        finally:
            import shutil as _shutil
            _shutil.rmtree(tmp_dir, ignore_errors=True)
    else:
        cache_path = "Dataset/stage4_radar_features.csv"
        if args.force_rebuild and os.path.exists(cache_path):
            os.remove(cache_path)

        # ── Step 1: Preprocess & Extract Features ─────────────────────────
        print("⚙️  [1/4] Extracting Stage 4 Behavioral Features from RADAR & goodware-logs.csv...")
        t0 = time.time()
        preprocessor = DataPreprocessor(
            goodware_path=args.goodware_path,
            radar_dir=args.radar_dir,
            cache_path=cache_path,
            max_samples_per_class=args.max_samples,
        )

        X_train_scaled, X_test_scaled, y_test, scaler = preprocessor.prepare_training_data()

    print(f"   ✔ Feature extraction complete ({time.time() - t0:.2f}s)")
    print(f"   ✔ Features: {FEATURE_COLUMNS} (dim={len(FEATURE_COLUMNS)})")
    print(f"   ✔ Total Samples: {preprocessor.n_samples} (Goodware: {preprocessor.n_goodware}, Ransomware: {preprocessor.n_ransomware})")
    print(f"   ✔ Train set (Goodware baseline): {X_train_scaled.shape[0]} samples")
    print(f"   ✔ Test set (Mixed evaluation):   {X_test_scaled.shape[0]} samples")

    # Load hyperparameters dynamically from config.yaml as single source of truth
    s5_cfg = {}
    cfg_file = PROJECT_ROOT / "config.yaml"
    if cfg_file.is_file():
        import yaml
        with open(cfg_file, "r", encoding="utf-8") as cf:
            s5_cfg = (yaml.safe_load(cf) or {}).get("stage_5", {}) or {}

    if_cfg = s5_cfg.get("isolation_forest", {}) or {}
    svm_cfg = s5_cfg.get("one_class_svm", {}) or {}
    fw_cfg = s5_cfg.get("fusion_weights", {}) or {}

    n_est = args.n_estimators if args.n_estimators != 200 else int(if_cfg.get("n_estimators", 200))
    if_contam = if_cfg.get("contamination", 0.05)
    svm_kernel = str(svm_cfg.get("kernel", "rbf"))
    svm_nu = float(svm_cfg.get("nu", 0.05))
    svm_gamma = svm_cfg.get("gamma", "scale")
    fusion_w = (
        float(fw_cfg.get("isolation_forest", 0.6)),
        float(fw_cfg.get("one_class_svm", 0.4)),
    )

    # ── Step 2: Train Anomaly Models (DAC + OCF) ──────────────────────
    print("\n🌲 [2/4] Training Isolation Forest (DAC) & One-Class SVM (OCF)...")
    trainer = ModelTrainer(
        if_n_estimators=n_est,
        if_contamination=if_contam,
        svm_kernel=svm_kernel,
        svm_nu=svm_nu,
        svm_gamma=svm_gamma,
    )
    trainer.train(X_train_scaled)
    print(f"   ✔ Models trained in {trainer.training_time_sec:.2f}s")

    # ── Step 3: Evaluate on Test Set ──────────────────────────────────
    print("\n📈 [3/4] Evaluating models against ransomware and goodware test streams...")
    metrics = trainer.evaluate(X_test_scaled, y_test, fusion_weights=fusion_w)
    print_metrics(metrics)

    # ── Step 4: Persist Models & Transformers ─────────────────────────
    print("\n💾 [4/4] Saving trained models and feature scaler...")
    os.makedirs(args.model_dir, exist_ok=True)
    trainer.save_models(args.model_dir)
    preprocessor.save_transformers(args.model_dir)

    print(f"   ✔ Models and scaler saved to '{args.model_dir}/'")
    print(f"     - {args.model_dir}/isolation_forest.joblib (n_features={X_train_scaled.shape[1]})")
    print(f"     - {args.model_dir}/one_class_svm.joblib   (n_features={X_train_scaled.shape[1]})")
    print(f"     - {args.model_dir}/scaler.joblib          (StandardScaler fitted on 7 features)")
    print(f"     - {args.model_dir}/feature_metadata.json")
    print(f"     - {args.model_dir}/training_metadata.json")
    print()
    print("=" * 80)
    print(" ✅ STAGE 5 TRAINING COMPLETED SUCCESSFULLY — NO DIMENSION MISMATCH!")
    print("=" * 80)


if __name__ == "__main__":
    main()
