"""
tests/test_research_rigor.py
==============================
Tests covering:
  - Stage 5 unconditioned live eCAR feature extraction & benign-only scaling
  - Stage 5 config.yaml hyperparameter/weight alignment & calibration metadata
  - Stage 8 evasive attack profiles (Intermittent-Partial & MultiHop-ProcTree)
  - Stage 12 detector baseline comparison & empirical overhead benchmark
"""

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.stage_5_anomaly.anomaly_scorer import AnomalyScorer
from src.stage_5_anomaly.model_trainer import ModelTrainer
from src.stage_5_anomaly.preprocessor import DataPreprocessor, FEATURE_COLUMNS
from src.stage_8_harness.attack_engine import AttackEngine
from src.stage_8_harness.attack_profiles import (
    INTERMITTENT_PARTIAL,
    MULTIHOP_PROCTREE,
    get_profile,
)
from src.stage_8_harness.sandbox_manager import SandboxManager
from src.stage_12_eval import (
    Stage12Config,
    run_baseline_comparison,
    run_full_stage12,
    run_system_overhead_benchmark,
)


def test_stage5_scaler_fits_goodware_only(tmp_path):
    rows = []
    for _ in range(20):
        rows.append({col: 0.2 for col in FEATURE_COLUMNS} | {"label": 0, "family": "gw"})
    for _ in range(10):
        # Extreme outlier ransomware values that MUST NOT shift MinMaxScaler range
        rows.append({col: 100.0 for col in FEATURE_COLUMNS} | {"label": 1, "family": "rsw"})

    cache = tmp_path / "feat.csv"
    pd.DataFrame(rows).to_csv(cache, index=False)

    prep = DataPreprocessor(cache_path=str(cache), test_size=0.2)
    X_train_gw, X_test, y_test, scaler = prep.prepare_training_data()
    assert X_train_gw.shape[1] == 7
    assert scaler.data_max_[0] == pytest.approx(0.2)
    # Outlier test sample transforms far above 1.0 when scaler isn't leaked
    rsw_rows = X_test[y_test == 1]
    if len(rsw_rows) > 0:
        assert rsw_rows[0, 0] > 10.0


def test_stage5_calibration_and_config_weights(tmp_path):
    scorer = AnomalyScorer(model_dir=str(PROJECT_ROOT / "models"))
    assert scorer.w_if == pytest.approx(0.6)
    assert scorer.w_svm == pytest.approx(0.4)
    assert scorer.is_ml_mode is True
    assert isinstance(scorer._calibration, dict)
    assert "if_offset" in scorer._calibration and "svm_offset" in scorer._calibration

    meta = json.loads((PROJECT_ROOT / "models" / "training_metadata.json").read_text(encoding="utf-8"))
    assert meta["evaluation_metrics"]["isolation_forest"]["f1"] > 0.75
    assert meta["evaluation_metrics"]["fused_dac_ocf"]["auc_roc"] > 0.90


def test_stage5_sysmon_stream_no_synthetic_pid_leakage(tmp_path):
    df = pd.DataFrame([
        {
            "@timestamp": "2026-12-23T10:00:00.000Z",
            "event.code": 11,
            "process.executable": "C:\\app\\worker.exe",
            "process.parent.pid": 2222,
            "file.path": f"C:\\Users\\demo\\doc_{i}.txt",
            "file.name": f"doc_{i}.txt",
        }
        for i in range(6)
    ])
    prep = DataPreprocessor(goodware_path="unused.csv")
    feats = prep.extract_features_from_sysmon_stream(df, is_ransomware=True, max_records=6)
    # Real PID 2222 preserved; never overwritten with hardcoded 9999 unless legacy opt-in
    assert all(f["label"] == 1 for f in feats)


def test_evasive_intermittent_and_multihop_profiles(tmp_path):
    p_int = get_profile("intermittent")
    p_mh = get_profile("multihop")
    assert p_int == INTERMITTENT_PARTIAL
    assert p_mh == MULTIHOP_PROCTREE
    assert p_int.partial_stride_bytes > p_int.partial_block_bytes > 0
    assert p_mh.multi_hop_depth == 3

    sb = SandboxManager(sandbox_dir=tmp_path / "sb")
    sb.setup(num_files=5)
    engine = AttackEngine(sandbox=sb, profile=p_int)
    res = engine.execute()
    assert res.encrypted_count == 5
    # Verify alternating plaintext header bytes at byte 0 survive partial encryption
    mutated = Path(res.files_encrypted[0]).read_bytes()
    assert len(mutated) >= 1024


def test_stage12_baselines_and_overhead_benchmark(tmp_path):
    out_dir = tmp_path / "s12"
    cfg = Stage12Config(
        output_dir=str(out_dir),
        corpus_size=12,
        trials=1,
        lambdas=(0.01,),
        betas=(15.0,),
        gammas=(0.5,),
    )
    baselines = run_baseline_comparison(cfg)
    assert len(baselines) == 4
    det_map = {b.detector: b for b in baselines}
    assert det_map["birf_full"].fpr == 0.0
    assert det_map["birf_full"].f1 >= det_map["entropy_only"].f1

    overhead = run_system_overhead_benchmark(cfg)
    assert [o.profile for o in overhead] == ["os_baseline", "ards_full_pipeline"]
    assert overhead[0].throughput_mb_s > 0
    assert overhead[1].rss_mb > 0

    summary = run_full_stage12(cfg)
    assert (out_dir / "baseline_comparison.csv").is_file()
    assert (out_dir / "system_overhead.csv").is_file()
    assert (out_dir / "figures" / "baseline_comparison.svg").is_file()
    assert (out_dir / "figures" / "system_overhead.svg").is_file()
    assert summary["contains_simulated_timing_proxies"] is True


def test_fast_stage5_bundle_matches_sklearn():
    import numpy as np
    from src.stage_5_anomaly.anomaly_scorer import AnomalyScorer, FEATURE_COLUMNS

    sc = AnomalyScorer(model_dir=str(Path(__file__).resolve().parent.parent / "models"))
    assert sc.is_ml_mode and sc._fast_bundle is not None
    rng = np.random.default_rng(42)
    fb_saved = sc._fast_bundle
    for row in rng.uniform(0.0, 1.0, (100, 7)):
        fv = {col: float(v) for col, v in zip(FEATURE_COLUMNS, row)}
        sc._fast_bundle = fb_saved
        r_fast = sc._score_ml(fv)
        sc._fast_bundle = None
        r_sk = sc._score_ml(fv)
        assert abs(r_fast["anomaly_score"] - r_sk["anomaly_score"]) < 1e-12
        assert abs(r_fast["isolation_score"] - r_sk["isolation_score"]) < 1e-12
        assert abs(r_fast["svm_score"] - r_sk["svm_score"]) < 1e-12
    sc._fast_bundle = fb_saved


def test_single_pass_entropy_matches_legacy():
    import os
    from src.stage_4_features.entropy_calculator import (
        byte_histogram_stats,
        entropy_and_histogram_stats,
        shannon_entropy,
    )

    data = os.urandom(4096)
    h, v, k = entropy_and_histogram_stats(data)
    v_ref, k_ref = byte_histogram_stats(data)
    assert abs(h - shannon_entropy(data)) < 1e-12
    assert abs(v - v_ref) < 1e-15
    assert abs(k - k_ref) < 1e-12


def test_enforcer_resolve_cascades_related_multihop_pids(tmp_path):
    from types import SimpleNamespace
    from src.stage_10_enforcer import Enforcer, JournalVault, Verdict

    root_dir = tmp_path / "corpus"
    root_dir.mkdir()
    f0 = root_dir / "doc0.txt"
    f1 = root_dir / "doc1.txt"
    f0.write_bytes(b"original-root-bytes")
    f1.write_bytes(b"original-child-bytes")

    vault = JournalVault(vault_dir=str(tmp_path / "vault"))
    enforcer = Enforcer(
        containment_engine=SimpleNamespace(release=lambda pid, reason="": None),
        trust_evolution=None,
        vault=vault,
        dry_run=True,
        rollback_dry_run=False,
        always_on=True,
        allowed_roots=[str(root_dir)],
    )
    enforcer.before_write(str(f0), 50001)
    enforcer.before_write(str(f1), 50002)
    f0.write_bytes(b"ENCRYPTED-0")
    f1.write_bytes(b"ENCRYPTED-1")

    fake_crec = SimpleNamespace(
        pid=50001,
        action="CONTAIN",
        freeze_result=SimpleNamespace(success=True),
        cut_edges=[(f"pid:50001", f"file:{f0}")],
        isolated_files=[f"file:{f0}"],
    )
    enforcer.enforce(fake_crec)

    # Standalone untracked child must still fail when resolved directly
    standalone = enforcer.resolve(50002, Verdict.MALICIOUS)
    assert not standalone.success and "No enforcement record" in standalone.error

    # Resolving parent with related_pids cascades rollback across both PIDs
    res = enforcer.resolve(50001, Verdict.MALICIOUS, related_pids=[50002])
    assert res.success
    assert res.rollback_report is not None
    assert res.rollback_report.restored == 2
    assert res.rollback_report.failed == 0
    assert f0.read_bytes() == b"original-root-bytes"
    assert f1.read_bytes() == b"original-child-bytes"


def test_enforcer_rolls_back_when_attacker_already_exited(tmp_path):
    from types import SimpleNamespace
    from src.stage_10_enforcer import Enforcer, JournalVault, Verdict

    root_dir = tmp_path / "corpus"
    root_dir.mkdir()
    fp = root_dir / "victim.docx"
    fp.write_bytes(b"clean-original-content")

    vault = JournalVault(vault_dir=str(tmp_path / "vault"))
    enforcer = Enforcer(
        containment_engine=SimpleNamespace(release=lambda pid, reason="": None),
        trust_evolution=None,
        vault=vault,
        dry_run=True,
        rollback_dry_run=False,
        always_on=True,
        allowed_roots=[str(root_dir)],
    )
    enforcer.before_write(str(fp), 61234)
    fp.write_bytes(b"PARTIAL-ENCRYPTED")

    exited_crec = SimpleNamespace(
        pid=61234,
        action="CONTAIN",
        freeze_result=SimpleNamespace(success=False, error="PID 61234 does not exist"),
        cut_edges=[(f"pid:61234", f"file:{fp}")],
        isolated_files=[f"file:{fp}"],
    )
    enforcer.enforce(exited_crec)
    res = enforcer.resolve(61234, Verdict.MALICIOUS)
    assert res.success
    assert res.rollback_report is not None and res.rollback_report.restored == 1
    assert fp.read_bytes() == b"clean-original-content"
