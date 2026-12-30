"""
src/stage_12_eval/plot_results.py
===================================
Generates publication-ready standalone SVG figures for Stage 12 evaluation
without requiring external plotting dependencies (matplotlib-free).

Figures produced under ``<output_dir>/figures/``:
  - sensor_recovery_comparison.svg : inotify vs fanotify recovery, sacrificial files & latency
  - param_ablation_heatmap.svg     : (lambda, beta, gamma) F1-score & FPR sensitivity grid
  - latency_vs_f1.svg              : Detection latency vs F1 scatter across sweep points
"""

from html import escape
from pathlib import Path
from typing import Any, Dict, List


def _svg_header(width: int, height: int, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="Inter, Segoe UI, Arial, sans-serif">\n'
        f'  <rect width="{width}" height="{height}" fill="#0f172a" rx="10"/>\n'
        f'  <text x="{width // 2}" y="32" text-anchor="middle" fill="#f8fafc" '
        f'font-size="16" font-weight="700">{escape(title)}</text>\n'
    )


def render_sensor_comparison_svg(
    sensor_rows: List[Dict[str, Any]], out_path: Path
) -> Path:
    """Render grouped bar chart comparing inotify vs fanotify across ransomware profiles."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    attack_rows = [r for r in sensor_rows if not r.get("is_benign", False)]
    profiles: List[str] = []
    for r in attack_rows:
        w = str(r["workload"])
        if w not in profiles:
            profiles.append(w)

    width, height = 780, 420
    margin_l, margin_r, margin_t, margin_b = 75, 35, 70, 80
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    lookup = {(r["workload"], r["sensor"]): r for r in attack_rows}
    lines = [_svg_header(width, height, "Sensor Ablation: Zero-Data-Loss Byte Recovery Rate (No Static Mirror)")]

    # Legend
    lines.append(
        '<rect x="520" y="45" width="14" height="14" fill="#f97316" rx="2"/>'
        '<text x="540" y="57" fill="#cbd5e1" font-size="12">inotify (userspace)</text>'
        '<rect x="655" y="45" width="14" height="14" fill="#10b981" rx="2"/>'
        '<text x="675" y="57" fill="#cbd5e1" font-size="12">fanotify (kernel)</text>'
    )

    # Grid + Y axis (0% .. 100%)
    for pct in (0, 25, 50, 75, 100):
        y = margin_t + plot_h - (pct / 100.0) * plot_h
        lines.append(
            f'<line x1="{margin_l}" y1="{y:.1f}" x2="{width - margin_r}" y2="{y:.1f}" '
            f'stroke="#1e293b" stroke-width="1"/>'
            f'<text x="{margin_l - 10}" y="{y + 4:.1f}" text-anchor="end" '
            f'fill="#94a3b8" font-size="11">{pct}%</text>'
        )

    n = max(1, len(profiles))
    group_w = plot_w / n
    bar_w = min(58.0, group_w * 0.28)

    for idx, prof in enumerate(profiles):
        cx = margin_l + (idx + 0.5) * group_w
        ino = lookup.get((prof, "inotify"), {})
        fan = lookup.get((prof, "fanotify"), {})
        ino_rec = float(ino.get("byte_recovery_rate", 0.0)) * 100.0
        fan_rec = float(fan.get("byte_recovery_rate", 0.0)) * 100.0
        ino_sac = int(ino.get("sacrificial_files", 0))
        fan_sac = int(fan.get("sacrificial_files", 0))

        for offset, val, color, sac in (
            (-bar_w - 6, ino_rec, "#f97316", ino_sac),
            (6, fan_rec, "#10b981", fan_sac),
        ):
            bh = max(2.0, (val / 100.0) * plot_h)
            bx = cx + offset
            by = margin_t + plot_h - bh
            lines.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
                f'fill="{color}" rx="4"/>'
                f'<text x="{bx + bar_w / 2:.1f}" y="{by - 6:.1f}" text-anchor="middle" '
                f'fill="#e2e8f0" font-size="11" font-weight="600">{val:.1f}% ({sac}f)</text>'
            )

        lines.append(
            f'<text x="{cx:.1f}" y="{height - 42}" text-anchor="middle" '
            f'fill="#f1f5f9" font-size="13" font-weight="600">{escape(prof.upper())}</text>'
        )

    lines.append(
        f'<text x="{width // 2}" y="{height - 14}" text-anchor="middle" '
        f'fill="#94a3b8" font-size="11">Label format: recovered bytes % (sacrificial files touched before freeze)</text>'
    )
    lines.append("</svg>\n")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path


def render_param_sweep_svg(
    sweep_rows: List[Dict[str, Any]], out_path: Path
) -> Path:
    """Render parameter sensitivity heatmap for (lambda, beta) vs mean F1 across gamma."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lambdas = sorted({float(r["decay_lambda"]) for r in sweep_rows})
    betas = sorted({float(r["beta"]) for r in sweep_rows})

    # Average F1 per (lambda, beta) across tested gamma values
    grid: Dict[tuple, List[float]] = {}
    for r in sweep_rows:
        key = (float(r["decay_lambda"]), float(r["beta"]))
        grid.setdefault(key, []).append(float(r.get("f1", 0.0)))

    width, height = 740, 380
    margin_l, margin_t = 120, 80
    cell_w = max(80, (width - margin_l - 60) // max(1, len(betas)))
    cell_h = max(44, (height - margin_t - 70) // max(1, len(lambdas)))

    lines = [_svg_header(width, height, "Hyperparameter Ablation: Mean F1 Score (lambda vs beta)")]

    for j, b in enumerate(betas):
        x = margin_l + j * cell_w + cell_w / 2
        lines.append(
            f'<text x="{x:.1f}" y="{margin_t - 12}" text-anchor="middle" '
            f'fill="#cbd5e1" font-size="12">beta={b:.1f}</text>'
        )

    for i, lam in enumerate(lambdas):
        y_mid = margin_t + i * cell_h + cell_h / 2 + 4
        lines.append(
            f'<text x="{margin_l - 12}" y="{y_mid:.1f}" text-anchor="end" '
            f'fill="#cbd5e1" font-size="12">lambda={lam:.3f}</text>'
        )
        for j, b in enumerate(betas):
            vals = grid.get((lam, b), [0.0])
            mean_f1 = sum(vals) / len(vals)
            # Color gradient from amber (#b45309) to emerald (#059669)
            green = int(95 + 115 * mean_f1)
            red = int(200 - 170 * mean_f1)
            blue = int(50 + 60 * mean_f1)
            fill = f"rgb({red},{green},{blue})"
            cx = margin_l + j * cell_w
            cy = margin_t + i * cell_h
            lines.append(
                f'<rect x="{cx + 2}" y="{cy + 2}" width="{cell_w - 4}" height="{cell_h - 4}" '
                f'fill="{fill}" rx="6"/>'
                f'<text x="{cx + cell_w / 2:.1f}" y="{cy + cell_h / 2 + 5:.1f}" '
                f'text-anchor="middle" fill="#ffffff" font-size="13" font-weight="700">'
                f'{mean_f1:.3f}</text>'
            )

    lines.append(
        f'<text x="{width // 2}" y="{height - 18}" text-anchor="middle" '
        f'fill="#94a3b8" font-size="11">Each cell averages F1 over all evaluated Trust gamma steps</text>'
    )
    lines.append("</svg>\n")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path


def render_latency_vs_f1_svg(
    sweep_rows: List[Dict[str, Any]], out_path: Path
) -> Path:
    """Render scatter plot of mean detection latency (ms) vs F1 score."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    width, height = 740, 380
    margin_l, margin_r, margin_t, margin_b = 75, 40, 65, 65
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    latencies = [float(r.get("mean_latency_ms", 0.0)) for r in sweep_rows] or [1.0]
    max_lat = max(1.0, max(latencies) * 1.15)

    lines = [_svg_header(width, height, "Detection Latency (ms) vs F1 Score Across Parameter Sweep")]
    lines.append(
        f'<rect x="{margin_l}" y="{margin_t}" width="{plot_w}" height="{plot_h}" '
        f'fill="#1e293b" stroke="#334155" rx="4"/>'
    )

    for idx, r in enumerate(sweep_rows):
        lat = float(r.get("mean_latency_ms", 0.0))
        f1 = float(r.get("f1", 0.0))
        fpr = float(r.get("fpr", 0.0))
        px = margin_l + (lat / max_lat) * plot_w
        py = margin_t + plot_h - (max(0.0, min(1.0, f1)) * plot_h)
        color = "#10b981" if fpr == 0.0 and f1 >= 0.99 else ("#38bdf8" if fpr == 0.0 else "#f43f5e")
        lines.append(
            f'<circle cx="{px:.1f}" cy="{py:.1f}" r="5.5" fill="{color}" fill-opacity="0.85" '
            f'stroke="#0f172a" stroke-width="1"/>'
        )

    lines.append(
        f'<text x="{margin_l}" y="{height - 25}" fill="#94a3b8" font-size="11">0 ms</text>'
        f'<text x="{width - margin_r}" y="{height - 25}" text-anchor="end" fill="#94a3b8" '
        f'font-size="11">{max_lat:.1f} ms (Mean Detection Latency)</text>'
        f'<text x="{margin_l - 10}" y="{margin_t + 10}" text-anchor="end" fill="#94a3b8" font-size="11">F1=1.0</text>'
        f'<text x="{margin_l - 10}" y="{margin_t + plot_h}" text-anchor="end" fill="#94a3b8" font-size="11">F1=0.0</text>'
    )
    lines.append("</svg>\n")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path


def render_baseline_comparison_svg(
    baseline_rows: List[Dict[str, Any]], out_path: Path
) -> Path:
    """Render F1 vs FPR comparison across detector baselines and full BIRF."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    width, height = 760, 400
    margin_l, margin_r, margin_t, margin_b = 75, 40, 70, 75
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    lines = [_svg_header(width, height, "Detector Baseline Comparison: F1 Score vs False Positive Rate")]
    lines.append(
        '<rect x="520" y="44" width="14" height="14" fill="#10b981" rx="2"/>'
        '<text x="540" y="56" fill="#cbd5e1" font-size="12">F1 Score</text>'
        '<rect x="620" y="44" width="14" height="14" fill="#f43f5e" rx="2"/>'
        '<text x="640" y="56" fill="#cbd5e1" font-size="12">False Positive Rate</text>'
    )
    for pct in (0, 25, 50, 75, 100):
        y = margin_t + plot_h - (pct / 100.0) * plot_h
        lines.append(
            f'<line x1="{margin_l}" y1="{y:.1f}" x2="{width - margin_r}" y2="{y:.1f}" '
            f'stroke="#1e293b" stroke-width="1"/>'
            f'<text x="{margin_l - 10}" y="{y + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11">{pct}%</text>'
        )

    n = max(1, len(baseline_rows))
    group_w = plot_w / n
    bar_w = min(48.0, group_w * 0.28)
    for idx, row in enumerate(baseline_rows):
        cx = margin_l + (idx + 0.5) * group_w
        f1 = float(row.get("f1", 0.0)) * 100.0
        fpr = float(row.get("fpr", 0.0)) * 100.0
        for offset, val, color in ((-bar_w - 4, f1, "#10b981"), (4, fpr, "#f43f5e")):
            bh = max(2.0, (val / 100.0) * plot_h)
            bx = cx + offset
            by = margin_t + plot_h - bh
            lines.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" fill="{color}" rx="4"/>'
                f'<text x="{bx + bar_w / 2:.1f}" y="{by - 6:.1f}" text-anchor="middle" fill="#e2e8f0" font-size="11">{val:.1f}%</text>'
            )
        lines.append(
            f'<text x="{cx:.1f}" y="{height - 40}" text-anchor="middle" fill="#f1f5f9" font-size="12" font-weight="600">'
            f'{escape(str(row.get("detector", "")))}</text>'
        )
    lines.append("</svg>\n")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path


def render_overhead_comparison_svg(
    overhead_rows: List[Dict[str, Any]], out_path: Path
) -> Path:
    """Render measured system overhead (Throughput MB/s & RSS MB)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    width, height = 760, 380
    margin_l, margin_r, margin_t, margin_b = 75, 40, 65, 75
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b
    max_mbps = max([float(r.get("throughput_mb_s", 1.0)) for r in overhead_rows] + [1.0]) * 1.15

    lines = [_svg_header(width, height, "Measured Runtime Cost: Sustained I/O Throughput (MB/s)")]
    n = max(1, len(overhead_rows))
    group_w = plot_w / n
    bar_w = min(68.0, group_w * 0.45)
    for idx, row in enumerate(overhead_rows):
        cx = margin_l + (idx + 0.5) * group_w
        mbps = float(row.get("throughput_mb_s", 0.0))
        rss = float(row.get("rss_mb", 0.0))
        bh = max(2.0, (mbps / max_mbps) * plot_h)
        bx = cx - bar_w / 2
        by = margin_t + plot_h - bh
        lines.append(
            f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" fill="#38bdf8" rx="4"/>'
            f'<text x="{cx:.1f}" y="{by - 6:.1f}" text-anchor="middle" fill="#e2e8f0" font-size="11">'
            f'{mbps:.1f} MB/s ({rss:.1f} MB)</text>'
            f'<text x="{cx:.1f}" y="{height - 38}" text-anchor="middle" fill="#f1f5f9" font-size="12" font-weight="600">'
            f'{escape(str(row.get("profile", "")))}</text>'
        )
    lines.append("</svg>\n")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path


def generate_stage12_charts(summary: Dict[str, Any], output_dir: Path) -> List[Path]:
    """Generate all Stage 12 SVG charts from the ablation summary dictionary."""
    fig_dir = Path(output_dir) / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Path] = []
    if summary.get("sensor_comparison"):
        generated.append(
            render_sensor_comparison_svg(
                summary["sensor_comparison"], fig_dir / "sensor_recovery_comparison.svg"
            )
        )
    if summary.get("param_sweep"):
        generated.append(
            render_param_sweep_svg(
                summary["param_sweep"], fig_dir / "param_ablation_heatmap.svg"
            )
        )
        generated.append(
            render_latency_vs_f1_svg(
                summary["param_sweep"], fig_dir / "latency_vs_f1.svg"
            )
        )
    if summary.get("baseline_comparison"):
        generated.append(
            render_baseline_comparison_svg(
                summary["baseline_comparison"], fig_dir / "baseline_comparison.svg"
            )
        )
    if summary.get("system_overhead"):
        generated.append(
            render_overhead_comparison_svg(
                summary["system_overhead"], fig_dir / "system_overhead.svg"
            )
        )
    return generated
