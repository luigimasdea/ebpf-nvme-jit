#!/usr/bin/env python3
"""
plot_selectivity_benchmarks.py - Generate Publication-Quality Plots for Selectivity Sensitivity
"""
import os
import sys
import csv
import numpy as np
import matplotlib.pyplot as plt

def main():
    csv_path = sys.argv[1] if len(sys.argv) > 1 else "../benchmark_selectivity_results.csv"
    if not os.path.exists(csv_path):
        csv_path = "benchmark_selectivity_results.csv"
    if not os.path.exists(csv_path):
        csv_path = "/home/luigim/uni/eBPF_JIT/benchmark_selectivity_results.csv"

    out_dir = sys.argv[2] if len(sys.argv) > 2 else "../docs"
    if not os.path.exists(out_dir):
        out_dir = "/home/luigim/uni/eBPF_JIT/docs"

    os.makedirs(out_dir, exist_ok=True)

    print(f"Reading: {csv_path}")
    print(f"Output to: {out_dir}")

    rows = []
    with open(csv_path, "r") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append({k: float(v) for k, v in r.items()})

    sel = [r["actual_sel_pct"] for r in rows]
    speedup_pcie = [r["true_csd_speedup_vs_pcie"] for r in rows]
    data_reduct = [r["data_reduction_pct"] for r in rows]
    host_thru = [r["host_thru_mb_s"] for r in rows]
    csd_thru = [r["csd_pipe_thru_mb_s"] for r in rows]

    speedup_pipe = [r.get("true_csd_pipe_speedup_vs_pcie", r["true_csd_speedup_vs_pcie"]) for r in rows]

    plt.style.use('seaborn-v0_8-whitegrid' if 'seaborn-v0_8-whitegrid' in plt.style.available else 'default')
    plt.rcParams.update({
        'font.size': 13,
        'font.family': 'sans-serif',
        'axes.labelsize': 14,
        'axes.titlesize': 15,
        'xtick.labelsize': 12,
        'ytick.labelsize': 12,
        'legend.fontsize': 11.5,
        'pdf.fonttype': 42,
        'ps.fonttype': 42
    })

    # Vertical stack: 2 rows, 1 column, aspect ratio optimized for thesis page
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(8.5, 9.2), dpi=300)

    # Subplot 1: Speedup and Data Reduction vs Selectivity
    color_spd = '#1f77b4' # blue
    color_pipe = '#9467bd' # purple
    color_red = '#2ca02c' # green

    ax1.plot(sel, speedup_pcie, 'o-', color=color_spd, linewidth=2.5, markersize=8, label='CSD vs. Storage (Seq Return)')
    ax1.plot(sel, speedup_pipe, '^--', color=color_pipe, linewidth=2.2, markersize=8, label='CSD vs. Storage (Pipe Return)')
    for x, y in zip(sel, speedup_pipe):
        ax1.annotate(f"{y:.2f}x", (x, y), textcoords="offset points", xytext=(0, 9), ha='center', fontweight='bold', color=color_pipe, fontsize=10.5)
    for x, y in zip(sel, speedup_pcie):
        offset_x = -16 if x > 90 else 0
        offset_y = 7 if x > 90 else -16
        ax1.annotate(f"{y:.2f}x", (x, y), textcoords="offset points", xytext=(offset_x, offset_y), ha='center', fontweight='bold', color=color_spd, fontsize=10.5)

    ax1.axhline(1.0, color='gray', linestyle=':', alpha=0.7, label='Break-even (1.0x)')
    ax1.set_xlabel('Filter Selectivity (% of matched records)', fontweight='bold')
    ax1.set_ylabel('End-to-End Speedup (vs. Host Storage)', color=color_spd, fontweight='bold')
    ax1.tick_params(axis='y', labelcolor=color_spd)
    y_max = max(max(speedup_pcie), max(speedup_pipe)) * 1.18
    ax1.set_ylim(0.0, y_max)
    ax1.set_title('(a) End-to-End Speedup & Bus Reduction Curve', fontweight='bold')

    # Twin axis for data reduction
    ax1_twin = ax1.twinx()
    ax1_twin.plot(sel, data_reduct, 's--', color=color_red, linewidth=2.2, markersize=7.5, label='Data Reduction % (Host Bus Saved)')
    ax1_twin.set_ylabel('Host Memory Bus Traffic Saved (%)', color=color_red, fontweight='bold')
    ax1_twin.tick_params(axis='y', labelcolor=color_red)
    ax1_twin.set_ylim(-5, 105)
    ax1_twin.grid(False)

    # Combine legends from ax1 and ax1_twin
    lines_1, labels_1 = ax1.get_legend_handles_labels()
    lines_2, labels_2 = ax1_twin.get_legend_handles_labels()
    ax1.legend(lines_1 + lines_2, labels_1 + labels_2, loc='upper right', frameon=True)

    # Subplot 2: Throughput degradation curve
    ax2.plot(sel, host_thru, 'D-', color='#d62728', linewidth=2.4, markersize=8, label='Host In-RAM (GCC -O2)')
    ax2.plot(sel, csd_thru, 'o-', color='#1f77b4', linewidth=2.6, markersize=8.5, label='CSD Pipelined (ONFI + JIT)')

    for x, y in zip(sel, host_thru):
        ax2.annotate(f"{y:.0f}", (x, y), textcoords="offset points", xytext=(0, 9), ha='center', fontsize=11, color='#d62728')
    for x, y in zip(sel, csd_thru):
        ax2.annotate(f"{y:.0f}", (x, y), textcoords="offset points", xytext=(0, -16), ha='center', fontsize=11, fontweight='bold', color='#1f77b4')

    ax2.set_xlabel('Filter Selectivity (% of matched records)', fontweight='bold')
    ax2.set_ylabel('Effective Throughput (MB/s)', fontweight='bold')
    ax2.set_title('(b) Compute Throughput vs. Output Compaction Load', fontweight='bold')
    ax2.legend(loc='center right', frameon=True)
    y2_max = max(max(host_thru), max(csd_thru)) * 1.18
    ax2.set_ylim(0, y2_max)

    plt.tight_layout()
    out_filename = sys.argv[3] if len(sys.argv) > 3 else "plot_selectivity_sensitivity.png"
    base_name = os.path.splitext(out_filename)[0]
    for ext in [".png", ".pdf"]:
        p = os.path.join(out_dir, f"{base_name}{ext}")
        plt.savefig(p, dpi=300)
        print(f"Saved: {p}")
    plt.close()

if __name__ == "__main__":
    main()
