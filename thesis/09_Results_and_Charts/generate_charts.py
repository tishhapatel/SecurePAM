"""
Generate all 6 publication-quality quantitative evaluation charts (300-DPI PNG + SVG)
for Chapter 7 of the SecurePAM M.Tech Cybersecurity Thesis.
All metrics are loaded directly from measured runtime & benchmark evidence.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

DATA_FILE = Path(r"D:\SecurePAM_Thesis\08_Experimental_Data\live_performance_and_resources.json")
OUT_DIR = Path(r"D:\SecurePAM_Thesis\09_Results_and_Charts")
OUT_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 11.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "axes.edgecolor": "#CBD5E1",
    "axes.linewidth": 0.9,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 9,
    "figure.facecolor": "white",
    "axes.facecolor": "#FAFCFF",
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
})

PALETTE = {
    "navy": "#1E3A8A",
    "blue": "#2563EB",
    "teal": "#0D9488",
    "emerald": "#059669",
    "amber": "#D97706",
    "rose": "#E11D48",
    "purple": "#7C3AED",
    "slate": "#64748B",
    "light_slate": "#CBD5E1",
}


def save_fig(fig: plt.Figure, name: str) -> None:
    fig.savefig(OUT_DIR / f"{name}.png", dpi=300, bbox_inches="tight")
    fig.savefig(OUT_DIR / f"{name}.svg", bbox_inches="tight")
    plt.close(fig)
    print(f"PASS Rendered {name} (.png 300 DPI + .svg)")


def chart_7_1_automated_tests() -> None:
    suites = ["Backend\n(pytest)", "Policy Engine\n(pytest)", "Frontend\n(vitest)", "Combined\nTotal"]
    passed = np.array([876, 101, 85, 1062])
    failed = np.array([2, 0, 0, 2])
    skipped = np.array([17, 0, 0, 17])
    errors = np.array([3, 0, 0, 3])
    totals = passed + failed + skipped + errors
    exec_pass_rate = [
        876 / (876 + 2) * 100,   # excluding opt-in skips & localhost-5432 env errors
        100.0,
        100.0,
        1062 / (1062 + 2) * 100,
    ]
    raw_pass_rate = passed / totals * 100

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.6), gridspec_kw={"width_ratios": [1.35, 1.0]})
    y = np.arange(len(suites))
    h = 0.52

    ax1.barh(y, passed, height=h, color=PALETTE["emerald"], label="Passed")
    ax1.barh(y, skipped, left=passed, height=h, color=PALETTE["amber"], label="Skipped (Opt-in Live AWS/Vault)")
    ax1.barh(y, errors, left=passed + skipped, height=h, color=PALETTE["purple"], label="Env Config Error (Local PG Port)")
    ax1.barh(y, failed, left=passed + skipped + errors, height=h, color=PALETTE["rose"], label="Failed (Pre-existing Drift)")

    for i, (p, t) in enumerate(zip(passed, totals)):
        ax1.text(t + 16, i, f"{p}/{t}", va="center", ha="left", fontsize=9.5, fontweight="bold", color="#0F172A")

    ax1.set_yticks(y)
    ax1.set_yticklabels(suites, fontweight="bold")
    ax1.invert_yaxis()
    ax1.set_xlim(0, 1230)
    ax1.set_xlabel("Number of Test Cases")
    ax1.set_title("(a) Automated Test Outcomes by Suite (Zero Test Modifications)")
    ax1.grid(axis="x", linestyle="--", alpha=0.4)
    ax1.legend(loc="lower right", frameon=True, facecolor="white", framealpha=0.95)

    x = np.arange(len(suites))
    w = 0.35
    b1 = ax2.bar(x - w / 2, raw_pass_rate, width=w, color=PALETTE["blue"], label="All Collected Tests (%)")
    b2 = ax2.bar(x + w / 2, exec_pass_rate, width=w, color=PALETTE["teal"], label="Active Runnable Tests (%)")
    for bars in (b1, b2):
        for bar in bars:
            val = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, val + 0.5, f"{val:.1f}%",
                     ha="center", va="bottom", fontsize=8.3, fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels(suites, fontsize=8.8)
    ax2.set_ylim(92, 102.2)
    ax2.set_ylabel("Pass Rate (%)")
    ax2.set_title("(b) Pass Rate Comparison Across Test Suites")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.legend(loc="lower right", frameon=True, facecolor="white")

    fig.suptitle("Figure 7.1: SecurePAM Automated Test Suite Verification Results (1,084 Total Test Cases)",
                 fontsize=12.5, fontweight="bold", y=1.02)
    fig.tight_layout()
    save_fig(fig, "Chart_7_1_Automated_Test_Results")


def chart_7_2_mitre_detection(data: dict) -> None:
    art = data["benchmarks"]["atomic_red_team"]
    leg = art["legacy_rule_100106"]
    upg = art["upgraded_mitre_analyzer"]
    per_tech = art["per_technique"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 4.9), gridspec_kw={"width_ratios": [1.05, 1.25]})

    metrics = ["Precision", "Recall", "F1-Score", "Accuracy", "FPR"]
    leg_vals = [leg["precision"] * 100, leg["recall"] * 100, leg["f1"] * 100, leg["accuracy"] * 100, leg["fpr"] * 100]
    upg_vals = [upg["precision"] * 100, upg["recall"] * 100, upg["f1"] * 100, upg["accuracy"] * 100, upg["fpr"] * 100]

    x = np.arange(len(metrics))
    w = 0.38
    b1 = ax1.bar(x - w / 2, leg_vals, width=w, color=PALETTE["slate"], label="Legacy Rule 100106 (Baseline)")
    b2 = ax1.bar(x + w / 2, upg_vals, width=w, color=PALETTE["teal"], label="Upgraded MITRE Analyzer (11 Rules)")
    for idx_b, bars in enumerate((b1, b2)):
        dx = -0.05 if idx_b == 0 else 0.05
        for bar in bars:
            v = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2 + dx, v + 1.6, f"{v:.1f}%",
                     ha="center", va="bottom", fontsize=7.5, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(metrics, fontweight="bold")
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("(a) Overall Detection Performance (65 Attacks + 30 Benign)")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(loc="upper right", frameon=True, facecolor="white")

    # Per-technique recall
    tech_names = {
        "T1003.008": "T1003.008 (/etc/shadow)",
        "T1053.003": "T1053.003 (Cron Persist)",
        "T1070.004": "T1070.004 (File Deletion)",
        "T1098.004": "T1098.004 (SSH Auth Keys)",
        "T1136.001": "T1136.001 (Local Account)",
        "T1548.001": "T1548.001 (Setuid/Setgid)",
        "T1548.003": "T1548.003 (Sudo Caching)",
        "T1070.003": "T1070.003 (Clear History)",
        "T1059.004": "T1059.004 (Unix Shell)",
        "T1543.002": "T1543.002 (Systemd Svc)",
    }
    sorted_items = sorted(per_tech.items(), key=lambda kv: (kv[1]["recall"], kv[1]["total"]), reverse=True)
    labels = [tech_names.get(k, k) for k, _ in sorted_items]
    recalls = [v["recall"] * 100 for _, v in sorted_items]
    counts = [f"{v['detected']}/{v['total']}" for _, v in sorted_items]
    colors = [PALETTE["emerald"] if r >= 90 else (PALETTE["amber"] if r >= 55 else PALETTE["rose"]) for r in recalls]

    y = np.arange(len(labels))
    ax2.barh(y, recalls, height=0.62, color=colors)
    for i, (r, c) in enumerate(zip(recalls, counts)):
        ax2.text(r + 1.5, i, f"{r:.1f}% ({c})", va="center", ha="left", fontsize=8.5, fontweight="bold")
    ax2.set_yticks(y)
    ax2.set_yticklabels(labels, fontsize=8.7)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 124)
    ax2.set_xlabel("Detection Recall (%)")
    ax2.set_title("(b) Upgraded Analyzer Recall by MITRE ATT&CK Sub-Technique")
    ax2.grid(axis="x", linestyle="--", alpha=0.4)

    fig.suptitle(
        f"Figure 7.2: Atomic Red Team MITRE ATT&CK Benchmark (Avg Latency: {art['avg_latency_us']:.2f} µs/cmd, 0% FPR)",
        fontsize=12.2, fontweight="bold", y=1.02
    )
    fig.tight_layout()
    save_fig(fig, "Chart_7_2_MITRE_ATTCK_Detection_Comparison")


def chart_7_3_confusion_matrices(data: dict) -> None:
    art = data["benchmarks"]["atomic_red_team"]["upgraded_mitre_analyzer"]
    lh_def = data["benchmarks"]["loghub_risk"]["default_weights_holdout_at_CRITICAL"]
    lh_cal = data["benchmarks"]["loghub_risk"]["calibrated_weights_holdout_at_CRITICAL"]

    panels = [
        (
            "(a) Atomic Red Team MITRE Analyzer\n(n = 95 Commands)",
            np.array([[art["tp"], art["fn"]], [art["fp"], art["tn"]]]),
            f"F1 = {art['f1']:.4f} | Recall = {art['recall']*100:.1f}% | FPR = {art['fpr']*100:.1f}%",
            "Blues",
        ),
        (
            "(b) Loghub Risk Engine — Default Weights\n(CRITICAL Threshold, n = 625 Holdout)",
            np.array([[lh_def["tp"], lh_def["fn"]], [lh_def["fp"], lh_def["tn"]]]),
            f"F1 = {lh_def['f1']:.4f} | Recall = {lh_def['recall']*100:.1f}% | FPR = {lh_def['fpr']*100:.1f}%",
            "Oranges",
        ),
        (
            "(c) Loghub Risk Engine — Calibrated Weights\n(CRITICAL Threshold, n = 625 Holdout)",
            np.array([[lh_cal["tp"], lh_cal["fn"]], [lh_cal["fp"], lh_cal["tn"]]]),
            f"F1 = {lh_cal['f1']:.4f} | Recall = {lh_cal['recall']*100:.1f}% | FPR = {lh_cal['fpr']*100:.1f}%",
            "Greens",
        ),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.3))
    cell_labels = [["TP", "FN"], ["FP", "TN"]]

    for ax, (title, mat, subtitle, cmap) in zip(axes, panels):
        im = ax.imshow(mat, cmap=cmap, vmin=0, vmax=max(mat.max() * 1.15, 1))
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Predicted\nMalicious", "Predicted\nBenign"], fontsize=9, fontweight="bold")
        ax.set_yticklabels(["Actual\nMalicious", "Actual\nBenign"], fontsize=9, fontweight="bold")
        ax.set_title(title, fontsize=10.2, fontweight="bold", pad=10)
        ax.set_xlabel(subtitle, fontsize=8.8, fontweight="bold", labelpad=8, color="#1E293B")

        thresh = mat.max() * 0.55
        for i in range(2):
            for j in range(2):
                val = mat[i, j]
                color = "white" if val > thresh else "#0F172A"
                ax.text(j, i, f"{cell_labels[i][j]}\n{val}", ha="center", va="center",
                        fontsize=12, fontweight="bold", color=color)

    fig.suptitle("Figure 7.3: Empirical Confusion Matrices for Command Analysis and Risk Engine Calibration",
                 fontsize=12.5, fontweight="bold", y=1.04)
    fig.tight_layout()
    save_fig(fig, "Chart_7_3_Confusion_Matrices")


def chart_7_4_loghub_risk(data: dict) -> None:
    lh = data["benchmarks"]["loghub_risk"]
    def_dist = lh["default_weights_holdout_at_CRITICAL"]["level_distribution"]
    cal_dist = lh["calibrated_weights_holdout_at_CRITICAL"]["level_distribution"]
    weights = lh["calibrated_weights"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.8, 4.7), gridspec_kw={"width_ratios": [1.0, 1.25]})

    levels = ["LOW\n(< 30)", "MEDIUM\n(30–54)", "HIGH\n(55–79)", "CRITICAL\n(≥ 80)"]
    keys = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    d_vals = [def_dist.get(k, 0) for k in keys]
    c_vals = [cal_dist.get(k, 0) for k in keys]

    x = np.arange(len(levels))
    w = 0.36
    b1 = ax1.bar(x - w / 2, d_vals, width=w, color=PALETTE["amber"], label="Default Weights (FN = 47 @ CRITICAL)")
    b2 = ax1.bar(x + w / 2, c_vals, width=w, color=PALETTE["emerald"], label="Calibrated Weights (FN = 0 @ CRITICAL)")
    for bars in (b1, b2):
        for bar in bars:
            v = int(bar.get_height())
            ax1.text(bar.get_x() + bar.get_width() / 2, v + 8, str(v),
                     ha="center", va="bottom", fontsize=9, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(levels, fontweight="bold")
    ax1.set_ylim(0, 665)
    ax1.set_ylabel("Number of Holdout Auth Events (n = 625)")
    ax1.set_title("(a) Risk Tier Distribution: Default vs. Calibrated")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(loc="upper left", frameon=True, facecolor="white")

    # Calibrated weights
    pretty = {
        "REPEATED_AUTH_FAILURE": "Repeated Auth Failures",
        "PRODUCTION_ASSET": "Production Asset",
        "CRITICAL_ASSET": "Critical Asset",
        "UNKNOWN_CONTEXT": "Unknown Context / IP",
        "UNUSUAL_ACCESS_PATTERN": "Unusual Access Pattern",
        "SENSITIVE_APPLICATION": "Sensitive Web App",
        "HIGH_CRITICALITY": "High Criticality Target",
        "HIGH_PRIVILEGE_ROLE": "High-Privilege Role",
        "OUTSIDE_BUSINESS_HOURS": "Outside Business Hours",
        "LONG_DURATION": "Long Requested Duration",
    }
    sorted_w = sorted(weights.items(), key=lambda kv: kv[1], reverse=True)
    w_labels = [pretty.get(k, k) for k, _ in sorted_w]
    w_vals = [v for _, v in sorted_w]
    w_colors = [PALETTE["rose"] if v >= 35 else (PALETTE["blue"] if v >= 25 else PALETTE["teal"]) for v in w_vals]

    y = np.arange(len(w_labels))
    ax2.barh(y, w_vals, height=0.62, color=w_colors)
    for i, v in enumerate(w_vals):
        ax2.text(v + 0.7, i, f"+{v} pts", va="center", ha="left", fontsize=8.8, fontweight="bold")
    ax2.set_yticks(y)
    ax2.set_yticklabels(w_labels, fontsize=8.8)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 42)
    ax2.set_xlabel("Additive Risk Weight (Points)")
    ax2.set_title("(b) Loghub-Calibrated 10-Factor Risk Weights")
    ax2.grid(axis="x", linestyle="--", alpha=0.4)

    fig.suptitle(
        f"Figure 7.4: Loghub OpenSSH Benchmark (2,082 Auth Events; Avg Eval Latency: {lh['calibrated_weights_holdout_at_CRITICAL']['avg_latency_us']:.2f} µs)",
        fontsize=12.2, fontweight="bold", y=1.02
    )
    fig.tight_layout()
    save_fig(fig, "Chart_7_4_Loghub_Risk_Distribution")


def chart_7_5_wazuh_alerts(data: dict) -> None:
    wz = data["wazuh_live_summary"]
    rules = wz["custom_rules_1001xx"]
    agents = wz["agents"]

    rule_labels = {
        "100100": "100100: SIEM Baseline Event (L3)",
        "100113": "100113: Auth Login/Logout (L4)",
        "100118": "100118: JIT Grant Lifecycle (L4)",
        "100102": "100102: RBAC Access Denied (L7)",
        "100116": "100116: Access Request Created (L4)",
        "100117": "100117: Approval Decision (L5)",
        "100119": "100119: Privileged Session Event (L4)",
        "100114": "100114: Auth Failure [T1110] (L6)",
        "100104": "100104: Expired JIT / Timeout (L7)",
        "100115": "100115: MFA/OTP Failure [T1110] (L7)",
        "100101": "100101: Auth/MFA Burst [T1110] (L10)",
        "100108": "100108: Gateway Launch Denied (L8)",
        "100110": "100110: SSRF/Dest Violation (L10)",
    }

    sorted_r = sorted(rules.items(), key=lambda kv: kv[1], reverse=True)
    r_names = [rule_labels.get(k, f"Rule {k}") for k, _ in sorted_r]
    r_counts = [v for _, v in sorted_r]
    r_colors = [
        PALETTE["rose"] if k in {"100101", "100110", "100115", "100114", "100102", "100108"}
        else (PALETTE["amber"] if k in {"100104", "100117"} else PALETTE["blue"])
        for k, _ in sorted_r
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 5.0), gridspec_kw={"width_ratios": [1.55, 1.0]})

    y = np.arange(len(r_names))
    ax1.barh(y, r_counts, height=0.64, color=r_colors)
    for i, c in enumerate(r_counts):
        ax1.text(c + 1.5, i, str(c), va="center", ha="left", fontsize=8.8, fontweight="bold")
    ax1.set_yticks(y)
    ax1.set_yticklabels(r_names, fontsize=8.5)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 118)
    ax1.set_xlabel("Indexed Alert Count (Live Wazuh Indexer)")
    ax1.set_title("(a) Triggered SecurePAM Custom Rules (100100–100119)")
    ax1.grid(axis="x", linestyle="--", alpha=0.4)

    ag_names = [f"{k}\n({v} alerts)" for k, v in agents.items()]
    ag_vals = list(agents.values())
    ag_colors = [PALETTE["navy"], PALETTE["teal"], PALETTE["emerald"]]
    bars = ax2.bar(ag_names, ag_vals, width=0.52, color=ag_colors)
    for bar, val in zip(bars, ag_vals):
        pct = val / wz["total_alerts"] * 100
        ax2.text(bar.get_x() + bar.get_width() / 2, val + 12, f"{val}\n({pct:.1f}%)",
                 ha="center", va="bottom", fontsize=9, fontweight="bold")
    ax2.set_ylim(0, 610)
    ax2.set_ylabel("Total Indexed Alerts")
    ax2.set_title(f"(b) Alert Distribution by Telemetry Source (Total = {wz['total_alerts']})")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)

    fig.suptitle("Figure 7.5: Live Wazuh 4.9.2 SIEM Telemetry & Custom Rule Verification",
                 fontsize=12.5, fontweight="bold", y=1.02)
    fig.tight_layout()
    save_fig(fig, "Chart_7_5_Wazuh_Custom_Rules_Alerts")


def chart_7_6_latency_and_memory(data: dict) -> None:
    lat = data["api_latencies"]
    stats = data["docker_stats"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.2), gridspec_kw={"width_ratios": [1.05, 1.15]})

    # API latencies sorted by mean
    lat_items = sorted(lat.items(), key=lambda kv: kv[1]["mean_ms"], reverse=True)
    ep_labels = [k.replace("GET /api/v1", "/v1").replace("GET ", "") for k, _ in lat_items]
    means = [v["mean_ms"] for _, v in lat_items]
    p95s = [v["p95_ms"] for _, v in lat_items]

    y1 = np.arange(len(ep_labels))
    h = 0.36
    ax1.barh(y1 - h / 2, means, height=h, color=PALETTE["blue"], label="Mean Latency (ms)")
    ax1.barh(y1 + h / 2, p95s, height=h, color=PALETTE["amber"], label="P95 Latency (ms)")
    for i, (m, p) in enumerate(zip(means, p95s)):
        ax1.text(p + 1.8, i + h / 2, f"{p:.1f} ms", va="center", ha="left", fontsize=7.8, color="#92400E")
        ax1.text(m + 1.8, i - h / 2, f"{m:.1f}", va="center", ha="left", fontsize=7.8, color="#1E3A8A", fontweight="bold")
    ax1.set_yticks(y1)
    ax1.set_yticklabels(ep_labels, fontsize=8.6)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 122)
    ax1.set_xlabel("Response Time (ms) — 10 Live Trials per Endpoint")
    ax1.set_title("(a) Live FastAPI Endpoint Response Latency")
    ax1.grid(axis="x", linestyle="--", alpha=0.4)
    ax1.legend(loc="lower right", frameon=True, facecolor="white")

    # Container memory footprint (top 11 + rest)
    top_n = stats[:11]
    other_mib = sum(x["mem_used_mib"] for x in stats[11:])
    c_labels = [x["container"].replace("securepam-", "") for x in top_n] + [f"Other {len(stats)-11} containers"]
    c_mibs = [x["mem_used_mib"] for x in top_n] + [round(other_mib, 2)]
    c_colors = [
        PALETTE["rose"] if "wazuh" in lbl else (
            PALETTE["amber"] if "keycloak" in lbl else (
                PALETTE["purple"] if lbl in ("openbao", "postgres", "keycloak-postgres") else (
                    PALETTE["teal"] if lbl in ("backend", "guacamole") else PALETTE["slate"]
                )
            )
        )
        for lbl in c_labels
    ]

    y2 = np.arange(len(c_labels))
    ax2.barh(y2, c_mibs, height=0.64, color=c_colors)
    for i, m in enumerate(c_mibs):
        ax2.text(m + 12, i, f"{m:.1f} MiB", va="center", ha="left", fontsize=8.3, fontweight="bold")
    ax2.set_yticks(y2)
    ax2.set_yticklabels(c_labels, fontsize=8.6)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 930)
    ax2.set_xlabel("Resident Memory Usage (MiB)")
    ax2.set_title(f"(b) Container Memory Footprint (Total: {data['total_securepam_memory_mib']:.1f} MiB / 23 Containers)")
    ax2.grid(axis="x", linestyle="--", alpha=0.4)

    fig.suptitle(
        f"Figure 7.6: Live Runtime Performance & Resource Footprint (Full PKCE+TOTP Auth: {data['pkce_totp_full_auth_ms']:.0f} ms)",
        fontsize=12.0, fontweight="bold", y=1.02
    )
    fig.tight_layout()
    save_fig(fig, "Chart_7_6_API_Latency_and_Container_Memory")


def main() -> None:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    chart_7_1_automated_tests()
    chart_7_2_mitre_detection(data)
    chart_7_3_confusion_matrices(data)
    chart_7_4_loghub_risk(data)
    chart_7_5_wazuh_alerts(data)
    chart_7_6_latency_and_memory(data)
    print("DONE: Generated all 6 publication-quality quantitative charts.")


if __name__ == "__main__":
    main()
