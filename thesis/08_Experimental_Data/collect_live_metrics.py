"""
Collect genuine, non-destructive live performance, resource utilization, and
benchmark measurements from the running SecurePAM stack for Chapter 7 & Charts.
Never prints secrets or modifies any SecurePAM state.
"""
from __future__ import annotations

import json
import statistics
import subprocess
import sys
import time
from pathlib import Path
import httpx

import os

sys.path.insert(0, os.environ.get("SECUREPAM_VERIFIER_DIR", "."))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from verify_phase8_9_personalized import load_personalized_passwords, pkce_login_with_code
from verify_phase10_11_live import BASE_API, load_env, load_totp_seeds, totp_code
import benchmark_datasets as bd

OUT_DIR = Path(r"D:\SecurePAM_Thesis\08_Experimental_Data")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def measure_docker_stats() -> list[dict]:
    out = subprocess.check_output(
        [
            "docker", "stats", "--no-stream", "--format",
            "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.PIDs}}",
        ],
        text=True,
    )
    rows = []
    for line in out.strip().splitlines():
        parts = line.split("|")
        if len(parts) == 5 and parts[0].startswith("securepam-"):
            mem_used_raw = parts[2].split("/")[0].strip()
            # Convert to MiB
            if mem_used_raw.endswith("GiB"):
                mem_mib = float(mem_used_raw[:-3]) * 1024.0
            elif mem_used_raw.endswith("MiB"):
                mem_mib = float(mem_used_raw[:-3])
            elif mem_used_raw.endswith("KiB"):
                mem_mib = float(mem_used_raw[:-3]) / 1024.0
            else:
                mem_mib = 0.0
            rows.append({
                "container": parts[0],
                "cpu_pct": float(parts[1].rstrip("%") or 0.0),
                "mem_usage_raw": parts[2].strip(),
                "mem_used_mib": round(mem_mib, 2),
                "mem_pct": float(parts[3].rstrip("%") or 0.0),
                "pids": int(parts[4] or 0),
            })
    return sorted(rows, key=lambda r: r["mem_used_mib"], reverse=True)


def measure_api_latencies(token: str) -> dict:
    endpoints = [
        ("GET /health", "http://localhost/health", False),
        ("GET /api/v1/auth/config", f"{BASE_API}/auth/config", False),
        ("GET /api/v1/auth/me", f"{BASE_API}/auth/me", True),
        ("GET /api/v1/dashboard/summary", f"{BASE_API}/dashboard/summary", True),
        ("GET /api/v1/assets", f"{BASE_API}/assets", True),
        ("GET /api/v1/applications", f"{BASE_API}/applications", True),
        ("GET /api/v1/policies", f"{BASE_API}/policies", True),
        ("GET /api/v1/audit/", f"{BASE_API}/audit/", True),
        ("GET /api/v1/recordings/", f"{BASE_API}/recordings/", True),
        ("GET /api/v1/asset-activity", f"{BASE_API}/asset-activity", True),
    ]
    results = {}
    hdr = {"Authorization": f"Bearer {token}"}
    with httpx.Client(timeout=20.0) as c:
        for label, url, need_auth in endpoints:
            samples = []
            # 1 warmup + 10 measured trials
            c.get(url, headers=hdr if need_auth else None)
            for _ in range(10):
                t0 = time.perf_counter()
                r = c.get(url, headers=hdr if need_auth else None)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                assert r.status_code == 200, f"{label} returned {r.status_code}"
                samples.append(dt_ms)
            samples_sorted = sorted(samples)
            results[label] = {
                "trials": 10,
                "min_ms": round(min(samples), 2),
                "mean_ms": round(statistics.mean(samples), 2),
                "median_ms": round(statistics.median(samples), 2),
                "p95_ms": round(samples_sorted[8], 2),
                "max_ms": round(max(samples), 2),
            }
    return results


def measure_wazuh_summary(env: dict[str, str]) -> dict:
    with httpx.Client(verify=False, timeout=15.0) as c:
        r = c.post(
            "https://127.0.0.1:19200/wazuh-alerts-*/_search",
            auth=(env.get("WAZUH_INDEXER_USER", "admin"), env["WAZUH_INDEXER_PASSWORD"]),
            json={
                "size": 0,
                "aggs": {
                    "rules": {"terms": {"field": "rule.id", "size": 50}},
                    "agents": {"terms": {"field": "agent.name", "size": 10}},
                },
            },
        )
        j = r.json()
        return {
            "total_alerts": j["hits"]["total"]["value"],
            "agents": {b["key"]: b["doc_count"] for b in j["aggregations"]["agents"]["buckets"]},
            "custom_rules_1001xx": {
                b["key"]: b["doc_count"]
                for b in j["aggregations"]["rules"]["buckets"]
                if str(b["key"]).startswith("1001")
            },
        }


def main() -> None:
    env = load_env()
    pws = load_personalized_passwords()
    seeds = load_totp_seeds()

    t0 = time.perf_counter()
    ok, tok, _ = pkce_login_with_code("tisha.admin", pws["tisha.admin"], totp_code(seeds["tisha.admin"]))
    pkce_totp_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    assert ok and tok

    data = {
        "measured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pkce_totp_full_auth_ms": pkce_totp_ms,
        "api_latencies": measure_api_latencies(tok),
        "docker_stats": measure_docker_stats(),
        "wazuh_live_summary": measure_wazuh_summary(env),
        "benchmarks": {
            "atomic_red_team": bd.benchmark_atomic_red_team(),
            "loghub_risk": bd.benchmark_loghub_risk_engine(),
        },
    }
    total_mem = round(sum(r["mem_used_mib"] for r in data["docker_stats"]), 2)
    data["total_securepam_memory_mib"] = total_mem
    data["container_count_measured"] = len(data["docker_stats"])

    out_file = OUT_DIR / "live_performance_and_resources.json"
    out_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"PASS Collected live metrics: {len(data['docker_stats'])} containers, total RAM={total_mem} MiB, PKCE+TOTP={pkce_totp_ms} ms, Wazuh alerts={data['wazuh_live_summary']['total_alerts']}")


if __name__ == "__main__":
    main()
