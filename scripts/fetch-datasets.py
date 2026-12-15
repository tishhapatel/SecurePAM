#!/usr/bin/env python3
"""
Download authentic, open-license public cybersecurity datasets for SecurePAM
detection engineering and empirical M.Tech evaluation, saving SHA-256 provenance
in datasets/MANIFEST.json.

Sources:
  1. Red Canary Atomic Red Team (Apache-2.0): MITRE ATT&CK Linux privileged command tests
  2. LogPAI Loghub (MIT): Real production OpenSSH & Linux PAM authentication logs
"""
import hashlib
import json
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DS_DIR = ROOT / "datasets"

ATOMIC_TECHNIQUES = [
    "T1003.008",  # OS Credential Dumping: /etc/passwd and /etc/shadow
    "T1548.001",  # Abuse Elevation Control Mechanism: Setuid and Setgid
    "T1548.003",  # Abuse Elevation Control Mechanism: Sudo and Sudo Caching
    "T1098.004",  # Account Manipulation: SSH Authorized Keys
    "T1070.003",  # Indicator Removal: Clear Command History
    "T1070.004",  # Indicator Removal: File Deletion (logs / artifacts)
    "T1059.004",  # Command and Scripting Interpreter: Unix Shell
    "T1053.003",  # Scheduled Task/Job: Cron
    "T1136.001",  # Create Account: Local Account
    "T1543.002",  # Create or Modify System Process: Systemd Service
]

LOGHUB_FILES = [
    ("OpenSSH/OpenSSH_2k.log", "loghub/OpenSSH_2k.log"),
    ("OpenSSH/OpenSSH_2k.log_structured.csv", "loghub/OpenSSH_2k.log_structured.csv"),
    ("Linux/Linux_2k.log", "loghub/Linux_2k.log"),
    ("Linux/Linux_2k.log_structured.csv", "loghub/Linux_2k.log_structured.csv"),
]


def fetch(url: str, dest: Path) -> dict:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "SecurePAM-Research-Fetcher/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()
    dest.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    print(f"OK {dest.relative_to(ROOT)} ({len(data)} bytes, sha256={sha[:12]}...)")
    return {
        "path": str(dest.relative_to(ROOT)).replace("\\", "/"),
        "source_url": url,
        "bytes": len(data),
        "sha256": sha,
    }


def main() -> None:
    manifest = {
        "downloaded_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "datasets": {
            "atomic_red_team_linux": {
                "name": "Red Canary Atomic Red Team (MITRE ATT&CK Linux Techniques)",
                "license": "Apache-2.0",
                "repository": "https://github.com/redcanaryco/atomic-red-team",
                "files": [],
            },
            "loghub_auth": {
                "name": "LogPAI Loghub (OpenSSH & Linux PAM Real Server Logs)",
                "license": "MIT",
                "repository": "https://github.com/logpai/loghub",
                "citation": "Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. IEEE ISSRE, 2023.",
                "files": [],
            },
        },
    }

    for tech in ATOMIC_TECHNIQUES:
        url = f"https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/{tech}/{tech}.yaml"
        dest = DS_DIR / "atomic-red-team" / f"{tech}.yaml"
        try:
            manifest["datasets"]["atomic_red_team_linux"]["files"].append(fetch(url, dest))
        except Exception as exc:
            print(f"WARN skipped {tech}: {exc}")

    for rel_url, rel_dest in LOGHUB_FILES:
        url = f"https://raw.githubusercontent.com/logpai/loghub/master/{rel_url}"
        dest = DS_DIR / rel_dest
        manifest["datasets"]["loghub_auth"]["files"].append(fetch(url, dest))

    manifest_path = DS_DIR / "MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {manifest_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
