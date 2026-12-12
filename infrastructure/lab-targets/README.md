# SecurePAM Laboratory Targets

Lightweight, reproducible laboratory targets isolated from the public internet (published on `127.0.0.1` only and attached to the private Docker network for gateway access).

## Services

| Service | Hostname (Docker) | Localhost Port | Protocol | Default Account |
| --- | --- | --- | --- | --- |
| `lab-ssh-target` | `lab-ssh-target` | `127.0.0.1:2222` | SSH | `pam_lab` |
| `lab-desktop-target` | `lab-desktop-target` | `127.0.0.1:3389` | RDP (XRDP) | `ubuntu` |
| `lab-web-target` | `lab-web-target` | `127.0.0.1:8088` | HTTP + WS | `opsadmin` |

> Note: For Windows Server / Windows Pro RDP testing with NLA and Sysmon, use `scripts/windows-target-setup.ps1` on a licensed Windows Pro/Enterprise or Windows Server evaluation VM. `lab-desktop-target` provides an additional lightweight XRDP target on Windows 11 Home hosts where native Windows RDP hosting is unavailable.

## Quick Start

1. Generate target secrets (already handled by `scripts/bootstrap-env.ps1` / `.sh`):
   ```bash
   ./scripts/bootstrap-env.sh
   ```
2. Start the lab targets after the SecurePAM core network exists:
   ```bash
   docker compose -f infrastructure/lab-targets/compose.yml up -d --build
   ```
