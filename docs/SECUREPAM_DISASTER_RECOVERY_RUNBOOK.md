# SecurePAM — Disaster Recovery & Operational Runbook

## 1. Recovery Objectives

- **Control Plane Database (`securepam`):** RPO <= 15 minutes (scheduled `pg_dump` / WAL snapshots), RTO <= 30 minutes.
- **Secrets Engine (OpenBao):** RPO <= 24 hours (encrypted persistent file-storage archive or Raft snapshot), RTO <= 15 minutes.
- **Recordings & Audit Logs:** RPO <= 1 hour (encrypted volume backups + independent audit integrity checkpoint archive).

## 2. Emergency Session & Grant Containment

If compromise or credential exposure is suspected:

1. Revoke the affected JIT grant (`POST /api/v1/jit-grants/{id}/revoke`) or terminate all active sessions for the user (`POST /api/v1/users/{id}/sessions/terminate-all`).
2. Deactivate the compromised target (`PATCH /api/v1/assets/{id}` or `/api/v1/applications/{id}` with `{"enabled": false}`), which immediately tears down live gateway connections and revokes active grants.
3. Rotate the affected target credential through the live rotation endpoint (`POST /api/v1/assets/{id}/credentials/rotate`) so both the target host and OpenBao are updated atomically.
4. Verify audit chain integrity (`GET /api/v1/audit/integrity/verify`).

## 3. PostgreSQL Backup & Restore

Use the repository's encrypted backup and restore scripts:

### Windows PowerShell
```powershell
.\scripts\backup-db.ps1
# Restore into an isolated verification database (never overwrite production blindly):
.\scripts\restore-db.ps1 -BackupFile .\backups\<timestamp>\securepam-db.dump -TargetDb securepam_restore_drill
```

### Linux / WSL2 Bash
```bash
./scripts/backup-db.sh
./scripts/restore-db.sh ./backups/<timestamp>/securepam-db.dump securepam_restore_drill
```

## 4. OpenBao Persistent Storage Backup & Recovery

1. Store Shamir unseal keys (`3 shares, threshold 2`) offline across separate custodians. Never commit unseal keys or root tokens to Git.
2. Back up persistent OpenBao storage:
   ```powershell
   .\scripts\backup-openbao.ps1
   ```
   ```bash
   ./scripts/backup-openbao.sh
   ```
3. Restore OpenBao storage and unseal manually:
   ```powershell
   .\scripts\restore-openbao.ps1 -BackupFile .\backups\<timestamp>\openbao-data.tar.gz
   .\scripts\unseal-openbao.ps1
   ```
4. Re-issue or rotate restricted service tokens / AppRole SecretIDs immediately after recovery and verify `/health/detailed` reports `vault: healthy`.

## 5. Keycloak & Gateway Recovery

- **Keycloak:** Restore the `keycloak_postgres_data` volume. Never overwrite an initialized realm (`infrastructure/keycloak/realm-import/securepam-realm.json` imports only on a fresh database). Re-run `scripts/provision-keycloak-lab.py` if laboratory users or client secrets need synchronization.
- **Guacamole / Browser Isolation / NGINX:** All three data-plane services are stateless apart from the recording volume (`recording_data`) and TLS certificates. Restart cleanly with `docker compose up -d`.
- **Grafana & Prometheus:** Dashboards and datasources are provisioned from `infrastructure/grafana/provisioning/` and `infrastructure/prometheus/`; back up `grafana_data` for custom alert/user state.

## 6. Observed Limitations

- Single-node Docker Compose deployment has no automatic multi-host failover.
- Local file-backed OpenBao requires manual Shamir unseal (or custodian-provided unseal keys) if `openbao_runtime/init-keys.json` is stored offline.
- Restore drills must verify consistency between `vault_credential_refs` in PostgreSQL and KV v2 paths in OpenBao before resuming session launches.
