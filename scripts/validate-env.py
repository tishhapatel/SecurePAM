"""Validate SecurePAM .env configuration before starting Docker Compose."""

import argparse
import sys
from pathlib import Path

REQUIRED_BASE = [
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
    "REDIS_PASSWORD",
    "KEYCLOAK_ADMIN_PASSWORD",
    "KEYCLOAK_DB_PASSWORD",
    "SECRET_KEY",
]
REQUIRED_PROD = [
    "KEYCLOAK_WEBHOOK_SECRET",
    "GRAFANA_ADMIN_PASSWORD",
    "WAZUH_PASSWORD",
    "WAZUH_INDEXER_PASSWORD",
]
PLACEHOLDER_VALUES = {
    "change-this",
    "change-this-in-production",
    "change-this-redis-password",
    "change-this-to-a-secure-random-string-in-production",
    "SET_LOCALLY_AFTER_ROTATION",
}


def parse_env(env_path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip()
    return vals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate SecurePAM .env configuration.")
    parser.add_argument(
        "--env-file",
        default=None,
        help="Path to .env file (defaults to <repo-root>/.env)",
    )
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parents[1]
    env_path = Path(args.env_file) if args.env_file else (root / ".env")
    if not env_path.exists():
        print(f"ERROR: Missing {env_path}. Run scripts/bootstrap-env.ps1 (or .sh) first.")
        return 1

    vals = parse_env(env_path)

    missing = [k for k in REQUIRED_BASE if not vals.get(k)]
    env_mode = vals.get("ENVIRONMENT", "development").strip().lower()
    if env_mode == "production":
        missing.extend([k for k in REQUIRED_PROD if not vals.get(k)])
        if vals.get("DEV_MODE", "").lower() == "true":
            print("ERROR: DEV_MODE=true is prohibited when ENVIRONMENT=production.")
            return 1
        if vals.get("SECRET_PROVIDER", "mock").lower() != "openbao":
            print("ERROR: SECRET_PROVIDER=openbao is required in production.")
            return 1
        if vals.get("RDP_IGNORE_CERT", "").lower() == "true":
            print("ERROR: RDP_IGNORE_CERT=true is prohibited in production.")
            return 1
        for key in ("SECRET_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD", "KEYCLOAK_DB_PASSWORD"):
            if vals.get(key) in PLACEHOLDER_VALUES or (key == "SECRET_KEY" and len(vals.get(key, "")) < 32):
                print(f"ERROR: {key} must not use a placeholder value in production.")
                return 1

    if missing:
        print(f"ERROR: Missing required keys in {env_path}: {', '.join(missing)}")
        return 1

    print(
        f"OK: Validated {env_path} ({len(vals)} keys, "
        f"ENVIRONMENT={env_mode}, DEV_MODE={vals.get('DEV_MODE', 'true')})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
