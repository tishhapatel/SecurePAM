"""
Genuine Credential Rotation Service — updates BOTH the actual target host and OpenBao atomically.

Never performs vault-only rotation:
  1. Acquires a per-credential distributed lock (Redis NX EX + local asyncio lock).
  2. Refuses rotation if conflicting active sessions exist (unless explicitly allowed by policy).
  3. Retrieves the current credential from OpenBao.
  4. Generates a cryptographically strong replacement password (or validates admin-supplied password).
  5. Changes the password on the real target host (Linux SSH via AsyncSSH + host-key verification).
  6. Verifies authentication to the target using the NEW password.
  7. Updates OpenBao with KV v2 CAS (version check) and verifies read-back in constant time.
  8. Recovery handling: if OpenBao update fails AFTER the target password changed, attempts
     target rollback to the old password; if rollback fails, QUARANTINES the VaultRef so no
     further sessions launch until an administrator reconciles the inconsistency.
  9. Unsupported protocols (e.g., Windows RDP without configured HTTPS WinRM remoting) are
     explicitly rejected with HTTP 501 rather than silently creating vault-target drift.

Passwords (old or new) are NEVER logged, returned in HTTP responses, or written to audit metadata.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import AsyncIterator, Callable, Dict, Optional
from uuid import UUID

import asyncssh
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import write_audit_log
from app.core.config import settings
from app.models.asset import Asset
from app.models.session import Session
from app.models.user import User
from app.models.vault_ref import VaultRef
from app.secret_providers import (
    SecretProviderError,
    get_secret_provider,
)
from app.secret_providers.writer import CredentialWriterNotConfigured, get_credential_writer
from app.services.jit_service import LIVE_SESSION_STATUSES

logger = logging.getLogger("securepam.rotation")

_LOCAL_LOCKS: Dict[str, asyncio.Lock] = {}


class RotationError(Exception):
    def __init__(
        self,
        code: str,
        detail: str,
        http_status: int = 500,
        *,
        quarantined: bool = False,
        rolled_back: bool = False,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail
        self.http_status = http_status
        self.quarantined = quarantined
        self.rolled_back = rolled_back

    def body(self) -> dict:
        return {
            "error_code": self.code,
            "detail": self.detail,
            "quarantined": self.quarantined,
            "rolled_back": self.rolled_back,
        }


@dataclass
class RotationResult:
    asset_id: UUID
    vault_path: str
    version: int
    username: str
    rotated_at: datetime
    rotation_status: str = "ACTIVE"


def generate_strong_password(length: int = 24) -> str:
    """Generate a cryptographically random password meeting Linux/PAM complexity rules."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#%^+_-=."
    all_chars = upper + lower + digits + symbols
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ] + [secrets.choice(all_chars) for _ in range(max(12, length) - 4)]
    # Fisher-Yates shuffle with secrets.randbelow
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


@asynccontextmanager
async def _rotation_lock(ref_id: UUID, ttl_seconds: int = 120) -> AsyncIterator[None]:
    """Acquire a per-credential rotation lock (Redis NX + in-process asyncio.Lock)."""
    key = f"securepam:rot_lock:{ref_id}"
    local_lock = _LOCAL_LOCKS.setdefault(key, asyncio.Lock())
    if local_lock.locked():
        raise RotationError("ROTATION_IN_PROGRESS", "A rotation is already running for this credential.", 409)

    token = secrets.token_hex(16)
    redis_client = None
    redis_acquired = False

    async with local_lock:
        try:
            redis_client = aioredis.from_url(
                settings.REDIS_URL, decode_responses=True, socket_connect_timeout=2, socket_timeout=2
            )
            redis_acquired = bool(await redis_client.set(key, token, ex=ttl_seconds, nx=True))
            if not redis_acquired:
                raise RotationError("ROTATION_IN_PROGRESS", "A rotation is already running for this credential.", 409)
        except RotationError:
            if redis_client:
                await redis_client.aclose()
            raise
        except Exception:
            # In isolated unit tests without Redis, local asyncio.Lock still serializes in-process callers.
            if redis_client:
                try:
                    await redis_client.aclose()
                except Exception:
                    pass
                redis_client = None

        try:
            yield
        finally:
            if redis_client and redis_acquired:
                try:
                    # Atomic compare-and-delete so we never release another owner's lock
                    await redis_client.eval(
                        "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
                        1,
                        key,
                        token,
                    )
                except Exception:
                    pass
                finally:
                    await redis_client.aclose()


def _known_hosts_path() -> str:
    env_path = os.getenv("SECUREPAM_KNOWN_HOSTS_PATH", "/data/ssh/known_hosts")
    if Path(env_path).is_file():
        return env_path
    raise RotationError(
        "SSH_KNOWN_HOSTS_MISSING",
        "Strict SSH host-key verification file (SECUREPAM_KNOWN_HOSTS_PATH) is missing.",
        503,
    )


async def default_ssh_password_changer(
    *,
    hostname: str,
    port: int,
    username: str,
    old_password: str,
    new_password: str,
) -> None:
    """Change the account password on the actual Linux SSH target and verify new login."""
    known_hosts = _known_hosts_path()
    try:
        async with asyncssh.connect(
            host=hostname,
            port=port,
            username=username,
            password=old_password,
            known_hosts=known_hosts,
            connect_timeout=10,
            login_timeout=15,
            preferred_auth=["password", "keyboard-interactive"],
        ) as conn:
            # Interactive `passwd` works for non-root lab accounts without requiring sudo.
            proc = await conn.run(
                "passwd",
                input=f"{old_password}\n{new_password}\n{new_password}\n",
                timeout=15,
                check=False,
            )
            if proc.exit_status != 0:
                raise RotationError(
                    "TARGET_PASSWORD_CHANGE_FAILED",
                    f"Target host rejected password update (exit status {proc.exit_status}).",
                    502,
                )
    except RotationError:
        raise
    except asyncssh.HostKeyNotVerifiable:
        raise RotationError("SSH_HOST_KEY_MISMATCH", "Target SSH host key failed verification.", 502) from None
    except asyncssh.PermissionDenied:
        raise RotationError("TARGET_AUTH_FAILED", "Current vault credential failed SSH authentication on target.", 502) from None
    except (OSError, asyncssh.Error):
        raise RotationError("TARGET_UNREACHABLE", "Could not reach SSH target to rotate password.", 502) from None


async def default_ssh_auth_verifier(
    *,
    hostname: str,
    port: int,
    username: str,
    password: str,
) -> bool:
    """Verify a fresh SSH login succeeds with the newly rotated password."""
    known_hosts = _known_hosts_path()
    try:
        async with asyncssh.connect(
            host=hostname,
            port=port,
            username=username,
            password=password,
            known_hosts=known_hosts,
            connect_timeout=10,
            login_timeout=15,
            preferred_auth=["password", "keyboard-interactive"],
        ) as conn:
            res = await conn.run("id -un", timeout=10, check=False)
            return res.exit_status == 0
    except (OSError, asyncssh.Error):
        return False


class CredentialRotationService:
    def __init__(
        self,
        *,
        ssh_changer: Callable = default_ssh_password_changer,
        ssh_verifier: Callable = default_ssh_auth_verifier,
    ) -> None:
        self._ssh_changer = ssh_changer
        self._ssh_verifier = ssh_verifier

    async def rotate_asset_credential(
        self,
        db: AsyncSession,
        *,
        asset: Asset,
        actor: Optional[User],
        source_ip: Optional[str] = None,
        explicit_password: Optional[str] = None,
        allow_with_active_sessions: bool = False,
        trigger: str = "MANUAL",
    ) -> RotationResult:
        # 1. Verify protocol support — NEVER do vault-only rotation!
        if asset.protocol == "RDP":
            raise RotationError(
                "WINDOWS_ROTATION_UNSUPPORTED",
                "Windows target credential rotation requires configured HTTPS WinRM/PowerShell remoting; "
                "vault-only rotation is disabled to prevent vault-target drift.",
                501,
            )
        if asset.protocol != "SSH":
            raise RotationError(
                "PROTOCOL_ROTATION_UNSUPPORTED",
                f"Automated target credential rotation is not supported for protocol {asset.protocol}.",
                501,
            )

        ref = (
            await db.execute(
                select(VaultRef).where(VaultRef.asset_id == asset.id, VaultRef.is_active == True)  # noqa: E712
            )
        ).scalars().first()
        if ref is None:
            raise RotationError("NO_ACTIVE_CREDENTIAL", "No active credential reference exists for this asset.", 404)
        if ref.secret_type != "PASSWORD":
            raise RotationError(
                "SECRET_TYPE_ROTATION_UNSUPPORTED",
                f"Automated password rotation only supports PASSWORD references (found {ref.secret_type}).",
                501,
            )
        if ref.quarantined or ref.rotation_status == "QUARANTINED":
            raise RotationError(
                "CREDENTIAL_QUARANTINED",
                "This credential is quarantined due to a previous partial rotation failure. "
                "Reconcile it manually with PUT /assets/{asset_id}/credential.",
                409,
                quarantined=True,
            )

        try:
            writer = get_credential_writer()
        except CredentialWriterNotConfigured as exc:
            raise RotationError("WRITER_NOT_CONFIGURED", str(exc), 503) from None

        async with _rotation_lock(ref.id):
            # 2. Check for conflicting active sessions
            if not allow_with_active_sessions:
                active_sess = (
                    await db.execute(
                        select(Session.id).where(
                            Session.asset_id == asset.id,
                            Session.status.in_(LIVE_SESSION_STATUSES),
                        )
                    )
                ).first()
                if active_sess is not None:
                    raise RotationError(
                        "ACTIVE_SESSIONS_CONFLICT",
                        "Cannot rotate credential while active privileged sessions are connected to this asset.",
                        409,
                    )

            # 3. Read current credential from OpenBao
            provider = get_secret_provider()
            try:
                current_rec = await provider.read_secret(ref.vault_path, version=ref.secret_version)
            except SecretProviderError as exc:
                raise RotationError("VAULT_READ_FAILED", f"Could not retrieve current credential: {exc.code}", 503) from None

            old_password = current_rec.data.get("password")
            username = current_rec.data.get("username") or ref.username
            if not isinstance(old_password, str) or not old_password or not isinstance(username, str) or not username:
                raise RotationError("MALFORMED_CREDENTIAL", "Stored credential lacks username or password.", 502)

            new_password = explicit_password if explicit_password else generate_strong_password(24)
            if hmac.compare_digest(old_password.encode(), new_password.encode()):
                raise RotationError("PASSWORD_UNCHANGED", "New password must differ from current password.", 422)

            ref.rotation_status = "ROTATING"
            await db.flush()

            target_changed = False
            try:
                # 4. Change password on the REAL target host
                await self._ssh_changer(
                    hostname=asset.ip_address or asset.hostname,
                    port=asset.port,
                    username=username,
                    old_password=old_password,
                    new_password=new_password,
                )
                target_changed = True

                # 5. Verify fresh authentication with NEW password
                verified_target = await self._ssh_verifier(
                    hostname=asset.ip_address or asset.hostname,
                    port=asset.port,
                    username=username,
                    password=new_password,
                )
                if not verified_target:
                    raise RotationError(
                        "TARGET_VERIFICATION_FAILED",
                        "Target host password change completed, but verification login with the new password failed.",
                        502,
                    )

                # 6. Update OpenBao with CAS version guard
                new_version = await writer.write(
                    ref.vault_path,
                    {"username": username, "password": new_password, "secret_type": ref.secret_type},
                    cas=current_rec.version,
                )

                # 7. Verify OpenBao read-back matches in constant time
                verify_rec = await provider.read_secret(ref.vault_path, version=new_version)
                stored = verify_rec.data.get("password")
                if not isinstance(stored, str) or not hmac.compare_digest(stored.encode(), new_password.encode()):
                    raise RotationError("VAULT_VERIFY_FAILED", "OpenBao read-back verification failed after write.", 502)
                del verify_rec, stored

                now = datetime.now(timezone.utc)
                ref.last_rotated = now
                ref.rotation_status = "ACTIVE"
                ref.rotation_error = None
                ref.quarantined = False
                ref.secret_version = None  # read latest verified version
                await db.flush()

                await write_audit_log(
                    db,
                    actor=actor,
                    action="CREDENTIAL_ROTATED",
                    target_type="asset",
                    target_id=str(asset.id),
                    source_ip=source_ip,
                    result="SUCCESS",
                    severity="HIGH",
                    metadata={
                        "secret_reference": ref.vault_path,
                        "version": new_version,
                        "previous_version": current_rec.version,
                        "trigger": trigger,
                        "target_verified": True,
                    },
                )
                await db.commit()
                return RotationResult(
                    asset_id=asset.id,
                    vault_path=ref.vault_path,
                    version=new_version,
                    username=username,
                    rotated_at=now,
                )

            except Exception as exc:
                err_code = exc.code if isinstance(exc, RotationError) else "ROTATION_ERROR"
                err_detail = exc.detail if isinstance(exc, RotationError) else "Credential rotation failed."
                http_code = exc.http_status if isinstance(exc, RotationError) else 502

                rolled_back = False
                quarantined = False

                if target_changed:
                    # Target already has new_password while OpenBao failed -> attempt safe rollback!
                    try:
                        await self._ssh_changer(
                            hostname=asset.ip_address or asset.hostname,
                            port=asset.port,
                            username=username,
                            old_password=new_password,
                            new_password=old_password,
                        )
                        rolled_back = await self._ssh_verifier(
                            hostname=asset.ip_address or asset.hostname,
                            port=asset.port,
                            username=username,
                            password=old_password,
                        )
                    except Exception:
                        rolled_back = False

                    if rolled_back:
                        ref.rotation_status = "FAILED"
                        ref.rotation_error = f"{err_code}:ROLLED_BACK"
                    else:
                        # Cannot guarantee target & vault match -> QUARANTINE immediately!
                        quarantined = True
                        ref.quarantined = True
                        ref.rotation_status = "QUARANTINED"
                        ref.rotation_error = f"{err_code}:ROLLBACK_FAILED"
                else:
                    ref.rotation_status = "FAILED"
                    ref.rotation_error = err_code

                await write_audit_log(
                    db,
                    actor=actor,
                    action="CREDENTIAL_QUARANTINED" if quarantined else "CREDENTIAL_ROTATION_FAILED",
                    target_type="asset",
                    target_id=str(asset.id),
                    source_ip=source_ip,
                    result="FAILURE",
                    severity="CRITICAL" if quarantined else "HIGH",
                    metadata={
                        "secret_reference": ref.vault_path,
                        "error_code": err_code,
                        "target_changed": target_changed,
                        "rolled_back": rolled_back,
                        "quarantined": quarantined,
                        "trigger": trigger,
                    },
                )
                await db.commit()
                raise RotationError(
                    "CREDENTIAL_QUARANTINED" if quarantined else err_code,
                    (
                        "Vault update failed after target password changed and rollback did not succeed. "
                        "Credential has been quarantined; no sessions can launch until reconciled."
                        if quarantined
                        else err_detail
                    ),
                    http_code,
                    quarantined=quarantined,
                    rolled_back=rolled_back,
                ) from None
            finally:
                del old_password, new_password


async def reconcile_scheduled_rotations(
    db: AsyncSession,
    *,
    now: Optional[datetime] = None,
    service: Optional[CredentialRotationService] = None,
) -> Dict[str, int]:
    """Rotate active, non-quarantined SSH credentials whose rotation_interval_days has elapsed."""
    now = now or datetime.now(timezone.utc)
    svc = service or CredentialRotationService()
    stats = {"due": 0, "rotated": 0, "skipped_active_session": 0, "failed": 0}

    refs = (
        await db.execute(
            select(VaultRef).where(
                VaultRef.is_active == True,  # noqa: E712
                VaultRef.quarantined == False,  # noqa: E712
                VaultRef.rotation_interval_days.is_not(None),
                VaultRef.asset_id.is_not(None),
            )
        )
    ).scalars().all()

    for ref in refs:
        if not ref.rotation_interval_days or ref.rotation_interval_days <= 0:
            continue
        baseline = ref.last_rotated or ref.created_at
        if baseline and (baseline + timedelta(days=ref.rotation_interval_days)) > now:
            continue
        asset = await db.get(Asset, ref.asset_id)
        if asset is None or asset.is_deleted or not asset.enabled or asset.protocol != "SSH":
            continue
        stats["due"] += 1
        try:
            await svc.rotate_asset_credential(db, asset=asset, actor=None, trigger="SCHEDULED")
            stats["rotated"] += 1
        except RotationError as exc:
            if exc.code == "ACTIVE_SESSIONS_CONFLICT":
                stats["skipped_active_session"] += 1
            else:
                stats["failed"] += 1
                logger.warning("scheduled_rotation_failed", extra={"asset_id": str(asset.id), "code": exc.code})
    return stats
