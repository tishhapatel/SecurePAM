"""
Identity provider abstraction.

SecurePAM separates two concerns that must never be merged:

  1. AUTHENTICATION / IDENTITY — "who is this?"
     Provided today by DevTokenValidator (DEV_MODE local JWTs) and, later,
     by OIDCTokenValidator (Keycloak). This layer answers only "who is this
     person" and hands back claims from the token. Nothing more.

  2. AUTHORIZATION — "what can they do?"
     Always decided by SecurePAM's own RBAC tables (roles, permissions,
     user_roles) via app.core.deps.PermissionChecker / RoleChecker, looked
     up against the LOCAL User row after identity has been resolved.

A TokenValidator implementation must never be trusted for role/permission
decisions — `TokenIdentity.token_roles` is informational only (useful for
auditing "what did the IdP claim"), and is NOT consulted by any
authorization check in this codebase. When Keycloak/OIDC replaces DevAuth,
only a new TokenValidator needs to be written; app.core.deps and every
permission-gated route stay unchanged.
"""

from dataclasses import dataclass, field
import time
from typing import List, Optional, Protocol

_PHISHING_RESISTANT_AMR = frozenset({"hwk", "webauthn", "fido"})
_STRONG_MFA_AMR_VALUES = frozenset({"otp", "totp", "mfa", "hwk", "swk", "webauthn", "fido"})
_EMAIL_OTP_AMR_VALUES = frozenset({"email_otp"})
_MFA_AMR_VALUES = _STRONG_MFA_AMR_VALUES | _EMAIL_OTP_AMR_VALUES
_MFA_ACR_VALUES = frozenset({"mfa", "aal2", "aal3", "urn:keycloak:acr:mfa", "gold", "silver", "2", "3"})


@dataclass(frozen=True)
class TokenIdentity:
    """Claims extracted from a validated token, not yet resolved to a local User."""

    subject: str
    email: Optional[str] = None
    name: Optional[str] = None
    # Roles claimed BY THE TOKEN/IdP. Informational only — never used for
    # authorization decisions. SecurePAM's local RBAC is the sole source of
    # truth for what a user can do.
    token_roles: List[str] = field(default_factory=list)
    acr: Optional[str] = None
    amr: List[str] = field(default_factory=list)
    auth_time: Optional[int] = None
    preferred_username: Optional[str] = None


def classify_auth_assurance(identity: Optional[TokenIdentity]) -> str:
    """Distinguish authentication assurance levels: PHISHING_RESISTANT, TOTP, EMAIL_OTP, or PASSWORD_ONLY.

    Email OTP is explicitly separated from stronger authenticators and is never
    classified as phishing-resistant.
    """
    if identity is None:
        return "PASSWORD_ONLY"
    amr_lower = {a.strip().lower() for a in identity.amr if isinstance(a, str) and a.strip()}
    acr_lower = (identity.acr or "").strip().lower()
    if amr_lower & _PHISHING_RESISTANT_AMR:
        return "PHISHING_RESISTANT"
    if (amr_lower & _STRONG_MFA_AMR_VALUES) or (acr_lower in _MFA_ACR_VALUES):
        return "TOTP"
    if amr_lower & _EMAIL_OTP_AMR_VALUES:
        return "EMAIL_OTP"
    return "PASSWORD_ONLY"


def is_step_up_mfa_satisfied(
    identity: Optional[TokenIdentity],
    *,
    max_age_seconds: int = 0,
    now: Optional[int] = None,
    require_strong_mfa: bool = False,
) -> bool:
    """Verify token carries MFA assurance claims and satisfies optional auth_time freshness."""
    if identity is None:
        return False
    assurance = classify_auth_assurance(identity)
    if require_strong_mfa:
        has_mfa = assurance in ("PHISHING_RESISTANT", "TOTP")
    else:
        has_mfa = assurance in ("PHISHING_RESISTANT", "TOTP", "EMAIL_OTP")
    if not has_mfa:
        return False
    if max_age_seconds > 0 and identity.auth_time is not None:
        current_ts = int(time.time()) if now is None else now
        if current_ts - identity.auth_time > max_age_seconds:
            return False
    return True


class InvalidTokenError(Exception):
    """Raised by a TokenValidator when a token is missing, malformed, or expired."""


class TokenValidator(Protocol):
    """Strategy interface for validating a bearer token into a TokenIdentity."""

    def validate(self, token: str) -> TokenIdentity:
        ...
