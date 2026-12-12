"""
AccessDecisionService — the one place the full access-request workflow
runs:

  1. Authenticate (done by the caller, before this service is invoked)
  2. Load + validate the target (exists, enabled, exactly one of
     asset_id/application_id, protocol matches the target's own protocol)
  3. Load the target's policy (if any)
  4. Evaluate policy (app/policies/evaluator.py)
  5. Evaluate risk (app/risk/engine.py) — kept separate from policy on
     purpose; this service is what combines them
  6. Apply the decision matrix (policy denies -> DENIED, always; CRITICAL
     risk -> DENIED without a policy, else elevated APPROVAL_REQUIRED;
     HIGH -> always APPROVAL_REQUIRED; LOW/MEDIUM -> whatever the policy
     says)
  7. Persist the AccessRequest (+ RiskEvent, + Approval if one is needed)
  8. Write every audit event the decision implies

None of this is duplicated in app/api/v1/access_requests.py — the route
only translates HTTP <-> this service's calls and exceptions.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Set, Union
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import write_audit_log
from app.core.config import settings
from app.core.security import generate_request_number
from app.models.access_request import AccessRequest
from app.models.application import Application
from app.models.approval import Approval
from app.models.asset import Asset
from app.models.audit import RiskEvent
from app.models.policy import Policy
from app.models.user import User
from app.policies import PolicyDecision, PolicyEvaluator
from app.risk import RiskConfiguration, RiskContext, RiskResult, evaluate_risk, load_risk_configuration
from app.services.jit_service import JITService
from app.services.notification_service import notify_role_holders, notify_user, portal_url

# How long a request sits in the approval queue before it lapses on its
# own if nobody acts on it. Project-specific constant, not derived from
# anything external.
APPROVAL_EXPIRY_HOURS = 24

ALLOWED_TRANSITIONS: Dict[str, Set[str]] = {
    "PENDING": {"APPROVAL_REQUIRED", "APPROVED", "DENIED", "CANCELLED", "EXPIRED"},
    "APPROVAL_REQUIRED": {"APPROVED", "REJECTED", "EXPIRED", "CANCELLED"},
    "APPROVED": {"ACTIVE", "EXPIRED"},
    "ACTIVE": {"EXPIRED"},
    "REJECTED": set(),
    "DENIED": set(),
    "CANCELLED": set(),
    "EXPIRED": set(),
}


class InvalidTargetError(ValueError):
    """Structurally invalid request (bad target/protocol/XOR) — route maps this to 422."""


class InvalidTransitionError(Exception):
    """Disallowed status transition — route maps this to 409."""

    def __init__(self, current: str, attempted: str):
        self.current = current
        self.attempted = attempted
        super().__init__(f"Cannot transition from {current} to {attempted}")


class SelfApprovalError(Exception):
    """A requester tried to approve/reject their own request — route maps this to 403."""


def check_transition(current_status: str, new_status: str) -> None:
    if new_status not in ALLOWED_TRANSITIONS.get(current_status, set()):
        raise InvalidTransitionError(current_status, new_status)


def _target_type(asset_id: Optional[UUID]) -> str:
    return "asset" if asset_id else "application"


class AccessDecisionService:
    def __init__(self, risk_configuration: Optional[RiskConfiguration] = None):
        self._policy_evaluator = PolicyEvaluator()
        self._jit = JITService()
        self._explicit_risk_config = risk_configuration is not None
        self._risk_configuration = risk_configuration or RiskConfiguration.from_settings(settings)

    # --- target loading / validation ---

    async def _load_target(
        self, db: AsyncSession, asset_id: Optional[UUID], application_id: Optional[UUID]
    ) -> Union[Asset, Application]:
        if bool(asset_id) == bool(application_id):
            raise InvalidTargetError("Exactly one of asset_id or application_id must be provided.")

        if asset_id:
            result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.is_deleted == False))
            target: Optional[Union[Asset, Application]] = result.scalar_one_or_none()
            if target is None:
                raise InvalidTargetError("Asset not found.")
        else:
            result = await db.execute(
                select(Application).where(Application.id == application_id, Application.is_deleted == False)
            )
            target = result.scalar_one_or_none()
            if target is None:
                raise InvalidTargetError("Application not found.")

        if not target.enabled:
            raise InvalidTargetError("This target is disabled and cannot be requested.")

        return target

    async def _load_policy(self, db: AsyncSession, policy_id: Optional[UUID]) -> Optional[Policy]:
        if not policy_id:
            return None
        result = await db.execute(select(Policy).where(Policy.id == policy_id, Policy.is_deleted == False))
        return result.scalar_one_or_none()

    # --- the decision matrix (Phase 4 spec, section 6) ---

    def _decide(self, policy_decision: PolicyDecision, risk_result: RiskResult) -> tuple[str, list[str]]:
        """Returns (final_status, decision_reasons). Policy is authoritative
        for an explicit deny; risk can only ESCALATE scrutiny, never
        silently grant access a policy didn't already permit."""
        if not policy_decision.allowed:
            return "DENIED", ["Policy denies this request"]

        if risk_result.level == "CRITICAL":
            if policy_decision.policy_id is None:
                return "DENIED", ["Risk level CRITICAL and no policy is assigned to vouch for this target"]
            return "APPROVAL_REQUIRED", ["Risk level CRITICAL requires elevated (human) approval"]

        if risk_result.level == "HIGH":
            return "APPROVAL_REQUIRED", ["Risk level HIGH always requires approval, regardless of policy"]

        # LOW / MEDIUM: fully policy-dependent.
        if policy_decision.approval_required or not policy_decision.auto_approve:
            return "APPROVAL_REQUIRED", [f"Risk level {risk_result.level}; policy requires human approval"]
        return "APPROVED", [f"Risk level {risk_result.level} and policy permits automatic approval"]

    # --- create ---

    async def create_request(
        self,
        db: AsyncSession,
        *,
        requester: User,
        asset_id: Optional[UUID],
        application_id: Optional[UUID],
        protocol: str,
        reason: str,
        requested_duration: int,
        source_ip: Optional[str],
        user_agent: Optional[str],
        now: Optional[datetime] = None,
    ) -> AccessRequest:
        """`now` is injectable (tests only — the API route never passes it)
        so time-dependent factors (business hours) can be tested
        deterministically instead of depending on wall-clock time at
        test-run time. Defaults to the real current time in production."""
        target = await self._load_target(db, asset_id, application_id)

        if protocol != target.protocol:
            raise InvalidTargetError(
                f"Protocol '{protocol}' does not match this target's configured protocol ('{target.protocol}')."
            )

        policy = await self._load_policy(db, target.policy_id)
        now = now or datetime.now(timezone.utc)

        policy_decision = self._policy_evaluator.evaluate_access(
            user=requester, target=target, policy=policy, protocol=protocol,
            requested_duration=requested_duration, now=now,
        )

        prior_count = await db.scalar(
            select(func.count()).select_from(AccessRequest).where(AccessRequest.user_id == requester.id)
        )
        risk_config = (
            self._risk_configuration
            if self._explicit_risk_config
            else await load_risk_configuration(db, self._risk_configuration)
        )
        risk_result = evaluate_risk(
            user=requester, target=target, requested_duration=requested_duration,
            context=RiskContext(now=now, source_ip=source_ip, prior_request_count=prior_count),
            configuration=risk_config,
        )

        final_status, decision_reasons = self._decide(policy_decision, risk_result)

        access_request = AccessRequest(
            request_number=generate_request_number(),
            user_id=requester.id,
            asset_id=asset_id,
            application_id=application_id,
            protocol=protocol,
            reason=reason,
            requested_duration=requested_duration,
            status=final_status,
            risk_score=risk_result.score,
            risk_level=risk_result.level,
            risk_factors=risk_result.to_dict()["factors"],
            policy_decision=policy_decision.to_dict(),
            policy_id=policy_decision.policy_id,
            approval_required=(final_status == "APPROVAL_REQUIRED"),
            jit_required=policy_decision.jit_required,
            mfa_required=policy_decision.mfa_required,
            recording_required=policy_decision.recording_required,
            source_ip=source_ip,
            user_agent=user_agent,
        )

        if final_status == "APPROVAL_REQUIRED":
            access_request.expires_at = now + timedelta(hours=APPROVAL_EXPIRY_HOURS)
        else:
            access_request.decided_at = now  # automatic decision — decided_by stays null

        db.add(access_request)
        await db.flush()

        db.add(RiskEvent(
            request_id=access_request.id,
            user_id=requester.id,
            risk_score=risk_result.score,
            risk_level=risk_result.level,
            risk_factors=risk_result.to_dict()["factors"],
            evaluated_at=now,
        ))

        audit_kwargs = dict(
            target_type=_target_type(asset_id),
            target_id=str(asset_id or application_id),
            request_id=access_request.id,
            source_ip=source_ip,
        )
        await write_audit_log(
            db, actor=requester, action="ACCESS_REQUEST_CREATED", result="SUCCESS", severity="INFO",
            metadata={"protocol": protocol, "requested_duration": requested_duration}, **audit_kwargs,
        )
        await write_audit_log(
            db, actor=requester, action="POLICY_EVALUATED",
            result="SUCCESS" if policy_decision.allowed else "DENIED", severity="INFO",
            metadata={"policy_id": policy_decision.to_dict()["policy_id"], "reasons": policy_decision.reasons},
            **audit_kwargs,
        )
        await write_audit_log(
            db, actor=requester, action="RISK_EVALUATED", result="SUCCESS", severity="INFO",
            metadata={"score": risk_result.score, "level": risk_result.level}, **audit_kwargs,
        )

        if final_status == "DENIED":
            await write_audit_log(
                db, actor=requester, action="ACCESS_DENIED", result="DENIED", severity="HIGH",
                metadata={"reasons": decision_reasons}, **audit_kwargs,
            )
            target_label = target.name if target else str(asset_id or application_id)
            await notify_role_holders(
                db,
                role_names=("ADMIN", "AUDITOR"),
                title=f"Security Alert: Access Denied ({access_request.request_number})",
                message=(
                    f"Access request {access_request.request_number} by {requester.username} "
                    f"for {target_label} ({protocol}) was DENIED (risk: {risk_result.level})."
                ),
                notification_type="SECURITY_ALERT",
                severity="HIGH",
                reference_type="access_request",
                reference_id=access_request.id,
                send_email=True,
                email_subject=f"SecurePAM | Security Alert: Access Denied ({access_request.request_number})",
                email_body_builder=(
                    "Dear {display_name},\n\n"
                    "A high-severity access denial event has occurred in SecurePAM.\n\n"
                    f"Request ID:       {access_request.request_number}\n"
                    f"Requesting user:  {requester.username}\n"
                    f"Target:           {target_label} ({protocol})\n"
                    f"Risk level:       {risk_result.level}\n"
                    f"Reason:           {'; '.join(decision_reasons) or 'Policy denial'}\n\n"
                    f"Review audit logs (authentication required):\n{portal_url('/audit')}\n\n"
                    "Regards,\n"
                    "SecurePAM Security\n"
                    "Risk-Adaptive Privileged Access Management Platform\n"
                ),
                dedup_key=f"access_denied:{access_request.id}",
            )
        elif final_status == "APPROVAL_REQUIRED":
            db.add(Approval(request_id=access_request.id, status="PENDING"))
            await write_audit_log(
                db, actor=requester, action="APPROVAL_REQUESTED", result="SUCCESS", severity="MEDIUM",
                metadata={"reasons": decision_reasons}, **audit_kwargs,
            )
            target_label = target.name if target else str(asset_id or application_id)
            await notify_role_holders(
                db,
                role_names=("APPROVER",),
                exclude_user_id=requester.id,
                title=f"Approval Required: {access_request.request_number}",
                message=f"{requester.username} requested {protocol} access to {target_label} ({requested_duration}m, risk {risk_result.level}).",
                notification_type="APPROVAL",
                severity="HIGH" if risk_result.level in ("HIGH", "CRITICAL") else "MEDIUM",
                reference_type="access_request",
                reference_id=access_request.id,
                send_email=True,
                email_subject=f"SecurePAM | Approval Required: {access_request.request_number}",
                email_body_builder=(
                    "Dear {display_name},\n\n"
                    "A privileged access request requires your review and approval.\n\n"
                    f"Request ID:         {access_request.request_number}\n"
                    f"Requesting user:    {requester.username}\n"
                    f"Target name:        {target_label} ({protocol})\n"
                    f"Requested duration: {requested_duration} minutes\n"
                    f"Evaluated risk:     {risk_result.level} (score {risk_result.score})\n"
                    f"Justification:      {reason}\n\n"
                    "Sign in to the authenticated SecurePAM Approvals page to approve or reject:\n"
                    f"{portal_url('/approvals')}\n\n"
                    "Note: Approval can only be completed inside the authenticated SecurePAM portal.\n\n"
                    "Regards,\n"
                    "SecurePAM Security\n"
                    "Risk-Adaptive Privileged Access Management Platform\n"
                ),
                dedup_key=f"approval_req:{access_request.id}",
            )
        elif final_status == "APPROVED":
            await write_audit_log(
                db, actor=requester, action="ACCESS_ALLOWED", result="SUCCESS", severity="INFO",
                metadata={"reasons": decision_reasons}, **audit_kwargs,
            )
            jit = await self._jit.grant(
                db, request_id=access_request.id, user_id=requester.id, asset_id=asset_id,
                application_id=application_id, protocol=protocol,
                duration_minutes=policy_decision.max_duration, created_by=None,
            )
            access_request.status = "ACTIVE"
            await write_audit_log(
                db, actor=requester, action="JIT_GRANTED", result="SUCCESS", severity="INFO",
                metadata={"expires_at": jit.expires_at.isoformat(), "duration_minutes": policy_decision.max_duration},
                **audit_kwargs,
            )

        await db.commit()
        await db.refresh(access_request)
        return access_request

    # --- cancel ---

    async def cancel_request(self, db: AsyncSession, access_request: AccessRequest, actor: User) -> AccessRequest:
        bind = db.get_bind()
        is_pg = bind is not None and bind.dialect.name == "postgresql"
        req_stmt = (
            select(AccessRequest)
            .where(AccessRequest.id == access_request.id)
            .execution_options(populate_existing=True)
        )
        if is_pg:
            req_stmt = req_stmt.with_for_update()
        locked_req = (await db.execute(req_stmt)).scalar_one()
        check_transition(locked_req.status, "CANCELLED")
        locked_req.status = "CANCELLED"

        # Cancel any pending approval rows atomically under the same lock
        app_stmt = (
            select(Approval)
            .where(Approval.request_id == locked_req.id, Approval.status == "PENDING")
            .execution_options(populate_existing=True)
        )
        if is_pg:
            app_stmt = app_stmt.with_for_update()
        for pending_app in (await db.execute(app_stmt)).scalars().all():
            pending_app.status = "CANCELLED"
            pending_app.decided_at = datetime.now(timezone.utc)

        await write_audit_log(
            db, actor=actor, action="ACCESS_REQUEST_CANCELLED",
            target_type=_target_type(locked_req.asset_id), target_id=str(locked_req.asset_id or locked_req.application_id),
            request_id=locked_req.id, result="SUCCESS", severity="INFO",
        )
        await db.commit()
        await db.refresh(locked_req)
        return locked_req

    # --- approve / reject ---

    async def approve(
        self, db: AsyncSession, *, approval: Approval, access_request: AccessRequest,
        approver: User, comment: Optional[str], source_ip: Optional[str],
    ) -> AccessRequest:
        # Lock AccessRequest first, then Approval (consistent lock order prevents deadlocks).
        bind = db.get_bind()
        is_pg = bind is not None and bind.dialect.name == "postgresql"
        req_stmt = (
            select(AccessRequest)
            .where(AccessRequest.id == access_request.id)
            .execution_options(populate_existing=True)
        )
        app_stmt = (
            select(Approval)
            .where(Approval.id == approval.id)
            .execution_options(populate_existing=True)
        )
        if is_pg:
            req_stmt = req_stmt.with_for_update()
            app_stmt = app_stmt.with_for_update()

        locked_req = (await db.execute(req_stmt)).scalar_one()
        locked_app = (await db.execute(app_stmt)).scalar_one()

        if locked_app.status != "PENDING":
            raise InvalidTransitionError(locked_app.status, "APPROVED")

        now = datetime.now(timezone.utc)

        # A request cannot be approved after its approval deadline.
        if locked_req.expires_at is not None:
            deadline = locked_req.expires_at
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)
            if deadline <= now:
                raise InvalidTransitionError(
                    locked_req.status, "EXPIRED"
                )

        if approver.id == locked_req.user_id:
            raise SelfApprovalError(
                "A requester cannot approve their own access request."
            )

        check_transition(locked_req.status, "APPROVED")

        locked_app.status = "APPROVED"
        locked_app.approver_id = approver.id
        locked_app.comment = comment
        locked_app.decided_at = now
        locked_app.source_ip = source_ip

        locked_req.status = "APPROVED"
        locked_req.decided_at = now
        locked_req.decided_by = approver.id
        await db.flush()

        audit_kwargs = dict(
            target_type=_target_type(locked_req.asset_id),
            target_id=str(
                locked_req.asset_id or locked_req.application_id
            ),
            request_id=locked_req.id,
            source_ip=source_ip,
        )
        await write_audit_log(
            db, actor=approver, action="APPROVAL_GRANTED",
            result="SUCCESS", severity="INFO",
            metadata={"comment": comment}, **audit_kwargs,
        )

        duration = locked_req.requested_duration
        if (
            locked_req.policy_decision
            and locked_req.policy_decision.get("max_duration") is not None
        ):
            duration = min(
                duration,
                locked_req.policy_decision["max_duration"],
            )

        jit = await self._jit.grant(
            db,
            request_id=locked_req.id,
            user_id=locked_req.user_id,
            asset_id=locked_req.asset_id,
            application_id=locked_req.application_id,
            protocol=locked_req.protocol,
            duration_minutes=duration,
            created_by=approver.id,
        )

        locked_req.status = "ACTIVE"
        await write_audit_log(
            db, actor=approver, action="JIT_GRANTED",
            result="SUCCESS", severity="INFO",
            metadata={
                "expires_at": jit.expires_at.isoformat(),
                "duration_minutes": duration,
            },
            **audit_kwargs,
        )
        await notify_user(
            db,
            user_id=locked_req.user_id,
            title=f"Access Approved: {locked_req.request_number}",
            message=f"Your {locked_req.protocol} request was approved by {approver.username}. JIT grant valid for {duration}m.",
            notification_type="APPROVAL",
            severity="INFO",
            reference_type="access_request",
            reference_id=locked_req.id,
            send_email=True,
            email_subject=f"SecurePAM | Access Approved: {locked_req.request_number}",
            email_body=(
                f"Dear Operator,\n\n"
                f"Your privileged access request has been APPROVED.\n\n"
                f"Request reference:  {locked_req.request_number}\n"
                f"Decision:           APPROVED by {approver.username}\n"
                f"Protocol:           {locked_req.protocol}\n"
                f"Approved duration:  {duration} minutes\n"
                f"Expires at (UTC):   {jit.expires_at.isoformat()}\n\n"
                f"Launch your authorized session inside SecurePAM:\n{portal_url('/sessions')}\n\n"
                "Regards,\n"
                "SecurePAM Security\n"
                "Risk-Adaptive Privileged Access Management Platform\n"
            ),
            dedup_key=f"approved:{locked_req.id}",
        )

        await db.commit()
        await db.refresh(locked_req)
        return locked_req


    async def reject(
        self, db: AsyncSession, *, approval: Approval, access_request: AccessRequest,
        approver: User, comment: str, source_ip: Optional[str],
    ) -> AccessRequest:
        bind = db.get_bind()
        is_pg = bind is not None and bind.dialect.name == "postgresql"
        req_stmt = (
            select(AccessRequest)
            .where(AccessRequest.id == access_request.id)
            .execution_options(populate_existing=True)
        )
        app_stmt = (
            select(Approval)
            .where(Approval.id == approval.id)
            .execution_options(populate_existing=True)
        )
        if is_pg:
            req_stmt = req_stmt.with_for_update()
            app_stmt = app_stmt.with_for_update()

        locked_req = (await db.execute(req_stmt)).scalar_one()
        locked_app = (await db.execute(app_stmt)).scalar_one()

        if locked_app.status != "PENDING":
            raise InvalidTransitionError(locked_app.status, "REJECTED")

        now = datetime.now(timezone.utc)

        # An expired request cannot receive a new approval decision.
        if locked_req.expires_at is not None:
            deadline = locked_req.expires_at
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)
            if deadline <= now:
                raise InvalidTransitionError(
                    locked_req.status, "EXPIRED"
                )

        if approver.id == locked_req.user_id:
            raise SelfApprovalError(
                "A requester cannot reject their own access request."
            )

        check_transition(locked_req.status, "REJECTED")

        locked_app.status = "REJECTED"
        locked_app.approver_id = approver.id
        locked_app.comment = comment
        locked_app.decided_at = now
        locked_app.source_ip = source_ip

        locked_req.status = "REJECTED"
        locked_req.decided_at = now
        locked_req.decided_by = approver.id

        await write_audit_log(
            db, actor=approver, action="APPROVAL_REJECTED",
            target_type=_target_type(locked_req.asset_id),
            target_id=str(
                locked_req.asset_id or locked_req.application_id
            ),
            request_id=locked_req.id,
            source_ip=source_ip,
            result="DENIED",
            severity="MEDIUM",
            metadata={"comment": comment},
        )
        await notify_user(
            db,
            user_id=locked_req.user_id,
            title=f"Access Rejected: {locked_req.request_number}",
            message=f"Your {locked_req.protocol} request was rejected by {approver.username}.",
            notification_type="APPROVAL",
            severity="MEDIUM",
            reference_type="access_request",
            reference_id=locked_req.id,
            send_email=True,
            email_subject=f"SecurePAM | Access Rejected: {locked_req.request_number}",
            email_body=(
                f"Dear Operator,\n\n"
                f"Your privileged access request has been REJECTED.\n\n"
                f"Request reference:  {locked_req.request_number}\n"
                f"Decision:           REJECTED by {approver.username}\n"
                f"Protocol:           {locked_req.protocol}\n"
                f"Approver comment:   {comment}\n\n"
                f"View request history inside SecurePAM:\n{portal_url('/access-requests')}\n\n"
                "Regards,\n"
                "SecurePAM Security\n"
                "Risk-Adaptive Privileged Access Management Platform\n"
            ),
            dedup_key=f"rejected:{locked_req.id}",
        )

        await db.commit()
        await db.refresh(locked_req)
        return locked_req
