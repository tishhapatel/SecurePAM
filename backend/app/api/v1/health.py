"""
Health check endpoints — no authentication required.

Provides service health for:
- Application
- Database
- Redis
- IdP (Keycloak)
- Vault
- Gateway (Guacamole)
"""

import time
from typing import List

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.deps import get_current_active_user, get_db
from app.core.logging import get_logger
from app.schemas.common import DetailedHealthCheck, HealthCheck, LivenessCheck, ReadinessCheck, ServiceHealth

router = APIRouter(tags=["health"])
logger = get_logger(__name__)


@router.get("/health", response_model=HealthCheck)
async def health_check():
    """Basic health check — returns app status."""
    return HealthCheck(
        status="healthy",
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        dev_mode=settings.DEV_MODE,
    )


@router.get("/health/live", response_model=LivenessCheck)
async def liveness_check():
    """
    Liveness probe — only confirms the application process can respond.
    Deliberately checks NO dependencies (DB/Redis/etc). A failing dependency
    should surface via /health/ready, not cause an orchestrator to restart
    an otherwise-healthy process.
    """
    return LivenessCheck(status="alive")


@router.get("/health/ready", response_model=ReadinessCheck)
async def readiness_check(response: Response, db: AsyncSession = Depends(get_db)):
    """
    Readiness probe — verifies the dependencies required to actually serve
    traffic (PostgreSQL, Redis). Returns 503 when not ready so load
    balancers / orchestrators can route around this instance.
    """
    checks: List[ServiceHealth] = [await _check_database(db), await _check_redis()]
    ready = all(c.status == "healthy" for c in checks)

    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ReadinessCheck(status="ready" if ready else "not_ready", checks=checks)


@router.get("/health/detailed", response_model=DetailedHealthCheck)
async def detailed_health_check(
    db: AsyncSession = Depends(get_db),
    _: object = Depends(get_current_active_user),
):
    """Per-service status for signed-in users. Statuses: healthy, degraded,
    unhealthy, mock (a development stand-in is active), not_configured (the
    integration is not deployed). Only real failures degrade the overall status."""
    services: List[ServiceHealth] = []

    # Database
    db_health = await _check_database(db)
    services.append(db_health)

    # Redis
    redis_health = await _check_redis()
    services.append(redis_health)

    # IdP
    idp_health = await _check_idp()
    services.append(idp_health)

    # Vault
    vault_health = await _check_vault()
    services.append(vault_health)

    # Gateways (SSH, RDP, Isolated Browser, Standard Web Proxy)
    services.extend(await _check_gateways(db))

    # Recording storage
    services.append(_check_recording_storage())

    # SIEM / Wazuh split health (local sink, Wazuh API, Wazuh Indexer, active ingestion, summary)
    siem_checks = await _check_siem_bundle()
    services.extend(siem_checks)

    # Observability (Prometheus & Grafana)
    services.append(await _check_prometheus())
    services.append(await _check_grafana())

    # Overall status
    unhealthy = any(s.status == "unhealthy" for s in services)
    degraded = any(s.status == "degraded" for s in services)

    overall = "healthy"
    if unhealthy:
        overall = "unhealthy"
    elif degraded:
        overall = "degraded"

    return DetailedHealthCheck(
        status=overall,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        dev_mode=settings.DEV_MODE,
        services=services,
    )


def _log_unhealthy(service: str, exc: Exception) -> str:
    """Health endpoints are unauthenticated: log the real error server-side
    and return only a generic message (exception text can carry hostnames,
    usernames or driver internals)."""
    logger.warning("health_check_failed", service=service, error_type=type(exc).__name__, exc_info=True)
    return f"{service} unreachable"


async def _check_database(db: AsyncSession) -> ServiceHealth:
    """Check PostgreSQL connectivity."""
    try:
        start = time.monotonic()
        await db.execute(text("SELECT 1"))
        latency = (time.monotonic() - start) * 1000
        return ServiceHealth(
            service="database",
            status="healthy",
            latency_ms=round(latency, 2),
        )
    except Exception as e:
        return ServiceHealth(
            service="database",
            status="unhealthy",
            details=_log_unhealthy("database", e),
        )


async def _check_redis() -> ServiceHealth:
    """Check Redis connectivity."""
    try:
        import redis.asyncio as aioredis

        start = time.monotonic()
        r = aioredis.from_url(settings.REDIS_URL)
        await r.ping()
        await r.aclose()
        latency = (time.monotonic() - start) * 1000
        return ServiceHealth(
            service="redis",
            status="healthy",
            latency_ms=round(latency, 2),
        )
    except Exception as e:
        return ServiceHealth(
            service="redis",
            status="unhealthy",
            details=_log_unhealthy("redis", e),
        )


async def _check_idp() -> ServiceHealth:
    """DEV_MODE uses local development accounts; otherwise probe Keycloak's
    OIDC discovery document."""
    if settings.DEV_MODE:
        return ServiceHealth(
            service="identity_provider",
            status="mock",
            details="DEV_MODE: local development accounts; Keycloak not in use",
        )
    import httpx

    start = time.monotonic()
    try:
        base_url = (settings.KEYCLOAK_INTERNAL_URL or settings.KEYCLOAK_URL).rstrip("/")
        async with httpx.AsyncClient(timeout=3, trust_env=False) as client:
            response = await client.get(
                f"{base_url}/realms/{settings.KEYCLOAK_REALM}/.well-known/openid-configuration"
            )
        latency = round((time.monotonic() - start) * 1000, 2)
        if response.status_code == 200:
            return ServiceHealth(service="identity_provider", status="healthy", latency_ms=latency,
                                 details="Keycloak OIDC discovery reachable")
        return ServiceHealth(service="identity_provider", status="unhealthy", latency_ms=latency,
                             details=f"Keycloak discovery returned HTTP {response.status_code}")
    except httpx.HTTPError as exc:
        return ServiceHealth(service="identity_provider", status="unhealthy",
                             details=_log_unhealthy("identity_provider", exc))


async def _check_vault() -> ServiceHealth:
    """
    Check the configured secret provider. Reports reachability only: the
    detail strings come from ProviderHealth, which never includes the token
    or any secret value. The mock provider is healthy only in DEV_MODE —
    anywhere else it is reported degraded rather than passed off as real.
    """
    from app.secret_providers import get_secret_provider

    result = await get_secret_provider().health()
    if result.provider == "mock" and result.healthy and not settings.DEV_MODE:
        return ServiceHealth(service="vault", status="degraded", details="Mock secret provider active outside DEV_MODE")
    if result.provider == "mock":
        return ServiceHealth(service="vault", status="mock",
                             details="mock: in-memory development secrets; OpenBao not in use")
    return ServiceHealth(
        service="vault",
        status="healthy" if result.healthy else "unhealthy",
        latency_ms=result.latency_ms,
        details=f"{result.provider}: {result.detail}",
    )


async def _check_ssh_gateway(db: AsyncSession) -> ServiceHealth:
    """The SSH gateway runs inside the backend, so "healthy" must mean more
    than a configured path: the trusted host-key file has to parse and cover
    every enabled SSH target (anything uncovered is refused at connect time).
    Target reachability and credentials are only known when connecting."""
    import os

    import asyncssh
    from sqlalchemy import select

    from app.models.asset import Asset

    path = os.environ.get("SECUREPAM_KNOWN_HOSTS_PATH")
    if not path or not os.path.isfile(path):
        return ServiceHealth(service="gateway_ssh", status="not_configured",
                             details="No trusted host keys provisioned (SECUREPAM_KNOWN_HOSTS_PATH); SSH connections will be refused")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            known_hosts = asyncssh.import_known_hosts(handle.read())
    except Exception as exc:
        return ServiceHealth(service="gateway_ssh", status="unhealthy",
                             details=_log_unhealthy("gateway_ssh", exc))

    assets = (await db.execute(
        select(Asset).where(Asset.protocol == "SSH", Asset.enabled == True,  # noqa: E712
                            Asset.is_deleted == False)  # noqa: E712
    )).scalars().all()
    uncovered = [a.name for a in assets if not known_hosts.match(a.hostname, a.ip_address, a.port)[0]]
    if uncovered:
        return ServiceHealth(
            service="gateway_ssh", status="degraded",
            details=f"No trusted host key for {len(uncovered)} of {len(assets)} enabled SSH target(s): "
                    f"{', '.join(sorted(uncovered)[:5])}; connections to them are refused",
        )
    return ServiceHealth(
        service="gateway_ssh", status="healthy",
        details=f"Host keys verified for {len(assets)} enabled SSH target(s); target reachability is checked at connect time",
    )


async def _check_rdp_gateway() -> ServiceHealth:
    """Healthy only if guacd actually accepts a connection and recordings can be written."""
    from app.services.rdp_gateway import get_rdp_gateway, rdp_recording_writable

    if not settings.RDP_GATEWAY_ENABLED:
        return ServiceHealth(service="gateway_rdp", status="not_configured",
                             details="Guacamole (guacd) is not configured; RDP sessions cannot connect")
    gateway = get_rdp_gateway()
    start = time.monotonic()
    if not await gateway.available():
        return ServiceHealth(service="gateway_rdp", status="unhealthy",
                             details="guacd is configured but not reachable; RDP sessions cannot connect")
    latency = round((time.monotonic() - start) * 1000, 2)
    if not rdp_recording_writable():
        return ServiceHealth(service="gateway_rdp", status="degraded", latency_ms=latency,
                             details="guacd is reachable but RDP recording storage is not writable; "
                                     "sessions that require recording are refused")
    return ServiceHealth(service="gateway_rdp", status="healthy", latency_ms=latency,
                         details="guacd accepts connections and RDP recording storage is writable")


async def _check_gateways(db: AsyncSession) -> List[ServiceHealth]:
    """Report each session gateway by what is actually deployed."""
    return [
        await _check_ssh_gateway(db),
        await _check_rdp_gateway(),
        await _check_web_gateway(),
        _check_web_proxy_gateway(),
    ]


def _check_web_proxy_gateway() -> ServiceHealth:
    """Standard HTTP/WS reverse proxy (Application-ID SSRF/DNS-pinning relay)."""
    if not settings.WEB_PROXY_ENABLED:
        return ServiceHealth(
            service="gateway_web_proxy",
            status="not_configured",
            details="Standard web proxy (STANDARD_PROXY) disabled by configuration",
        )
    return ServiceHealth(
        service="gateway_web_proxy",
        status="healthy",
        details="STANDARD_PROXY IP-pinned HTTP/WebSocket relay enabled",
    )


async def _check_web_gateway() -> ServiceHealth:
    """Isolated-browser gateway: a real, bounded probe of the isolation daemon (see probe_isolation_daemon)."""
    from app.services.browser_isolation import probe_isolation_daemon

    result = await probe_isolation_daemon()
    return ServiceHealth(service="gateway_web", status=result.status, latency_ms=result.latency_ms,
                         details=result.details)


def _check_recording_storage() -> ServiceHealth:
    from app.services.terminal_recorder import storage_writable

    if storage_writable():
        return ServiceHealth(service="recording_storage", status="healthy",
                             details="Recording storage writable")
    return ServiceHealth(service="recording_storage", status="unhealthy",
                         details="Recording storage is not writable; sessions that require recording will be refused")


def _tls_verify_arg():
    """Return strict CA path if configured, otherwise True (never verify=False)."""
    return settings.WAZUH_CA_CERT.strip() if settings.WAZUH_CA_CERT and settings.WAZUH_CA_CERT.strip() else True


def _check_siem_sink() -> ServiceHealth:
    """Verify only that the local structured SIEM JSON file sink can be written."""
    import os

    if not settings.SIEM_EVENT_LOG_PATH:
        return ServiceHealth(
            service="siem_sink",
            status="not_configured",
            details="Local SIEM JSON sink path (SIEM_EVENT_LOG_PATH) is not configured",
        )
    path = settings.SIEM_EVENT_LOG_PATH
    parent = os.path.dirname(path) or "."
    try:
        os.makedirs(parent, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        os.close(fd)
        return ServiceHealth(
            service="siem_sink",
            status="healthy",
            details=f"Local SIEM JSON sink writable ({path})",
        )
    except OSError as exc:
        return ServiceHealth(
            service="siem_sink",
            status="unhealthy",
            details=f"Local SIEM sink not writable: {type(exc).__name__}",
        )


async def _check_wazuh_api() -> ServiceHealth:
    """Verify Wazuh Manager API with strict TLS validation (no verify=False)."""
    if not settings.WAZUH_ENABLED or not settings.WAZUH_URL:
        return ServiceHealth(
            service="wazuh_api",
            status="not_configured",
            details="Wazuh Manager API is disabled or WAZUH_URL is unset",
        )
    import httpx

    base = settings.WAZUH_URL.rstrip("/")
    start = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=4.0, verify=_tls_verify_arg(), trust_env=False) as client:
            if settings.WAZUH_USER and settings.WAZUH_PASSWORD:
                resp = await client.post(
                    f"{base}/security/user/authenticate",
                    auth=(settings.WAZUH_USER, settings.WAZUH_PASSWORD),
                )
            else:
                resp = await client.get(base)
        latency = round((time.monotonic() - start) * 1000, 2)
        if resp.status_code == 200:
            return ServiceHealth(
                service="wazuh_api",
                status="healthy",
                latency_ms=latency,
                details="Wazuh Manager API authenticated & TLS verified",
            )
        if resp.status_code in (401, 403):
            return ServiceHealth(
                service="wazuh_api",
                status="unhealthy",
                latency_ms=latency,
                details=f"Wazuh Manager API authentication rejected (HTTP {resp.status_code})",
            )
        return ServiceHealth(
            service="wazuh_api",
            status="unhealthy",
            latency_ms=latency,
            details=f"Wazuh Manager API returned HTTP {resp.status_code}",
        )
    except Exception as exc:
        return ServiceHealth(
            service="wazuh_api",
            status="unhealthy",
            details=_log_unhealthy("wazuh_api", exc),
        )


async def _check_wazuh_indexer() -> ServiceHealth:
    """Verify Wazuh Indexer cluster health with strict TLS verification."""
    if not settings.WAZUH_INDEXER_URL:
        return ServiceHealth(
            service="wazuh_indexer",
            status="not_configured",
            details="Wazuh Indexer URL (WAZUH_INDEXER_URL) is not configured",
        )
    import httpx

    base = settings.WAZUH_INDEXER_URL.rstrip("/")
    auth = None
    pw = settings.WAZUH_INDEXER_PASSWORD.get_secret_value()
    if settings.WAZUH_INDEXER_USER and pw:
        auth = (settings.WAZUH_INDEXER_USER, pw)
    start = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=4.0, verify=_tls_verify_arg(), trust_env=False) as client:
            resp = await client.get(f"{base}/_cluster/health", auth=auth)
        latency = round((time.monotonic() - start) * 1000, 2)
        if resp.status_code == 200:
            cluster_status = (resp.json() or {}).get("status", "unknown")
            if cluster_status in ("green", "yellow"):
                return ServiceHealth(
                    service="wazuh_indexer",
                    status="healthy",
                    latency_ms=latency,
                    details=f"Wazuh Indexer cluster {cluster_status}",
                )
            return ServiceHealth(
                service="wazuh_indexer",
                status="degraded",
                latency_ms=latency,
                details=f"Wazuh Indexer cluster status: {cluster_status}",
            )
        return ServiceHealth(
            service="wazuh_indexer",
            status="unhealthy",
            latency_ms=latency,
            details=f"Wazuh Indexer returned HTTP {resp.status_code}",
        )
    except Exception as exc:
        return ServiceHealth(
            service="wazuh_indexer",
            status="unhealthy",
            details=_log_unhealthy("wazuh_indexer", exc),
        )


async def _check_wazuh_ingestion(sink: ServiceHealth, api: ServiceHealth, indexer: ServiceHealth) -> ServiceHealth:
    """Verify end-to-end Wazuh ingestion readiness (sink + API + indexed alerts)."""
    if not settings.WAZUH_ENABLED and not settings.WAZUH_INDEXER_URL:
        return ServiceHealth(
            service="wazuh_ingestion",
            status="not_configured",
            details="Wazuh SIEM collection/indexing not enabled",
        )
    if sink.status != "healthy" or api.status != "healthy":
        return ServiceHealth(
            service="wazuh_ingestion",
            status="unhealthy" if api.status == "unhealthy" else "degraded",
            details="Wazuh ingestion incomplete: local JSON sink and Wazuh Manager API must both be healthy",
        )
    if indexer.status == "healthy" and settings.WAZUH_INDEXER_URL:
        import httpx

        base = settings.WAZUH_INDEXER_URL.rstrip("/")
        pw = settings.WAZUH_INDEXER_PASSWORD.get_secret_value()
        auth = (settings.WAZUH_INDEXER_USER, pw) if (settings.WAZUH_INDEXER_USER and pw) else None
        try:
            async with httpx.AsyncClient(timeout=4.0, verify=_tls_verify_arg(), trust_env=False) as client:
                resp = await client.get(f"{base}/wazuh-alerts-*/_count", auth=auth)
            if resp.status_code == 200:
                cnt = int((resp.json() or {}).get("count", 0))
                if cnt > 0:
                    return ServiceHealth(
                        service="wazuh_ingestion",
                        status="healthy",
                        details=f"Active Wazuh ingestion verified ({cnt} indexed alerts)",
                    )
                return ServiceHealth(
                    service="wazuh_ingestion",
                    status="degraded",
                    details="Wazuh pipeline reachable, 0 alerts indexed so far",
                )
        except Exception as exc:
            return ServiceHealth(
                service="wazuh_ingestion",
                status="unhealthy",
                details=_log_unhealthy("wazuh_ingestion", exc),
            )
    return ServiceHealth(
        service="wazuh_ingestion",
        status="degraded",
        details="Wazuh API reachable, but Indexer verification is incomplete",
    )


async def _check_siem_bundle() -> List[ServiceHealth]:
    """Return split SIEM/Wazuh checks plus truthful overall 'siem' status."""
    sink = _check_siem_sink()
    api = await _check_wazuh_api()
    indexer = await _check_wazuh_indexer()
    ingestion = await _check_wazuh_ingestion(sink, api, indexer)

    if not settings.WAZUH_ENABLED and not settings.SIEM_EVENT_LOG_PATH:
        summary = ServiceHealth(
            service="siem",
            status="not_configured",
            details="Neither Wazuh SIEM nor local SIEM sink is configured",
        )
    elif not settings.WAZUH_ENABLED:
        # Local writable sink alone is NOT full SIEM / Wazuh operational status.
        summary = ServiceHealth(
            service="siem",
            status="degraded" if sink.status == "healthy" else sink.status,
            details="Local JSON sink active only; Wazuh SIEM integration is disabled",
        )
    elif api.status == "healthy" and sink.status == "healthy" and indexer.status in ("healthy", "not_configured"):
        summary = ServiceHealth(
            service="siem",
            status="healthy" if ingestion.status == "healthy" else ingestion.status,
            latency_ms=api.latency_ms,
            details=ingestion.details,
        )
    else:
        summary = ServiceHealth(
            service="siem",
            status="unhealthy" if ("unhealthy" in (sink.status, api.status, indexer.status)) else "degraded",
            latency_ms=api.latency_ms,
            details=f"sink={sink.status}, wazuh_api={api.status}, indexer={indexer.status}",
        )

    return [summary, sink, api, indexer, ingestion]


def _check_siem() -> ServiceHealth:
    """Synchronous summary check helper (local sink fallback when Wazuh disabled)."""
    sink = _check_siem_sink()
    if not settings.WAZUH_ENABLED and not settings.SIEM_EVENT_LOG_PATH:
        return ServiceHealth(service="siem", status="not_configured", details="No SIEM sink or Wazuh endpoint configured")
    if not settings.WAZUH_ENABLED:
        return ServiceHealth(
            service="siem",
            status="degraded" if sink.status == "healthy" else sink.status,
            details="Local JSON sink only; Wazuh SIEM not enabled",
        )
    return sink


async def _check_prometheus() -> ServiceHealth:
    if not settings.PROMETHEUS_URL:
        return ServiceHealth(service="prometheus", status="not_configured", details="PROMETHEUS_URL not configured")
    import httpx

    start = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
            resp = await client.get(f"{settings.PROMETHEUS_URL.rstrip('/')}/-/healthy")
        latency = round((time.monotonic() - start) * 1000, 2)
        if resp.status_code == 200:
            return ServiceHealth(service="prometheus", status="healthy", latency_ms=latency, details="Prometheus healthy")
        return ServiceHealth(service="prometheus", status="unhealthy", latency_ms=latency, details=f"HTTP {resp.status_code}")
    except Exception as exc:
        return ServiceHealth(service="prometheus", status="unhealthy", details=_log_unhealthy("prometheus", exc))


async def _check_grafana() -> ServiceHealth:
    if not settings.GRAFANA_URL:
        return ServiceHealth(service="grafana", status="not_configured", details="GRAFANA_URL not configured")
    import httpx

    start = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
            resp = await client.get(f"{settings.GRAFANA_URL.rstrip('/')}/api/health")
        latency = round((time.monotonic() - start) * 1000, 2)
        if resp.status_code == 200:
            return ServiceHealth(service="grafana", status="healthy", latency_ms=latency, details="Grafana healthy")
        return ServiceHealth(service="grafana", status="unhealthy", latency_ms=latency, details=f"HTTP {resp.status_code}")
    except Exception as exc:
        return ServiceHealth(service="grafana", status="unhealthy", details=_log_unhealthy("grafana", exc))
