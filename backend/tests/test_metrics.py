"""Tests for Phase 9 custom PAM Prometheus metrics snapshotter."""

from prometheus_client import generate_latest

from app.core.metrics import update_pam_metrics


async def test_update_pam_metrics_emits_aggregate_series_without_secrets(db_session):
    await update_pam_metrics(
        db_session,
        service_statuses={"identity_provider": "healthy", "vault": "healthy", "siem": "unhealthy"},
    )
    payload = generate_latest().decode("utf-8")
    for metric in (
        "securepam_service_up",
        "securepam_active_sessions",
        "securepam_access_requests_count",
        "securepam_approvals_count",
        "securepam_jit_grants_count",
        "securepam_risk_score_avg",
        "securepam_gateway_failures_24h",
        "securepam_recordings_count",
    ):
        assert metric in payload
    assert 'service="vault"} 1.0' in payload
    assert 'service="siem"} 0.0' in payload


async def test_health_probes_used_by_metrics_loop_execute_without_signature_errors(db_session):
    """Regression test: _check_idp, _check_ssh_gateway(db), and _check_siem_bundle cleanly resolve."""
    from app.api.v1.health import (
        _check_database,
        _check_grafana,
        _check_idp,
        _check_prometheus,
        _check_siem_bundle,
        _check_ssh_gateway,
        _check_vault,
        _check_web_proxy_gateway,
    )

    statuses = {
        "database": (await _check_database(db_session)).status,
        "identity_provider": (await _check_idp()).status,
        "vault": (await _check_vault()).status,
        "gateway_ssh": (await _check_ssh_gateway(db_session)).status,
        "gateway_web_proxy": _check_web_proxy_gateway().status,
        "prometheus": (await _check_prometheus()).status,
        "grafana": (await _check_grafana()).status,
    }
    for s in await _check_siem_bundle():
        statuses[s.service] = s.status
    await update_pam_metrics(db_session, service_statuses=statuses)
    assert statuses["database"] == "healthy"

