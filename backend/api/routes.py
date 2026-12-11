"""
PhishGuard AI — Flask REST API Blueprint (v1)
==============================================

Provides:
- ``GET  /api/v1/health``
- ``POST /api/v1/scan``
- ``GET  /api/v1/history``
- ``DELETE /api/v1/history``
"""

from __future__ import annotations

import hmac
from functools import wraps

from flask import Blueprint, Response, current_app, jsonify, request, session

from api.schemas import (
    ErrorResponse,
    HealthResponse,
    InvestigationReport,
    ScanHistoryEntry,
)
from services.investigation import export_report_markdown


api_v1 = Blueprint("api_v1", __name__, url_prefix="/api/v1")


def require_auth(fn):
    """Require valid ``Authorization: Bearer <token>`` header."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if (
            session.get("dashboard_authenticated") is True
            and str(current_app.config.get("FLASK_ENV", "development")).lower() != "production"
            and not request.headers.get("Authorization")
        ):
            return fn(*args, **kwargs)

        expected = current_app.config.get("API_AUTH_TOKEN", "")
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            err = ErrorResponse(
                error="unauthorized",
                message="Missing or malformed Authorization Bearer token.",
                status_code=401,
            )
            return jsonify(err.to_dict()), 401

        provided = auth_header[len("Bearer "):].strip()
        if not expected or not hmac.compare_digest(provided, expected):
            err = ErrorResponse(
                error="unauthorized",
                message="Invalid API authentication token.",
                status_code=401,
            )
            return jsonify(err.to_dict()), 401

        return fn(*args, **kwargs)

    return wrapper


@api_v1.route("/session", methods=["POST"])
def bootstrap_local_session():
    """
    Establish a signed HttpOnly dashboard session cookie for local loopback
    development origins without exposing API_AUTH_TOKEN to browser JS.
    Disabled in production deployments.
    """
    if str(current_app.config.get("FLASK_ENV", "development")).lower() == "production":
        err = ErrorResponse(
            error="forbidden",
            message="Automatic session bootstrap is disabled in production.",
            status_code=403,
        )
        return jsonify(err.to_dict()), 403

    remote = (request.remote_addr or "").strip()
    if remote not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        err = ErrorResponse(
            error="forbidden",
            message="Automatic session bootstrap is restricted to local loopback requests.",
            status_code=403,
        )
        return jsonify(err.to_dict()), 403

    session["dashboard_authenticated"] = True
    return jsonify({"authenticated": True}), 200


@api_v1.route("/health", methods=["GET"])
def health():
    """Return service readiness, loaded model version, and TI status."""
    predictor = current_app.extensions["predictor"]
    inv_service = current_app.extensions.get("investigation_service")
    threat_cache = current_app.extensions.get("threat_cache")
    model_loaded = bool(predictor and predictor.is_loaded)
    model_version = predictor.model_version if model_loaded else "none"

    cache_mode = threat_cache.cache_mode if threat_cache is not None else "unavailable"
    is_shared = bool(threat_cache.is_shared) if threat_cache is not None else False

    ti_status = (
        inv_service.provider_statuses()
        if inv_service is not None
        else {}
    )
    ti_status["local_threat_cache"] = cache_mode

    overall_healthy = model_loaded and cache_mode != "memory_fallback" and cache_mode != "unavailable"
    resp = HealthResponse(
        status="healthy" if overall_healthy else "degraded",
        model_loaded=model_loaded,
        model_version=model_version,
        ti_providers=ti_status,
        cache_mode=cache_mode,
        is_shared=is_shared,
    )
    return jsonify(resp.to_dict()), 200


@api_v1.route("/scan", methods=["POST"])
@require_auth
def scan_url():
    """Validate and evaluate a submitted URL through the layered Policy Engine."""
    limiter = current_app.extensions.get("limiter")
    if limiter is not None:
        # Rate-limit applied at app setup; decorator-free check works cleanly with blueprint
        pass

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or "url" not in payload:
        err = ErrorResponse(
            error="validation_error",
            message="JSON body must include a 'url' field.",
            status_code=400,
        )
        return jsonify(err.to_dict()), 400

    raw_url = payload.get("url")
    policy_engine = current_app.extensions["policy_engine"]
    history_store = current_app.extensions["history_store"]
    run_ti = bool(current_app.config.get("ENABLE_LIVE_TI", False))

    result = policy_engine.evaluate_url(raw_url, run_ti=run_ti)
    result_dict = result.to_dict()

    if "invalid_url" in result.reason_codes or "ssrf_blocked" in result.reason_codes:
        return jsonify(result_dict), 400

    history_store.record(
        ScanHistoryEntry(
            request_id=result.request_id,
            url=result.url,
            classification=result.classification,
            decision=result.decision,
            reason_codes=result.reason_codes,
            model_version=result.model_version,
            checked_at=result.checked_at,
        )
    )
    return jsonify(result_dict), 200


@api_v1.route("/history", methods=["GET"])
@require_auth
def get_history():
    """Return paginated scan history."""
    history_store = current_app.extensions["history_store"]
    try:
        limit = int(request.args.get("limit", 50))
        offset = int(request.args.get("offset", 0))
    except ValueError:
        err = ErrorResponse(
            error="validation_error",
            message="'limit' and 'offset' must be integers.",
            status_code=400,
        )
        return jsonify(err.to_dict()), 400

    data = history_store.list_entries(limit=limit, offset=offset)
    return jsonify(data), 200


@api_v1.route("/history", methods=["DELETE"])
@require_auth
def clear_history():
    """Delete all stored scan history entries."""
    history_store = current_app.extensions["history_store"]
    deleted = history_store.clear()
    return jsonify(
        {
            "message": "Scan history cleared successfully.",
            "deleted_count": deleted,
        }
    ), 200


@api_v1.route("/investigate", methods=["POST"])
@require_auth
def investigate_url():
    """Run Threat Intelligence investigation on a submitted URL."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or "url" not in payload:
        err = ErrorResponse(
            error="validation_error",
            message="JSON body must include a 'url' field.",
            status_code=400,
        )
        return jsonify(err.to_dict()), 400

    inv_service = current_app.extensions["investigation_service"]
    history_store = current_app.extensions["history_store"]

    outcome = inv_service.investigate(payload.get("url"))
    report_dict = outcome.report.to_dict()

    if outcome.report.investigation_status == "blocked":
        return jsonify(report_dict), 400

    history_store.save_investigation(report_dict)
    return jsonify(report_dict), 200


@api_v1.route("/investigate/<request_id>", methods=["GET"])
@require_auth
def get_investigation(request_id: str):
    """Retrieve a previously saved Threat Intelligence investigation report."""
    history_store = current_app.extensions["history_store"]
    report_dict = history_store.get_investigation(request_id)
    if report_dict is None:
        return jsonify(
            ErrorResponse("not_found", "Investigation report not found.", 404).to_dict()
        ), 404
    return jsonify(report_dict), 200


@api_v1.route("/investigate/<request_id>/export", methods=["GET"])
@require_auth
def export_investigation(request_id: str):
    """Export an investigation report as Markdown or JSON."""
    history_store = current_app.extensions["history_store"]
    report_dict = history_store.get_investigation(request_id)
    if report_dict is None:
        return jsonify(
            ErrorResponse("not_found", "Investigation report not found.", 404).to_dict()
        ), 404

    fmt = request.args.get("format", "json").lower()
    if fmt == "markdown":
        report_obj = InvestigationReport(**report_dict)
        md = export_report_markdown(report_obj)
        return Response(
            md,
            status=200,
            mimetype="text/markdown",
            headers={
                "Content-Disposition": f'attachment; filename="investigation_{request_id}.md"'
            },
        )
    if fmt == "json":
        return jsonify(report_dict), 200

    return jsonify(
        ErrorResponse("validation_error", "Unsupported export format. Use 'json' or 'markdown'.", 400).to_dict()
    ), 400


@api_v1.route("/threat-rules", methods=["GET"])
@require_auth
def get_threat_rules():
    """
    Return active known-malicious domains from ThreatCache for browser
    extension declarativeNetRequest synchronization.
    """
    threat_cache = current_app.extensions["threat_cache"]
    entries = threat_cache.list_malicious_entries(limit=100)
    rules = []
    for idx, entry in enumerate(entries, start=1):
        host = threat_cache._extract_host(entry.key)
        if not host:
            continue
        rules.append(
            {
                "id": idx,
                "domain": host,
                "reason": entry.reason or "Known malicious destination",
                "source": entry.source,
                "expires_at": entry.expires_at,
            }
        )
    return jsonify({"rules": rules, "count": len(rules)}), 200
