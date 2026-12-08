"""Operator-only simulation management API (load / regenerate / remove / status).

Operator authentication is enforced by the app-level ``before_request`` trust boundary.
The endpoints only ever create or delete rows labelled ``data_mode=simulation``;
real telemetry and its hash chain are never read for modification here.
"""

from __future__ import annotations

from collections.abc import Callable

from flask import Blueprint, current_app, jsonify, request

from . import simulation


def make_simulation_blueprint(*, store, detection_engine, alert_store, record_audit: Callable) -> Blueprint:
    bp = Blueprint("simulation", __name__)

    @bp.get("/api/v1/simulation")
    def status():
        return jsonify({**store.simulation_status(), "paused": simulation.is_paused(current_app), "states": sorted(simulation.STATES),
                        "default_seed": simulation.DEFAULT_SEED})

    @bp.post("/api/v1/simulation")
    def load():
        payload = request.get_json(silent=True) or {}
        state = str(payload.get("state") or "normal")
        if state not in simulation.STATES:
            return jsonify({"error": "invalid_state", "allowed": sorted(simulation.STATES)}), 422
        try:
            seed = int(payload.get("seed", simulation.DEFAULT_SEED))
        except (TypeError, ValueError):
            return jsonify({"error": "invalid_seed"}), 422
        simulation.mark_state(current_app, "loaded")
        result = simulation.load(store, detection_engine=detection_engine, alert_store=alert_store,
                                 seed=seed, state=state)
        record_audit("simulation.load", target_type="simulation", target_id=f"{state}:{seed}",
                     detail={"events": result["generated_events"], "alerts": result["alert_findings"]})
        return jsonify(result), 201

    @bp.post("/api/v1/simulation/pause")
    def pause():
        simulation.mark_state(current_app, "paused")
        record_audit("simulation.pause", target_type="simulation")
        return jsonify({"paused": True})

    @bp.post("/api/v1/simulation/resume")
    def resume():
        simulation.mark_state(current_app, "loaded")
        record_audit("simulation.resume", target_type="simulation")
        return jsonify({"paused": False})

    @bp.post("/api/v1/simulation/tick")
    def tick():
        payload = request.get_json(silent=True) or {}
        try:
            count = int(payload.get("count", 8))
        except (TypeError, ValueError):
            return jsonify({"error": "invalid_count"}), 422
        result = simulation.tick(store, detection_engine=detection_engine, alert_store=alert_store, count=count)
        return jsonify({**result, "status": store.simulation_status()})

    @bp.delete("/api/v1/simulation")
    def remove():
        with simulation.stream_exclusive(current_app):
            simulation.mark_state(current_app, "removed")
            counts = store.remove_simulation()
        record_audit("simulation.remove", target_type="simulation", detail=counts)
        return jsonify({"removed": counts, "status": store.simulation_status()})

    return bp
