"""Real-capture control API: ask the host agent to expose/hide the decoys (see ``control_queue``)."""

from __future__ import annotations

from collections.abc import Callable

from flask import Blueprint, current_app, g, jsonify, request

from . import control_queue

CONFIRM_WORD = "EXPOSE"


def make_live_blueprint(*, record_audit: Callable) -> Blueprint:
    bp = Blueprint("live", __name__)

    def db() -> str:
        return str(current_app.config["DATABASE_PATH"])

    def state() -> dict:
        agent = control_queue.agent_state(db())
        req = control_queue.current_request(db())
        bind = agent.get("bind")
        return {
            "agent": {k: agent[k] for k in ("seen", "online", "age")},
            "exposure": {"bind": bind, "exposed": (bind == "0.0.0.0") if agent["online"] and bind in ("127.0.0.1", "0.0.0.0") else None,
                          "status_text": agent["status_text"]},
            "request": ({"id": req["id"], "action": req["action"], "state": req["state"], "output": req.get("output", "")} if req else None),
            "last_result": control_queue.last_result(db()),
            "confirm_word": CONFIRM_WORD,
        }

    @bp.get("/api/v1/live")
    def live_state():
        return jsonify(state())

    @bp.post("/api/v1/live/request")
    def live_request():
        payload = request.get_json(silent=True)
        payload = payload if isinstance(payload, dict) else {}
        action = payload.get("action")
        if action not in control_queue.ACTIONS:
            return jsonify({"error": "invalid_action"}), 422
        if action == "enable" and payload.get("confirm") != CONFIRM_WORD:
            return jsonify({"error": "confirmation_required", "confirm_word": CONFIRM_WORD}), 422
        agent = control_queue.agent_state(db())
        if not agent["online"]:
            return jsonify({"error": "agent_offline"}), 409
        if action == "enable" and agent["bind"] != "127.0.0.1":
            return jsonify({"error": "already_exposed" if agent["bind"] == "0.0.0.0" else "state_unknown"}), 409
        req = control_queue.submit(db(), action, str(getattr(g, "operator_identity", None) or "operator"))
        if req is None:
            return jsonify({"error": "busy"}), 409
        record_audit("live.request", target_type="live", detail={"action": action, "id": req["id"]})
        return jsonify({"id": req["id"], "action": action, "state": "pending"}), 202

    return bp
