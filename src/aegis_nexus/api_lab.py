"""Lab API: send REAL test requests to the local web decoy (the UI counterpart of ``./aegisctl test``).

The target is fixed by configuration (``AEGIS_LAB_TEST_URL``, default the internal web-decoy service) and never
taken from the request, so this endpoint cannot be used as an open proxy / SSRF primitive. The paths are a closed list
of typical scanner probes; the decoy answers them and reports the events to the collector like any real visitor.
"""

from __future__ import annotations

import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from flask import Blueprint, current_app, jsonify

PROBE_PATHS = ("/admin", "/wp-login.php", "/.env", "/phpmyadmin", "/login", "/api/v1/users", "/cgi-bin/test.sh", "/backup.zip")
USER_AGENT = "aegis-selftest-ui"
MIN_INTERVAL_SECONDS = 1.0


def make_lab_blueprint(*, record_audit: Callable) -> Blueprint:
    bp = Blueprint("lab", __name__)
    lock = threading.Lock()
    last_call = {"at": 0.0}

    @bp.post("/api/v1/lab/test")
    def local_test():
        base = str(current_app.config.get("LAB_TEST_URL") or "").rstrip("/")
        parsed = urllib.parse.urlparse(base)
        if parsed.scheme != "http" or not parsed.hostname:
            return jsonify({"error": "lab_test_not_configured"}), 409
        with lock:
            now = time.monotonic()
            if now - last_call["at"] < MIN_INTERVAL_SECONDS:
                return jsonify({"error": "too_frequent", "retry_after": MIN_INTERVAL_SECONDS}), 429
            last_call["at"] = now
        sent = answered = 0
        for path in PROBE_PATHS:
            request_obj = urllib.request.Request(base + path, headers={"User-Agent": USER_AGENT}, method="GET")  # noqa: S310 - fixed http target from config
            try:
                with urllib.request.urlopen(request_obj, timeout=3) as response:  # noqa: S310  # nosec B310 - fixed config URL
                    response.read(1024)
                sent += 1
                answered += 1
            except urllib.error.HTTPError:
                sent += 1
                answered += 1  # an HTTP error status still means the decoy answered
            except (urllib.error.URLError, OSError, TimeoutError):
                if sent == 0:
                    return jsonify({"error": "decoy_unreachable", "target": f"{parsed.hostname}:{parsed.port or 80}"}), 502
                break
        record_audit("lab.local_test", target_type="lab", detail={"sent": sent, "answered": answered})
        return jsonify({"sent": sent, "answered": answered, "target": f"{parsed.hostname}:{parsed.port or 80}"})

    return bp
