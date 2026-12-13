from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from .honeyfiles import match_honeyfile
from .honeytokens import honeytoken_descriptor, simulation_honeytoken_descriptor
from .detection_config import DetectionConfig


DETECTION_SCHEMA_VERSION = "1.1"


@dataclass(frozen=True)
class DetectionRule:
    id: str
    version: str
    title: str
    severity: str
    confidence: int
    description: str
    matcher: Callable[[dict[str, Any]], bool]

    def evaluate(self, event: dict[str, Any]) -> dict[str, Any] | None:
        if not self.matcher(event):
            return None
        return _finding(
            event,
            rule_id=self.id,
            rule_version=self.version,
            title=self.title,
            severity=self.severity,
            confidence=self.confidence,
            description=self.description,
            evidence=[event],
        )


def _observed(event: dict[str, Any]) -> dict[str, Any]:
    value = event.get("observed")
    return value if isinstance(value, dict) else {}


def _command_text(event: dict[str, Any]) -> str:
    value = _observed(event).get("command")
    return value.lower() if isinstance(value, str) else ""


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _source_ip(event: dict[str, Any]) -> str:
    return str(event.get("source_ip") or _observed(event).get("source_ip") or "")


def _credential(event: dict[str, Any]) -> dict[str, Any]:
    value = _observed(event).get("credential")
    return value if isinstance(value, dict) else {}


def _credential_fingerprint(event: dict[str, Any]) -> str:
    credential = _credential(event)
    if credential.get("password_complete") is False:
        return str(credential.get("sensor_reported_password_sha256") or "")
    return str(credential.get("password_sha256") or "")


def _path(event: dict[str, Any]) -> str:
    value = _observed(event).get("path")
    return str(value) if value is not None else ""


def _payload_text(event: dict[str, Any]) -> str:
    observed = _observed(event)
    values = [observed.get("path"), observed.get("payload")]
    return " ".join(str(value) for value in values if value is not None).lower()


def _destination_port(event: dict[str, Any]) -> int | None:
    value = event.get("destination_port")
    if value is None:
        value = _observed(event).get("destination_port")
    try:
        port = int(value)  # type: ignore[arg-type]  # unknown input; TypeError/ValueError caught
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _service(event: dict[str, Any]) -> str:
    return str(event.get("service") or _observed(event).get("service") or "").lower()


def _event_id(event: dict[str, Any]) -> str:
    return str(event.get("id") or "")[:128]


def _dedupe_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in events:
        event_id = _event_id(item)
        if not event_id or event_id in seen:
            continue
        seen.add(event_id)
        result.append(item)
    return result


def _window(
    event: dict[str, Any],
    context: list[dict[str, Any]],
    seconds: int,
    *,
    same_source: bool = True,
) -> list[dict[str, Any]]:
    anchor = _parse_timestamp(event.get("timestamp"))
    if anchor is None:
        return [event]
    source = _source_ip(event)
    selected: list[dict[str, Any]] = []
    for item in _dedupe_events([*context, event]):
        timestamp = _parse_timestamp(item.get("timestamp"))
        if timestamp is None:
            continue
        age = (anchor - timestamp).total_seconds()
        if age < 0 or age > seconds:
            continue
        if same_source and source and _source_ip(item) != source:
            continue
        selected.append(item)
    selected.sort(key=lambda item: str(item.get("timestamp") or ""))
    return selected


def _finding(
    event: dict[str, Any],
    *,
    rule_id: str,
    rule_version: str,
    title: str,
    severity: str,
    confidence: int,
    description: str,
    evidence: list[dict[str, Any]],
) -> dict[str, Any]:
    refs = [{"type": "event", "id": _event_id(item)} for item in _dedupe_events(evidence) if _event_id(item)]
    return {
        "schema_version": DETECTION_SCHEMA_VERSION,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "title": title,
        "description": description,
        "severity": severity,
        "confidence": confidence,
        "source_ip": _source_ip(event) or None,
        "session_id": event.get("session_id"),
        "evidence": refs[:64],
    }


def _is_download_attempt(event: dict[str, Any]) -> bool:
    command = _command_text(event)
    return any(token in command for token in ("wget ", "curl ", "powershell ", "invoke-webrequest", "certutil "))


def _is_command_staging(event: dict[str, Any]) -> bool:
    command = _command_text(event)
    markers = ("chmod +x", "base64 -d", "base64 --decode", "python -c", "python3 -c", "sh -c", "bash -c")
    return any(marker in command for marker in markers)


def _is_high_suricata(event: dict[str, Any]) -> bool:
    if event.get("event_type") != "ids.alert":
        return False
    alert = _observed(event).get("alert")
    if not isinstance(alert, dict):
        return False
    try:
        return int(alert.get("severity")) <= 2  # type: ignore[arg-type]  # unknown input; guarded
    except (TypeError, ValueError):
        return False


BUILTIN_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        id="download_attempt",
        version="1.0.0",
        title="Payload download command observed",
        severity="medium",
        confidence=90,
        description="A captured command contains a commonly used file-download utility or primitive.",
        matcher=_is_download_attempt,
    ),
    DetectionRule(
        id="command_staging_detected",
        version="1.0.0",
        title="Command staging behavior observed",
        severity="high",
        confidence=85,
        description="A captured command contains an execution or decoding primitive commonly used during staging.",
        matcher=_is_command_staging,
    ),
    DetectionRule(
        id="suricata_high_severity",
        version="1.0.0",
        title="High-severity Suricata alert observed",
        severity="high",
        confidence=95,
        description="Observed Suricata telemetry reports severity 1 or 2. This preserves IDS evidence without adding attribution.",
        matcher=_is_high_suricata,
    ),
)


class DetectionEngine:
    def __init__(
        self,
        rules: tuple[DetectionRule, ...] = BUILTIN_RULES,
        config: DetectionConfig | None = None,
    ):
        self.rules = rules
        self.config = config or DetectionConfig.defaults()
        self.honeytoken = honeytoken_descriptor()

    def evaluate(
        self,
        event: dict[str, Any],
        context: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        history = context or []
        findings: list[dict[str, Any]] = []
        honeytoken_finding = self._honeytoken_finding(event) if self.config.enabled("honeytoken_reuse") else None
        if honeytoken_finding:
            findings.append(honeytoken_finding)
        honeyfile_finding = self._honeyfile_finding(event) if self.config.enabled("honeyfile_access") else None
        if honeyfile_finding:
            findings.append(honeyfile_finding)
        for rule in self.rules:
            if not self.config.enabled(rule.id):
                continue
            finding = rule.evaluate(event)
            if finding:
                findings.append(finding)
        findings.extend(self._contextual_findings(event, history))
        return findings

    def _honeyfile_finding(self, event: dict[str, Any]) -> dict[str, Any] | None:
        simulated = (event.get("derived") or {}).get("data_mode") == "simulation"
        hit = match_honeyfile(event, simulation=simulated)
        if not hit:
            return None
        shell = hit["channel"] == "ssh"  # inside an authenticated shell = deliberate; a web probe may be a blind scanner
        return _finding(
            event,
            rule_id="honeyfile_access",
            rule_version="1.0.0",
            title="Planted honeyfile accessed",
            severity="high" if shell else "medium",
            confidence=95 if shell else 70,
            description=(
                "A bait file planted in decoy content was reached (a shell command naming it, or an HTTP request for "
                "its URL). The file has no legitimate use, so any access is notable; it is evidence of access, "
                "not actor attribution. The file contents are never stored in the finding."
            ),
            evidence=[event],
        )

    def _honeytoken_finding(self, event: dict[str, Any]) -> dict[str, Any] | None:
        token = self.honeytoken
        if (event.get("derived") or {}).get("data_mode") == "simulation":
            token = simulation_honeytoken_descriptor()  # fixture token, applies to simulation rows only
        if not token or event.get("event_type") != "credential":
            return None
        credential = _credential(event)
        username = str(credential.get("username") or "")
        fingerprint = _credential_fingerprint(event)
        if username != token["username"] or fingerprint != token["password_sha256"]:
            return None
        return _finding(
            event,
            rule_id="honeytoken_reuse",
            rule_version="1.0.0",
            title="Planted honeytoken credential reused",
            severity="high",
            confidence=100,
            description=(
                "A credential intentionally planted in decoy content was observed in normalized "
                "credential telemetry. This is high-fidelity evidence of honeytoken reuse, not actor attribution."
            ),
            evidence=[event],
        )

    def _contextual_findings(
        self,
        event: dict[str, Any],
        context: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        source = _source_ip(event)
        if not source:
            return findings

        auth_window = _window(event, context, self.config.threshold("multiple_auth_failures", "window_seconds"))
        brute_window = _window(event, context, self.config.threshold("credential_bruteforce", "window_seconds"))
        web_window = _window(event, context, self.config.threshold("web_scanning", "window_seconds"))
        traversal_window = _window(event, context, self.config.threshold("path_traversal_sequence", "window_seconds"))
        rapid_window = _window(event, context, self.config.threshold("rapid_port_sequence", "window_seconds"))
        recon_window = _window(event, context, self.config.threshold("recon_burst", "window_seconds"))

        auth_events = [item for item in auth_window if item.get("event_type") == "credential"]
        if (
            self.config.enabled("multiple_auth_failures")
            and event.get("event_type") == "credential"
            and len(auth_events) >= self.config.threshold("multiple_auth_failures", "attempts")
        ):
            findings.append(_finding(
                event,
                rule_id="multiple_auth_failures",
                rule_version="1.0.0",
                title="Repeated authentication failures observed",
                severity="medium",
                confidence=95,
                description=(
                    f"{self.config.threshold('multiple_auth_failures', 'attempts')} or more credential attempts "
                    f"from the same source were observed within "
                    f"{self.config.threshold('multiple_auth_failures', 'window_seconds')} seconds."
                ),
                evidence=auth_events,
            ))

        brute_events = [item for item in brute_window if item.get("event_type") == "credential"]
        usernames = {str(_credential(item).get("username") or "") for item in brute_events}
        usernames.discard("")
        if (
            self.config.enabled("credential_bruteforce")
            and event.get("event_type") == "credential"
            and len(brute_events) >= self.config.threshold("credential_bruteforce", "attempts")
            and len(usernames) >= self.config.threshold("credential_bruteforce", "usernames")
        ):
            findings.append(_finding(
                event,
                rule_id="credential_bruteforce",
                rule_version="1.0.0",
                title="Credential brute-force pattern observed",
                severity="high",
                confidence=90,
                description=(
                    f"{self.config.threshold('credential_bruteforce', 'attempts')} or more credential attempts "
                    f"covering at least {self.config.threshold('credential_bruteforce', 'usernames')} usernames "
                    f"were observed from the same source within "
                    f"{self.config.threshold('credential_bruteforce', 'window_seconds')} seconds."
                ),
                evidence=brute_events,
            ))

        fingerprint = _credential_fingerprint(event)
        if event.get("event_type") == "credential" and fingerprint:
            reuse_window = _window(
                event,
                context,
                self.config.threshold("credential_reuse", "window_seconds"),
                same_source=False,
            )
            reused = [item for item in reuse_window if _credential_fingerprint(item) == fingerprint]
            reuse_sources = {_source_ip(item) for item in reused if _source_ip(item)}
            if (
                self.config.enabled("credential_reuse")
                and len(reused) >= self.config.threshold("credential_reuse", "events")
                and len(reuse_sources) >= self.config.threshold("credential_reuse", "sources")
            ):
                findings.append(_finding(
                    event,
                    rule_id="credential_reuse",
                    rule_version="1.0.0",
                    title="Credential secret fingerprint reused across sources",
                    severity="medium",
                    confidence=90,
                    description=(
                        "The same complete credential-secret fingerprint was observed in at least "
                        f"{self.config.threshold('credential_reuse', 'events')} events from at least "
                        f"{self.config.threshold('credential_reuse', 'sources')} source IPs within "
                        f"{self.config.threshold('credential_reuse', 'window_seconds')} seconds. "
                        "This is evidence of reuse, not actor attribution."
                    ),
                    evidence=reused,
                ))

        web_events = [
            item for item in web_window
            if item.get("event_type") in {"web.request", "web.payload", "credential"}
            and _service(item) in {"http", "https"}
        ]
        paths = {_path(item) for item in web_events if _path(item)}
        if (
            self.config.enabled("web_scanning")
            and event.get("event_type") in {"web.request", "web.payload", "credential"}
            and _service(event) in {"http", "https"}
            and len(paths) >= self.config.threshold("web_scanning", "paths")
        ):
            findings.append(_finding(
                event,
                rule_id="web_scanning",
                rule_version="1.0.0",
                title="Web path scanning pattern observed",
                severity="medium",
                confidence=85,
                description=(
                    f"{self.config.threshold('web_scanning', 'paths')} or more distinct HTTP paths "
                    f"were observed from the same source within "
                    f"{self.config.threshold('web_scanning', 'window_seconds')} seconds."
                ),
                evidence=web_events,
            ))

        traversal_events = [
            item for item in traversal_window
            if any(marker in _payload_text(item) for marker in ("../", "..\\", "%2e%2e%2f", "%2e%2e%5c"))
        ]
        if (
            self.config.enabled("path_traversal_sequence")
            and any(marker in _payload_text(event) for marker in ("../", "..\\", "%2e%2e%2f", "%2e%2e%5c"))
            and len(traversal_events) >= self.config.threshold("path_traversal_sequence", "events")
        ):
            findings.append(_finding(
                event,
                rule_id="path_traversal_sequence",
                rule_version="1.0.0",
                title="Repeated path traversal sequence observed",
                severity="high",
                confidence=95,
                description=(
                    f"{self.config.threshold('path_traversal_sequence', 'events')} or more requests or payloads "
                    f"containing path-traversal evidence were observed from the same source within "
                    f"{self.config.threshold('path_traversal_sequence', 'window_seconds')} seconds."
                ),
                evidence=traversal_events,
            ))

        ports = {_destination_port(item) for item in rapid_window}
        ports.discard(None)
        if self.config.enabled("rapid_port_sequence") and len(ports) >= self.config.threshold("rapid_port_sequence", "ports"):
            findings.append(_finding(
                event,
                rule_id="rapid_port_sequence",
                rule_version="1.0.0",
                title="Rapid multi-port sequence observed",
                severity="medium",
                confidence=90,
                description=(
                    f"{self.config.threshold('rapid_port_sequence', 'ports')} or more distinct destination ports "
                    f"were observed from the same source within "
                    f"{self.config.threshold('rapid_port_sequence', 'window_seconds')} seconds."
                ),
                evidence=rapid_window,
            ))

        services = {_service(item) for item in recon_window if _service(item)}
        recon_ports = {_destination_port(item) for item in recon_window}
        recon_ports.discard(None)
        if (
            self.config.enabled("recon_burst")
            and len(recon_window) >= self.config.threshold("recon_burst", "events")
            and (
                len(services) >= self.config.threshold("recon_burst", "services")
                or len(recon_ports) >= self.config.threshold("recon_burst", "ports")
            )
        ):
            findings.append(_finding(
                event,
                rule_id="recon_burst",
                rule_version="1.0.0",
                title="Reconnaissance burst observed",
                severity="medium",
                confidence=85,
                description=(
                    f"At least {self.config.threshold('recon_burst', 'events')} events with at least "
                    f"{self.config.threshold('recon_burst', 'services')} services or "
                    f"{self.config.threshold('recon_burst', 'ports')} ports were observed from the same source "
                    f"within {self.config.threshold('recon_burst', 'window_seconds')} seconds."
                ),
                evidence=recon_window,
            ))

        return findings
