"""Constants shared across the storage modules.

A dependency-free leaf module so the ``Store`` backend and the extracted
storage-domain mixins (``store_analytics``, ``store_cases``, …) can share
vocabulary without importing each other (ADR 0003). It must not import any
other ``aegis_nexus`` module, so it never participates in an import cycle.
"""

from __future__ import annotations

from contextvars import ContextVar

# --- Simulation / real-data separation (single source of truth) -------------------
# Synthetic scenario data is tagged ``derived.data_mode == "simulation"`` and lives in
# sessions/cases whose ids carry a reserved prefix. Every operator-facing list or
# aggregate query appends the scope clauses below, so a default request can never see
# simulation data and an explicit one (``include_simulation=true``) sees both.
SIM_SESSION_PREFIX = "sim_"
SIM_CASE_PREFIX = "case_sim_"
DATA_SCOPE: ContextVar[str] = ContextVar("aegis_data_scope", default="real")  # real | all | sim


def event_scope_sql(column: str = "derived", scope: str | None = None) -> str:
    """SQL predicate over an events-like row selecting the active data scope ('' = no filter)."""
    mode = scope or DATA_SCOPE.get()
    expr = f"COALESCE(json_extract({column},'$.data_mode'),'')"
    if mode == "all":
        return ""
    return f"{expr} = 'simulation'" if mode == "sim" else f"{expr} <> 'simulation'"


def prefix_scope_sql(column: str, prefix: str, scope: str | None = None) -> str:
    """Same idea for id-like columns (sessions.id, alerts.session_id, cases.id)."""
    mode = scope or DATA_SCOPE.get()
    if mode == "all":
        return ""
    like = f"COALESCE({column},'') LIKE '{prefix.replace('_', chr(92) + '_')}%' ESCAPE '{chr(92)}'"
    return like if mode == "sim" else f"NOT ({like})"


# Event fields that may be filtered on, both in SQL (`Store._sql_filters`) and
# in the client-side analytics filter (`AnalyticsStoreMixin._event_matches_filters`).
EVENT_FILTERS: tuple[str, ...] = (
    "country",
    "asn",
    "destination_port",
    "protocol",
    "service",
    "honeypot",
    "severity",
    "source_ip",
    "session_id",
    "event_type",
)
