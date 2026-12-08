"""Shared 12-feature telemetry state builder without rule-heuristic leakage."""

from __future__ import annotations

from incident_platform.schemas import CollectionStatus, MetricPoint, TelemetryBundle

STATE_DIM = 12
ACTION_DIM = 4

STATE_KEYS: tuple[str, ...] = (
    "web_target_up",
    "data_target_up",
    "cpu_utilization",
    "memory_utilization",
    "system_load",
    "http_probe_success",
    "cooldown_pressure",
    "recent_failure_rate",
    "sla_violation_risk",
    "incident_severity",
    "active_alert_count",
    "previous_action_success_rate",
)

OBSERVATION_HIGH: tuple[float, ...] = (
    1.0,
    1.0,
    100.0,
    100.0,
    10.0,
    1.0,
    1.0,
    1.0,
    1.0,
    1.0,
    50.0,
    1.0,
)


def _clip(value: float, low: float, high: float) -> float:
    return float(min(max(value, low), high))


def _metric_value_or_neutral(point: MetricPoint | None, neutral: float) -> float:
    if point is None or point.status != CollectionStatus.OK or point.value is None:
        return neutral
    return float(point.value)


def build_state_vector(
    bundle: TelemetryBundle,
    active_alert_count: int = 1,
    cooldown_active: bool = False,
    recent_failure_rate: float = 0.0,
    previous_action_success_rate: float = 0.85,
) -> list[float]:
    """Build deterministic 12-feature vector from confirmed signals without heuristic leakage."""
    up_val = _metric_value_or_neutral(bundle.metrics.get("target_up"), 1.0)
    probe_val = _metric_value_or_neutral(bundle.metrics.get("http_probe_success"), 1.0)
    cpu = _clip(_metric_value_or_neutral(bundle.metrics.get("cpu_utilization"), 20.0), 0.0, 100.0)
    mem = _clip(
        _metric_value_or_neutral(bundle.metrics.get("memory_utilization"), 20.0), 0.0, 100.0
    )
    load = _clip(_metric_value_or_neutral(bundle.metrics.get("system_load"), 0.5), 0.0, 10.0)

    is_data = bundle.instance.strip().lower() in ("data", "192.168.56.12:9100")
    web_up = 1.0 if is_data else (1.0 if up_val >= 0.5 else 0.0)
    data_up = (1.0 if up_val >= 0.5 else 0.0) if is_data else 1.0
    http_probe = 1.0 if probe_val >= 0.5 else 0.0

    down_components = int(web_up < 0.5) + int(data_up < 0.5) + int(http_probe < 0.5)
    cpu_pressure = max(0.0, (cpu - 70.0) / 30.0)
    mem_pressure = max(0.0, (mem - 70.0) / 30.0)
    severity = _clip(
        0.6 * (down_components / 3.0) + 0.4 * min(1.0, (cpu_pressure + mem_pressure) / 2.0),
        0.0,
        1.0,
    )
    alert_pressure = min(1.0, float(active_alert_count) / 50.0)
    sla_risk = _clip(
        0.5 * severity + 0.3 * alert_pressure + 0.2 * (0.0 if http_probe >= 0.5 else 1.0),
        0.0,
        1.0,
    )

    raw = [
        web_up,
        data_up,
        cpu,
        mem,
        load,
        http_probe,
        1.0 if cooldown_active else 0.0,
        _clip(recent_failure_rate, 0.0, 1.0),
        sla_risk,
        severity,
        _clip(float(active_alert_count), 0.0, 50.0),
        _clip(previous_action_success_rate, 0.0, 1.0),
    ]
    return [_clip(val, 0.0, OBSERVATION_HIGH[i]) for i, val in enumerate(raw)]
