"""Sanitized incident context bundler preserving telemetry provenance."""

from __future__ import annotations

import re

from incident_platform.schemas import (
    CollectionStatus,
    LogEntry,
    LogSnapshot,
    MetricPoint,
    TelemetryBundle,
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def sanitize_text(raw: str, max_len: int = 250) -> str:
    """Strip ANSI escape codes and control chars, then bound length."""
    cleaned = _ANSI_RE.sub("", raw)
    cleaned = _CTRL_RE.sub(" ", cleaned).strip()
    return cleaned[:max_len]


class ContextBundler:
    """Builds a provenance-preserving TelemetryBundle without fabricating zeros."""

    @staticmethod
    def build(
        incident_id: str,
        service: str,
        instance: str,
        profile_name: str,
        metrics: dict[str, MetricPoint],
        logs: LogSnapshot,
    ) -> TelemetryBundle:
        unavailable_signals: list[str] = []

        prom_statuses = [m.status for m in metrics.values()]
        if not prom_statuses:
            prom_status = CollectionStatus.NOT_CONFIGURED
        elif any(s == CollectionStatus.OK for s in prom_statuses):
            prom_status = CollectionStatus.OK
        elif all(s == CollectionStatus.UNAVAILABLE for s in prom_statuses):
            prom_status = CollectionStatus.UNAVAILABLE
        else:
            prom_status = CollectionStatus.EMPTY

        for name, m in metrics.items():
            if m.status != CollectionStatus.OK:
                detail = f" ({m.error})" if m.error else ""
                unavailable_signals.append(f"metric:{name}:{m.status.value}{detail}")

        if logs.status != CollectionStatus.OK:
            detail = f" ({logs.error})" if logs.error else ""
            unavailable_signals.append(f"logs:{logs.status.value}{detail}")

        err_metric = metrics.get("error_rate")
        req_metric = metrics.get("request_rate")

        peak_error_rate: float | None = None
        service_healthy_before: bool | None = None
        if err_metric and err_metric.status == CollectionStatus.OK and err_metric.series:
            vals = [pt.value for pt in err_metric.series]
            peak_error_rate = round(max(vals), 4)
            if len(vals) >= 3:
                early = vals[: max(1, len(vals) // 5)]
                service_healthy_before = all(v < 0.01 for v in early)

        avg_request_rate: float | None = None
        if req_metric and req_metric.status == CollectionStatus.OK and req_metric.series:
            req_vals = [pt.value for pt in req_metric.series]
            avg_request_rate = round(sum(req_vals) / len(req_vals), 4)

        sanitized_logs = LogSnapshot(
            status=logs.status,
            entries=[
                LogEntry(
                    timestamp=e.timestamp,
                    line=sanitize_text(e.line, 250),
                    labels=e.labels,
                )
                for e in logs.entries[:20]
            ],
            error_count=logs.error_count,
            most_frequent_error=sanitize_text(logs.most_frequent_error, 80),
            error=logs.error,
        )

        return TelemetryBundle(
            incident_id=incident_id,
            service=service,
            instance=instance,
            profile_name=profile_name,
            prom_status=prom_status,
            loki_status=logs.status,
            metrics=metrics,
            logs=sanitized_logs,
            peak_error_rate=peak_error_rate,
            avg_request_rate=avg_request_rate,
            service_healthy_before_alert=service_healthy_before,
            unavailable_signals=unavailable_signals,
        )
