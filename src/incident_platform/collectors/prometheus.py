"""Async Prometheus client preserving UNKNOWN semantics on empty/unavailable data."""

from __future__ import annotations

import logging
import math
from datetime import UTC, datetime, timedelta

import httpx

from incident_platform.collectors.profiles import MetricProfile
from incident_platform.observability.logging import log_event
from incident_platform.schemas import CollectionStatus, MetricPoint, TimePoint

logger = logging.getLogger("incident_platform.collectors.prometheus")


def _safe_float(raw: object) -> float | None:
    try:
        val = float(str(raw))
    except (TypeError, ValueError):
        return None
    if math.isnan(val) or math.isinf(val):
        return None
    return val


class PrometheusClient:
    """Queries Prometheus instant and range endpoints safely."""

    def __init__(
        self,
        base_url: str,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self.timeout_seconds, transport=self.transport)

    async def query_instant(self, name: str, promql: str) -> MetricPoint:
        """Execute PromQL instant query; EMPTY/UNAVAILABLE map strictly to value=None."""
        try:
            async with self._client() as client:
                resp = await client.get(
                    f"{self.base_url}/api/v1/query",
                    params={"query": promql},
                )
                resp.raise_for_status()
                payload = resp.json()
        except Exception as exc:  # noqa: BLE001
            log_event(
                logger, "warning", "Prometheus instant query failed", metric=name, error=str(exc)
            )
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.UNAVAILABLE,
                is_unknown=True,
                error=str(exc),
            )

        if payload.get("status") != "success":
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.UNAVAILABLE,
                is_unknown=True,
                error=f"Prometheus returned status={payload.get('status')}",
            )

        results = payload.get("data", {}).get("result", [])
        if not results:
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.EMPTY,
                is_unknown=True,
            )

        values: list[float] = []
        for series in results:
            raw_pair = series.get("value")
            if isinstance(raw_pair, list) and len(raw_pair) >= 2:
                num = _safe_float(raw_pair[1])
                if num is not None:
                    values.append(num)

        if not values:
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.EMPTY,
                is_unknown=True,
            )

        # Conservative aggregation: min for binary health signals, max for load/error pressure
        if name in ("target_up", "http_probe_success"):
            agg = min(values)
        elif name in ("error_rate", "cpu_utilization", "memory_utilization", "system_load"):
            agg = max(values)
        else:
            agg = sum(values) / len(values)

        return MetricPoint(
            name=name,
            value=round(agg, 6),
            status=CollectionStatus.OK,
            is_unknown=False,
        )

    async def query_range(
        self, name: str, promql: str, window_minutes: int = 10, step: str = "30s"
    ) -> MetricPoint:
        """Execute PromQL range query across all returned series without dropping results[1:]."""
        end = datetime.now(UTC)
        start = end - timedelta(minutes=window_minutes)
        params = {
            "query": promql,
            "start": start.isoformat(),
            "end": end.isoformat(),
            "step": step,
        }
        try:
            async with self._client() as client:
                resp = await client.get(f"{self.base_url}/api/v1/query_range", params=params)
                resp.raise_for_status()
                payload = resp.json()
        except Exception as exc:  # noqa: BLE001
            log_event(
                logger, "warning", "Prometheus range query failed", metric=name, error=str(exc)
            )
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.UNAVAILABLE,
                is_unknown=True,
                error=str(exc),
            )

        if payload.get("status") != "success":
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.UNAVAILABLE,
                is_unknown=True,
                error=f"Prometheus returned status={payload.get('status')}",
            )

        results = payload.get("data", {}).get("result", [])
        if not results:
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.EMPTY,
                is_unknown=True,
            )

        buckets: dict[float, list[float]] = {}
        for series in results:
            for pair in series.get("values", []):
                if isinstance(pair, list) and len(pair) >= 2:
                    ts = _safe_float(pair[0])
                    val = _safe_float(pair[1])
                    if ts is not None and val is not None:
                        buckets.setdefault(ts, []).append(val)

        if not buckets:
            return MetricPoint(
                name=name,
                value=None,
                status=CollectionStatus.EMPTY,
                is_unknown=True,
            )

        merged_series: list[TimePoint] = []
        for ts in sorted(buckets):
            vals = buckets[ts]
            point_val = sum(vals) if name in ("error_rate", "request_rate") else max(vals)
            merged_series.append(TimePoint(timestamp=ts, value=round(point_val, 6)))

        latest = merged_series[-1].value
        return MetricPoint(
            name=name,
            value=latest,
            series=merged_series,
            status=CollectionStatus.OK,
            is_unknown=False,
        )

    async def collect_profile(
        self, profile: MetricProfile, window_minutes: int = 10
    ) -> dict[str, MetricPoint]:
        """Collect all configured metrics for a resolved profile."""
        collected: dict[str, MetricPoint] = {}
        range_metrics = {"error_rate", "request_rate", "p99_latency"}
        for metric_name, promql in profile.promql.items():
            if metric_name in range_metrics:
                collected[metric_name] = await self.query_range(
                    metric_name, promql, window_minutes=window_minutes
                )
            else:
                collected[metric_name] = await self.query_instant(metric_name, promql)
        return collected
