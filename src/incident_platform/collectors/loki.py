"""Async Loki log collector with explicit collection status reporting."""

from __future__ import annotations

import logging
from collections import Counter
from datetime import UTC, datetime, timedelta

import httpx

from incident_platform.observability.logging import log_event
from incident_platform.schemas import CollectionStatus, LogEntry, LogSnapshot

logger = logging.getLogger("incident_platform.collectors.loki")


class LokiClient:
    """Queries Loki `/loki/api/v1/query_range` safely."""

    def __init__(
        self,
        base_url: str,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    async def collect(
        self, logql: str | None, limit: int = 50, window_minutes: int = 10
    ) -> LogSnapshot:
        if not self.base_url or not logql:
            return LogSnapshot(status=CollectionStatus.NOT_CONFIGURED)

        end = datetime.now(UTC)
        start = end - timedelta(minutes=window_minutes)
        params: dict[str, str | int] = {
            "query": logql,
            "start": str(int(start.timestamp() * 1e9)),
            "end": str(int(end.timestamp() * 1e9)),
            "limit": limit,
            "direction": "backward",
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds, transport=self.transport
            ) as client:
                resp = await client.get(
                    f"{self.base_url}/loki/api/v1/query_range",
                    params=params,
                )
                resp.raise_for_status()
                payload = resp.json()
        except Exception as exc:  # noqa: BLE001
            log_event(logger, "warning", "Loki log query failed", error=str(exc))
            return LogSnapshot(status=CollectionStatus.UNAVAILABLE, error=str(exc))

        streams = payload.get("data", {}).get("result", [])
        entries: list[LogEntry] = []
        for stream in streams:
            labels = dict(stream.get("stream", {}))
            for ts_ns, line in stream.get("values", []):
                try:
                    ts_sec = int(ts_ns) / 1e9
                except (TypeError, ValueError):
                    ts_sec = end.timestamp()
                entries.append(LogEntry(timestamp=ts_sec, line=str(line), labels=labels))

        if not entries:
            return LogSnapshot(status=CollectionStatus.EMPTY)

        entries.sort(key=lambda item: item.timestamp, reverse=True)
        capped = entries[:limit]
        fingerprints = [entry.line[:60] for entry in capped]
        top_error = Counter(fingerprints).most_common(1)[0][0] if fingerprints else ""
        return LogSnapshot(
            status=CollectionStatus.OK,
            entries=capped,
            error_count=len(capped),
            most_frequent_error=top_error,
        )
