"""Post-remediation Prometheus & Blackbox verification loop."""

from __future__ import annotations

import asyncio
import time
import uuid

from incident_platform.collectors.profiles import MetricProfile
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.observability.metrics import VERIFICATION_OUTCOMES
from incident_platform.schemas import (
    CollectionStatus,
    VerificationOutcome,
    VerificationResult,
)


class HealthVerifier:
    """Polls Prometheus/Blackbox post-remediation to confirm genuine recovery."""

    def __init__(
        self,
        prom_client: PrometheusClient,
        stabilization_seconds: float = 10.0,
        poll_interval_seconds: float = 10.0,
        timeout_seconds: float = 60.0,
        required_consecutive_passes: int = 2,
    ) -> None:
        self.prom_client = prom_client
        self.stabilization_seconds = stabilization_seconds
        self.poll_interval_seconds = poll_interval_seconds
        self.timeout_seconds = timeout_seconds
        self.required_consecutive_passes = max(1, required_consecutive_passes)

    async def verify(
        self,
        incident_id: str,
        execution_id: str,
        profile: MetricProfile,
    ) -> VerificationResult:
        verification_id = f"ver-{uuid.uuid4().hex[:12]}"
        if self.stabilization_seconds > 0:
            await asyncio.sleep(self.stabilization_seconds)

        deadline = time.monotonic() + self.timeout_seconds
        consecutive_passes = 0
        polls = 0
        last_state: dict[str, object] = {}
        saw_unknown = False
        saw_partial = False

        while True:
            polls += 1
            up_q = profile.promql.get("target_up")
            probe_q = profile.promql.get("http_probe_success")

            up_pt = await self.prom_client.query_instant("target_up", up_q) if up_q else None
            probe_pt = (
                await self.prom_client.query_instant("http_probe_success", probe_q)
                if probe_q
                else None
            )

            up_unknown = up_pt is not None and up_pt.is_unknown
            probe_unknown = probe_pt is not None and probe_pt.is_unknown

            up_healthy = (
                up_pt is not None
                and up_pt.status == CollectionStatus.OK
                and (up_pt.value or 0.0) >= 0.5
            )
            probe_healthy = (
                True
                if probe_pt is None
                else (probe_pt.status == CollectionStatus.OK and (probe_pt.value or 0.0) >= 0.5)
            )

            last_state = {
                "target_up": up_pt.model_dump(mode="json") if up_pt else None,
                "http_probe_success": probe_pt.model_dump(mode="json") if probe_pt else None,
            }

            if up_unknown or probe_unknown:
                saw_unknown = True
                consecutive_passes = 0
            elif up_healthy and probe_healthy:
                consecutive_passes += 1
                if consecutive_passes >= self.required_consecutive_passes:
                    VERIFICATION_OUTCOMES.labels(
                        outcome=VerificationOutcome.VERIFIED_RECOVERED.value
                    ).inc()
                    return VerificationResult(
                        verification_id=verification_id,
                        execution_id=execution_id,
                        incident_id=incident_id,
                        outcome=VerificationOutcome.VERIFIED_RECOVERED,
                        consecutive_passes=consecutive_passes,
                        polls_attempted=polls,
                        final_probe_state=last_state,
                        reason=(
                            f"Confirmed {consecutive_passes} consecutive healthy Prometheus checks"
                        ),
                    )
            else:
                consecutive_passes = 0
                if up_healthy and not probe_healthy:
                    saw_partial = True

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.sleep(min(self.poll_interval_seconds, remaining))

        if saw_unknown:
            outcome = VerificationOutcome.UNKNOWN_TELEMETRY
            reason = "Prometheus/Blackbox telemetry was UNKNOWN during verification window"
        elif saw_partial:
            outcome = VerificationOutcome.PARTIAL_RECOVERY
            reason = "Target node exporter up, but HTTP probe failed to recover"
        else:
            outcome = VerificationOutcome.VERIFICATION_FAILED
            reason = "Target failed to achieve required consecutive healthy checks before timeout"

        VERIFICATION_OUTCOMES.labels(outcome=outcome.value).inc()
        return VerificationResult(
            verification_id=verification_id,
            execution_id=execution_id,
            incident_id=incident_id,
            outcome=outcome,
            consecutive_passes=consecutive_passes,
            polls_attempted=polls,
            final_probe_state=last_state,
            reason=reason,
        )
