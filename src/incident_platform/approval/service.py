"""Human approval lifecycle management and expiry sweeps."""

from __future__ import annotations

from incident_platform.config import Settings
from incident_platform.schemas import RemediationDecision
from incident_platform.storage.base import IncidentStore


class ApprovalService:
    """Coordinates approval creation and TTL expiry sweeps."""

    def __init__(self, store: IncidentStore, settings: Settings) -> None:
        self.store = store
        self.settings = settings

    async def request_approval(self, decision: RemediationDecision) -> str:
        return str(
            await self.store.run_write(
                self.store.create_approval,
                decision,
                self.settings.APPROVAL_TTL_SECONDS,
            )
        )

    async def sweep_expired(self) -> list[str]:
        result: list[str] = await self.store.run_write(self.store.expire_overdue_approvals)
        return result
