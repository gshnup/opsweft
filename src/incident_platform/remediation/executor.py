"""Remediation executor protocol, validation errors, and DryRunExecutor."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Protocol

from incident_platform.observability.metrics import REMEDIATION_EXECUTIONS
from incident_platform.schemas import ExecutionRequest, ExecutionResult

ALLOWED_PLAYBOOKS: frozenset[str] = frozenset(
    {
        "restart_nginx.yml",
        "restart_node_exporter.yml",
        "restart_all_services.yml",
    }
)

_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class SecurityValidationError(ValueError):
    """Raised when playbook path or target host violates allowlist constraints."""


def parse_inventory_hosts(inventory_path: Path) -> set[str]:
    """Extract explicit hostnames/IPs from an INI Ansible inventory."""
    hosts: set[str] = set()
    if not inventory_path.is_file():
        return hosts
    for raw_line in inventory_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "[")):
            continue
        first_token = line.split()[0]
        if _HOST_TOKEN_RE.match(first_token):
            hosts.add(first_token)
    return hosts


def validate_execution_request(
    request: ExecutionRequest,
    playbook_dir: Path,
    allowed_hosts: set[str],
) -> Path:
    """Validate playbook allowlist, canonical path, and inventory target allowlist."""
    if request.playbook not in ALLOWED_PLAYBOOKS:
        raise SecurityValidationError(f"Playbook {request.playbook!r} is not allowlisted")

    if not _HOST_TOKEN_RE.match(request.target_host):
        raise SecurityValidationError(f"Target host {request.target_host!r} has invalid syntax")

    if not allowed_hosts:
        raise SecurityValidationError("No allowlisted target hosts loaded from inventory")

    if request.target_host not in allowed_hosts:
        raise SecurityValidationError(
            f"Target host {request.target_host!r} is not in allowlisted inventory"
        )

    candidate = (playbook_dir / request.playbook).resolve()
    base = playbook_dir.resolve()
    if not candidate.is_relative_to(base):
        raise SecurityValidationError("Playbook path escaped allowlisted directory")
    if not candidate.is_file():
        raise SecurityValidationError(f"Allowlisted playbook file missing: {candidate}")
    return candidate


class RemediationExecutor(Protocol):
    """Abstract remediation executor interface."""

    async def execute(self, request: ExecutionRequest) -> ExecutionResult: ...


class DryRunExecutor:
    """Safe default executor that validates allowlists and simulates Ansible invocation."""

    def __init__(self, playbook_dir: Path, inventory_path: Path) -> None:
        self.playbook_dir = playbook_dir
        self.inventory_path = inventory_path

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        t0 = time.perf_counter()
        allowed_hosts = parse_inventory_hosts(self.inventory_path)
        playbook_path = validate_execution_request(request, self.playbook_dir, allowed_hosts)
        cmd_preview = (
            f"ansible-playbook {playbook_path.name} -i {self.inventory_path.name} "
            f"--limit {request.target_host}"
        )
        duration = round(time.perf_counter() - t0, 4)
        REMEDIATION_EXECUTIONS.labels(
            adapter="dry_run",
            action=request.action.value,
            outcome="SUCCEEDED",
        ).inc()
        return ExecutionResult(
            execution_id=request.execution_id,
            adapter="dry_run",
            playbook=request.playbook,
            target_host=request.target_host,
            dry_run=True,
            success=True,
            return_code=0,
            status="SUCCEEDED",
            duration_seconds=duration,
            stdout_excerpt=f"[DRY_RUN] Validated command: {cmd_preview}",
            stderr_excerpt="",
        )
