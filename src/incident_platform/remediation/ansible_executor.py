"""Least-privilege, host-locked Ansible execution adapter."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import defaultdict
from pathlib import Path

from incident_platform.observability.logging import log_event
from incident_platform.observability.metrics import REMEDIATION_EXECUTIONS
from incident_platform.remediation.executor import (
    parse_inventory_hosts,
    validate_execution_request,
)
from incident_platform.schemas import ExecutionRequest, ExecutionResult

logger = logging.getLogger("incident_platform.remediation.ansible")


class AnsibleExecutor:
    """Executes allowlisted Ansible playbooks safely without shell interpolation."""

    def __init__(
        self,
        playbook_dir: Path,
        inventory_path: Path,
        timeout_seconds: int = 90,
    ) -> None:
        self.playbook_dir = playbook_dir
        self.inventory_path = inventory_path
        self.timeout_seconds = timeout_seconds
        self._host_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        allowed_hosts = parse_inventory_hosts(self.inventory_path)
        if not allowed_hosts:
            raise ValueError(f"No allowlisted hosts found in inventory: {self.inventory_path}")
        playbook_path = validate_execution_request(request, self.playbook_dir, allowed_hosts)

        # --limit restricts target scope (security rests on allowlist + shell=False + sudoers)
        cmd = [
            "ansible-playbook",
            str(playbook_path),
            "-i",
            str(self.inventory_path),
            "--limit",
            request.target_host,
        ]

        host_lock = self._host_locks[request.target_host]
        async with host_lock:
            t0 = time.perf_counter()
            log_event(
                logger,
                "info",
                "Executing allowlisted Ansible playbook",
                execution_id=request.execution_id,
                playbook=request.playbook,
                target_host=request.target_host,
            )
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    stdout_b, stderr_b = await asyncio.wait_for(
                        proc.communicate(), timeout=self.timeout_seconds
                    )
                except TimeoutError:
                    proc.kill()
                    with contextlib.suppress(ProcessLookupError):
                        await proc.wait()
                    duration = round(time.perf_counter() - t0, 3)
                    REMEDIATION_EXECUTIONS.labels(
                        adapter="ansible",
                        action=request.action.value,
                        outcome="TIMED_OUT",
                    ).inc()
                    return ExecutionResult(
                        execution_id=request.execution_id,
                        adapter="ansible",
                        playbook=request.playbook,
                        target_host=request.target_host,
                        dry_run=False,
                        success=False,
                        return_code=None,
                        status="TIMED_OUT",
                        duration_seconds=duration,
                        stdout_excerpt="",
                        stderr_excerpt=f"Timed out after {self.timeout_seconds}s",
                    )

                duration = round(time.perf_counter() - t0, 3)
                rc = proc.returncode
                ok = rc == 0
                outcome = "SUCCEEDED" if ok else "FAILED"
                REMEDIATION_EXECUTIONS.labels(
                    adapter="ansible",
                    action=request.action.value,
                    outcome=outcome,
                ).inc()
                return ExecutionResult(
                    execution_id=request.execution_id,
                    adapter="ansible",
                    playbook=request.playbook,
                    target_host=request.target_host,
                    dry_run=False,
                    success=ok,
                    return_code=rc,
                    status=outcome,  # type: ignore[arg-type]
                    duration_seconds=duration,
                    stdout_excerpt=stdout_b.decode("utf-8", errors="replace")[-4000:],
                    stderr_excerpt=stderr_b.decode("utf-8", errors="replace")[-4000:],
                )
            except FileNotFoundError:
                duration = round(time.perf_counter() - t0, 3)
                REMEDIATION_EXECUTIONS.labels(
                    adapter="ansible",
                    action=request.action.value,
                    outcome="FAILED",
                ).inc()
                return ExecutionResult(
                    execution_id=request.execution_id,
                    adapter="ansible",
                    playbook=request.playbook,
                    target_host=request.target_host,
                    dry_run=False,
                    success=False,
                    return_code=None,
                    status="FAILED",
                    duration_seconds=duration,
                    stdout_excerpt="",
                    stderr_excerpt="ansible-playbook binary not found on PATH",
                )
