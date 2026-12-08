"""Unit tests for SQLite WAL job durability, leases, dead-letter, and backups."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from incident_platform.schemas import (
    ActionType,
    AlertStatus,
    ExecutionMode,
    IncidentStatus,
    JobStatus,
    JobType,
    NormalizedAlert,
    RemediationDecision,
)
from incident_platform.storage.sqlite import SQLiteStore


def _sample_alert(name: str = "WebHttpProbeFailed") -> NormalizedAlert:
    return NormalizedAlert(
        alertname=name,
        service="linux-host",
        instance="web",
        severity="critical",
        status=AlertStatus.FIRING,
        fingerprint="fp-123",
        dedup_key=f"dk-{name}",
        labels={"alertname": name},
        annotations={},
        starts_at=datetime.now(UTC),
    )


def test_job_retry_backoff_and_dead_letter(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "queue.db", max_attempts=2)
    store.initialize()
    try:
        inc_id, outcome, enqueued = store.ingest_firing_alert(_sample_alert(), 300)
        assert outcome == "accepted"
        assert enqueued is True

        job = store.claim_next_job("worker-1", 60)
        assert job is not None
        assert job.job_type == JobType.INVESTIGATE

        # First failure -> re-queued with backoff
        s1 = store.fail_or_requeue_job(job.job_id, "transient error", backoff_base_seconds=0.0)
        assert s1 == JobStatus.PENDING

        # Second claim + second failure -> DEAD_LETTER + incident ESCALATED
        job2 = store.claim_next_job("worker-1", 60)
        assert job2 is not None
        s2 = store.fail_or_requeue_job(job2.job_id, "permanent error")
        assert s2 == JobStatus.DEAD_LETTER

        detail = store.get_incident_detail(inc_id)
        assert detail is not None
        assert detail["incident"]["status"] == IncidentStatus.ESCALATED.value
        assert len(detail["audit_events"]) >= 2
        assert (
            detail["audit_events"][-1]["prev_event_hash"]
            == detail["audit_events"][-2]["event_hash"]
        )
    finally:
        store.close()


def test_abandoned_execute_job_never_double_runs_and_backup_works(tmp_path: Path) -> None:
    db_file = tmp_path / "exec.db"
    store = SQLiteStore(db_file, max_attempts=3)
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(_sample_alert("DataNodeExporterDown"), 300)
        dec = RemediationDecision(
            decision_id="dec-1",
            incident_id=inc_id,
            policy_action=ActionType.RESTART_NODE_EXPORTER,
            execution_mode=ExecutionMode.AUTO_EXECUTE,
            target_host="data",
            playbook="restart_node_exporter.yml",
            reason="RULE_DATA_EXPORTER_DOWN",
            blocked_by_safety=False,
            requires_approval=False,
        )
        store.save_decision(dec)
        job_id = store.enqueue_job(
            inc_id, JobType.EXECUTE, "execute:dec-1:data", {"target": "data"}
        )
        assert job_id is not None

        # Duplicate idempotency key is rejected
        dup_id = store.enqueue_job(
            inc_id, JobType.EXECUTE, "execute:dec-1:data", {"target": "data"}
        )
        assert dup_id is None

        # Claim investigate first so execute is next
        inv = store.claim_next_job("w1", 60)
        assert inv is not None
        store.complete_job(inv.job_id)

        exec_job = store.claim_next_job("w1", 60)
        assert exec_job is not None
        assert exec_job.job_type == JobType.EXECUTE

        # Simulate expired lease
        expired_iso = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        with store.write_transaction() as c:
            c.execute(
                "UPDATE job_queue SET lease_expires_at = ? WHERE job_id = ?",
                (expired_iso, exec_job.job_id),
            )

        recovered = store.recover_abandoned_jobs(force_all_in_progress=False)
        assert exec_job.job_id in recovered
        detail = store.get_incident_detail(inc_id)
        assert detail is not None
        assert detail["incident"]["status"] == IncidentStatus.ESCALATED.value
        assert any(e["event_type"] == "INTERRUPTED_EXECUTION" for e in detail["audit_events"])

        # Online backup verification
        backup_path = tmp_path / "backup.db"
        store.backup_to(backup_path)
        assert backup_path.exists()
        backup_store = SQLiteStore(backup_path)
        backup_store.initialize()
        assert backup_store.check_health() is True
        backup_store.close()
    finally:
        store.close()


def test_job_lease_renewal_only_extends_matching_active_worker(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "lease.db")
    store.initialize()
    try:
        store.ingest_firing_alert(_sample_alert("LeaseHeartbeatTest"), 300)
        job = store.claim_next_job("worker-a", 15)
        assert job is not None

        with store.write_transaction() as c:
            row_before = c.execute(
                "SELECT lease_expires_at FROM job_queue WHERE job_id = ?", (job.job_id,)
            ).fetchone()
        assert row_before is not None

        # Wrong worker lease id cannot renew
        assert store.renew_job_lease(job.job_id, "worker-b", 300) is False
        # Matching active worker lease renews cleanly
        assert store.renew_job_lease(job.job_id, "worker-a", 300) is True

        with store.write_transaction() as c:
            row_after = c.execute(
                "SELECT lease_expires_at FROM job_queue WHERE job_id = ?", (job.job_id,)
            ).fetchone()
        assert row_after is not None
        assert str(row_after["lease_expires_at"]) > str(row_before["lease_expires_at"])
    finally:
        store.close()
