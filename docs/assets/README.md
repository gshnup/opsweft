# Portfolio Evidence & Local Demonstration Captures

To preserve strict engineering honesty, no fabricated screenshots or synthetic terminal outputs are checked into version control.

When running the Docker Compose demonstration stack (`docs/guides/quickstart-compose.md`), recommended verification evidence artifacts to capture locally include:

1. **Stack Readiness:** `GET http://localhost:8000/readyz` showing `sqlite_ok: true` and `circuit_breaker_open: false`.
2. **Prometheus Targets & Alert Rules:** `http://localhost:9090/targets` showing `incident-platform`, `paymentservice`, and `blackbox-http` (`mock-web-target`) healthy, plus firing alerts under `/alerts`.
3. **Grafana Dashboard (`Incident Platform Operations`):** `http://localhost:3000/d/incident-platform-ops` showing webhook ACK p95 latency, queue depth, execution/verification counters, and PaymentService 500 error spike + recovery.
4. **Incident Audit Trail JSON:** `GET /api/v1/incidents/{incident_id}` demonstrating telemetry snapshots (`OK` vs `EMPTY` vs `UNAVAILABLE`), bounded approval attribution (`decided_by_principal`), execution results, 2-pass verification, and hash-chained `audit_events`.
5. **Test & Coverage Summary:** Local output of `pytest --cov=incident_platform --cov-report=term-missing` alongside `ml/eval_report.json` benchmark numbers.
