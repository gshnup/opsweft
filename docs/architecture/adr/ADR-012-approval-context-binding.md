# ADR-012: Cryptographic Approval Context Binding and Stale-Decision Rejection

- **Status:** Accepted (`2026-12-10`)
- **Context:** Previously, `approvals` verified `(incident_id, decision_id, requested_action, target_host)` at submit time, yet did not cryptographically detect if underlying decision parameters drifted or if a newer decision had superseded an earlier approval record.
- **Decision:** Store a SHA-256 `context_hash` computed over canonical `(incident_id, decision_id, requested_action, target_host, playbook, decision_reason)` in `approvals.context_hash` (migration `002`). On `decide_approval`, recompute expected hash against the authoritative `remediation_decisions` row in constant time (`hmac.compare_digest`), verify `decision_id` matches the latest decision for that `incident_id`, and confirm the incident is not already terminal/recovered (`RESOLVED`, `ESCALATED`, `RECOVERED`).
- **Trade-offs:** Minimal additional indexed query inside the approval transaction in exchange for defense-in-depth against approval tampering or split-brain decision replays.
