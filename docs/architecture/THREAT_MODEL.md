# OpsWeft — Production Threat Model

**Scope:** Control Plane (`incident_platform` FastAPI + Worker Pool), Persistence (`PostgreSQL` / `SQLite`), Operator Console (`/console`), Observability Integrations (`Prometheus`, `Loki`, `Alertmanager`), Optional LLM (`Ollama`), Remediation (`Ansible` + Target SSH), and Software Supply Chain.  
**Last Reviewed:** 2026-12-10 (`main`)

---

## 1. Trust Boundaries & Network Zones

```
[Prometheus / Blackbox / Loki] (Internal Telemetry Zone)
              │ Scrapes / Queries (HTTP inside Private Net / K8s NetPol)
              ▼
[Alertmanager] ──(Bearer `WEBHOOK_AUTH_TOKEN`, alerts:ingest)──► [TLS Ingress / Trusted Proxy]
                                                                          │
[Operators]    ──(HTTPS + RBAC Bearer Token + Origin check)──────────────►├─► [OpsWeft Control Plane]
                                                                          │         │
                                                                    [SQLite / Postgres] (ACID + SHA-256 Audit Chain)
                                                                          │
[Target SSH Nodes (`remediator` + restricted sudoers)] ◄──(Allowlisted Playbook, `--limit`, DRY_RUN=true default)
```

---

## 2. Threat Scenarios, Controls & Residual Risk

| Threat Vector | Trust Boundary Crossed | Impact if Exploited | Implemented Technical Controls | Residual Risk & Verification |
|---|---|---|---|---|
| **1. Webhook Spoofing / Flooding** | Telemetry/External -> `/api/v1/alerts/webhook` | False incident creation, alert storm DoS, queue exhaustion | Constant-time `verify_webhook_token` (`sha256$`/`pbkdf2_sha256$`/secret), `MAX_WEBHOOK_BYTES` (`262KB`), trusted-proxy IP extraction + `SlidingWindowRateLimiter`, Pydantic strict payload schema (`422`) | Stolen Alertmanager token still allows firing alerts within allowlisted profiles (cannot force mutations if `DRY_RUN=true` or telemetry is `OK`/`UNKNOWN`). Verified in API & rate-limit tests. |
| **2. Operator Compromise / Privilege Escalation** | Operator/Browser -> `/api/v1/*` | Unauthorized execution approvals, breaker resets, backup/retention tampering | Least-privilege RBAC (`viewer` < `operator` < `admin`), hashed token specs + `expires_at`, DB-persisted `revoked_tokens` + `/api/v1/system/tokens/revoke`, auth-failure throttling (`429`), strict CSP + HSTS + Origin checks | Leaked `admin` token prior to revocation retains access until revoked (`admin` revocation takes immediate effect via DB check). Verified in RBAC & revocation tests. |
| **3. Approval Replay & Context Substitution** | Operator -> `/api/v1/approvals/{id}/decision` | Re-running stale/already-used host restart or diverting target host | Partial unique index `idx_active_approval_per_decision`, atomic `PENDING_APPROVAL -> APPROVED` update (`409` on replay), `410` expiry enforcement, parameter binding `(incident_id, decision_id, action, target_host)` + SHA-256 `context_hash` + latest-decision guard (`422`), `circuit_breaker` `409` gate | Requires stolen unexpired operator credential *before* TTL expires (`APPROVAL_TTL_SECONDS`). Verified in `test_api_approval_e2e.py` & `test_production_security_and_durability.py`. |
| **4. Prompt Injection via Logs / Alert Labels** | Monitored App Logs -> Loki -> Ollama Prompt | Coercing AI diagnosis JSON into recommending dangerous commands or claiming fake high confidence | Prompt delimiter escaping (`</`, `<telemetry_data` escaped in `_build_safe_prompt_context`), strict Pydantic validation on AI JSON, grounded confidence cap, **LLM output has zero execution authority** (`PolicyEngine` ignores LLM suggested text) | Malicious log text could degrade advisory root-cause summary prose, but **cannot** trigger unallowlisted actions or bypass `PolicyEngine`. Verified in `test_final_audit_regressions.py`. |
| **5. Poisoned / Missing / Compromised Telemetry** | Prometheus / Blackbox -> `PolicyEngine` & `HealthVerifier` | Triggering restarts blindly when monitoring is down, or marking failed restarts as recovered | Explicit `CollectionStatus` (`OK`/`EMPTY`/`UNAVAILABLE`); `UNKNOWN` blocks all restarts (`BLOCK_UNKNOWN_TELEMETRY_*`); 2-poll `HealthVerifier` never equates `rc == 0` with recovery; 3 consecutive failures trip global circuit breaker | Compromised Prometheus returning forged healthy series can pause escalation; mitigated by internal K8s NetworkPolicies blocking arbitrary pod egress. |
| **6. Compromised Remediation Target / Command Injection** | Control Plane -> Target Host SSH (`AnsibleExecutor`) | Arbitrary command execution as root or pivot across hosts | Action->playbook static dict (`ACTION_PLAYBOOKS`), path containment inside `ANSIBLE_PLAYBOOK_DIR`, strict INI host allowlist (`parse_inventory_hosts`), `create_subprocess_exec` (`shell=False`), `--limit`, dedicated `remediator` user with narrow `sudoers` (`/usr/bin/systemctl restart/status nginx|prometheus-node-exporter`), `DRY_RUN=true` default | Compromised target host cannot pivot back cleanly unless SSH client has RCE; SSH keys must be rotated & restricted at deploy time. |
| **7. Database Tampering / Crash Inconsistency** | Disk / Host -> SQLite / PostgreSQL | Silent log rewriting, double-restart on pod crash | Linearizable SHA-256 `audit_events` hash chain verified on `/system/overview` & `/metrics` (`incident_audit_chain_valid`), non-retriable `EXECUTE` jobs (`max_attempts=1`), PostgreSQL `FOR UPDATE SKIP LOCKED` & graceful lease release | DBA/root access to DB host allows rewriting both `system_state` anchor and `audit_events` simultaneously unless exported off-host (WORM/S3 logs). |
| **8. Supply Chain & Malicious ML Checkpoints** | PyPI / Docker Base / `ml/*.pt` -> Runtime | Vulnerable packages or `pickle` RCE in `DQNScorer` | Multi-stage non-root UID `10001` images with `pip`/`setuptools`/`wheel` and `ensurepip` stripped (`0` HIGH/CRITICAL fixable Trivy CVEs), `readOnlyRootFilesystem: true`, `cap_drop: ALL`, `torch.load(..., weights_only=True)` + external `hmac.compare_digest(sha256)`, CycloneDX SBOM & Trivy gates | Custom-index `torch+cpu` wheel in optional `[ml]` env is omitted from Slim runtime image, audited via OSV (`--vulnerability-service osv`) after normalizing the `+cpu` local tag, and tracked via lockfile + SBOM. |
