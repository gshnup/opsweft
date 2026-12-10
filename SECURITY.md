# Security Policy & Production Security Architecture

## 1. Credential Hygiene & Legacy Notice

- This repository contains **zero committed secrets** and excludes `.env`, `.secrets/`, private SSH keys, kubeconfig files, and SQLite state files via `.gitignore`.
- **Notice on Legacy Baseline Asset:** The upstream historical repository `korrelate` (`6ae1750`) contains a screenshot exposing an inactive/legacy Slack Incoming Webhook URL. That URL is **strictly excluded** from OpsWeft and must never be reused. Live Slack delivery defaults to `SLACK_ENABLED=false` (recording safe console fallback events).

## 2. Authentication, RBAC Identity & Token Lifecycle

- **Hashed Token Storage:** Both `WEBHOOK_AUTH_TOKEN` and entries in `OPERATOR_TOKENS_JSON` accept plaintext tokens (local dev convenience only), `sha256$<hex>` digests, or salted `pbkdf2_sha256$<iterations>$<salt>$<digest>` hashes verified with constant-time `hmac.compare_digest` / `hashlib.pbkdf2_hmac`. Never commit raw tokens in manifests.
- **Role-Based Access Control (`viewer` < `operator` < `admin`):**
  - `POST /api/v1/alerts/webhook`: Authenticated solely via `WEBHOOK_AUTH_TOKEN` (`alerts:ingest` scope). Fails closed in non-test environments if missing or placeholder.
  - `GET /console` APIs, `/api/v1/incidents*`, `/api/v1/approvals` (list), `/api/v1/system/{overview,audit-verify,tokens/revoked}`: Require `viewer`, `operator`, or `admin` (exposing non-secret `token_id`/audit metadata only).
  - `POST /api/v1/approvals/{id}/decision`, `POST /api/v1/system/circuit-breaker/reset`: Require `operator` or `admin`. Client-supplied usernames are ignored; identity derives strictly from authenticated principal.
  - `POST /api/v1/system/tokens/revoke`, `GET /api/v1/system/tokens/active`, `POST /api/v1/system/retention/prune`, `POST /api/v1/system/backup`: Require `admin`.
- **Expiry & Revocation:** Operator/admin records support ISO-8601 UTC `expires_at` bounds and DB-persisted revocation (`revoked_tokens` table, checked on every request).
- **Operator Console Security:** Strictly CSP-protected (`default-src 'self'; script-src 'self'`), DOM-escaped (`textContent` / safe helpers, zero `innerHTML`), and stores operator tokens in memory only (`sessionStorage`/`localStorage` never written).

## 3. Transport, Proxy Trust & Browser Request Boundaries

- **Trusted Proxy Resolution (`TRUSTED_PROXIES`):** `X-Forwarded-For` and `X-Forwarded-Proto` headers are trusted only when the immediate TCP peer belongs to configured CIDR networks, extracting client IP via rightmost-untrusted hop traversal for rate limiting and audit logging.
- **HSTS & CORS:** When `ENABLE_HSTS=true`, HTTPS requests emit `Strict-Transport-Security: max-age=31536000; includeSubDomains`. Cross-origin CORS requests are denied by default (`CORS_ALLOWED_ORIGINS=[]`) and browser mutating `POST` requests with disallowed `Origin` headers are rejected with `403`.
- **Fail-Closed Startup (`APP_ENV=production`):** Refuses startup if `ENABLE_TEST_ENDPOINT=true`, placeholder/missing tokens remain, or SQLite is configured without `ALLOW_SQLITE_IN_PRODUCTION=true`.

## 4. Remediation, AI & Supply-Chain Controls

1. **Cryptographic Approval Binding:** Pending approvals hash `(incident_id, decision_id, requested_action, target_host, playbook, decision_reason)` into a SHA-256 `context_hash`. Approval submission rejects mismatched incident/decision/action/host parameters (`409`), expired approvals (`410`), already-decided replays (`409`), non-latest superseded decisions, and terminal incidents (`409`).
2. **Global Circuit Breaker Enforcement:** Both decision policy evaluation and `EXECUTE` job handlers check `circuit_breaker` state immediately before execution, blocking stale pre-approved jobs if the breaker tripped in the interim.
3. **LLM Prompt Injection Isolation:** Ollama/Mistral 7B outputs advisory JSON wrapped with `<telemetry_data>` delimiters; deterministic policy cannot be overridden by model suggestions or confidence scores.
4. **Telemetry `UNKNOWN` Fail-Closed Blocking:** Empty/unreachable Prometheus or Blackbox probes block automatic remediation (`BLOCK_UNKNOWN_TELEMETRY_*`).
5. **Least-Privilege Ansible & Container Runtime:** Playbooks are immutable package assets executed via `asyncio.create_subprocess_exec` (`shell=False`, per-host lock, allowlisted inventory). Container images run non-root UID `10001`, read-only root filesystem, `allowPrivilegeEscalation: false`, dropped `ALL` capabilities, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`, stripped build tools (`pip`/`setuptools`/`wheel`), and pass Trivy `HIGH,CRITICAL` image + IaC scans and CycloneDX SBOM generation.
6. **Log & Error Redaction:** Structured JSON logs scrub Bearer tokens, hashed secret strings, PostgreSQL DSNs (`postgresql://...`), and Slack webhook paths before output or exception persistence.

## 5. Reporting a Vulnerability

Do not open public issues or pull requests containing tokens, database URLs, SSH keys, or webhook URLs. Report discovered vulnerabilities privately to the repository maintainers for coordinated remediation and token revocation.
