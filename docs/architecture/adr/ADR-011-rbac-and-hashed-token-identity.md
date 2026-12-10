# ADR-011: Least-Privilege RBAC, Hashed Token Identity, and Trusted-Proxy Handling

- **Status:** Accepted (`2026-12-10`)
- **Context:** Flat `OPERATOR_TOKENS_JSON` string maps granted identical administrative permissions (including circuit-breaker resets) to every operator credential, stored raw strings in environment secrets, lacked expiration/revocation controls, and trusted `request.client.host` directly without reverse-proxy validation.
- **Decision:**
  - Enforce server-side RBAC roles (`viewer` < `operator` < `admin`) across all API endpoints while keeping flat `{"token": "principal"}` entries defaulted to `"operator"` for local demo/test compatibility.
  - Support salted PBKDF2-SHA256 (`pbkdf2_sha256$<iter>$<salt>$<hex>`) and SHA-256 (`sha256$<hex>`) token specs verified in constant time alongside per-token `expires_at` timestamps and persisted `revoked_tokens` checks (`POST /api/v1/system/tokens/revoke`).
  - Extract client IP and scheme exclusively from `TRUSTED_PROXIES` CIDRs using rightmost-untrusted-hop parsing on `X-Forwarded-For`, emit HSTS when `ENABLE_HSTS=true` or trusted `X-Forwarded-Proto=https`, deny CORS by default (`CORS_ALLOWED_ORIGINS=""`), and reject cross-origin browser `POST` writes (`Origin` vs `Host` check).
- **Trade-offs:** Static JSON secret configuration avoids requiring external OIDC/DB user tables during self-hosted deployment, at the cost of requiring Kubernetes Secret reload / pod rollout for adding new non-revoked tokens (revocation itself is dynamic and immediate in the shared database). Enterprise multi-tenant SSO remains a future OIDC extension.
