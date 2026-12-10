"""Authentication token hashing, RBAC roles, trusted proxy parsing, and origin guards."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from incident_platform.storage.base import utc_now

OperatorRole = Literal["viewer", "operator", "admin"]

ROLE_LEVEL: dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "admin": 3,
}


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Resolved operator identity, least-privilege role, and stable token ID."""

    principal: str
    role: OperatorRole
    token_id: str


@dataclass(frozen=True)
class OperatorTokenRecord:
    """Server-side parsed operator token definition supporting hashed secrets and expiry."""

    token_id: str
    token_spec: str
    principal: str
    role: OperatorRole = "operator"
    expires_at: datetime | None = None


def derive_token_id(token_spec: str) -> str:
    """Derive a non-secret 16-char token identifier without logging plaintext credentials."""
    clean = token_spec.strip()
    if clean.startswith("sha256$"):
        return clean[len("sha256$") :][:16]
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]


def hash_token_sha256(raw_token: str) -> str:
    """Hash a high-entropy random API token with SHA-256."""
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    return f"sha256${digest}"


def hash_token_pbkdf2(raw_token: str, iterations: int = 210_000) -> str:
    """Hash a secret token with random salt using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", raw_token.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_token_secret(candidate: str, stored_spec: str) -> bool:
    """Constant-time verification against plaintext, `sha256$`, or `pbkdf2_sha256$` specs."""
    cand = candidate.strip()
    spec = stored_spec.strip()
    if not cand or not spec:
        return False

    if spec.startswith("sha256$"):
        expected_hex = spec[len("sha256$") :].lower()
        actual_hex = hashlib.sha256(cand.encode("utf-8")).hexdigest()
        return hmac.compare_digest(actual_hex, expected_hex)

    if spec.startswith("pbkdf2_sha256$"):
        parts = spec.split("$", 3)
        if len(parts) != 4:
            return False
        _, iter_str, salt, expected_hex = parts
        try:
            iterations = int(iter_str)
        except ValueError:
            return False
        if iterations < 10_000:
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", cand.encode("utf-8"), salt.encode("utf-8"), iterations
        ).hex()
        return hmac.compare_digest(actual, expected_hex.lower())

    return hmac.compare_digest(cand, spec)


def parse_trusted_networks(raw_cidrs: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse comma-separated IP/CIDR entries for trusted reverse proxies."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for part in raw_cidrs.split(","):
        item = part.strip()
        if not item:
            continue
        nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def is_trusted_proxy_ip(
    ip_str: str,
    trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    """Return True iff `ip_str` belongs to an explicitly trusted proxy network."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in trusted_networks)


def resolve_client_ip_and_proto(
    peer_ip: str,
    forwarded_for: str | None,
    forwarded_proto: str | None,
    trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> tuple[str, str]:
    """Resolve client IP and scheme, honoring forwarded headers only from trusted proxies."""
    effective_ip = peer_ip.strip() or "unknown"
    effective_proto = "http"

    if is_trusted_proxy_ip(effective_ip, trusted_networks):
        if forwarded_proto:
            proto_candidate = forwarded_proto.split(",")[0].strip().lower()
            if proto_candidate in ("http", "https"):
                effective_proto = proto_candidate
        if forwarded_for:
            # Rightmost untrusted hop prevents trivial client spoofing of leftmost XFF values.
            hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
            for hop in reversed(hops):
                try:
                    addr = ipaddress.ip_address(hop)
                except ValueError:
                    # Stop traversal on malformed token rather than trusting earlier spoofed hops.
                    break
                if not any(addr in net for net in trusted_networks):
                    effective_ip = str(addr)
                    break
            else:
                if hops:
                    effective_ip = hops[0]

    return effective_ip, effective_proto


def has_role_permission(role: str, required_role: OperatorRole) -> bool:
    """Return True if `role` meets or exceeds `required_role`."""
    return ROLE_LEVEL.get(role, 0) >= ROLE_LEVEL[required_role]


def is_record_expired(rec: OperatorTokenRecord) -> bool:
    """Check whether a token record has passed its UTC expiration timestamp."""
    if rec.expires_at is None:
        return False
    return utc_now() >= rec.expires_at
