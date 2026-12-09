#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "=== OpsWeft Local Setup ==="

for cmd in docker python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    if [[ "${cmd}" == "python3" ]] && command -v python >/dev/null 2>&1; then
      continue
    fi
    echo "ERROR: Required command '${cmd}' not found on PATH." >&2
    exit 1
  fi
done

PY_BIN="$(command -v python3 || command -v python)"

if ! docker compose version >/dev/null 2>&1; then
  echo "ERROR: Docker Compose v2 plugin is required." >&2
  exit 1
fi
if ! docker info --format "{{.ServerVersion}}" >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is not reachable. Start Docker Engine / Docker Desktop and retry." >&2
  exit 1
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "[CREATED] .env copied from .env.example."
else
  echo "[OK] Existing .env preserved (never overwritten)."
fi

mkdir -p .secrets

"${PY_BIN}" - <<'PY'
import json, secrets
from pathlib import Path

root = Path(".")
env_path = root / ".env"
wh_path = root / ".secrets" / "webhook_token"
op_path = root / ".secrets" / "operator_tokens.json"

lines = env_path.read_text(encoding="utf-8").splitlines()
kv = {}
for line in lines:
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k, v = s.split("=", 1)
        kv[k.strip()] = v.strip()

def is_placeholder(val: str) -> bool:
    return (not val) or ("replace-with-" in val)

changed = []
wh_val = kv.get("WEBHOOK_AUTH_TOKEN", "")
if is_placeholder(wh_val):
    wh_val = wh_path.read_text(encoding="utf-8").strip() if wh_path.exists() and wh_path.read_text(encoding="utf-8").strip() else secrets.token_urlsafe(32)
    wh_path.write_text(wh_val, encoding="utf-8")
    kv["WEBHOOK_AUTH_TOKEN"] = wh_val
    changed.append("WEBHOOK_AUTH_TOKEN")
elif not wh_path.exists() or not wh_path.read_text(encoding="utf-8").strip():
    wh_path.write_text(wh_val, encoding="utf-8")
    changed.append(".secrets/webhook_token")

op_raw = kv.get("OPERATOR_TOKENS_JSON", "")
needs_op = is_placeholder(op_raw)
if not needs_op:
    try:
        parsed = json.loads(op_raw)
        needs_op = not isinstance(parsed, dict) or not parsed
    except Exception:
        needs_op = True

if needs_op:
    if op_path.exists() and op_path.read_text(encoding="utf-8").strip():
        op_raw = op_path.read_text(encoding="utf-8").strip()
    else:
        op_raw = json.dumps({secrets.token_urlsafe(32): "local-operator"})
        op_path.write_text(op_raw, encoding="utf-8")
        changed.append(".secrets/operator_tokens.json")
    kv["OPERATOR_TOKENS_JSON"] = op_raw
    changed.append("OPERATOR_TOKENS_JSON")
elif not op_path.exists() or not op_path.read_text(encoding="utf-8").strip():
    op_path.write_text(op_raw, encoding="utf-8")
    changed.append(".secrets/operator_tokens.json")

gf_pw = kv.get("GF_SECURITY_ADMIN_PASSWORD", "")
if is_placeholder(gf_pw):
    kv["GF_SECURITY_ADMIN_PASSWORD"] = secrets.token_urlsafe(18)
    changed.append("GF_SECURITY_ADMIN_PASSWORD")

if any(k in changed for k in ("WEBHOOK_AUTH_TOKEN", "OPERATOR_TOKENS_JSON", "GF_SECURITY_ADMIN_PASSWORD")):
    new_lines = []
    seen = set()
    for line in lines:
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k = s.split("=", 1)[0].strip()
            if k in kv:
                new_lines.append(f"{k}={kv[k]}")
                seen.add(k)
                continue
        new_lines.append(line)
    for k in ("WEBHOOK_AUTH_TOKEN", "OPERATOR_TOKENS_JSON", "GF_SECURITY_ADMIN_PASSWORD"):
        if k not in seen and k in kv:
            new_lines.append(f"{k}={kv[k]}")
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

print("UPDATED:" + (",".join(sorted(set(changed))) if changed else "none"))
PY

docker compose --env-file .env -f infra/docker-compose.yml config -q
echo "[OK] Docker Compose configuration valid."
echo "Next step: ./scripts/demo.sh"
