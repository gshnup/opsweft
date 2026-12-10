#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

export DRY_RUN=true
export AUTO_REMEDIATE=false

if [[ ! -f .env || ! -f .secrets/operator_tokens.json ]]; then
  "${SCRIPT_DIR}/setup.sh"
fi

echo "=== OpsWeft Reproducible Local Demo (DRY_RUN=true) ==="
docker compose --env-file .env -f infra/docker-compose.yml up -d --build

PY_BIN="$(command -v python3 || command -v python)"

echo "Waiting for /readyz, Loki, Grafana, and Prometheus targets..."
"${PY_BIN}" - <<'PY'
import time, urllib.request, json

deadline = time.time() + 90
while time.time() < deadline:
    try:
        r = json.loads(urllib.request.urlopen("http://127.0.0.1:8000/readyz", timeout=3).read())
        loki_code = urllib.request.urlopen("http://127.0.0.1:3100/ready", timeout=3).status
        gf = json.loads(urllib.request.urlopen("http://127.0.0.1:3000/api/health", timeout=3).read())
        t = json.loads(urllib.request.urlopen("http://127.0.0.1:9090/api/v1/targets", timeout=3).read())
        up_jobs = {x["labels"].get("job") for x in t["data"]["activeTargets"] if x.get("health") == "up"}
        if r.get("sqlite_ok") and loki_code == 200 and gf.get("database") == "ok" and {"incident-platform", "paymentservice", "blackbox-http"}.issubset(up_jobs):
            print("[OK] Core services and Prometheus targets are UP.")
            break
    except Exception:
        pass
    time.sleep(3)
else:
    raise SystemExit("Timed out waiting for stack readiness")
PY

OP_TOKEN="$("${PY_BIN}" -c "import json; print(next(iter(json.loads(open('.secrets/operator_tokens.json', encoding='utf-8').read()).keys())))")"
export OP_TOKEN

BEFORE_STATE="$("${PY_BIN}" - <<'PY'
import json, os, urllib.request
headers = {"Authorization": f"Bearer {os.environ['OP_TOKEN']}"}
req = urllib.request.Request("http://127.0.0.1:8000/api/v1/incidents?limit=200", headers=headers)
items = json.loads(urllib.request.urlopen(req, timeout=5).read()).get("items", [])
print(json.dumps({x["incident_id"]: str(x.get("last_seen_at") or "") for x in items}))
PY
)"
export BEFORE_STATE

echo "Triggering synthetic PaymentService outage (/crash x 35)..."
for _ in $(seq 1 35); do
  curl -s -o /dev/null http://127.0.0.1:8088/crash || true
  sleep 0.1
done

"${PY_BIN}" - <<'PY'
import json, os, time, urllib.request

headers = {"Authorization": f"Bearer {os.environ['OP_TOKEN']}"}
def get_json(url):
    req = urllib.request.Request(url, headers=headers)
    return json.loads(urllib.request.urlopen(req, timeout=5).read())

before = json.loads(os.environ.get("BEFORE_STATE", "{}"))
inc_id = None
deadline = time.time() + 120
while time.time() < deadline:
    for item in get_json("http://127.0.0.1:8000/api/v1/incidents?limit=50").get("items", []):
        iid = item["incident_id"]
        if iid not in before or (
            item.get("alertname") == "PaymentServiceHighErrorRate"
            and str(item.get("last_seen_at") or "") != before[iid]
            and item.get("status") not in {"RESOLVED", "ESCALATED", "RECOVERED"}
        ):
            inc_id = iid
            break
    if inc_id:
        break
    time.sleep(4)
if not inc_id:
    raise SystemExit("No new incident ingested within 120s")

detail = None
end_poll = time.time() + 330
while time.time() < end_poll:
    detail = get_json(f"http://127.0.0.1:8000/api/v1/incidents/{inc_id}")
    if detail["incident"]["status"] in {"DRY_RUN_LOGGED", "AWAITING_APPROVAL", "SUPPRESSED_NO_ACTION", "ESCALATED", "RECOVERED", "RESOLVED"}:
        break
    time.sleep(3)

inc = detail["incident"]
diag = detail["diagnoses"][-1] if detail["diagnoses"] else {}
dec = detail["decisions"][-1] if detail["decisions"] else {}
print(f"Incident: {inc['incident_id']} | Alert={inc['alertname']} | Status={inc['status']} | Severity={inc['severity']}")
if diag:
    diag_status = diag.get("provider_status") or diag.get("status") or "unknown"
    print(f"AI: {diag_status} ({diag['model_name']}) | Confidence={diag['confidence']} | Grounded={bool(diag['evidence_grounded'])}")
if dec:
    print(f"Decision: {dec['policy_action']} | Mode={dec['execution_mode']} | Reason={dec['reason']}")
print("Mode: DRY_RUN=true (no live host mutation executed)")
PY

echo "Open http://localhost:8000/console and http://localhost:3000/d/incident-platform-ops"
echo "Stop cleanly (preserving volumes): ./scripts/stop.sh"
