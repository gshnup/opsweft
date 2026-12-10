# OpsWeft Evidence Assets & Future Demo Recording Script

No fabricated screenshots or synthetic dashboard renders exist in this repository. All PNG screenshots in `docs/assets/` were captured genuinely against the running 9-service Docker Compose stack during runtime validation.

---

## 1. Brand Vector Assets (`docs/brand/`)

| Asset | File | Purpose |
|---|---|---|
| Primary Horizontal Wordmark | [../brand/logo.svg](../brand/logo.svg) | Dark-surface monochrome-compatible README lockup (`OpsWeft — Signals in. Verified recovery out.`) |
| Square Monogram Icon | [../brand/icon.svg](../brand/icon.svg) | Favicon, Operator Console header mark, and compact square badge (`64x64`) |
| Visual Standard | [../brand/identity.md](../brand/identity.md) | Palette tokens, typography rules, copy guidelines, and namespace verification |

---

## 2. Genuine Runtime Captures (`docs/assets/`)

| Capture | File | Observed System State Shown |
|---|---|---|
| Prometheus Scrape Targets | [prometheus-targets-up.png](./prometheus-targets-up.png) | All 4 Compose targets (`blackbox-http`, `incident-platform`, `paymentservice`, `prometheus`) reporting `1 / 1 up` |
| Prometheus Alert Evaluation | [prometheus-alert-firing.png](./prometheus-alert-firing.png) | `incident-platform-rules` evaluating `WebHttpProbeFailed` in `FIRING (1)` state alongside `PaymentServiceHighErrorRate` and `HighCPUUsage` |
| Alertmanager Delivery Group | [alertmanager-alert-firing.png](./alertmanager-alert-firing.png) | Alertmanager `incident-platform-webhook` receiver holding `WebHttpProbeFailed` (`instance="http://mock-web-target/"`, `severity="critical"`) |
| Grafana Operations Dashboard | [grafana-operations-recovery.png](./grafana-operations-recovery.png) | Genuine 6-panel Phase 9 Grafana capture (`OpsWeft — Incident Intelligence & Verification Overview`) showing all scrape targets up, severity vs. lifecycle counts, webhook ingestion & queue depth, ACK/LLM p95 latency, AI confidence vs. policy decisions, and `DRY_RUN` + `paymentservice` 5xx recovery |

---

## 3. Concise Presenter Script (2.5-Minute Live Screen Recording Guide)

For a future live walkthrough recording once Compose is running via `.\scripts\demo.ps1`:

1. **`0:00 – 0:25` Architecture & Stack Health:** Show `README.md` Mermaid pipeline -> open `http://localhost:8000/readyz` (`sqlite_ok: true`, `dry_run: true`) and `http://localhost:8000/console` logged in cleanly -> show all 4 targets `UP` at `http://localhost:9090/targets`.
2. **`0:25 – 1:00` Synthetic Outage & Async Ingestion:** Trigger `http://localhost:8088/crash` -> watch `PaymentServiceHighErrorRate` move `Pending -> Firing` in Prometheus and hit Alertmanager (`:9093`). Show fast non-blocking `202 Accepted` (`< 5 ms`).
3. **`1:00 – 1:45` Telemetry, Grounded AI & Policy Gate:** Open the new incident in OpsWeft Operator Console (`/console`), pointing out Prometheus/Loki status (`OK`), confirmed evidence quotes, **AI Confidence** displayed separately from **Alert Severity**, and deterministic `ESCALATE_HUMAN` (`RULE_APP_INVESTIGATION_ONLY`).
4. **`1:45 – 2:20` Safe Infrastructure Remediation (`mock-web-probe`):** Run `.\scripts\demo.ps1 -Scenario mock-web-probe` (showing `DRY_RUN=true` simulation `DRY_RUN_LOGGED`) and highlight `http://localhost:3000/d/incident-platform-ops` showing the six operational panels updating cleanly.
5. **`2:20 – 2:40` Clean Shutdown:** Run `.\scripts\stop.ps1` and verify SQLite/Prometheus/Loki/Grafana volumes remain intact.
