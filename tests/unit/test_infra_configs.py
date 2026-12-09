"""Static integrity checks across Compose, K8s, Grafana, Alertmanager, and playbooks."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_all_yaml_files_parse_cleanly() -> None:
    playbooks_dir = REPO_ROOT / "src" / "incident_platform" / "remediation" / "playbooks"
    infra_yaml = [p for p in (REPO_ROOT / "infra").rglob("*.y*ml") if "templates" not in p.parts]
    yaml_files = (
        list((REPO_ROOT / "config").rglob("*.y*ml"))
        + infra_yaml
        + list(playbooks_dir.rglob("*.y*ml"))
    )
    assert len(yaml_files) >= 18
    for path in yaml_files:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        assert docs, f"Empty YAML file: {path}"


def test_compose_uses_alloy_not_promtail_and_no_hardcoded_grafana_password() -> None:
    compose_path = REPO_ROOT / "infra" / "docker-compose.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose["services"]
    assert "alloy" in services
    assert "promtail" not in services
    assert services["alloy"]["image"].startswith("grafana/alloy:")
    gf_env = services["grafana"]["environment"]
    assert "${GF_SECURITY_ADMIN_PASSWORD" in gf_env["GF_SECURITY_ADMIN_PASSWORD"]


def test_grafana_dashboard_matches_datasource_uid_and_platform_metrics() -> None:
    ds_path = REPO_ROOT / "infra" / "grafana" / "provisioning" / "datasources" / "datasources.yaml"
    ds_doc = yaml.safe_load(ds_path.read_text(encoding="utf-8"))
    datasource_uids = {item["uid"] for item in ds_doc["datasources"]}
    assert "Prometheus" in datasource_uids

    dash_path = (
        REPO_ROOT / "infra" / "grafana" / "provisioning" / "dashboards" / "incident-platform.json"
    )
    dashboard = json.loads(dash_path.read_text(encoding="utf-8"))
    metrics_py = (
        REPO_ROOT / "src" / "incident_platform" / "observability" / "metrics.py"
    ).read_text(encoding="utf-8")

    assert "OpsWeft" in dashboard["title"]
    assert len(dashboard["panels"]) == 6
    metrics_seen: set[str] = set()
    for panel in dashboard["panels"]:
        assert panel["datasource"]["uid"] in datasource_uids
        for target in panel["targets"]:
            expr = target["expr"]
            for metric_name in re.findall(r"\b(incident_[a-z0-9_]+)\b", expr):
                base_name = metric_name.removesuffix("_bucket")
                metrics_seen.add(metric_name)
                assert (
                    base_name in metrics_py
                ), f"Dashboard references unknown metric: {metric_name}"
    assert "incident_active_count" in metrics_seen
    assert "incident_llm_duration_seconds_bucket" in metrics_seen


def test_k8s_alert_rules_align_with_paymentservice_metrics() -> None:
    alert_rules = yaml.safe_load(
        (REPO_ROOT / "infra" / "prometheus" / "alert.rules.yml").read_text(encoding="utf-8")
    )
    paymentservice_py = (REPO_ROOT / "workloads" / "paymentservice" / "app.py").read_text(
        encoding="utf-8"
    )
    rule_names = {r["alert"]: r for g in alert_rules["groups"] for r in g["rules"]}
    assert "PaymentServiceHighErrorRate" in rule_names
    assert "paymentservice_requests_total" in paymentservice_py
    assert "paymentservice_requests_total" in rule_names["PaymentServiceHighErrorRate"]["expr"]
