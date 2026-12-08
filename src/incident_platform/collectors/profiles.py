"""Configurable metric and log profiles loaded from YAML."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class ResolvedTarget:
    target_name: str
    prom_instance: str
    probe_target: str | None
    ansible_host: str | None


@dataclass(frozen=True)
class MetricProfile:
    name: str
    kind: str
    promql: dict[str, str]
    logql: str | None
    target: ResolvedTarget
    recovery_criteria: dict[str, Any] = field(default_factory=dict)


class ProfileRegistry:
    """Loads service and host metric profiles from `config/metric_profiles.yaml`."""

    def __init__(self, profiles_data: dict[str, Any]) -> None:
        self._profiles: dict[str, dict[str, Any]] = profiles_data.get("profiles", {})

    @classmethod
    def from_yaml(cls, path: Path) -> ProfileRegistry:
        if not path.is_file():
            return cls({"profiles": {}})
        loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            return cls({"profiles": {}})
        return cls(loaded)

    def resolve(self, service: str, instance: str) -> MetricProfile:
        """Resolve exact profile and rendered PromQL/LogQL queries for an alert."""
        svc_lower = service.strip().lower()
        inst_lower = instance.strip().lower()

        if svc_lower in self._profiles and self._profiles[svc_lower].get("kind") == "application":
            raw = self._profiles[svc_lower]
            target = ResolvedTarget(
                target_name=svc_lower,
                prom_instance=instance,
                probe_target=None,
                ansible_host=None,
            )
            return MetricProfile(
                name=svc_lower,
                kind="application",
                promql=dict(raw.get("promql", {})),
                logql=raw.get("logql"),
                target=target,
                recovery_criteria=dict(raw.get("recovery_criteria", {})),
            )

        # Check infrastructure profiles (e.g., linux-host targets)
        for prof_name, raw in self._profiles.items():
            if raw.get("kind") != "infrastructure":
                continue
            targets = raw.get("targets", {})
            matched_target: ResolvedTarget | None = None
            target_promql_override: dict[str, str] | None = None
            for t_name, t_cfg in targets.items():
                prom_inst = str(t_cfg.get("prom_instance", ""))
                probe_tgt = t_cfg.get("probe_target")
                ans_host = t_cfg.get("ansible_host")
                candidates = {
                    t_name.lower(),
                    prom_inst.lower(),
                    str(probe_tgt or "").lower(),
                    str(ans_host or "").lower(),
                }
                if inst_lower in candidates or svc_lower in candidates:
                    matched_target = ResolvedTarget(
                        target_name=t_name,
                        prom_instance=prom_inst,
                        probe_target=str(probe_tgt) if probe_tgt else None,
                        ansible_host=str(ans_host) if ans_host else None,
                    )
                    if isinstance(t_cfg.get("promql"), dict):
                        target_promql_override = dict(t_cfg["promql"])
                    break

            if matched_target is not None or svc_lower == prof_name.lower():
                if matched_target is None:
                    matched_target = ResolvedTarget(
                        target_name=instance,
                        prom_instance=instance,
                        probe_target=None,
                        ansible_host=None,
                    )
                base_promql = (
                    target_promql_override
                    if target_promql_override is not None
                    else dict(raw.get("promql", {}))
                )
                rendered_promql: dict[str, str] = {}
                for metric_key, template in base_promql.items():
                    if "{probe_target}" in template and not matched_target.probe_target:
                        continue
                    rendered_promql[metric_key] = template.replace(
                        "{prom_instance}", matched_target.prom_instance
                    ).replace("{probe_target}", matched_target.probe_target or "")
                return MetricProfile(
                    name=prof_name,
                    kind="infrastructure",
                    promql=rendered_promql,
                    logql=raw.get("logql"),
                    target=matched_target,
                    recovery_criteria=dict(raw.get("recovery_criteria", {})),
                )

        # Fallback generic profile for unknown services (never assumes flask_http_*)
        return MetricProfile(
            name="generic",
            kind="unknown",
            promql={"target_up": f'min(up{{job=~".*{service}.*"}})'},
            logql=None,
            target=ResolvedTarget(
                target_name=instance,
                prom_instance=instance,
                probe_target=None,
                ansible_host=None,
            ),
            recovery_criteria={"require_target_up": True},
        )
