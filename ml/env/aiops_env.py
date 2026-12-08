"""Clean, leakage-free Gymnasium environment for shadow DQN training and benchmarking."""

from __future__ import annotations

from collections import deque
from enum import IntEnum
from typing import Any, cast

import gymnasium as gym
import numpy as np
from gymnasium import spaces

STATE_KEYS: list[str] = [
    "web_target_up",
    "data_target_up",
    "cpu_utilization",
    "memory_utilization",
    "system_load",
    "http_probe_success",
    "cooldown_pressure",
    "recent_failure_rate",
    "sla_violation_risk",
    "incident_severity",
    "active_alert_count",
    "previous_action_success_rate",
]

NUM_FEATURES = len(STATE_KEYS)
NUM_ACTIONS = 4


class Action(IntEnum):
    RESTART_NGINX = 0
    RESTART_NODE_EXPORTER = 1
    RESTART_ALL_SERVICES = 2
    NO_ACTION = 3


class RewardWeights:
    RECOVERY_SUCCESS = 50.0
    FAST_RECOVERY = 15.0
    LOW_COST = 10.0
    SLA_PRESERVED = 20.0
    NO_ACTION_WHEN_HEALTHY = 5.0
    WRONG_ACTION = -30.0
    RECOVERY_FAILED = -40.0
    HIGH_COST = -15.0
    SLA_VIOLATION = -25.0


class AIOpsEnv(gym.Env[np.ndarray, int]):
    """Simulated web/data remediation environment without heuristic observation leakage."""

    metadata = {"render_modes": ["ansi"], "render_fps": 4}

    _BASE_COST = {
        Action.RESTART_NGINX: 15.0,
        Action.RESTART_NODE_EXPORTER: 10.0,
        Action.RESTART_ALL_SERVICES: 45.0,
        Action.NO_ACTION: 0.0,
    }
    _DEFAULT_SUCCESS = {
        Action.RESTART_NGINX: 0.90,
        Action.RESTART_NODE_EXPORTER: 0.90,
        Action.RESTART_ALL_SERVICES: 0.80,
        Action.NO_ACTION: 1.0,
    }

    def __init__(
        self,
        max_steps: int = 200,
        incident_probability: float = 0.25,
        history_window: int = 10,
    ) -> None:
        super().__init__()
        self.max_steps = max_steps
        self.incident_probability = incident_probability
        self.history_window = history_window

        self.action_space = cast("spaces.Space[int]", spaces.Discrete(NUM_ACTIONS))
        low = np.zeros(NUM_FEATURES, dtype=np.float32)
        high = np.array(
            [1.0, 1.0, 100.0, 100.0, 10.0, 1.0, 1.0, 1.0, 1.0, 1.0, 50.0, 1.0],
            dtype=np.float32,
        )
        self._obs_low = low
        self._obs_high = high
        self.observation_space = spaces.Box(low=low, high=high, dtype=np.float32)

        self._step_count = 0
        self._web_up = True
        self._data_up = True
        self._http_probe = True
        self._cpu = 25.0
        self._mem = 30.0
        self._load = 0.6
        self._active_alerts = 0
        self._cooldown_active = False
        self._recent_outcomes: deque[int] = deque(maxlen=history_window)
        self._action_history: dict[int, deque[int]] = {
            a: deque(maxlen=history_window) for a in range(NUM_ACTIONS)
        }
        self._last_action: int | None = None

    def reset(
        self, *, seed: int | None = None, options: dict[str, Any] | None = None
    ) -> tuple[np.ndarray, dict[str, Any]]:
        super().reset(seed=seed)
        self._step_count = 0
        self._web_up = True
        self._data_up = True
        self._http_probe = True
        self._cpu = float(self.np_random.uniform(15.0, 40.0))
        self._mem = float(self.np_random.uniform(20.0, 45.0))
        self._load = float(self.np_random.uniform(0.2, 1.2))
        self._active_alerts = 0
        self._cooldown_active = False
        self._recent_outcomes = deque(maxlen=self.history_window)
        self._action_history = {a: deque(maxlen=self.history_window) for a in range(NUM_ACTIONS)}
        self._last_action = None

        # Inject initial outage 35% of episodes to prevent healthy-only bias
        if self.np_random.random() < 0.35:
            self._inject_outage()

        return self._observe(), {"optimal_baseline_action": self.deterministic_baseline_action()}

    def _inject_outage(self) -> None:
        kind = int(self.np_random.integers(0, 4))
        if kind == 0:
            self._http_probe = False
        elif kind == 1:
            self._web_up = False
        elif kind == 2:
            self._data_up = False
        else:
            self._web_up = False
            self._http_probe = False
        self._active_alerts = min(50, self._active_alerts + int(self.np_random.integers(1, 3)))

    def _incident_present(self) -> bool:
        return (not self._web_up) or (not self._data_up) or (not self._http_probe)

    def deterministic_baseline_action(self) -> int:
        """Reference deterministic rule policy for side-by-side benchmarking."""
        web_down = not self._web_up
        data_down = not self._data_up
        probe_failed = not self._http_probe
        if (web_down or probe_failed) and data_down:
            return int(Action.RESTART_ALL_SERVICES)
        if web_down:
            return int(Action.RESTART_NODE_EXPORTER)
        if data_down:
            return int(Action.RESTART_NODE_EXPORTER)
        if probe_failed:
            return int(Action.RESTART_NGINX)
        return int(Action.NO_ACTION)

    def _is_appropriate(self, action: int) -> bool:
        if not self._incident_present():
            return action == Action.NO_ACTION
        if action == Action.NO_ACTION:
            return False
        web_down = not self._web_up
        data_down = not self._data_up
        probe_failed = not self._http_probe
        if action == Action.RESTART_ALL_SERVICES:
            return (web_down or probe_failed) and data_down
        if action == Action.RESTART_NGINX:
            return probe_failed and not data_down and not web_down
        if action == Action.RESTART_NODE_EXPORTER:
            return (web_down or data_down) and not (probe_failed and data_down)
        return False

    def step(self, action: int) -> tuple[np.ndarray, float, bool, bool, dict[str, Any]]:
        self._step_count += 1
        appropriate = self._is_appropriate(action)
        incident_before = self._incident_present()
        recovered = False

        if action != Action.NO_ACTION:
            if appropriate and self.np_random.random() < self._DEFAULT_SUCCESS[Action(action)]:
                recovered = True
                if action in (Action.RESTART_NGINX, Action.RESTART_ALL_SERVICES):
                    self._http_probe = True
                if action in (Action.RESTART_NODE_EXPORTER, Action.RESTART_ALL_SERVICES):
                    self._web_up = True
                    self._data_up = True
                self._active_alerts = max(0, self._active_alerts - 1)
            self._cooldown_active = True
            self._recent_outcomes.append(1 if recovered else 0)
            self._action_history[action].append(1 if recovered else 0)
            self._last_action = action
        else:
            self._cooldown_active = False

        reward = 0.0
        if action == Action.NO_ACTION:
            reward += (
                RewardWeights.NO_ACTION_WHEN_HEALTHY
                if not incident_before
                else RewardWeights.WRONG_ACTION
            )
        elif not appropriate:
            reward += RewardWeights.WRONG_ACTION
        elif recovered:
            reward += RewardWeights.RECOVERY_SUCCESS + (
                RewardWeights.LOW_COST
                if self._BASE_COST[Action(action)] <= 20.0
                else RewardWeights.HIGH_COST
            )
        else:
            reward += RewardWeights.RECOVERY_FAILED

        severity_after = self._compute_severity()
        sla_risk = self._compute_sla_risk(severity_after)
        reward += RewardWeights.SLA_VIOLATION if sla_risk >= 0.65 else RewardWeights.SLA_PRESERVED

        if self.np_random.random() < self.incident_probability:
            self._inject_outage()

        cpu_drift = float(self.np_random.normal(0.0, 2.0)) + (
            5.0 if self._incident_present() else -2.0
        )
        self._cpu = float(np.clip(self._cpu + cpu_drift, 5.0, 98.0))
        self._mem = float(np.clip(self._mem + float(self.np_random.normal(0.0, 1.5)), 10.0, 95.0))
        self._load = float(np.clip(self._load + float(self.np_random.normal(0.0, 0.2)), 0.1, 10.0))

        truncated = self._step_count >= self.max_steps
        info = {
            "appropriate": appropriate,
            "recovered": recovered,
            "incident_before": incident_before,
            "false_restart": (not incident_before) and action != Action.NO_ACTION,
            "optimal_baseline_action": self.deterministic_baseline_action(),
        }
        return self._observe(), float(reward), False, truncated, info

    def _compute_severity(self) -> float:
        down = int(not self._web_up) + int(not self._data_up) + int(not self._http_probe)
        cpu_p = max(0.0, (self._cpu - 70.0) / 30.0)
        mem_p = max(0.0, (self._mem - 70.0) / 30.0)
        return float(np.clip(0.6 * (down / 3.0) + 0.4 * min(1.0, (cpu_p + mem_p) / 2.0), 0.0, 1.0))

    def _compute_sla_risk(self, severity: float) -> float:
        alert_p = min(1.0, self._active_alerts / 50.0)
        probe_p = 0.0 if self._http_probe else 1.0
        return float(np.clip(0.5 * severity + 0.3 * alert_p + 0.2 * probe_p, 0.0, 1.0))

    def _observe(self) -> np.ndarray:
        severity = self._compute_severity()
        sla_risk = self._compute_sla_risk(severity)
        fail_rate = (
            float(sum(1 for x in self._recent_outcomes if x == 0) / len(self._recent_outcomes))
            if self._recent_outcomes
            else 0.0
        )
        if self._last_action is not None and self._action_history[self._last_action]:
            hist = self._action_history[self._last_action]
            prev_succ = float(sum(hist) / len(hist))
        else:
            prev_succ = 0.85

        obs = np.array(
            [
                float(self._web_up),
                float(self._data_up),
                self._cpu,
                self._mem,
                self._load,
                float(self._http_probe),
                1.0 if self._cooldown_active else 0.0,
                fail_rate,
                sla_risk,
                severity,
                float(self._active_alerts),
                prev_succ,
            ],
            dtype=np.float32,
        )
        return np.clip(obs, self._obs_low, self._obs_high)
