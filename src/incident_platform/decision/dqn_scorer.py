"""Restricted shadow-only PyTorch DQN scorer with external SHA-256 verification."""

from __future__ import annotations

import hashlib
import hmac
import logging
from pathlib import Path
from typing import Any, cast

from incident_platform.decision.features import ACTION_DIM, STATE_DIM
from incident_platform.observability.logging import log_event
from incident_platform.schemas import DQNShadowScore

logger = logging.getLogger("incident_platform.decision.dqn")

ACTION_LABELS: dict[int, str] = {
    0: "RESTART_NGINX",
    1: "RESTART_NODE_EXPORTER",
    2: "RESTART_ALL_SERVICES",
    3: "NO_ACTION",
}

EXPECTED_TENSOR_SHAPES: dict[str, tuple[int, ...]] = {
    "net.0.weight": (64, STATE_DIM),
    "net.0.bias": (64,),
    "net.2.weight": (64, 64),
    "net.2.bias": (64,),
    "net.4.weight": (ACTION_DIM, 64),
    "net.4.bias": (ACTION_DIM,),
}


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class DQNScorer:
    """Loads a cleanly exported PyTorch DQN checkpoint strictly with weights_only=True.

    Never bypasses PolicyEngine and disables itself cleanly on missing model,
    untrusted SHA-256 digest, unsafe pickle opcodes, or invalid tensor shapes.
    """

    def __init__(
        self,
        mode: str,
        model_path: Path,
        trusted_sha256: str,
    ) -> None:
        self.mode = mode
        self.model_path = model_path
        self.trusted_sha256 = trusted_sha256.strip().lower()
        self._model: Any = None
        self._actual_sha256: str | None = None
        self._disable_reason: str = "disabled_by_config"

        if self.mode == "shadow":
            self._load_safely()

    @property
    def available(self) -> bool:
        return self._model is not None

    def _load_safely(self) -> None:
        if not self.trusted_sha256:
            self._disable_reason = "missing_external_trusted_sha256"
            log_event(
                logger,
                "warning",
                "DQN shadow disabled: AIOPS_TRUSTED_MODEL_SHA256 is unset",
            )
            return
        if not self.model_path.is_file():
            self._disable_reason = "model_file_not_found"
            log_event(
                logger,
                "warning",
                "DQN shadow disabled: model file not found",
                path=str(self.model_path),
            )
            return

        actual_digest = compute_sha256(self.model_path)
        if not hmac.compare_digest(actual_digest, self.trusted_sha256):
            self._disable_reason = "sha256_mismatch"
            log_event(
                logger,
                "error",
                "DQN shadow disabled: model SHA-256 does not match trusted digest",
                actual=actual_digest,
            )
            return

        try:
            import torch
            import torch.nn as nn
        except ImportError:
            self._disable_reason = "torch_not_installed"
            return

        try:
            checkpoint = torch.load(self.model_path, map_location="cpu", weights_only=True)
            if isinstance(checkpoint, dict) and "model_state" in checkpoint:
                state_dict = checkpoint["model_state"]
                meta = checkpoint.get("metadata", {})
                if meta and (
                    meta.get("state_dimension") != STATE_DIM
                    or meta.get("action_dimension") != ACTION_DIM
                ):
                    raise ValueError(f"Unexpected checkpoint metadata dimensions: {meta}")
            elif isinstance(checkpoint, dict):
                state_dict = checkpoint
            else:
                raise TypeError("Checkpoint must be a tensor dictionary")

            if set(state_dict.keys()) != set(EXPECTED_TENSOR_SHAPES.keys()):
                raise ValueError(f"Unexpected state_dict keys: {sorted(state_dict.keys())}")
            for key, expected_shape in EXPECTED_TENSOR_SHAPES.items():
                if tuple(state_dict[key].shape) != expected_shape:
                    raise ValueError(
                        f"Shape mismatch on {key}: got {tuple(state_dict[key].shape)} "
                        f"expected {expected_shape}"
                    )

            class _QNetwork(nn.Module):
                def __init__(self) -> None:
                    super().__init__()
                    self.net = nn.Sequential(
                        nn.Linear(STATE_DIM, 64),
                        nn.ReLU(),
                        nn.Linear(64, 64),
                        nn.ReLU(),
                        nn.Linear(64, ACTION_DIM),
                    )

                def forward(self, x: torch.Tensor) -> torch.Tensor:
                    return cast(torch.Tensor, self.net(x))

            net = _QNetwork()
            net.load_state_dict(state_dict)
            net.eval()
            self._model = net
            self._actual_sha256 = actual_digest
            self._disable_reason = ""
            log_event(
                logger,
                "info",
                "DQN shadow scorer loaded securely with weights_only=True",
                sha256=actual_digest,
            )
        except Exception as exc:  # noqa: BLE001
            self._model = None
            self._disable_reason = f"safe_load_failed:{type(exc).__name__}"
            log_event(
                logger,
                "error",
                "DQN shadow load rejected; running policy-only mode",
                error=str(exc),
            )

    def score(self, state_vector: list[float]) -> DQNShadowScore:
        if self.mode != "shadow":
            return DQNShadowScore(available=False, mode="disabled", reason="disabled_by_config")
        if self._model is None:
            return DQNShadowScore(available=False, mode="shadow", reason=self._disable_reason)

        import torch

        with torch.no_grad():
            tensor = torch.tensor(state_vector, dtype=torch.float32).unsqueeze(0)
            q_vals = [round(float(v), 6) for v in self._model(tensor).squeeze(0).tolist()]

        ranked = sorted(range(len(q_vals)), key=lambda idx: q_vals[idx], reverse=True)
        best = ranked[0]
        runner_up = ranked[1] if len(ranked) > 1 else ranked[0]
        margin = round(q_vals[best] - q_vals[runner_up], 6)
        return DQNShadowScore(
            available=True,
            action_id=best,
            action_label=ACTION_LABELS.get(best, "UNKNOWN"),
            q_values={ACTION_LABELS[i]: q_vals[i] for i in range(ACTION_DIM)},
            confidence_margin=margin,
            model_sha256=self._actual_sha256,
            mode="shadow",
        )
