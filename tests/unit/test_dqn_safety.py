"""Unit tests verifying PyTorch weights_only=True safety, SHA-256 trust, and shape checks."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import torch

from incident_platform.decision.dqn_scorer import DQNScorer, compute_sha256
from incident_platform.decision.features import ACTION_DIM, STATE_DIM


def test_dqn_rejects_missing_trusted_sha256_and_mismatched_digest(tmp_path: Path) -> None:
    model_file = tmp_path / "clean.pt"
    torch.save(
        {
            "model_state": {
                "net.0.weight": torch.zeros((64, STATE_DIM)),
                "net.0.bias": torch.zeros((64,)),
                "net.2.weight": torch.zeros((64, 64)),
                "net.2.bias": torch.zeros((64,)),
                "net.4.weight": torch.zeros((ACTION_DIM, 64)),
                "net.4.bias": torch.zeros((ACTION_DIM,)),
            },
            "metadata": {"state_dimension": STATE_DIM, "action_dimension": ACTION_DIM},
        },
        model_file,
    )

    no_sha = DQNScorer(mode="shadow", model_path=model_file, trusted_sha256="")
    assert no_sha.available is False
    assert no_sha.score([0.0] * STATE_DIM).reason == "missing_external_trusted_sha256"

    bad_sha = DQNScorer(mode="shadow", model_path=model_file, trusted_sha256="0" * 64)
    assert bad_sha.available is False
    assert bad_sha.score([0.0] * STATE_DIM).reason == "sha256_mismatch"

    real_sha = compute_sha256(model_file)
    ok_scorer = DQNScorer(mode="shadow", model_path=model_file, trusted_sha256=real_sha)
    assert ok_scorer.available is True
    scored = ok_scorer.score([1.0, 1.0, 20.0, 25.0, 0.5, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.85])
    assert scored.available is True
    assert scored.mode == "shadow"
    assert scored.q_values is not None


def test_dqn_rejects_numpy_scalar_pickle_checkpoint_under_weights_only(tmp_path: Path) -> None:
    bad_file = tmp_path / "legacy_numpy_scalar.pth"
    torch.save(
        {
            "model_state": {
                "net.0.weight": torch.zeros((64, STATE_DIM)),
                "net.0.bias": torch.zeros((64,)),
                "net.2.weight": torch.zeros((64, 64)),
                "net.2.bias": torch.zeros((64,)),
                "net.4.weight": torch.zeros((ACTION_DIM, 64)),
                "net.4.bias": torch.zeros((ACTION_DIM,)),
            },
            "metadata": {"state_dimension": STATE_DIM, "action_dimension": np.int64(4)},
        },
        bad_file,
    )
    digest = compute_sha256(bad_file)
    scorer = DQNScorer(mode="shadow", model_path=bad_file, trusted_sha256=digest)
    assert scorer.available is False
    assert scorer.score([0.0] * STATE_DIM).reason is not None


def test_dqn_rejects_wrong_tensor_shapes(tmp_path: Path) -> None:
    bad_shape = tmp_path / "wrong_shape.pt"
    torch.save(
        {
            "net.0.weight": torch.zeros((64, 6)),  # old v1 6-feature model
            "net.0.bias": torch.zeros((64,)),
            "net.2.weight": torch.zeros((64, 64)),
            "net.2.bias": torch.zeros((64,)),
            "net.4.weight": torch.zeros((4, 64)),
            "net.4.bias": torch.zeros((4,)),
        },
        bad_shape,
    )
    scorer = DQNScorer(
        mode="shadow", model_path=bad_shape, trusted_sha256=compute_sha256(bad_shape)
    )
    assert scorer.available is False


def test_real_exported_dqn_checkpoint_loads_with_weights_only_true() -> None:
    model_path = Path("ml/models/aiops_dqn_v2.pt")
    assert model_path.is_file()
    digest = compute_sha256(model_path)
    scorer = DQNScorer(mode="shadow", model_path=model_path, trusted_sha256=digest)
    assert scorer.available is True
    out = scorer.score([1.0, 1.0, 22.0, 30.0, 0.4, 0.0, 0.0, 0.0, 0.4, 0.2, 1.0, 0.9])
    assert out.available is True
    assert out.action_label in (
        "RESTART_NGINX",
        "RESTART_NODE_EXPORTER",
        "RESTART_ALL_SERVICES",
        "NO_ACTION",
    )
