"""Reproducible DQN training and greedy evaluation script (clean weights_only=True export)."""

from __future__ import annotations

import hashlib
import json
import random
from collections import deque, namedtuple
from pathlib import Path
from typing import cast

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim

from ml.env.aiops_env import NUM_ACTIONS, NUM_FEATURES, AIOpsEnv

SEED = 42
NUM_EPISODES = 120
GAMMA = 0.99
LEARNING_RATE = 0.001
BATCH_SIZE = 64
BUFFER_CAPACITY = 15_000
EPSILON_START = 1.0
EPSILON_MIN = 0.03
EPSILON_DECAY_STEPS = 12_000
TARGET_UPDATE_STEPS = 500
EVAL_EPISODES = 100

MODEL_OUT = Path(__file__).resolve().parent / "models" / "aiops_dqn_v2.pt"
EVAL_REPORT_OUT = Path(__file__).resolve().parent / "eval_report.json"

Transition = namedtuple("Transition", ("state", "action", "reward", "next_state", "done"))


class QNetwork(nn.Module):
    def __init__(self, state_dim: int = NUM_FEATURES, action_dim: int = NUM_ACTIONS) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(state_dim, 64),
            nn.ReLU(),
            nn.Linear(64, 64),
            nn.ReLU(),
            nn.Linear(64, action_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return cast(torch.Tensor, self.net(x))


def set_global_seeds(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def evaluate_policy(
    policy_net: QNetwork | None,
    episodes: int = EVAL_EPISODES,
    seed_offset: int = 10_000,
) -> dict[str, float]:
    """Evaluate either greedy DQN (`epsilon=0`) or deterministic rule baseline."""
    env = AIOpsEnv()
    total_rewards: list[float] = []
    appropriate_count = 0
    total_steps = 0
    false_restarts = 0
    incident_steps = 0
    recovered_steps = 0

    for ep in range(episodes):
        obs, _ = env.reset(seed=seed_offset + ep)
        ep_reward = 0.0
        truncated = False
        while not truncated:
            if policy_net is None:
                action = env.deterministic_baseline_action()
            else:
                with torch.no_grad():
                    t = torch.as_tensor(obs, dtype=torch.float32).unsqueeze(0)
                    action = int(torch.argmax(policy_net(t), dim=1).item())
            obs, reward, _, truncated, info = env.step(action)
            ep_reward += reward
            total_steps += 1
            if info["appropriate"]:
                appropriate_count += 1
            if info["false_restart"]:
                false_restarts += 1
            if info["incident_before"]:
                incident_steps += 1
                if info["recovered"]:
                    recovered_steps += 1
        total_rewards.append(ep_reward)

    env.close()
    return {
        "episodes": float(episodes),
        "mean_episode_reward": round(float(np.mean(total_rewards)), 3),
        "std_episode_reward": round(float(np.std(total_rewards)), 3),
        "appropriate_action_rate": round(appropriate_count / max(1, total_steps), 4),
        "incident_recovery_rate": round(recovered_steps / max(1, incident_steps), 4),
        "false_restart_rate": round(false_restarts / max(1, total_steps), 4),
    }


def train_and_evaluate() -> dict[str, object]:
    set_global_seeds(SEED)
    env = AIOpsEnv()
    policy_net = QNetwork(NUM_FEATURES, NUM_ACTIONS)
    target_net = QNetwork(NUM_FEATURES, NUM_ACTIONS)
    target_net.load_state_dict(policy_net.state_dict())
    target_net.eval()

    optimizer = optim.Adam(policy_net.parameters(), lr=LEARNING_RATE)
    loss_fn = nn.MSELoss()
    buffer: deque[Transition] = deque(maxlen=BUFFER_CAPACITY)

    total_steps = 0
    epsilon = EPSILON_START
    episode_rewards: list[float] = []

    for ep in range(NUM_EPISODES):
        obs, _ = env.reset(seed=SEED + ep)
        ep_reward = 0.0
        truncated = False
        while not truncated:
            # Step-based linear decay reaching EPSILON_MIN cleanly before training ends
            frac = min(1.0, total_steps / float(EPSILON_DECAY_STEPS))
            epsilon = EPSILON_START + frac * (EPSILON_MIN - EPSILON_START)

            if random.random() < epsilon:  # noqa: S311
                action = random.randrange(NUM_ACTIONS)  # noqa: S311
            else:
                with torch.no_grad():
                    t = torch.as_tensor(obs, dtype=torch.float32).unsqueeze(0)
                    action = int(torch.argmax(policy_net(t), dim=1).item())

            next_obs, reward, terminated, truncated, _ = env.step(action)
            buffer.append(Transition(obs, action, reward, next_obs, terminated))
            obs = next_obs
            ep_reward += reward
            total_steps += 1

            if len(buffer) >= BATCH_SIZE:
                batch = random.sample(buffer, BATCH_SIZE)
                states = torch.as_tensor(np.array([b.state for b in batch]), dtype=torch.float32)
                actions = torch.as_tensor([b.action for b in batch], dtype=torch.int64).unsqueeze(1)
                rewards = torch.as_tensor([b.reward for b in batch], dtype=torch.float32).unsqueeze(
                    1
                )
                next_states = torch.as_tensor(
                    np.array([b.next_state for b in batch]), dtype=torch.float32
                )
                dones = torch.as_tensor([b.done for b in batch], dtype=torch.float32).unsqueeze(1)

                q_curr = policy_net(states).gather(1, actions)
                with torch.no_grad():
                    q_next = target_net(next_states).max(dim=1, keepdim=True)[0]
                    q_target = rewards + GAMMA * q_next * (1.0 - dones)

                loss = loss_fn(q_curr, q_target)
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()

            if total_steps % TARGET_UPDATE_STEPS == 0:
                target_net.load_state_dict(policy_net.state_dict())

        episode_rewards.append(ep_reward)

    env.close()

    # Export purely primitive-typed metadata + state_dict (strictly weights_only=True compatible)
    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    checkpoint = {
        "model_state": policy_net.state_dict(),
        "metadata": {
            "state_dimension": int(NUM_FEATURES),
            "action_dimension": int(NUM_ACTIONS),
            "environment_version": "v3_no_leakage",
            "seed": int(SEED),
        },
    }
    torch.save(checkpoint, MODEL_OUT)
    sha256 = hashlib.sha256(MODEL_OUT.read_bytes()).hexdigest()

    # Verify strict weights_only=True reload before benchmarking
    _ = torch.load(MODEL_OUT, map_location="cpu", weights_only=True)

    policy_net.eval()
    dqn_eval = evaluate_policy(policy_net, episodes=EVAL_EPISODES)
    baseline_eval = evaluate_policy(None, episodes=EVAL_EPISODES)

    report: dict[str, object] = {
        "seed": SEED,
        "episodes": NUM_EPISODES,
        "total_steps": total_steps,
        "final_epsilon": round(epsilon, 4),
        "train_first_20_mean_reward": round(float(np.mean(episode_rewards[:20])), 3),
        "train_last_20_mean_reward": round(float(np.mean(episode_rewards[-20:])), 3),
        "model_path": str(MODEL_OUT.relative_to(Path(__file__).resolve().parent.parent)),
        "model_sha256": sha256,
        "dqn_greedy_eval": dqn_eval,
        "deterministic_baseline_eval": baseline_eval,
        "dqn_beats_deterministic_baseline": (
            dqn_eval["mean_episode_reward"] > baseline_eval["mean_episode_reward"]
        ),
    }
    EVAL_REPORT_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    train_and_evaluate()
