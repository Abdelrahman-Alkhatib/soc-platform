"""Learns from analyst verdicts which incidents deserve attention first.

Severity describes a rule, not a situation. Two "high" incidents can be an authorised scan and an intruder.
This is logistic regression written out in full: every feature has one weight, so each score can be explained.
"""
from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path

from .engine import SEVERITIES

MODEL = Path(__file__).resolve().parent / "triage_model.json"
FEATURES = {
    "severity": "Severity of the strongest rule",
    "tactics": "Number of different attack stages",
    "rules": "Number of different rules",
    "important_host": "An important machine is involved",
    "outside_address": "An outside address is involved",
    "login_success": "A suspicious login succeeded",
    "night": "Happened outside working hours",
    "known_tool": "Matches an approved scanner or administrator machine",
    "duration": "How long it lasted",
}


def features(incident: dict, context: dict) -> dict[str, float]:
    ent, start = incident["entities"], datetime.fromtimestamp(incident["first"], timezone.utc)
    hour = (start.hour + context.get("utc_offset", 0)) % 24
    sources = set(ent.get("src_ip", [])) | set(ent.get("host", []))
    rules = {a["rule"] for a in incident["alerts"]}
    return {"severity": SEVERITIES.index(incident["severity"]) / 3, "tactics": min(len(incident["tactics"]), 6) / 6, "rules": min(len(rules), 8) / 8,
            "important_host": float(bool(set(ent.get("host", [])) & set(context.get("important", [])))),
            "outside_address": float(bool(incident["outside"])),
            "login_success": float("auth-success-after-failures" in rules or "auth-new-external" in rules),
            "night": float(hour < 7 or hour >= 20), "known_tool": float(bool(sources & set(context.get("approved", [])))),
            "duration": min(incident["last"] - incident["first"], 14400) / 14400}


def sigmoid(x: float) -> float:
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, x))))


class Triage:
    def __init__(self, weights: dict[str, float] | None = None, bias: float = 0.0, seen: int = 0):
        self.weights = {name: (weights or {}).get(name, 0.0) for name in FEATURES}
        self.bias, self.seen = bias, seen

    def score(self, x: dict[str, float]) -> float:
        return sigmoid(self.bias + sum(self.weights[n] * x[n] for n in FEATURES))

    def explain(self, x: dict[str, float], top: int = 5) -> list[dict]:
        parts = [{"name": FEATURES[n], "effect": round(self.weights[n] * x[n], 2)} for n in FEATURES if abs(self.weights[n] * x[n]) >= 0.05]
        return sorted(parts, key=lambda p: -abs(p["effect"]))[:top]

    def fit(self, rows: list[tuple[dict, int]], rounds: int = 1500, rate: float = 0.5, decay: float = 0.004) -> "Triage":
        """Full batch gradient descent. Real incidents are rarer than false alarms, so the two classes are balanced."""
        real = sum(y for _, y in rows)
        if not 0 < real < len(rows):
            raise ValueError("Training needs both real incidents and false alarms.")
        share = {1: 0.5 / real, 0: 0.5 / (len(rows) - real)}
        for _ in range(rounds):
            slope, shift = dict.fromkeys(FEATURES, 0.0), 0.0
            for x, y in rows:
                error = (self.score(x) - y) * share[y]
                shift += error
                for n in FEATURES:
                    slope[n] += error * x[n]
            self.bias -= rate * shift
            for n in FEATURES:
                self.weights[n] -= rate * (slope[n] + decay * self.weights[n])
        self.seen = len(rows)
        return self

    def learn(self, x: dict[str, float], real: bool, rate: float = 0.15) -> None:
        """One gentle step from a single analyst verdict."""
        error = self.score(x) - float(real)
        self.bias -= rate * error
        for n in FEATURES:
            self.weights[n] -= rate * error * x[n]
        self.seen += 1

    def save(self, path: Path = MODEL) -> None:
        path.write_text(json.dumps({"weights": {k: round(v, 4) for k, v in self.weights.items()}, "bias": round(self.bias, 4), "seen": self.seen}, indent=1), encoding="utf-8")

    @classmethod
    def load(cls, path: Path = MODEL) -> "Triage":
        return cls(**json.loads(path.read_text(encoding="utf-8"))) if path.exists() else cls()


def ranking_quality(scores: list[float], truth: list[int]) -> float:
    """The chance that a real incident is placed above a false alarm. Half is guessing, one is perfect."""
    pairs = [(a, b) for a, y in zip(scores, truth) if y for b, z in zip(scores, truth) if not z]
    return sum(1.0 if a > b else 0.5 if a == b else 0.0 for a, b in pairs) / len(pairs) if pairs else float("nan")
