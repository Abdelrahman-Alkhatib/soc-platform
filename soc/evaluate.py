"""Measures detection and triage on simulated days that were not used for training."""
from __future__ import annotations

from .engine import SEVERITIES
from .generate import CONTEXT
from .pipeline import analyse, label, simulate
from .triage import Triage, ranking_quality

TRAIN, TEST = range(1000, 1060), range(5000, 5060)


def run(seeds, model: Triage):
    rows, found, missed, days = [], 0, [], []
    for seed in seeds:
        events, story_of, stories = simulate(seed)
        incidents = analyse(events, CONTEXT, model)
        seen, day = set(), []
        for item in incidents:
            real, names = label(item, story_of, stories)
            seen |= names
            rows.append((item["features"], real, item))
            day.append((item["score"], SEVERITIES.index(item["severity"]), real))
        days.append(day)
        for name, real in stories.items():
            if real:
                found += name in seen
                missed += [] if name in seen else [f"{seed}: {name}"]
    return rows, found, missed, days


def first_look(days, key) -> float:
    """How many false alarms an analyst opens before the last real incident of the day, on average."""
    waste = []
    for day in days:
        order = sorted(day, key=key, reverse=True)
        reals = [n for n, x in enumerate(order) if x[2]]
        if reals:
            waste.append(sum(1 for x in order[:reals[-1]] if not x[2]))
    return sum(waste) / len(waste)


def evaluate(save: bool = False) -> dict:
    training, *_ = run(TRAIN, Triage())
    model = Triage().fit([(x, y) for x, y, _ in training])
    if save:
        model.save()
    rows, found, missed, days = run(TEST, model)
    truth = [y for _, y, _ in rows]
    return {"training_incidents": len(training), "test_days": len(TEST), "test_incidents": len(rows), "real_incidents": sum(truth),
            "attacks_total": found + len(missed), "attacks_detected": found, "missed": missed,
            "ranking_by_severity": round(ranking_quality([SEVERITIES.index(i["severity"]) for *_, i in rows], truth), 3),
            "ranking_by_model": round(ranking_quality([i["score"] for *_, i in rows], truth), 3),
            "false_alarms_first_by_severity": round(first_look(days, lambda d: d[1]), 2),
            "false_alarms_first_by_model": round(first_look(days, lambda d: d[0]), 2), "weights": model.weights}
