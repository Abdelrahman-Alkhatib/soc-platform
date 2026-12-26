"""From raw logs to ranked incidents."""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from . import correlate, engine, generate, parsers, triage

FILES = {"linux.log": "linux", "web.log": "web", "windows.jsonl": "windows", "network.log": "network"}
DAY = 86400


def read_folder(folder: Path) -> tuple[list[dict], dict[str, dict]]:
    events, health = [], {}
    for name, source in FILES.items():
        path = folder / name
        if not path.exists():
            continue
        with path.open(encoding="utf-8", errors="replace") as lines:
            found, unread = parsers.read(source, lines)
        events += found
        health[name] = {"source": source, "read": len(found), "unread": unread}
    events.sort(key=lambda e: e["ts"])
    return events, health


def analyse(events: list[dict], context: dict, model: triage.Triage, rules: list[dict] | None = None) -> list[dict]:
    """Events need an id and must be in time order. The first day teaches the first_seen rules what is normal."""
    if not events:
        return []
    alerts = engine.detect(events, rules or engine.load(), events[0]["ts"] + DAY)
    incidents = correlate.correlate(alerts, context["hosts"], set(context["shared"]))
    for item in incidents:
        item["features"] = triage.features(item, context)
        item["score"] = model.score(item["features"])
        item["factors"] = model.explain(item["features"])
    return sorted(incidents, key=lambda i: -i["score"])


def simulate(seed: int) -> tuple[list[dict], dict[int, str], dict[str, bool]]:
    """Events straight from the generator, with the story each one belongs to kept separately."""
    w = generate.build(seed)
    by_kind = defaultdict(list)
    for _, kind, text, story in w.lines:
        by_kind[kind].append((text, story))
    events = []
    for kind, rows in by_kind.items():
        found, unread = parsers.read(kind, (text for text, _ in rows))
        assert not unread, f"{unread} generated {kind} lines could not be read"
        for event, (_, story) in zip(found, rows):
            events.append((event, story))
    events.sort(key=lambda x: x[0]["ts"])
    story_of = {}
    for number, (event, story) in enumerate(events, 1):
        event["id"] = number
        story_of[number] = story
    return [e for e, _ in events], story_of, w.stories


def label(incident: dict, story_of: dict[int, str], stories: dict[str, bool]) -> tuple[int, set[str]]:
    """An incident is real when any alert in it was caused by an attack."""
    names = {story_of[i] for a in incident["alerts"] for i in a["event_ids"]} - {"normal"}
    return int(any(stories[n] for n in names)), names
