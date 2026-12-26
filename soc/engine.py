"""Runs detection rules over events in time order, the way a live stream would arrive."""
from __future__ import annotations

import ipaddress
import re
import tomllib
from collections import defaultdict, deque
from functools import lru_cache
from pathlib import Path

RULES = Path(__file__).resolve().parent.parent / "rules" / "detections.toml"
KINDS = {"match", "threshold", "sequence", "first_seen", "sum"}
NEEDS = {"threshold": ("count", "window"), "sum": ("count", "window", "field"), "sequence": ("steps", "window"), "first_seen": ("value",), "match": ()}
SEVERITIES = ("low", "medium", "high", "critical")
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
ENTITY_FIELDS = ("user", "host", "src_ip", "dst_ip")


class RuleError(ValueError):
    pass


def load(path: Path = RULES) -> list[dict]:
    rules, seen = tomllib.loads(path.read_text(encoding="utf-8"))["rule"], set()
    for rule in rules:
        name = rule.get("id", "(no id)")
        if name in seen:
            raise RuleError(f"{name} is used twice.")
        seen.add(name)
        if rule.get("type") not in KINDS or rule.get("severity") not in SEVERITIES:
            raise RuleError(f"{name} has an unknown type or severity.")
        missing = [k for k in ("title", "technique", "tactic", "group", *NEEDS[rule["type"]]) if k not in rule]
        if rule["type"] != "sequence" and "where" not in rule:
            missing.append("where")
        if missing:
            raise RuleError(f"{name} is missing {', '.join(missing)}.")
    return rules


@lru_cache(maxsize=65536)
def internal(address: str) -> bool | None:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    return any(ip in net for net in PRIVATE)


@lru_cache(maxsize=4096)
def wildcard(pattern: str) -> re.Pattern:
    return re.compile(".*".join(re.escape(p) for p in pattern.split("*")), re.I | re.S)


def test(actual, expected) -> bool:
    if isinstance(expected, list):
        return any(test(actual, e) for e in expected)
    if expected in ("internal", "external"):
        inside = internal(actual) if actual else None
        return inside is not None and inside == (expected == "internal")
    if isinstance(expected, int):
        return actual == expected
    return actual is not None and wildcard(expected).fullmatch(str(actual)) is not None


def matches(event: dict, where: dict) -> bool:
    for name, expected in where.items():
        if name == "times":
            continue
        if name.startswith("not_"):
            if test(value(event, name[4:]), expected):
                return False
        elif not test(value(event, name), expected):
            return False
    return True


def value(event: dict, name: str):
    if name == "domain_parent":
        return ".".join(event["domain"].split(".")[-2:]) if event.get("domain") else None
    return event.get(name)


class Engine:
    """Feed events in time order. Each call returns the alerts that event caused."""

    def __init__(self, rules: list[dict], learning_until: float = 0.0):
        self.rules, self.learning_until = rules, learning_until
        self.windows: dict = defaultdict(deque)
        self.known: dict = defaultdict(set)
        self.open: dict = {}

    def feed(self, event: dict) -> list[dict]:
        found = []
        for rule in self.rules:
            if rule["type"] != "sequence" and not matches(event, rule["where"]):
                continue
            group = tuple(value(event, g) for g in rule["group"])
            if None in group:
                continue
            if hit := getattr(self, rule["type"])(rule, (rule["id"], *group), event):
                evidence, reason = hit
                if alert := self.raise_alert(rule, (rule["id"], *group), evidence, reason):
                    found.append(alert)
        return found

    def match(self, rule, key, event):
        return [event], "One event met every condition."

    def trim(self, key, rule, event) -> deque:
        kept = self.windows[key]
        kept.append(event)
        while kept[0]["ts"] < event["ts"] - rule["window"]:
            kept.popleft()
        return kept

    def threshold(self, rule, key, event):
        kept = self.trim(key, rule, event)
        field = rule.get("distinct")
        size = len({value(e, field) for e in kept}) if field else len(kept)
        if size >= rule["count"]:
            return list(kept), f"{size} {'different ' + field.replace('_', ' ') + ' values' if field else 'events'} in {rule['window'] // 60} minutes. The limit is {rule['count']}."
        return None

    def sum(self, rule, key, event):
        kept = self.trim(key, rule, event)
        total = sum(e[rule["field"]] or 0 for e in kept)
        if total >= rule["count"]:
            return list(kept), f"{total / 1e6:.0f} MB in {rule['window'] // 60} minutes. The limit is {rule['count'] / 1e6:.0f} MB."
        return None

    def sequence(self, rule, key, event):
        if not any(matches(event, step) for step in rule["steps"]):
            return None
        kept, at, need, used = self.trim(key, rule, event), 0, rule["steps"][0].get("times", 1), []
        for item in kept:
            if matches(item, rule["steps"][at]):
                used.append(item)
                need -= 1
                if need == 0:
                    at += 1
                    if at == len(rule["steps"]):
                        self.windows[key].clear()
                        return used, f"All {at} steps happened in order within {rule['window'] // 60} minutes."
                    need = rule["steps"][at].get("times", 1)
        return None

    def first_seen(self, rule, key, event):
        item, known = value(event, rule["value"]), self.known[key]
        if item in known:
            return None
        known.add(item)
        return ([event], f"{item} was not seen during the learning period.") if event["ts"] >= self.learning_until else None

    def raise_alert(self, rule, key, evidence, reason):
        """Repeats of the same rule and group within an hour extend the open alert instead of adding noise."""
        last, current = evidence[-1]["ts"], self.open.get(key)
        if current and last - current["last"] < 3600:
            current["last"], current["reason"] = last, reason if rule["type"] != "match" else f"{len(set(current['event_ids']) | {evidence[-1]['id']})} events met every condition."
            current["event_ids"] = sorted(set(current["event_ids"]) | {e["id"] for e in evidence})
            self.add_entities(current, evidence)
            return None
        alert = {"rule": rule["id"], "title": rule["title"], "severity": rule["severity"], "technique": rule["technique"], "tactic": rule["tactic"],
                 "first": evidence[0]["ts"], "last": last, "event_ids": [e["id"] for e in evidence], "reason": reason, "entities": {}}
        self.add_entities(alert, evidence)
        self.open[key] = alert
        return alert

    @staticmethod
    def add_entities(alert, evidence):
        for name in ENTITY_FIELDS:
            # Firewall and DNS logs name the sensor as host, and a sensor is not part of the incident.
            values = {e[name] for e in evidence if e.get(name) and not (name == "host" and e["source"] == "network")} | set(alert["entities"].get(name, []))
            if values:
                alert["entities"][name] = sorted(values)


def detect(events: list[dict], rules: list[dict], learning_until: float = 0.0) -> list[dict]:
    engine = Engine(rules, learning_until)
    return [alert for event in events for alert in engine.feed(event)]
