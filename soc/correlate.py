"""Groups alerts that share a machine, account or address into one incident."""
from __future__ import annotations

from .engine import SEVERITIES, internal

GAP = 4 * 3600
# An account or service that touches everything would join unrelated alerts together.
TOO_COMMON = 5
STAGES = ("Reconnaissance", "Initial Access", "Execution", "Persistence", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Command and Control", "Exfiltration", "Impact")


def links(alert: dict, hosts: dict[str, str]) -> set[tuple[str, str]]:
    found = set()
    for name in ("user", "host", "src_ip", "dst_ip"):
        values = alert["entities"].get(name, [])
        if len(values) > TOO_COMMON:
            continue
        for item in values:
            # A machine is the same thing whether a log names it or gives its address.
            found.add(("host", hosts.get(item, item)) if name != "user" else ("user", item))
    return found


def correlate(alerts: list[dict], hosts: dict[str, str] | None = None, shared: set[str] = frozenset()) -> list[dict]:
    """`hosts` maps addresses to machine names. `shared` names machines, such as a public web server, that many unrelated people use."""
    hosts = hosts or {}
    groups: list[dict] = []
    for alert in sorted(alerts, key=lambda a: a["first"]):
        mine = {x for x in links(alert, hosts) if x[1] not in shared}
        joined = [g for g in groups if g["links"] & mine and alert["first"] - g["last"] < GAP]
        merged = {"alerts": [alert], "links": set(mine), "last": alert["last"]}
        for g in joined:
            merged["alerts"] = g["alerts"] + merged["alerts"]
            merged["links"] |= g["links"]
            merged["last"] = max(merged["last"], g["last"])
            groups.remove(g)
        groups.append(merged)
    return [describe(g["alerts"]) for g in groups]


def describe(alerts: list[dict]) -> dict:
    alerts = sorted(alerts, key=lambda a: a["first"])
    entities: dict[str, list] = {}
    for alert in alerts:
        for name, values in alert["entities"].items():
            entities[name] = sorted(set(entities.get(name, [])) | set(values))
    tactics = sorted({a["tactic"] for a in alerts}, key=STAGES.index)
    worst = max(alerts, key=lambda a: SEVERITIES.index(a["severity"]))
    level = SEVERITIES.index(worst["severity"])
    if len(tactics) >= 4:
        level = min(3, level + 1)
    title = worst["title"] if len(tactics) < 3 else f"{'Possible intrusion' if len(tactics) >= 5 else worst['title']}, {len(tactics)} attack stages"
    return {"title": title, "severity": SEVERITIES[level], "first": alerts[0]["first"], "last": max(a["last"] for a in alerts), "alerts": alerts,
            "tactics": tactics, "entities": entities, "outside": [ip for ip in entities.get("src_ip", []) + entities.get("dst_ip", []) if internal(ip) is False]}
