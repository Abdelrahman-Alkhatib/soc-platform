"""Turns five different log formats into one event shape.

Every parser returns a dict using only the names in FIELDS, or None when the line is
not something it understands. Unread lines are counted, never silently dropped.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

FIELDS = ("ts", "source", "host", "user", "src_ip", "dst_ip", "dst_port", "action", "outcome",
          "process", "parent", "command", "path", "status", "domain", "bytes", "raw")

SSH = re.compile(r"^(?P<ts>\S+) (?P<host>\S+) sshd\[\d+\]: (?P<what>Accepted|Failed) (?P<how>\w+) for (?P<bad>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
SUDO = re.compile(r"^(?P<ts>\S+) (?P<host>\S+) sudo: +(?P<user>\S+) : .*?COMMAND=(?P<cmd>.+)$")
WEB = re.compile(r'^(?P<host>\S+) (?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) (?P<bytes>\d+|-)')
PAIR = re.compile(r'(\w+)=("[^"]*"|\S+)')

WINDOWS = {4624: ("login", "success"), 4625: ("login", "failure"), 4688: ("process_start", "success"),
           4720: ("account_created", "success"), 4732: ("group_member_added", "success"),
           4698: ("scheduled_task_created", "success"), 1102: ("audit_log_cleared", "success")}


def seconds(text: str) -> float:
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()


def linux(line: str) -> dict | None:
    if m := SSH.match(line):
        return {"ts": seconds(m["ts"]), "host": m["host"], "user": m["user"], "src_ip": m["ip"], "action": "login",
                "outcome": "success" if m["what"] == "Accepted" else "failure", "process": "sshd"}
    if m := SUDO.match(line):
        return {"ts": seconds(m["ts"]), "host": m["host"], "user": m["user"], "action": "sudo", "outcome": "success",
                "process": "sudo", "command": m["cmd"]}
    return None


def web(line: str) -> dict | None:
    m = WEB.match(line)
    if not m:
        return None
    status = int(m["status"])
    return {"ts": datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").timestamp(), "host": m["host"], "src_ip": m["ip"],
            "user": None if m["user"] == "-" else m["user"], "action": "web_request", "command": m["method"],
            "outcome": "failure" if status >= 400 else "success", "path": m["path"], "status": status,
            "bytes": 0 if m["bytes"] == "-" else int(m["bytes"])}


def windows(line: str) -> dict | None:
    try:
        item = json.loads(line)
        action, outcome = WINDOWS[item["EventID"]]
        return {"ts": seconds(item["TimeCreated"]), "host": item["Computer"], "user": item.get("SubjectUserName") or item.get("TargetUserName"),
                "src_ip": item.get("IpAddress"), "action": action, "outcome": outcome, "process": item.get("NewProcessName"),
                "parent": item.get("ParentProcessName"), "command": item.get("CommandLine"), "path": item.get("TargetName")}
    except (ValueError, KeyError, TypeError):
        return None


def key_values(line: str) -> dict | None:
    """Firewall and DNS logs, written as name=value pairs."""
    pairs = {k: v.strip('"') for k, v in PAIR.findall(line)}
    try:
        if pairs.get("type") == "dns":
            return {"ts": seconds(pairs["time"]), "host": pairs["host"], "src_ip": pairs["src"], "action": "dns_query",
                    "outcome": pairs["result"], "domain": pairs["query"]}
        if pairs.get("type") == "firewall":
            return {"ts": seconds(pairs["time"]), "host": pairs["host"], "src_ip": pairs["src"], "dst_ip": pairs["dst"],
                    "dst_port": int(pairs["dport"]), "action": "connection", "bytes": int(pairs["bytes"]),
                    "outcome": "success" if pairs["verdict"] == "allow" else "failure"}
    except (KeyError, ValueError):
        pass
    return None


PARSERS = {"linux": linux, "web": web, "windows": windows, "network": key_values}


def read(source: str, lines) -> tuple[list[dict], int]:
    events, unread, parse = [], 0, PARSERS[source]
    for line in lines:
        line = line.rstrip("\r\n")
        if not line:
            continue
        try:
            event = parse(line)
        except ValueError:
            event = None
        if event is None:
            unread += 1
            continue
        events.append({**dict.fromkeys(FIELDS), **event, "source": source, "raw": line})
    return events, unread
