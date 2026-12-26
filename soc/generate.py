"""Writes two days of logs for a fictional clinic, with real attacks and harmless look-alikes mixed in.

Addresses come from the ranges reserved for documentation, and names end in .example, so nothing here points at a real
system. truth.json records which lines belong to which story. Detection never reads it. Only the evaluation does.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2026, 12, 7, tzinfo=timezone.utc)
UTC_OFFSET = 4
STAFF = ["amal", "bilal", "carla", "dina", "elias", "farah", "george", "hana", "imran", "jana", "karim", "lina"]
SERVERS = {"web-01": "10.0.1.10", "files-01": "10.0.1.20", "dc-01": "10.0.1.5", "db-01": "10.0.1.30", "mail-01": "10.0.1.40", "app-01": "10.0.1.50"}
CLIENTS = {f"ws-{i + 1:02}": f"10.0.2.{i + 11}" for i in range(len(STAFF))}
SPECIAL = {"scan-01": "10.0.9.5", "admin-01": "10.0.9.10"}
HOSTS = {**SERVERS, **CLIENTS, **SPECIAL}
CONTEXT = {"important": ["dc-01", "files-01", "db-01"], "approved": ["scan-01", "admin-01", "10.0.9.5", "10.0.9.10"], "utc_offset": UTC_OFFSET,
           "shared": ["web-01", "dc-01"], "hosts": {ip: name for name, ip in HOSTS.items()}}
PAGES = ["/", "/appointments", "/doctors", "/contact", "/css/site.css", "/js/app.js", "/news", "/api/slots?day=2"]
SITES = ["mail.example", "maps.example", "news.example", "cdn.example", "updates.example", "clinic.example", "forms.example"]
WINWORD, SHELL, CMD = r"C:\Program Files\Office\WINWORD.EXE", r"C:\Windows\System32\powershell.exe", r"C:\Windows\System32\cmd.exe"


class Writer:
    def __init__(self, seed: int):
        self.r = random.Random(seed)
        self.lines: list[tuple[datetime, str, str, str]] = []
        self.story = "normal"
        self.stories: dict[str, bool] = {}

    def begin(self, name: str, real: bool):
        self.story = name
        self.stories[name] = real

    def add(self, when: datetime, kind: str, text: str):
        self.lines.append((when, kind, text, self.story))

    def ssh(self, t, host, user, ip, ok, invalid=False):
        self.add(t, "linux", f"{t.isoformat()} {host} sshd[{self.r.randint(900, 9999)}]: {'Accepted' if ok else 'Failed'} password for {'invalid user ' if invalid else ''}{user} from {ip} port {self.r.randint(30000, 60000)} ssh2")

    def sudo(self, t, host, user, command):
        self.add(t, "linux", f"{t.isoformat()} {host} sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={command}")

    def web(self, t, ip, path, status=200, size=None, method="GET"):
        self.add(t, "web", f'web-01 {ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {status} {size or self.r.randint(400, 30000)}')

    def win(self, t, event, host, user, **more):
        self.add(t, "windows", json.dumps({"EventID": event, "TimeCreated": t.isoformat(), "Computer": host, "SubjectUserName" if event not in (4624, 4625) else "TargetUserName": user, **more}))

    def dns(self, t, host, name, result="ok"):
        self.add(t, "network", f"type=dns time={t.isoformat()} host=dns-01 src={HOSTS[host]} query={name} result={result}")

    def flow(self, t, src, dst, port, size, verdict="allow"):
        self.add(t, "network", f"type=firewall time={t.isoformat()} host=fw-01 src={src} dst={dst} dport={port} bytes={size} verdict={verdict}")

    def token(self, n):
        return "".join(self.r.choices("abcdefghijklmnopqrstuvwxyz234567", k=n))


def local(day: int, hour: float) -> datetime:
    return START + timedelta(days=day, hours=hour - UTC_OFFSET)


def normal(w: Writer):
    r = w.r
    for day in (0, 1):
        for i, user in enumerate(STAFF):
            ws, ip = f"ws-{i + 1:02}", f"10.0.2.{i + 11}"
            t = local(day, r.uniform(7.3, 9))
            for _ in range(r.choice([0, 0, 0, 1, 2])):
                w.win(t, 4625, ws, user, IpAddress=ip)
                t += timedelta(seconds=r.randint(4, 20))
            w.win(t, 4624, ws, user, IpAddress=ip)
            w.win(t + timedelta(seconds=30), 4624, "files-01", user, IpAddress=ip)
            for _ in range(22):
                at = local(day, r.uniform(8.5, 17.5))
                w.dns(at, ws, r.choice(["www.", "", "img."]) + r.choice(SITES))
                w.flow(at + timedelta(seconds=1), ip, f"198.51.100.{r.randint(10, 60)}", 443, r.randint(2_000, 4_000_000))
            for _ in range(5):
                w.win(local(day, r.uniform(8.5, 17.5)), 4688, ws, user, NewProcessName=r.choice([WINWORD, r"C:\Program Files\Browser\browser.exe", r"C:\Program Files\Clinic\records.exe"]), ParentProcessName=r"C:\Windows\explorer.exe", CommandLine="")
        for _ in range(420):
            w.web(local(day, min(23.9, max(0, r.gauss(13, 4)))), f"192.0.2.{r.randint(2, 220)}", r.choice(PAGES), r.choice([200] * 18 + [304, 404]))
        for _ in range(40):
            w.ssh(local(day, r.uniform(0, 24)), "web-01", r.choice(["admin", "test", "oracle", "pi"]), f"203.0.113.{r.randint(150, 250)}", False, True)
        for host in ("web-01", "db-01", "app-01"):
            t = local(day, r.uniform(9, 16))
            w.ssh(t, host, "omar", SPECIAL["admin-01"], True)
            w.sudo(t + timedelta(minutes=2), host, "omar", "/usr/bin/systemctl status")


# Real attacks -------------------------------------------------------------------------------------------------------

def attack_intrusion(w: Writer, i: int):
    r, ip, victim = w.r, f"203.0.113.{w.r.randint(5, 90)}", w.r.choice(STAFF)
    ws = f"ws-{STAFF.index(victim) + 1:02}"
    t = local(1, r.choice([2.2, 5.1, 12.4, 21.3]) + r.random())
    for user in r.sample(STAFF, 11) + [victim] * r.randint(8, 14):
        w.ssh(t, "app-01", user, ip, False)
        t += timedelta(seconds=r.randint(3, 25))
    w.ssh(t, "app-01", victim, ip, True)
    t += timedelta(minutes=r.randint(3, 15))
    for n in range(26):
        w.flow(t + timedelta(seconds=n * 2), SERVERS["app-01"], f"10.0.2.{n + 5}", 445, 60, "deny")
    t += timedelta(minutes=6)
    w.win(t, 4624, ws, victim, IpAddress=SERVERS["app-01"])
    w.win(t + timedelta(minutes=1), 4688, ws, victim, NewProcessName=SHELL, ParentProcessName=CMD, CommandLine=f"powershell.exe -nop -w hidden -enc {w.token(40)}")
    for n, host in enumerate(["files-01", "db-01", "mail-01", "dc-01", "ws-03", "ws-09"]):
        w.win(t + timedelta(minutes=4, seconds=n * 40), 4624, host, victim, IpAddress=CLIENTS[ws])
    t += timedelta(minutes=14)
    w.win(t, 4720, "dc-01", victim, TargetName="svc-update")
    w.win(t + timedelta(minutes=1), 4732, "dc-01", victim, TargetName="svc-update")
    for n in range(6):
        w.flow(t + timedelta(minutes=5 + n * 4), SERVERS["files-01"], ip, 443, r.randint(90, 160) * 1_000_000)
    t += timedelta(minutes=40)
    w.win(t, 4688, "files-01", victim, NewProcessName=CMD, ParentProcessName=SHELL, CommandLine="cmd.exe /c vssadmin.exe delete shadows /all /quiet")
    w.win(t + timedelta(minutes=2), 1102, "files-01", victim)


def attack_document(w: Writer, i: int):
    r, victim = w.r, w.r.choice(STAFF)
    ws, t = f"ws-{STAFF.index(victim) + 1:02}", local(1, w.r.uniform(8.5, 16))
    w.win(t, 4688, ws, victim, NewProcessName=SHELL, ParentProcessName=WINWORD, CommandLine=f"powershell.exe -enc {w.token(48)}")
    if r.random() < 0.7:
        w.win(t + timedelta(minutes=2), 4698, ws, victim, TargetName=r"\OneUpdate")
    for n in range(r.randint(60, 110)):
        w.dns(t + timedelta(minutes=3, seconds=n * 5), ws, f"{w.token(28)}.cdn-sync.example")


def attack_insider(w: Writer, i: int):
    r, who = w.r, w.r.choice(STAFF)
    ip, t = CLIENTS[f"ws-{STAFF.index(who) + 1:02}"], local(1, w.r.uniform(18.5, 23))
    w.win(t, 4624, "db-01", who, IpAddress=ip)
    for n in range(8):
        w.flow(t + timedelta(minutes=3 + n * 5), ip, "198.51.100.200", 443, r.randint(60, 150) * 1_000_000)


def attack_web(w: Writer, i: int):
    r, ip, t = w.r, f"203.0.113.{w.r.randint(91, 140)}", local(1, w.r.uniform(0, 23))
    for n in range(r.randint(30, 60)):
        w.web(t + timedelta(seconds=n * 2), ip, f"/{w.token(6)}.php", 404)
    t += timedelta(minutes=4)
    for path in ("/download?file=../../../../etc/passwd", "/doctors?id=1%27%20or%201=1--", "/doctors?id=1+union+select+name,hash+from+users"):
        w.web(t, ip, path, r.choice([200, 403, 500]), 5120)
        t += timedelta(seconds=30)
    if r.random() < 0.6:
        w.ssh(t, "web-01", "deploy", ip, True)


# Harmless activity that looks bad -------------------------------------------------------------------------------------

def benign_scan(w: Writer, i: int):
    ip, t = SPECIAL["scan-01"], local(1, w.r.choice([1.0, 10.5, 20.5]))
    for n in range(60):
        w.web(t + timedelta(seconds=n), ip, f"/{w.token(7)}", 404)
    for path in ("/download?file=../../etc/passwd", "/doctors?id=1+union+select+1,2", "/doctors?id=sleep(5)"):
        w.web(t + timedelta(minutes=3), ip, path, 403)
    for n in range(40):
        w.flow(t + timedelta(minutes=5, seconds=n), ip, f"10.0.2.{n + 5}", 3389, 60, "deny")


def benign_forgot(w: Writer, i: int):
    who = w.r.choice(STAFF)
    ip, t = CLIENTS[f"ws-{STAFF.index(who) + 1:02}"], local(1, w.r.uniform(8, 17))
    host = w.r.choice(["app-01", "files-01"])
    for _ in range(w.r.randint(9, 16)):
        w.ssh(t, host, who, ip, False)
        t += timedelta(seconds=w.r.randint(6, 20))
    w.ssh(t, host, who, ip, True)


def benign_patching(w: Writer, i: int):
    t = local(1, w.r.choice([9.5, 21.5]))
    for n, host in enumerate(w.r.sample(list(CLIENTS) + ["files-01", "mail-01"], 9)):
        at = t + timedelta(minutes=n)
        w.win(at, 4624, host, "omar", IpAddress=SPECIAL["admin-01"])
        w.win(at + timedelta(seconds=20), 4688, host, "omar", NewProcessName=SHELL, ParentProcessName=r"C:\Windows\deploy.exe", CommandLine=f"powershell.exe -EncodedCommand {w.token(30)}")
        w.win(at + timedelta(seconds=40), 4698, host, "omar", TargetName=r"\PatchWindow")


def benign_backup(w: Writer, i: int):
    t = local(1, 1.5)
    for n in range(10):
        w.flow(t + timedelta(minutes=n * 4), SERVERS["db-01"], "198.51.100.90", 443, w.r.randint(80, 130) * 1_000_000)


def benign_travel(w: Writer, i: int):
    who, ip = w.r.choice(STAFF), f"192.0.2.{w.r.randint(221, 250)}"
    t = local(1, w.r.uniform(7, 23))
    w.ssh(t, "app-01", who, ip, True)


def benign_task(w: Writer, i: int):
    n = w.r.randrange(len(STAFF))
    w.win(local(1, w.r.uniform(8, 18)), 4698, f"ws-{n + 1:02}", STAFF[n], TargetName=r"\PrinterUpdate")


ATTACKS = [attack_intrusion, attack_document, attack_insider, attack_web]
HARMLESS = [benign_scan, benign_forgot, benign_patching, benign_backup, benign_travel, benign_task]


def build(seed: int = 7, everything: bool = False) -> Writer:
    w = Writer(seed)
    normal(w)
    attacks = ATTACKS if everything else w.r.sample(ATTACKS, w.r.randint(1, 3))
    harmless = HARMLESS + [benign_forgot, benign_travel, benign_task] if everything else w.r.choices(HARMLESS, k=w.r.randint(4, 8))
    for real, stories in ((True, attacks), (False, harmless)):
        for n, story in enumerate(stories):
            w.begin(f"{story.__name__.split('_')[1]}-{n + 1}", real)
            story(w, n)
    w.lines.sort(key=lambda x: x[0])
    return w


def write(folder: Path, seed: int = 7) -> dict:
    w = build(seed, everything=True)
    folder.mkdir(parents=True, exist_ok=True)
    counts = {}
    for kind, name in (("linux", "linux.log"), ("web", "web.log"), ("windows", "windows.jsonl"), ("network", "network.log")):
        text = [x[2] for x in w.lines if x[1] == kind]
        (folder / name).write_text("\n".join(text) + "\n", encoding="utf-8")
        counts[name] = len(text)
    truth = {"stories": w.stories, "lines": {x[2]: x[3] for x in w.lines if x[3] != "normal"}}
    (folder / "truth.json").write_text(json.dumps(truth, indent=0), encoding="utf-8")
    return counts
