"""Watchpost command line.

  python app.py                  build the sample data if needed and open the interface
  python app.py ingest FOLDER    analyse your own folder of logs and print the incidents
  python app.py evaluate         measure detection and triage on 60 unseen simulated days
  python app.py demo             write the recorded copy used by the portfolio
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from soc import engine, evaluate, generate, pipeline
from soc.store import QueryError, Store
from soc.triage import MODEL, FEATURES, Triage
from webapp import ApiError, serve

ROOT = Path(__file__).resolve().parent
DATA, PORT = ROOT / "data", 8101
HUNTS = [["Failed logins from outside", "action=login outcome=failure src_ip=203.0.113.*"], ["Office starting a shell", 'action=process_start parent=*WINWORD.EXE process=*powershell.exe'],
         ["Uploads over 50 MB", "action=connection bytes>50000000"], ["Backup deletion", "command=*vssadmin*"], ["Requests with ../", 'action=web_request "../"']]


class Platform:
    def __init__(self, folder: Path):
        self.store, self.model = Store(), Triage.load()
        events, self.health = pipeline.read_folder(folder)
        started = time.perf_counter()
        self.store.add_events(events)
        self.events = self.store.events()
        self.rules = engine.load()
        found = pipeline.analyse(self.events, generate.CONTEXT, self.model, self.rules)
        self.seconds = time.perf_counter() - started
        self.store.save_incidents(found)

    # Reading ------------------------------------------------------------------------------------------------
    def incidents(self, _=None) -> list[dict]:
        rows = self.store.rows("SELECT i.*, COUNT(a.id) AS alerts, GROUP_CONCAT(DISTINCT a.tactic) AS tactics FROM incidents i JOIN alerts a ON a.incident = i.id GROUP BY i.id ORDER BY i.score DESC")
        for row in rows:
            row["entities"], row["factors"] = json.loads(row["entities"]), json.loads(row["factors"])
            row["tactics"] = row["tactics"].split(",")
            del row["features"]
        return rows

    def incident(self, args: dict) -> dict:
        found = [i for i in self.incidents() if str(i["id"]) == str(args.get("id"))]
        if not found:
            raise ApiError("That incident does not exist.", 404)
        item = found[0]
        item["alert_list"] = self.store.rows("SELECT * FROM alerts WHERE incident = ? ORDER BY first", (item["id"],))
        ids: list[int] = []
        for alert in item["alert_list"]:
            alert["entities"], alert["event_ids"] = json.loads(alert["entities"]), json.loads(alert["event_ids"])
            alert["count"] = len(alert["event_ids"])
            ids += alert["event_ids"][:4] + alert["event_ids"][-4:]
            del alert["event_ids"]
        ids = sorted(set(ids))
        item["evidence"] = self.store.rows(f"SELECT id, ts, source, host, user, raw FROM events WHERE id IN ({','.join('?' * len(ids))}) ORDER BY ts, id", ids)
        item["audit"] = self.store.rows("SELECT ts, change FROM audit WHERE incident = ? ORDER BY id", (item["id"],))
        return item

    def overview(self, _=None) -> dict:
        first, last = self.events[0]["ts"], self.events[-1]["ts"]
        hours: dict[str, list[int]] = {}
        size = int((last - first) // 3600) + 1
        for event in self.events:
            hours.setdefault(event["source"], [0] * size)[int((event["ts"] - first) // 3600)] += 1
        incidents = self.incidents()
        return {"events": len(self.events), "alerts": self.store.rows("SELECT COUNT(*) n FROM alerts")[0]["n"], "incidents": len(incidents),
                "open": sum(i["status"] == "open" for i in incidents), "first": first, "hours": hours, "health": self.health, "seconds": round(self.seconds, 2),
                "top": incidents[:5], "tactics": self.store.rows("SELECT tactic, COUNT(*) AS n FROM alerts GROUP BY tactic ORDER BY n DESC")}

    def search(self, args: dict) -> dict:
        try:
            found = self.store.search(str(args.get("q", ""))[:500])
        except QueryError as error:
            raise ApiError(str(error)) from error
        for event in found["events"]:
            event.pop("parent"), event.pop("dst_port")
        return found

    def coverage(self, _=None) -> dict:
        hits = {r["rule"]: r["n"] for r in self.store.rows("SELECT rule, COUNT(*) AS n FROM alerts GROUP BY rule")}
        return {"rules": [{**{k: r.get(k) for k in ("id", "title", "type", "severity", "technique", "tactic", "count", "window", "distinct", "group", "where", "steps")}, "alerts": hits.get(r["id"], 0)} for r in self.rules]}

    def triage(self, _=None) -> dict:
        saved = ROOT / "docs" / "evaluation.json"
        return {"weights": [{"name": FEATURES[k], "weight": round(v, 2)} for k, v in sorted(self.model.weights.items(), key=lambda x: -x[1])], "seen": self.model.seen,
                "evaluation": json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else None}

    # Changing -----------------------------------------------------------------------------------------------
    def verdict(self, args: dict) -> dict:
        item, answer = self.incident(args), args.get("verdict")
        if answer not in ("real", "harmless"):
            raise ApiError("A verdict is either real or harmless.")
        if item["verdict"]:
            raise ApiError("This incident already has a verdict.")
        row = self.store.rows("SELECT features FROM incidents WHERE id = ?", (item["id"],))[0]
        self.model.learn(json.loads(row["features"]), answer == "real")
        note = str(args.get("note", ""))[:2000]
        with self.store.lock, self.store.db as db:
            db.execute("UPDATE incidents SET status = 'closed', verdict = ?, note = ? WHERE id = ?", (answer, note, item["id"]))
            db.execute("INSERT INTO audit (ts, incident, change) VALUES (?,?,?)", (time.time(), item["id"], f"Closed as {answer}." + (f" Note: {note}" if note else "")))
            for r in db.execute("SELECT id, features FROM incidents").fetchall():
                x = json.loads(r["features"])
                db.execute("UPDATE incidents SET score = ?, factors = ? WHERE id = ?", (self.model.score(x), json.dumps(self.model.explain(x)), r["id"]))
        return self.incident(args)


def ready() -> Path:
    folder = DATA / "sample"
    if not (folder / "network.log").exists():
        print("Writing two days of fictional logs…")
        generate.write(folder)
    if not MODEL.exists():
        print("Training the triage model…")
        evaluate.evaluate(save=True)
    return folder


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("command", nargs="?", default="serve", choices=["serve", "ingest", "evaluate", "demo"])
    cli.add_argument("folder", nargs="?")
    cli.add_argument("--port", type=int, default=PORT)
    cli.add_argument("--no-browser", action="store_true")
    args = cli.parse_args()
    if args.command == "evaluate":
        result = evaluate.evaluate(save=True)
        (ROOT / "docs" / "evaluation.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(json.dumps(result, indent=1))
        return 0
    folder = Path(args.folder) if args.folder else ready()
    if not folder.is_dir() or not any((folder / n).exists() for n in pipeline.FILES):
        print(f"{folder} needs at least one of: {', '.join(pipeline.FILES)}", file=sys.stderr)
        return 2
    app = Platform(folder)
    if args.command == "ingest":
        for i in app.incidents():
            print(f"{i['score']:.0%}  {i['severity']:8}  {datetime.fromtimestamp(i['first'], timezone.utc):%d %b %H:%M}  {i['title']}  ({i['alerts']} alerts)")
        return 0
    get = {"overview": app.overview, "incidents": app.incidents, "incident": app.incident, "search": app.search, "coverage": app.coverage, "triage": app.triage, "hunts": lambda _: HUNTS}
    if args.command == "demo":
        calls = [("overview", {}), ("incidents", {}), ("coverage", {}), ("triage", {}), ("hunts", {})] + [("incident", {"id": i["id"]}) for i in app.incidents()] + [("search", {"q": q}) for _, q in HUNTS]
        from demo import write_demo
        write_demo(ROOT, get, calls)
        return 0
    serve(ROOT / "web", get, {"verdict": app.verdict}, args.port, "Watchpost", not args.no_browser)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
