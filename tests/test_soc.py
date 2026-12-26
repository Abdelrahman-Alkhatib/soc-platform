import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import Platform  # noqa: E402
from soc import correlate, engine, generate, parsers, pipeline  # noqa: E402
from soc.store import QueryError, Store, compile_query  # noqa: E402
from soc.triage import FEATURES, Triage, ranking_quality  # noqa: E402
from webapp import ApiError  # noqa: E402


def event(n, ts, **more):
    return {**dict.fromkeys(parsers.FIELDS), "id": n, "ts": float(ts), "source": "linux", **more}


def login(n, ts, ok=False, ip="203.0.113.5", user="amal", host="app-01"):
    return event(n, ts, action="login", outcome="success" if ok else "failure", src_ip=ip, user=user, host=host)


RULES = {r["id"]: r for r in engine.load()}


def fired(events, *names):
    return [a["rule"] for a in engine.detect(events, [RULES[n] for n in names])]


class Parsing(unittest.TestCase):
    def test_ssh(self):
        e = parsers.linux("2026-12-08T01:00:00+04:00 app-01 sshd[4]: Failed password for invalid user pi from 203.0.113.9 port 4000 ssh2")
        self.assertEqual((e["user"], e["src_ip"], e["outcome"], e["ts"]), ("pi", "203.0.113.9", "failure", 1796677200.0))

    def test_web_windows_network(self):
        self.assertEqual(parsers.web('web-01 192.0.2.4 - - [08/Dec/2026:10:00:00 +0000] "GET /a?b=c HTTP/1.1" 404 12')["status"], 404)
        self.assertEqual(parsers.windows('{"EventID":1102,"TimeCreated":"2026-12-08T10:00:00Z","Computer":"dc-01"}')["action"], "audit_log_cleared")
        self.assertEqual(parsers.key_values("type=firewall time=2026-12-08T10:00:00Z host=f src=10.0.0.1 dst=10.0.0.2 dport=22 bytes=5 verdict=deny")["outcome"], "failure")

    def test_damaged_lines_are_counted_not_hidden(self):
        for source in parsers.PARSERS:
            events, unread = parsers.read(source, ["garbage", "", '{"EventID": 9}', "type=dns time=never", "\x00\xff"])
            self.assertEqual((events, unread), ([], 4), source)


class Rules(unittest.TestCase):
    def test_threshold_edge(self):
        self.assertEqual(fired([login(i, i) for i in range(11)], "auth-bruteforce"), [])
        self.assertEqual(fired([login(i, i) for i in range(12)], "auth-bruteforce"), ["auth-bruteforce"])

    def test_window_forgets_old_events(self):
        self.assertEqual(fired([login(i, i * 60) for i in range(30)], "auth-bruteforce"), [])

    def test_groups_are_separate(self):
        self.assertEqual(fired([login(i, i, ip=f"203.0.113.{i % 2}") for i in range(20)], "auth-bruteforce"), [])

    def test_sequence_needs_order(self):
        good = [login(i, i) for i in range(8)] + [login(9, 9, ok=True)]
        self.assertEqual(fired(good, "auth-success-after-failures"), ["auth-success-after-failures"])
        self.assertEqual(fired([login(0, 0, ok=True)] + [login(i, i) for i in range(1, 9)], "auth-success-after-failures"), [])

    def test_repeats_extend_one_alert(self):
        alerts = engine.detect([login(i, i * 5) for i in range(100)], [RULES["auth-bruteforce"]])
        self.assertEqual((len(alerts), len(alerts[0]["event_ids"])), (1, 100))

    def test_first_seen_learns_first(self):
        rule, events = [RULES["auth-new-external"]], [login(1, 0, ok=True), login(2, 100, ok=True), login(3, 101, ok=True, ip="203.0.113.6")]
        self.assertEqual([a["event_ids"] for a in engine.detect(events, rule, learning_until=50)], [[3]])

    def test_wildcards_do_not_treat_text_as_patterns(self):
        self.assertTrue(engine.test("a.b", "a.*"))
        self.assertFalse(engine.test("axb", "a.*"))

    def test_bad_rules_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "r.toml"
            path.write_text('[[rule]]\nid="x"\ntype="threshold"\nseverity="low"\ntitle="t"\ntechnique="t"\ntactic="t"\ngroup=["user"]\nwhere={user="a"}', encoding="utf-8")
            with self.assertRaisesRegex(engine.RuleError, "count, window"):
                engine.load(path)


class Search(unittest.TestCase):
    def test_values_are_bound(self):
        where, values = compile_query("user=\"x' OR 1=1 --\"")
        self.assertNotIn("OR", where)
        self.assertEqual(values, ["x' OR 1=1 --"])

    def test_injection_finds_nothing_and_breaks_nothing(self):
        store = Store()
        store.add_events([login(1, 1)])
        self.assertEqual(store.search("user=\"' OR '1'='1\"")["total"], 0)
        self.assertEqual(store.search("\"'; DROP TABLE events; --\"")["total"], 0)
        self.assertEqual(store.search("user=am*")["total"], 1)
        self.assertEqual(store.search("user=am_l")["total"], 0)

    def test_clear_errors(self):
        for text in ("raw=1", "nonsense=1", "bytes>many", "user>5", '"open'):
            with self.assertRaises(QueryError, msg=text):
                compile_query(text)


class Correlation(unittest.TestCase):
    def alert(self, t, rule="auth-bruteforce", tactic="Credential Access", **entities):
        return {"rule": rule, "title": rule, "severity": "medium", "technique": "", "tactic": tactic, "first": t, "last": t, "event_ids": [t], "reason": "", "entities": entities}

    def test_address_and_name_are_one_machine(self):
        a, b = self.alert(1, src_ip=["10.0.2.11"]), self.alert(2, host=["ws-01"])
        self.assertEqual(len(correlate.correlate([a, b], {"10.0.2.11": "ws-01"})), 1)
        self.assertEqual(len(correlate.correlate([a, b])), 2)

    def test_shared_server_and_time_gap_do_not_join(self):
        self.assertEqual(len(correlate.correlate([self.alert(1, host=["web-01"]), self.alert(2, host=["web-01"])], shared={"web-01"})), 2)
        self.assertEqual(len(correlate.correlate([self.alert(1, user=["a"]), self.alert(90000, user=["a"])])), 2)


class Whole(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        generate.write(Path(cls.temp.name))
        cls.app = Platform(Path(cls.temp.name))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_every_line_was_read(self):
        self.assertEqual(sum(x["unread"] for x in self.app.health.values()), 0)
        self.assertEqual(len(self.app.events), sum(x["read"] for x in self.app.health.values()))

    def test_every_attack_is_found_on_new_days(self):
        for seed in range(9000, 9012):
            events, story_of, stories = pipeline.simulate(seed)
            seen = set().union(*(pipeline.label(i, story_of, stories)[1] for i in pipeline.analyse(events, generate.CONTEXT, Triage())))
            self.assertFalse({n for n, real in stories.items() if real} - seen, seed)

    def test_quiet_days_stay_quiet(self):
        w = generate.Writer(3)
        generate.normal(w)
        events = []
        for kind in parsers.PARSERS:
            events += parsers.read(kind, [x[2] for x in w.lines if x[1] == kind])[0]
        events.sort(key=lambda e: e["ts"])
        for n, e in enumerate(events):
            e["id"] = n
        self.assertEqual(pipeline.analyse(events, generate.CONTEXT, Triage()), [])

    def test_verdict_closes_and_teaches(self):
        item = self.app.incidents()[-1]
        before = self.app.model.score(__import__("json").loads(self.app.store.rows("SELECT features FROM incidents WHERE id=?", (item["id"],))[0]["features"]))
        after = self.app.verdict({"id": item["id"], "verdict": "real", "note": "checked"})
        self.assertGreater(after["score"], before)
        self.assertEqual((after["status"], len(after["audit"])), ("closed", 1))
        with self.assertRaises(ApiError):
            self.app.verdict({"id": item["id"], "verdict": "harmless"})
        with self.assertRaises(ApiError):
            self.app.incident({"id": "1 OR 1=1"})


class Learning(unittest.TestCase):
    def test_model_separates_a_simple_rule(self):
        rows = [({**dict.fromkeys(FEATURES, 0.0), "known_tool": float(i % 2)}, 1 - i % 2) for i in range(20)]
        model = Triage().fit(rows)
        self.assertGreater(model.score(rows[0][0]), 0.8)
        self.assertLess(model.score(rows[1][0]), 0.2)

    def test_ranking_measure(self):
        self.assertEqual(ranking_quality([3, 2, 1], [1, 0, 0]), 1)
        self.assertEqual(ranking_quality([1, 1], [1, 0]), 0.5)


if __name__ == "__main__":
    unittest.main()
