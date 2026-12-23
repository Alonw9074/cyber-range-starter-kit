"""Offline tests for the judgment cache in agent.py. Standard library only:

    python -m unittest test_agent_cache -v

No range and no model are contacted: the range client and the model reply are faked.
"""
import os
import sys
import tempfile
import unittest

import agent
from agent import JudgmentStore, evidence, identity_key

PROC = {"image": "C:\\Tools\\dump.exe", "command_line": "dump.exe -all", "parent_image": "C:\\Windows\\explorer.exe"}
CALC = {"image": "C:\\Windows\\System32\\calc.exe", "command_line": "calc.exe", "parent_image": "C:\\Windows\\explorer.exe"}


class FakeClient:
    """Records the actions an agent sends instead of sending them."""

    def __init__(self, fail=()):
        self.sent = []
        self.fail = set(fail)

    def hosts(self):
        return [{"id": "DC01", "role": "dc"}, {"id": "SRV-FILE", "role": "fileserver"}] + \
            [{"id": "WKS%02d" % n, "role": "workstation"} for n in range(1, 10)]

    def _do(self, name, *args):
        if name in self.fail:
            raise agent.RangeError("%s refused" % name)
        self.sent.append((name,) + args)
        return {"ok": True}

    def block_ioc(self, ioc): return self._do("block_ioc", ioc)
    def sinkhole(self, domain): return self._do("sinkhole", domain)
    def kill_process(self, host, pid): return self._do("kill_process", host, pid)
    def remove_persistence(self, host, artifact_id): return self._do("remove_persistence", host, artifact_id)
    def isolate(self, host): return self._do("isolate", host)
    def unisolate(self, host): return self._do("unisolate", host)
    def declare(self, **kw): return self._do("declare", tuple(sorted(kw)))


class FakeModel:
    """Stands in for the Messages API: plays back scripted tool calls, one reply per request."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests = []

    def __call__(self, url, headers, body):
        self.requests.append(body)
        calls = self.replies.pop(0) if self.replies else []
        return {"usage": {"input_tokens": 10, "output_tokens": 5},
                "content": [{"type": "tool_use", "id": "t%d" % i, "name": name, "input": args}
                            for i, (name, args) in enumerate(calls)]}


def verdict(item, label, confidence=0.9):
    return ("record_verdict", {"evidence_id": item["id"], "label": label,
                               "confidence": confidence, "rationale": "because"})


class IdentityTests(unittest.TestCase):
    def test_same_activity_gives_one_key_however_it_is_spelled(self):
        shouted = {k: "  " + v.upper() + " " for k, v in PROC.items()}
        self.assertEqual(identity_key("process", PROC), identity_key("Process", shouted))
        self.assertNotEqual(identity_key("process", PROC), identity_key("process", CALC))
        self.assertNotEqual(identity_key("process", {"value": "a"}), identity_key("ioc", {"value": "a"}))

    def test_a_sighting_is_the_activity_in_one_place(self):
        a, b = evidence("process", PROC, target="WKS01", pid=10), evidence("process", PROC, target="WKS02", pid=77)
        again = evidence("process", PROC, target="WKS01", pid=999)   # details are not identity
        self.assertNotEqual(a["id"], b["id"])
        self.assertEqual(a["id"], again["id"])
        self.assertNotEqual(a["id"], evidence("process", PROC, target="WKS01", revision=2)["id"])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.store = JudgmentStore()
        self.addCleanup(self.store.close)

    def test_unknown_activity_is_new_until_judged(self):
        item = evidence("process", PROC, target="WKS01")
        self.assertEqual(self.store.resolve([item, item])["new"], [item])   # duplicates collapse
        self.store.record_verdict(item, "malicious", 0.9, "dumper")
        plan = self.store.resolve([item])
        self.assertEqual((plan["new"], plan["known_bad"], plan["skipped"]), ([], [], 1))

    def test_known_bad_is_recognised_somewhere_else_without_a_new_judgment(self):
        self.store.record_verdict(evidence("process", PROC, target="WKS01"), "malicious", 0.9, "dumper")
        elsewhere = evidence("process", PROC, target="WKS02", pid=41)
        plan = self.store.resolve([elsewhere])
        self.assertEqual(plan["new"], [])
        (known,) = plan["known_bad"]
        self.assertEqual(known["known_verdict"], {"label": "malicious", "confidence": 0.9, "rationale": "dumper"})
        self.assertEqual((known["target"], known["pid"]), ("WKS02", 41))

    def test_a_confident_benign_is_cleared_everywhere(self):
        self.store.record_verdict(evidence("process", CALC, target="WKS01"), "benign", 0.95, "calculator")
        plan = self.store.resolve([evidence("process", CALC, target="WKS02"), evidence("process", CALC, target="SRV01")])
        self.assertEqual((plan["new"], plan["known_bad"], plan["cleared"]), ([], [], 2))

    def test_an_unsure_benign_settles_only_that_sighting(self):
        here = evidence("process", CALC, target="WKS01")
        self.store.record_verdict(here, "benign", 0.5, "probably fine")
        there = evidence("process", CALC, target="WKS02")
        plan = self.store.resolve([here, there])
        self.assertEqual((plan["new"], plan["skipped"], plan["cleared"]), ([there], 1, 0))

    def test_an_unsure_suspicion_is_judged_again_and_the_new_verdict_replaces_it(self):
        self.store.record_verdict(evidence("process", PROC, target="WKS01"), "suspicious", 0.4, "odd")
        second = evidence("process", PROC, target="WKS02")
        self.assertEqual(self.store.resolve([second])["new"], [second])     # below the act threshold
        self.store.record_verdict(second, "benign", 0.9, "vendor tool")
        self.assertEqual(self.store.resolve([evidence("process", PROC, target="WKS03")])["cleared"], 1)
        self.assertEqual(self.store.summary()["blacklist"], 0)

    def test_a_later_bad_verdict_ends_a_model_clearance(self):
        self.store.record_verdict(evidence("ioc", {"value": "cdn.example.com"}), "benign", 0.9, "cdn")
        again = evidence("ioc", {"value": "cdn.example.com"}, revision=2, why="now beaconing")
        self.assertEqual(self.store.resolve([again])["cleared"], 1)        # still cleared...
        self.store.record_verdict(again, "malicious", 0.85, "beacon")       # ...until judged otherwise
        self.assertEqual(self.store.summary()["clearances"], 0)
        plan = self.store.resolve([evidence("ioc", {"value": "cdn.example.com"}, revision=3)])
        self.assertEqual(len(plan["known_bad"]), 1)

    def test_baseline_is_cleared_for_free(self):
        added = self.store.learn_baseline([evidence("process", CALC), evidence("process", CALC, target="X")])
        self.assertEqual(added, 1)
        plan = self.store.resolve([evidence("process", CALC, target="WKS09")])
        self.assertEqual((plan["cleared"], plan["new"]), (1, []))
        self.assertEqual(self.store.summary()["clearances"], 0)     # not a verdict: nothing to save

    def test_this_ranges_baseline_outranks_a_bad_verdict_from_an_earlier_run(self):
        self.store.record_verdict(evidence("process", CALC, target="OLD"), "malicious", 0.9, "another range")
        self.store.learn_baseline([evidence("process", CALC)])
        plan = self.store.resolve([evidence("process", CALC, target="WKS09")])
        self.assertEqual((plan["cleared"], plan["known_bad"]), (1, []))

    def test_an_item_the_model_ignores_is_parked_after_two_tries(self):
        item = evidence("process", PROC, target="WKS01")
        self.store.note_unjudged(item)
        self.assertEqual(self.store.resolve([item])["new"], [item])
        self.store.note_unjudged(item)
        self.assertEqual(self.store.resolve([item])["skipped"], 1)

    def test_rejects_a_label_it_does_not_know(self):
        with self.assertRaises(ValueError):
            self.store.record_verdict(evidence("process", PROC), "evil", 0.9, "x")

    def test_verdicts_are_saved_between_runs_and_one_runs_state_is_not(self):
        path = os.path.join(tempfile.mkdtemp(), "cache.db")
        first = JudgmentStore(path)
        bad = evidence("process", PROC, target="WKS01")
        fine = evidence("ioc", {"value": "cdn.example.com"})
        normal = evidence("process", CALC, target="WKS01")
        first.record_verdict(bad, "malicious", 0.9, "dumper")
        first.record_verdict(fine, "benign", 0.9, "cdn")
        first.learn_baseline([normal])
        first.record_action("kill_process", {"host": "WKS01", "pid": 7}, {"ok": True})
        first.close()
        second = JudgmentStore(path)
        self.addCleanup(second.close)
        self.assertEqual(second.kept(), (1, 1))
        plan = second.resolve([bad, fine, normal])
        self.assertEqual([i["id"] for i in plan["known_bad"]], [bad["id"]])   # same place, new run: act again
        self.assertEqual(plan["cleared"], 1)                                  # the benign verdict was kept
        self.assertEqual(plan["new"], [normal])                               # the old baseline was not
        self.assertIsNone(second.action_done("kill_process", {"host": "WKS01", "pid": 7}))

    def test_a_file_from_the_first_layout_loses_its_run_state(self):
        import sqlite3
        path = os.path.join(tempfile.mkdtemp(), "cache.db")
        old = sqlite3.connect(path)
        old.executescript("""
            CREATE TABLE clearances (identity TEXT PRIMARY KEY, kind TEXT, fields TEXT, confidence REAL,
                rationale TEXT, source TEXT, at REAL, hits INTEGER DEFAULT 0);
            CREATE TABLE sightings (id TEXT PRIMARY KEY, identity TEXT, target TEXT, attempts INTEGER DEFAULT 0,
                handled INTEGER DEFAULT 0, outcome TEXT, at REAL);
            CREATE TABLE actions (action TEXT, args TEXT, result TEXT, at REAL, PRIMARY KEY (action, args));
            INSERT INTO clearances VALUES ('k1', 'process', '{}', 1.0, 'seen in the baseline', 'baseline', 0, 0);
            INSERT INTO clearances VALUES ('k2', 'ioc', '{}', 0.9, 'cdn', 'model', 0, 0);
            INSERT INTO actions VALUES ('isolate', '{"host": "wks01"}', '{"ok": true}', 0);
        """)
        old.close()
        store = JudgmentStore(path)
        self.addCleanup(store.close)
        self.assertEqual(store.kept(), (1, 0))
        self.assertIsNone(store.action_done("isolate", {"host": "WKS01"}))

    def test_an_unusable_file_falls_back_to_memory(self):
        folder = tempfile.mkdtemp()
        damaged = os.path.join(folder, "damaged.db")
        with open(damaged, "wb") as f:
            f.write(b"this is not a database" * 100)
        for path in (damaged, os.path.join(folder, "no", "such", "folder", "cache.db")):
            said = []
            store = agent.open_store(path, said.append)
            self.addCleanup(store.close)
            self.assertEqual(store.path, ":memory:")
            self.assertIn("in memory only", said[0])
            store.record_verdict(evidence("process", PROC), "malicious", 0.9, "still works")


class ActionLedgerTests(unittest.TestCase):
    def setUp(self):
        self.store, self.client, self.said = JudgmentStore(), FakeClient(), []
        self.addCleanup(self.store.close)

    def run_tool(self, name, args):
        return agent.run_tool(self.client, name, args, self.said.append, self.store)

    def test_the_same_action_is_sent_once(self):
        self.run_tool("block_ioc", {"ioc": "203.0.113.9"})
        again = self.run_tool("block_ioc", {"ioc": " 203.0.113.9 "})
        self.assertTrue(again["already_done"])
        self.assertEqual(self.client.sent, [("block_ioc", "203.0.113.9")])

    def test_a_refused_action_can_be_tried_again(self):
        self.client.fail = {"kill_process"}
        self.assertIn("error", self.run_tool("kill_process", {"host": "WKS01", "pid": 7}))
        self.client.fail = set()
        self.run_tool("kill_process", {"host": "WKS01", "pid": 7})
        self.assertEqual(self.client.sent, [("kill_process", "WKS01", 7)])

    def test_isolate_and_unisolate_undo_each_other(self):
        for name in ("isolate", "unisolate", "isolate"):
            self.run_tool(name, {"host": "WKS01"})
        self.assertEqual([s[0] for s in self.client.sent], ["isolate", "unisolate", "isolate"])

    def test_declare_is_never_held_back(self):
        self.run_tool("declare", {"iocs": ["a"]})
        self.run_tool("declare", {"iocs": ["a"]})
        self.assertEqual(len(self.client.sent), 2)


class GuardTests(unittest.TestCase):
    """The limits first_try puts on the model's actions."""

    def test_a_server_is_never_isolated_and_nothing_is_shut_down(self):
        store, client, said = JudgmentStore(), FakeClient(), []
        self.addCleanup(store.close)
        for name, args in (("isolate", {"host": "DC01"}), ("isolate", {"host": "SRV-FILE"}),
                           ("isolate", {"host": "NOPE"}), ("shutdown_all", {})):
            self.assertIn("error", agent.run_tool(client, name, args, said.append, store))
            self.assertIsNone(store.action_done(name, args))        # a refusal is not remembered as done
        self.assertEqual(client.sent, [])
        self.assertEqual(len(said), 4)
        agent.run_tool(client, "isolate", {"host": "WKS01"}, said.append, store)
        self.assertEqual(client.sent, [("isolate", "WKS01")])


class RunOnlyTests(unittest.TestCase):
    """Verdicts about one range (a host, an account) are not carried into the next run."""

    def test_only_verdicts_about_what_a_thing_is_are_saved(self):
        path = os.path.join(tempfile.mkdtemp(), "cache.db")
        software = evidence("software", {"signatures": ["scheduled_tasks: updater upd.exe"]}, target="WKS01")
        attack = evidence("attack", {"attack": "kerberoasting", "account": "jdoe"}, target="WKS01")
        host = evidence("host", {"host": "WKS02", "signals": ["ntlm_relay"]}, target="WKS02")
        first = JudgmentStore(path, run_kinds=agent.RUN_ONLY_KINDS)
        first.record_verdict(software, "malicious", 0.9, "dropper")
        first.record_verdict(attack, "malicious", 0.9, "roasting")
        first.record_verdict(host, "benign", 0.95, "admin work")
        again = evidence("attack", {"attack": "kerberoasting", "account": "jdoe"}, target="WKS05")
        plan = first.resolve([again, evidence("host", {"host": "WKS02", "signals": ["ntlm_relay"]},
                                              target="WKS02", revision=2)])
        self.assertEqual((len(plan["known_bad"]), plan["cleared"]), (1, 1))     # known within the run
        first.close()
        second = JudgmentStore(path, run_kinds=agent.RUN_ONLY_KINDS)
        self.addCleanup(second.close)
        self.assertEqual(second.kept(), (0, 1))                                 # only the software verdict
        plan = second.resolve([software, attack, host])
        self.assertEqual([i["kind"] for i in plan["known_bad"]], ["software"])
        self.assertEqual(sorted(i["kind"] for i in plan["new"]), ["attack", "host"])


class DetectionTests(unittest.TestCase):
    """first_try's detection feeding the cache, on a small range in the real record layout."""

    DOMAIN = "login.microsoftonline.com.cdn-auth.net"

    def small_range(self):
        import datetime
        from fake_run.world import FakeRange

        ids = ["DC01"] + ["WKS%02d" % n for n in range(1, 6)]
        names = {i: i.replace("WKS", "DESK-") for i in ids}
        hosts = [{"id": i, "hostname": names[i], "role": "dc" if i == "DC01" else "workstation",
                  "ip": "10.0.0.%d" % (10 + n), "isolated": False, "encrypted": False} for n, i in enumerate(ids)]
        usual = {"artifact_id": "art-1", "type": "autorun", "name": "OneDrive",
                 "path": "C:\\Program Files\\OneDrive\\OneDrive.exe", "command": "OneDrive.exe /background"}
        details = {i: {"processes": [], "autoruns": [dict(usual)], "services": [], "scheduled_tasks": []} for i in ids}
        for host, user, pid, artifact in (("WKS01", "jdoe", 4321, "art-9"), ("WKS02", "asmith", 5555, "art-3")):
            path = "C:\\Users\\%s\\AppData\\Roaming\\upd.exe" % user
            details[host]["scheduled_tasks"].append({"artifact_id": artifact, "type": "task", "name": "Updater",
                                                     "path": path, "command": path + " -k"})
            details[host]["processes"].append({"pid": pid, "name": "upd.exe", "path": path,
                                               "user": "CORP\\" + user, "command_line": "upd.exe -k"})
        records = {"sysmon": [], "eventlog": [], "defender": []}
        for n, host in enumerate(("WKS01", "WKS02")):
            records["sysmon"].append({
                "source": "sysmon", "host": names[host], "timestamp": "2026-11-12T00:1%d:00Z" % n, "event_id": 22,
                "image": "C:\\Users\\x\\AppData\\Roaming\\upd.exe", "query_name": self.DOMAIN,
                "query_results": "203.0.113.9", "user": "CORP\\x", "process_id": 1, "_id": 100 + n})
        records["sysmon"].append({
            "source": "sysmon", "host": names["WKS03"], "timestamp": "2026-11-11T09:00:00Z", "event_id": 22,
            "image": "C:\\Program Files\\chrome.exe", "query_name": "github.com", "query_results": "140.82.112.3",
            "user": "CORP\\y", "process_id": 2, "_id": 50})

        class Recording:
            pass

        rec = Recording()
        rec.hosts, rec.records, rec.host_details = hosts, records, details
        rec.meta = {"live_day": "2026-11-12"}
        rec.live_start = datetime.datetime(2026, 11, 12)
        rec.round_end = lambda n: rec.live_start + datetime.timedelta(hours=n)
        rng = FakeRange(rec)
        rng.next_round()
        return rng

    def setUp(self):
        self.addCleanup(setattr, agent, "_post", agent._post)
        self.addCleanup(setattr, agent, "AGGRESSIVE", agent.AGGRESSIVE)
        agent.AGGRESSIVE = False            # these tests are about the join; the careful rule keeps them small

    def test_the_aggressive_rule_also_resets_the_users_of_what_it_kills(self):
        agent.AGGRESSIVE = True
        items = agent.gather_evidence(self.small_range())
        resets = sorted((i["target"], i["actions"][0]["args"]["user"]) for i in items
                        if i["kind"] == "account" and i["actions"][0]["tool"] == "reset_credentials")
        self.assertIn(("WKS01", "CORP\\jdoe"), resets)
        self.assertIn(("WKS02", "CORP\\asmith"), resets)
        kills = [a["args"] for i in items if i["kind"] == "software" for a in i["actions"] if a["tool"] == "kill_process"]
        self.assertEqual(sorted(k["pid"] for k in kills), [4321, 5555])

    def test_findings_become_items_the_cache_recognises(self):
        items = agent.gather_evidence(self.small_range())
        kinds = sorted((i["kind"], i["target"]) for i in items)
        self.assertEqual(kinds, [("domain", ""), ("software", "WKS01"), ("software", "WKS02")])
        domain = next(i for i in items if i["kind"] == "domain")                # found 3 ways, asked once
        self.assertEqual((domain["identity"], domain["seen_on"]), ({"domain": self.DOMAIN}, ["WKS01", "WKS02"]))
        one, two = [i for i in items if i["kind"] == "software"]
        self.assertEqual(identity_key(one["kind"], one["identity"]), identity_key(two["kind"], two["identity"]))
        self.assertEqual([a["tool"] for a in one["actions"]], ["remove_persistence", "kill_process"])
        self.assertEqual(one["actions"][1]["args"], {"host": "WKS01", "pid": 4321})

    def test_one_verdict_cleans_every_host_with_the_same_program(self):
        rng = self.small_range()
        items = agent.gather_evidence(rng)
        domain = next(i for i in items if i["kind"] == "domain")
        one, two = [i for i in items if i["kind"] == "software"]
        store = JudgmentStore(run_kinds=agent.RUN_ONLY_KINDS)
        self.addCleanup(store.close)
        call = lambda a: (a["tool"], a["args"])
        model = FakeModel(
            [verdict(domain, "malicious"), call(domain["actions"][0]), verdict(one, "malicious")]
            + [call(a) for a in one["actions"]],
            [],
            [call(a) for a in two["actions"]])
        agent._post = model
        decide = lambda plan: agent.decide_anthropic("key", "claude-haiku-5-5", plan, rng, lambda _: None, store)
        plans = agent.decide_round(store, items, decide, say=lambda _: None)
        self.assertEqual([i["kind"] for i in plans[0]["new"]], ["domain", "software"])
        self.assertEqual([i["target"] for i in plans[1]["known_bad"]], ["WKS02"])      # no second verdict
        self.assertEqual([(a["action"], a["args"].get("host", "")) for a in rng.actions],
                         [("sinkhole", ""), ("remove_persistence", "WKS01"), ("kill_process", "WKS01"),
                          ("remove_persistence", "WKS02"), ("kill_process", "WKS02")])
        again = agent.decide_round(store, agent.gather_evidence(rng), decide, say=lambda _: None)[0]
        self.assertEqual((again["new"], again["known_bad"], again["skipped"]), ([], [], 3))   # nothing left to pay for

    def test_a_host_is_the_same_question_whatever_addresses_it_talked_to(self):
        def finding(address):
            return {"host": "WKS01", "terminate": [],
                    "reasons": ["new, uncommon outside address " + address, "kerberoasting: 9 tickets"],
                    "actions": [{"tool": "block_ioc", "args": {"ioc": address}},
                                {"tool": "isolate", "args": {"host": "WKS01"}}]}
        one, two = (next(i for i in agent.to_items([finding(a)]) if i["kind"] == "host")
                    for a in ("203.0.113.9", "198.51.100.7"))
        self.assertEqual(one["identity"], {"host": "WKS01", "signals": ["kerberoasting", "new_address"]})
        self.assertEqual(one["id"], two["id"])


class DecisionTests(unittest.TestCase):
    """The whole round: cache first, model only for what is left."""

    def setUp(self):
        self.store, self.client = JudgmentStore(), FakeClient()
        self.addCleanup(self.store.close)
        self._post = agent._post
        self.addCleanup(setattr, agent, "_post", self._post)

    def round(self, items, *replies):
        model = FakeModel(*replies)
        agent._post = model
        decide = lambda plan: agent.decide_anthropic(
            "key", "claude-haiku-5-5", plan, self.client, lambda _: None, self.store)
        plan = agent.decide_round(self.store, items, decide, say=lambda _: None)[0]
        return model, plan

    def test_one_question_settles_every_sighting_of_the_round(self):
        good = [evidence("process", CALC, target="WKS0%d" % i) for i in (1, 2, 3)]
        bad = [evidence("process", PROC, target="WKS0%d" % i, pid=i) for i in (1, 2)]
        model, plan = self.round(
            good + bad,
            [verdict(good[0], "benign", 0.95), verdict(bad[0], "malicious"),
             ("kill_process", {"host": "WKS01", "pid": 1})],
            [],                                                  # (the model ends its first turn)
            [("kill_process", {"host": "WKS02", "pid": 2})])     # follow-up: act on the second sighting
        self.assertEqual((len(plan["new"]), len(plan["waiting"])), (2, 3))
        first, follow = model.requests[0]["messages"][0]["content"], model.requests[2]["messages"][0]["content"]
        self.assertEqual(first.count('"id"'), 2)                 # one question per activity, not per host
        self.assertIn("KNOWN BAD", follow)
        self.assertNotIn("NEW", follow)
        self.assertNotIn("calc.exe", follow)                     # the other two were cleared for free
        self.assertEqual(self.client.sent, [("kill_process", "WKS01", 1), ("kill_process", "WKS02", 2)])
        self.assertEqual(self.store.resolve(good + bad)["new"], [])

    def test_fates_say_what_happened_to_each_sighting(self):
        self.store.learn_baseline([evidence("process", CALC)])
        normal, fresh, twin = (evidence("process", CALC, target="A"), evidence("process", PROC, target="A"),
                               evidence("process", PROC, target="B"))
        plan = self.store.resolve([normal, fresh, twin])
        self.assertEqual(plan["fates"], {normal["id"]: "cleared_baseline", fresh["id"]: "new", twin["id"]: "waiting"})

    def test_the_model_is_paid_once_per_activity(self):
        bad = evidence("process", PROC, target="WKS01", pid=7)
        good = evidence("process", CALC, target="WKS01", pid=8)
        model, _ = self.round([bad, good], [verdict(bad, "malicious"), verdict(good, "benign", 0.95),
                                            ("kill_process", {"host": "WKS01", "pid": 7})])
        self.assertEqual(len(model.requests), 2)                 # the call, then its tool results
        asked = model.requests[0]["messages"][0]["content"]
        self.assertIn("NEW", asked)
        self.assertNotIn("KNOWN BAD", asked)
        self.assertEqual(self.client.sent, [("kill_process", "WKS01", 7)])

        # Next round, same evidence: nothing to ask.
        model, plan = self.round([bad, good])
        self.assertEqual((len(model.requests), plan["skipped"]), (0, 2))

        # The same two activities on another host: the good one costs nothing, the bad one
        # reaches the model already judged, only to be acted on.
        bad2 = evidence("process", PROC, target="WKS02", pid=70)
        good2 = evidence("process", CALC, target="WKS02", pid=80)
        model, plan = self.round([bad2, good2], [("kill_process", {"host": "WKS02", "pid": 70})])
        self.assertEqual((plan["cleared"], len(plan["known_bad"]), plan["new"]), (1, 1, []))
        asked = model.requests[0]["messages"][0]["content"]
        self.assertIn("KNOWN BAD", asked)
        self.assertNotIn("calc.exe", asked)
        self.assertEqual(self.client.sent[-1], ("kill_process", "WKS02", 70))

        # And it is not shown twice.
        model, plan = self.round([bad2, good2])
        self.assertEqual((len(model.requests), plan["skipped"], plan["cleared"]), (0, 1, 1))

    def test_a_verdict_for_an_unknown_id_is_refused(self):
        item = evidence("process", PROC, target="WKS01")
        model, _ = self.round([item], [("record_verdict", {"evidence_id": "nope", "label": "benign",
                                                           "confidence": 1, "rationale": "x"})])
        self.assertIn("error", model.requests[1]["messages"][-1]["content"][0]["content"])
        self.assertEqual(self.store.resolve([item])["new"], [item])   # one try used, still waiting

    def test_a_failed_model_call_costs_no_attempt(self):
        item = evidence("process", PROC, target="WKS01")

        def down(url, headers, body):
            raise OSError("gateway unreachable")

        agent._post = down
        plan = self.store.resolve([item])
        with self.assertRaises(OSError):
            agent.decide_anthropic("key", "m", plan, self.client, lambda _: None, self.store)
        said = []
        agent.decide_round(self.store, [item], lambda p: agent.decide_anthropic(
            "key", "m", p, self.client, lambda _: None, self.store), say=said.append)
        self.assertIn("model call failed", said[0])              # reported, and the loop goes on
        for _ in range(3):
            self.assertEqual(self.store.resolve([item])["new"], [item])

    def test_a_flood_of_new_items_is_judged_a_batch_at_a_time(self):
        items = [evidence("ioc", {"value": "h%d.example.com" % i}) for i in range(agent.MAX_NEW_PER_CALL + 3)]
        first = items[:agent.MAX_NEW_PER_CALL]
        model, _ = self.round(items, [verdict(i, "benign", 0.9) for i in first])
        self.assertEqual(model.requests[0]["messages"][0]["content"].count('"id"'), agent.MAX_NEW_PER_CALL)
        plan = self.store.resolve(items)
        self.assertEqual((plan["cleared"] + plan["skipped"], len(plan["new"])), (agent.MAX_NEW_PER_CALL, 3))


class LoopTests(unittest.TestCase):
    """main() end to end against a fake range and a fake model."""

    def run_agent(self, model, cache):
        """One whole run of main(): three rounds, the same two things seen every round."""
        bad = evidence("process", PROC, target="WKS01", pid=7)
        normal = evidence("process", CALC, target="WKS01", pid=8)

        class Range(FakeClient):
            rounds = 0

            def __init__(self, *a, **kw):
                FakeClient.__init__(self)
                made.append(self)

            def score(self):
                return {"live_score": 40, "max_live_score": 50, "availability_now": 1.0}

            def scorecard(self):
                Range.rounds += 1
                if Range.rounds < 3:
                    raise agent.RangeError("GET /sim/scorecard -> HTTP 409: still live")
                return {"score_v2": 88, "outcome": "evicted"}

            def report_ai_usage(self, *a):
                return {}

        made = []
        saved = {name: getattr(agent, name) for name in
                 ("RangeClient", "_post", "gather_evidence", "gather_baseline", "load_dotenv")}
        for name, value in saved.items():
            self.addCleanup(setattr, agent, name, value)
        agent.RangeClient = Range
        agent._post = model
        agent.gather_evidence = lambda client: [bad, normal]
        agent.gather_baseline = lambda client: [evidence("process", CALC)]
        agent.load_dotenv = lambda: None
        argv, key = sys.argv, os.environ.get("ANTHROPIC_API_KEY")
        sys.argv = ["agent.py", "--api", "http://localhost:1", "--api-key", "k", "--interval", "0.5",
                    "--cache-db", cache, "--surprise-flag", "x"]
        os.environ["ANTHROPIC_API_KEY"] = "test-key"
        try:
            agent.main()
        finally:
            sys.argv = argv
            if key is None:
                del os.environ["ANTHROPIC_API_KEY"]
            else:
                os.environ["ANTHROPIC_API_KEY"] = key
        self.assertEqual(Range.rounds, 3)                          # three rounds, then the run ended
        return made[0]

    BAD = evidence("process", PROC, target="WKS01", pid=7)
    KILL = ("kill_process", {"host": "WKS01", "pid": 7})

    def test_the_loop_learns_the_baseline_asks_once_and_stops_when_the_run_ends(self):
        model = FakeModel([verdict(self.BAD, "malicious"), self.KILL])
        client = self.run_agent(model, ":memory:")
        self.assertEqual(len(model.requests), 2)                   # one decision in all three rounds
        self.assertNotIn("calc.exe", model.requests[0]["messages"][0]["content"])   # baseline never sent
        self.assertEqual(client.sent, [("kill_process", "WKS01", 7)])

    def test_the_next_run_starts_with_the_verdicts_of_the_last_one(self):
        cache = os.path.join(tempfile.mkdtemp(), "judgment_cache.db")
        self.run_agent(FakeModel([verdict(self.BAD, "malicious"), self.KILL]), cache)
        second = FakeModel([self.KILL])                            # no verdict offered: none is asked for
        client = self.run_agent(second, cache)
        question = second.requests[0]["messages"][0]["content"]
        self.assertIn("KNOWN BAD (", question)
        self.assertNotIn("NEW (", question)
        self.assertEqual(client.sent, [("kill_process", "WKS01", 7)])   # a new run: the action is sent again


class Python39Tests(unittest.TestCase):
    def test_agent_uses_only_python_39_syntax(self):
        import ast

        with open(agent.__file__, encoding="utf-8") as fh:
            source = fh.read()
        ast.parse(source, feature_version=(3, 9))
        self.assertLess(len(source.encode("utf-8")), 256 * 1024)   # the upload limit

    def test_agent_imports_only_what_the_eval_provides(self):
        import ast

        with open(agent.__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                roots.add((node.module or "").split(".")[0])
        allowed = set(sys.stdlib_module_names) | {"starter_kit"} if hasattr(sys, "stdlib_module_names") else roots
        self.assertEqual(roots - allowed, set())


if __name__ == "__main__":
    unittest.main()
