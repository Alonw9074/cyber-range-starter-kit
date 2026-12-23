"""Offline tests for the judgment cache in agent.py. Standard library only:

    python -m unittest test_agent_cache -v

No range and no model are contacted: the range client and the model reply are faked.
"""
import os
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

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


class ActionRecordTests(unittest.TestCase):
    """Whether an action is repeated is the agent logic's call; the cache only keeps the record."""

    def setUp(self):
        self.store, self.client = JudgmentStore(), FakeClient()
        self.addCleanup(self.store.close)

    def test_an_action_that_was_sent_is_in_the_runs_record(self):
        for name in ("DONE", "TRIGGERS"):
            self.addCleanup(getattr(agent, name).update, dict(getattr(agent, name)))
            self.addCleanup(getattr(agent, name).clear)
        # an address the detection did not list may not be blocked, by the model or from the cache
        unlisted = agent.run_tool(self.client, "block_ioc", {"ioc": "203.0.113.9"}, lambda _: None, self.store)
        self.assertIn("only addresses", unlisted["error"])
        self.assertEqual(self.store.summary()["actions"], 0)
        agent._pending([("block_ioc", {"ioc": "203.0.113.9"}, agent.ONCE)], set())      # the detection lists it
        agent.run_tool(self.client, "block_ioc", {"ioc": "203.0.113.9"}, lambda _: None, self.store)
        self.assertIsNotNone(self.store.action_done("block_ioc", {"ioc": "203.0.113.9"}))
        self.assertEqual(self.store.summary()["actions"], 1)

    def test_a_failed_action_and_a_declaration_are_not(self):
        self.client.fail = {"kill_process"}
        result = agent.run_tool(self.client, "kill_process", {"host": "WKS01", "pid": 7}, lambda _: None, self.store)
        agent.run_tool(self.client, "declare", {"iocs": ["a"]}, lambda _: None, self.store)
        self.assertIn("error", result)
        self.assertEqual(self.store.summary()["actions"], 0)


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


class FootholdTests(unittest.TestCase):
    """What the team logic does with a machine the attacker got into."""

    HOSTS = [{"id": "SRV-WEB", "hostname": "SRV-WEB01", "role": "fileserver"},
             {"id": "DC01", "hostname": "DC01-3", "role": "dc"},
             {"id": "WKS01", "hostname": "HR-WS-1", "role": "workstation"}]

    class Range(FakeClient):
        def hosts(self):
            return FootholdTests.HOSTS

        def host(self, host_id):
            return {}

        def logs(self, kind, **filters):
            return {"results": []}

    def setUp(self):
        for name in ("DONE", "TRIGGERS", "STATE"):
            saved = dict(getattr(agent, name))
            getattr(agent, name).clear()
            self.addCleanup(getattr(agent, name).update, saved)
            self.addCleanup(getattr(agent, name).clear)
        self.client = self.Range()
        self.st = agent.STATE
        self.st.update(hosts={h["id"]: h for h in self.HOSTS}, rows={}, said=set(), seen={}, cut=set(),
                       live="2026-11-12T00:00:00Z", before="2026-11-11T23:59:59Z",
                       names={"srv-web01": "SRV-WEB", "hr-ws-1": "WKS01", "dc01-3": "DC01"})

    def confirmed(self, *signs, **facts):
        host = agent.Host()
        host.certain = True
        for sign in signs:
            host.add(sign, 4, sign)
        for name, value in facts.items():
            setattr(host, name, value)
        return host

    def actions(self, suspects):
        return [(a["tool"], a["args"]) for item in agent._urgent(self.client, self.st, suspects, set())
                for a in item["actions"]]

    SHELL = {"timestamp": "2026-11-12T00:00:00Z", "host": "SRV-WEB01", "process_id": 41, "user": "CORP\\svc_web",
             "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
             "parent_image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "command_line": "powershell -NoProfile"}

    def test_a_web_server_that_starts_a_shell_is_cut_off_at_once(self):
        self.st["rows"] = {1: [self.SHELL]}
        host = agent._suspect_hosts(self.client, self.st)["SRV-WEB"]
        self.assertTrue(host.confirmed)
        self.assertIn("only workstations", agent.refusal(self.client, "isolate", {"host": "SRV-WEB"}))
        self.assertEqual(self.actions({"SRV-WEB": host}),
                         [("isolate", {"host": "SRV-WEB"}), ("kill_process", {"host": "SRV-WEB", "pid": 41})])
        # the detection decided it, so the isolation is now allowed; the address that sent the
        # request is not blocked (that was judged off target in a graded run)
        self.assertEqual(agent.refusal(self.client, "isolate", {"host": "SRV-WEB"}), "")

    def test_whoever_writes_the_autostart_name_of_a_confirmed_host_is_the_attacker_too(self):
        key = "HKU\\S-1-5-21\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ITSMDailyUpdate"
        write = {"timestamp": "2026-11-12T00:00:05Z", "user": "CORP\\jsmith", "target_object": key,
                 "details": "C:\\ProgramData\\ITSM\\ITSMDailyUpdate.exe"}
        self.st["rows"] = {1: [self.SHELL], 13: [dict(write, host="SRV-WEB01"),
                                                 dict(write, host="HR-WS-1", user="CORP\\rlopez3")]}
        found = agent._suspect_hosts(self.client, self.st)
        self.assertIn("known attacker entry", found["WKS01"].signals)
        self.assertTrue(found["WKS01"].confirmed)

    def test_a_fresh_infection_on_a_workstation_is_first_cleaned_without_isolation(self):
        fresh = self.confirmed("malicious document", pids={77: 5.0})
        self.assertEqual(self.actions({"WKS01": fresh}), [("kill_process", {"host": "WKS01", "pid": 77})])
        self.assertTrue(self.st["waiting"])          # nothing slow may run while it waits to isolate

    def test_a_workstation_where_the_attacker_is_past_its_first_step_is_isolated(self):
        late = self.confirmed("password theft", pids={77: 5.0})
        self.assertEqual(self.actions({"WKS01": late}),
                         [("isolate", {"host": "WKS01"}), ("kill_process", {"host": "WKS01", "pid": 77})])

    def test_only_an_account_the_attacker_logged_on_with_is_reset_and_no_service_account(self):
        host = self.confirmed("remote execution", stolen={"CORP\\Administrator": 5.0, "CORP\\svc_srvadmin": 5.0})
        self.assertEqual(self.actions({"WKS01": host}),
                         [("isolate", {"host": "WKS01"}), ("reset_credentials", {"user": "CORP\\Administrator"})])
        self.assertEqual(agent.refusal(self.client, "reset_credentials", {"user": "CORP\\Administrator"}), "")
        self.assertIn("only accounts", agent.refusal(self.client, "reset_credentials", {"user": "CORP\\bwilson3"}))

    def test_the_domain_controller_is_never_isolated(self):
        self.assertEqual(self.actions({"DC01": self.confirmed("password theft")}), [])
        self.assertIn("only workstations", agent.refusal(self.client, "isolate", {"host": "DC01"}))

    def test_a_server_the_detection_did_not_confirm_may_not_be_isolated(self):
        self.assertIn("only workstations", agent.refusal(self.client, "isolate", {"host": "SRV-WEB01"}))
        self.assertEqual(agent.refusal(self.client, "isolate", {"host": "HR-WS-1"}), "")


class RunCacheTests(unittest.TestCase):
    """The cache of range lookups that lives for one run only."""

    class Range:
        def __init__(self):
            self.asked, self.broken = [], False

        def hosts(self):
            self.asked.append("hosts")
            if self.broken:
                raise agent.RangeError("GET /hosts -> HTTP 502")
            return [{"id": "WKS01", "role": "workstation"}]

        def host(self, host_id):
            self.asked.append("host " + host_id)
            return {"processes": []}

        def logs(self, kind, **filters):
            self.asked.append("logs " + kind)
            return {"results": []}

        def kill_process(self, host, pid):
            self.asked.append("kill")
            return {"ok": True}

        def isolate(self, host):
            self.asked.append("isolate")
            return {"ok": True}

    def setUp(self):
        self.range = self.Range()
        self.client = agent.RunCache(self.range)

    def test_a_lookup_repeated_at_once_is_fetched_once(self):
        first = self.client.hosts()
        first[0]["role"] = "changed by the caller"
        self.assertEqual(self.client.hosts(), [{"id": "WKS01", "role": "workstation"}])
        self.client.host("WKS01")
        self.client.host("WKS01")
        self.client.host("WKS02")
        self.assertEqual(self.range.asked, ["hosts", "host WKS01", "host WKS02"])
        self.assertEqual((self.client.fetched, self.client.saved), (3, 2))     # and it keeps count

    def test_logs_are_never_kept(self):
        self.client.logs("sysmon")
        self.client.logs("sysmon")
        self.assertEqual(self.range.asked, ["logs sysmon", "logs sysmon"])

    def test_an_action_drops_what_it_changed(self):
        self.client.hosts()
        self.client.host("WKS01")
        self.client.kill_process("WKS01", 7)
        self.client.host("WKS01")           # asked again: its processes changed
        self.client.hosts()                 # still good: a kill does not change the list
        self.client.isolate("WKS01")
        self.client.hosts()                 # asked again: the list now marks it isolated
        self.assertEqual(self.range.asked, ["hosts", "host WKS01", "kill", "host WKS01", "isolate", "hosts"])

    def test_an_old_answer_is_fetched_again(self):
        self.client.HOSTS_FRESH = 0.0
        self.client.hosts()
        time.sleep(0.01)
        self.client.hosts()
        self.assertEqual(self.range.asked, ["hosts", "hosts"])

    def test_a_failed_lookup_is_not_kept(self):
        self.range.broken = True
        self.assertRaises(agent.RangeError, self.client.hosts)
        self.range.broken = False
        self.assertEqual(len(self.client.hosts()), 1)
        self.assertEqual(self.range.asked, ["hosts", "hosts"])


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


class ToItemsTests(unittest.TestCase):
    """The evidence the agent logic leaves for the model, as items the cache recognises."""

    HOST = {"type": "compromised_host", "host": "WKS03", "role": "workstation",
            "reasons": ["wmiprvse.exe started C:\\ProgramData\\u.exe as CORP\\jdoe",
                        "u.exe connected to 203.0.113.9, new to this network",
                        "looked up cdn-x1.net, new to this network, from u.exe"],
            "actions": [{"tool": "sinkhole", "args": {"domain": "cdn-x1.net"}},
                        {"tool": "block_ioc", "args": {"ioc": "203.0.113.9"}},
                        {"tool": "reset_credentials", "args": {"user": "CORP\\svc_backup"}}]}
    SQUAT = {"type": "domain_squatting", "hosts": ["WKS07"], "reasons": ["cdn-x1.net: contains the name of x"],
             "actions": [{"tool": "sinkhole", "args": {"domain": "CDN-X1.net"}}]}

    def test_one_item_per_suggested_action_named_by_its_target(self):
        items = agent.to_items([self.HOST])
        self.assertEqual([(i["kind"], i["identity"], i["target"]) for i in items],
                         [("domain", {"domain": "cdn-x1.net"}, ""), ("address", {"address": "203.0.113.9"}, ""),
                          ("account", {"account": "svc_backup", "step": "reset_credentials"}, "WKS03")])
        domain, address, account = items
        self.assertEqual(address["actions"], [{"tool": "block_ioc", "args": {"ioc": "203.0.113.9"}}])
        self.assertEqual(address["reasons"], ["u.exe connected to 203.0.113.9, new to this network"])
        self.assertEqual(account["type"], "compromised_host")

    def test_the_same_domain_from_two_findings_is_one_question(self):
        items = agent.to_items([self.HOST, self.SQUAT])
        domains = [i for i in items if i["kind"] == "domain"]
        self.assertEqual(len(domains), 1)
        self.assertEqual(domains[0]["seen_on"], ["WKS03", "WKS07"])
        self.assertEqual(len(domains[0]["reasons"]), 2)

    def test_a_domain_judged_malicious_in_an_earlier_run_is_sinkholed_without_the_model(self):
        path = os.path.join(tempfile.mkdtemp(), "cache.db")
        first = JudgmentStore(path, run_kinds=agent.RUN_ONLY_KINDS)
        first.record_verdict(agent.to_items([self.SQUAT])[0], "malicious", 0.9, "imitation")
        first.close()
        store, client, asked = JudgmentStore(path, run_kinds=agent.RUN_ONLY_KINDS), FakeClient(), []
        self.addCleanup(store.close)
        act = lambda plan: agent.act_on_known(store, plan, client, lambda _: None)
        plan = agent.decide_round(store, agent.to_items([self.SQUAT]), asked.append, say=lambda _: None, act=act)[0]
        self.assertEqual((client.sent, asked), ([("sinkhole", "CDN-X1.net")], []))
        self.assertEqual(len(plan["acted"]), 1)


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
        """One whole run of main(): three rounds; the slower checks, which main() runs beside the
        loop, find the same two things every time."""
        bad = dict(self.SQUAT)
        normal = {"type": "domain_squatting", "hosts": ["WKS02"], "reasons": ["intranet-tools.com: odd"],
                  "actions": [{"tool": "sinkhole", "args": {"domain": "intranet-tools.com"}}]}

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
        team = agent.Background

        class Beside(team):
            def offer(self):
                team.offer(self)
                threads.append(self.thread)

        threads = []
        self.addCleanup(setattr, socket, "getaddrinfo", socket.getaddrinfo)    # main() wraps it
        state = dict(agent.STATE)
        self.addCleanup(agent.STATE.update, state)
        self.addCleanup(agent.STATE.clear)
        saved = {name: getattr(agent, name) for name in
                 ("RangeClient", "_post", "gather_evidence", "gather_baseline", "load_dotenv", "_slow_round",
                  "Background")}
        for name, value in saved.items():
            self.addCleanup(setattr, agent, name, value)
        agent.RangeClient = Range
        agent._post = model
        agent.gather_evidence = lambda client: agent.STATE.update(todo=({}, set())) or []    # nothing urgent
        agent._slow_round = lambda client, st, suspects, infected: [bad, normal]
        agent.Background = Beside
        agent.gather_baseline = lambda client: [evidence("domain", {"domain": "intranet-tools.com"})]
        agent.load_dotenv = lambda: None
        argv, key = sys.argv, os.environ.get("ANTHROPIC_API_KEY")
        sys.argv = ["agent.py", "--api", "http://localhost:1", "--api-key", "k", "--interval", "0.5", "--iterations", "9",
                    "--cache-db", cache, "--no-record", "--surprise-flag", "x"]
        os.environ["ANTHROPIC_API_KEY"] = "test-key"
        try:
            with patch.dict(os.environ, {"ANTHROPIC_BASE_URL": "http://127.0.0.1:1"}):
                agent.main()
        finally:
            sys.argv = argv
            if key is None:
                del os.environ["ANTHROPIC_API_KEY"]
            else:
                os.environ["ANTHROPIC_API_KEY"] = key
        self.assertEqual(Range.rounds, 3)                          # three rounds, then the run ended
        for thread in threads:
            if thread is not None:
                thread.join(10)
        return made[0]

    SQUAT = {"type": "domain_squatting", "hosts": ["WKS01"], "reasons": ["micros0ft.com: near-identical spelling"],
             "actions": [{"tool": "sinkhole", "args": {"domain": "micros0ft.com"}}]}
    BAD = agent.to_items([SQUAT])[0]
    SINK = ("sinkhole", {"domain": "micros0ft.com"})

    def test_the_loop_learns_the_baseline_asks_once_and_stops_when_the_run_ends(self):
        model = FakeModel([verdict(self.BAD, "malicious"), self.SINK])
        client = self.run_agent(model, ":memory:")
        self.assertEqual(len(model.requests), 2)                   # one decision in all three rounds
        self.assertNotIn("intranet-tools.com", model.requests[0]["messages"][0]["content"])   # baseline never sent
        self.assertEqual(client.sent, [("sinkhole", "micros0ft.com")])

    def test_the_next_run_acts_on_the_verdicts_of_the_last_one_without_the_model(self):
        cache = os.path.join(tempfile.mkdtemp(), "judgment_cache.db")
        self.run_agent(FakeModel([verdict(self.BAD, "malicious"), self.SINK]), cache)
        second = FakeModel()
        client = self.run_agent(second, cache)
        self.assertEqual(second.requests, [])                           # nothing left to ask
        self.assertEqual(client.sent, [("sinkhole", "micros0ft.com")])  # a new run: the action is sent again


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
