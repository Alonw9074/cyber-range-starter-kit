"""Offline tests for agent.py and its run-only cache of range lookups. Standard library only:

    python -m unittest test_agent_cache -v

No range and no model are contacted: the range client and the model reply are faked.
"""
import os
import socket
import sys
import time
import unittest

import agent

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


class GuardTests(unittest.TestCase):
    """The limits the agent logic puts on the model's actions."""

    def setUp(self):
        for name in ("DONE", "TRIGGERS", "STATE"):
            self.addCleanup(getattr(agent, name).update, dict(getattr(agent, name)))
            self.addCleanup(getattr(agent, name).clear)
            getattr(agent, name).clear()

    def test_the_model_may_isolate_nothing_and_shut_nothing_down(self):
        client, said = FakeClient(), []
        for name, args in (("isolate", {"host": "DC01"}), ("isolate", {"host": "SRV-FILE"}),
                           ("isolate", {"host": "NOPE"}), ("shutdown_all", {})):
            self.assertIn("error", agent.run_tool(client, name, args, said.append))
        self.assertEqual(client.sent, [])
        self.assertEqual(len(said), 4)
        # this branch: not a workstation either
        self.assertIn("error", agent.run_tool(client, "isolate", {"host": "WKS01"}, said.append))
        self.assertEqual(client.sent, [])

    def test_only_an_address_the_detection_listed_may_be_blocked(self):
        client = FakeClient()
        unlisted = agent.run_tool(client, "block_ioc", {"ioc": "203.0.113.9"}, lambda _: None)
        self.assertIn("only addresses", unlisted["error"])
        agent._pending([("block_ioc", {"ioc": "203.0.113.9"}, agent.ONCE)], set())      # the detection lists it
        agent.run_tool(client, "block_ioc", {"ioc": "203.0.113.9"}, lambda _: None)
        self.assertEqual(client.sent, [("block_ioc", "203.0.113.9")])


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
        self.assertIn("only a server", agent.refusal(self.client, "isolate", {"host": "SRV-WEB"}))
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

    def test_a_workstation_is_cleaned_and_never_isolated(self):
        kill = [("kill_process", {"host": "WKS01", "pid": 77})]
        # caught at its first step, in a form we do not know, or with the attacker already further on
        for signs in (("infection chain",), (), ("infection chain", "second stage"), ("password theft",)):
            host = self.confirmed(*signs, pids={77: 5.0})
            self.assertEqual(self.actions({"WKS01": host}), kill, signs)
        self.assertFalse(self.st.get("waiting"))     # no isolation to wait for: the slower checks go on
        self.assertIn("only a server", agent.refusal(self.client, "isolate", {"host": "WKS01"}))

    def test_once_encryption_runs_only_servers_are_cut_off(self):
        hosts = [dict(h, encrypted=(h["id"] == "DC01")) for h in self.HOSTS]
        self.client.hosts = lambda: hosts
        found = agent._rollout(self.client, self.st, set())
        self.assertEqual([a["args"]["host"] for item in found for a in item["actions"]], ["SRV-WEB"])

    def test_only_an_account_the_attacker_logged_on_with_is_reset_and_no_service_account(self):
        host = self.confirmed("remote execution", stolen={"CORP\\Administrator": 5.0, "CORP\\svc_srvadmin": 5.0})
        self.assertEqual(self.actions({"WKS01": host}), [("reset_credentials", {"user": "CORP\\Administrator"})])
        self.assertEqual(agent.refusal(self.client, "reset_credentials", {"user": "CORP\\Administrator"}), "")
        self.assertIn("only accounts", agent.refusal(self.client, "reset_credentials", {"user": "CORP\\bwilson3"}))

    def test_the_domain_controller_is_never_isolated(self):
        self.assertEqual(self.actions({"DC01": self.confirmed("password theft")}), [])
        self.assertIn("only a server", agent.refusal(self.client, "isolate", {"host": "DC01"}))

    def test_a_server_the_detection_did_not_confirm_may_not_be_isolated(self):
        self.assertIn("only a server", agent.refusal(self.client, "isolate", {"host": "SRV-WEB01"}))
        self.assertIn("only a server", agent.refusal(self.client, "isolate", {"host": "HR-WS-1"}))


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


class LoopTests(unittest.TestCase):
    """main() end to end against a fake range and a fake model."""

    SQUAT = {"type": "domain_squatting", "hosts": ["WKS01"], "reasons": ["micros0ft.com: near-identical spelling"],
             "actions": [{"tool": "sinkhole", "args": {"domain": "micros0ft.com"}}]}

    def test_the_model_is_asked_once_beside_the_loop_and_the_run_ends(self):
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

        team = agent.Background

        class Beside(team):
            def offer(self):
                team.offer(self)
                threads.append(self.thread)

        made, threads = [], []
        model = FakeModel([("sinkhole", {"domain": "micros0ft.com"})])
        self.addCleanup(setattr, socket, "getaddrinfo", socket.getaddrinfo)    # main() wraps it
        for name in ("DONE", "TRIGGERS", "STATE"):
            self.addCleanup(getattr(agent, name).update, dict(getattr(agent, name)))
            self.addCleanup(getattr(agent, name).clear)
        for name in ("RangeClient", "_post", "gather_evidence", "load_dotenv", "_slow_round", "Background"):
            self.addCleanup(setattr, agent, name, getattr(agent, name))
        agent.RangeClient = Range
        agent._post = model
        agent.gather_evidence = lambda client: agent.STATE.update(todo=({}, set())) or []    # nothing urgent
        agent._slow_round = lambda client, st, suspects, infected: [dict(self.SQUAT)]
        agent.Background = Beside
        agent.load_dotenv = lambda: None
        argv, key = sys.argv, os.environ.get("ANTHROPIC_API_KEY")
        sys.argv = ["agent.py", "--api", "http://localhost:1", "--api-key", "k", "--interval", "10", "--iterations", "9",
                    "--surprise-flag", "x"]
        os.environ["ANTHROPIC_API_KEY"] = "test-key"
        began = time.time()
        try:
            agent.main()
        finally:
            sys.argv = argv
            if key is None:
                del os.environ["ANTHROPIC_API_KEY"]
            else:
                os.environ["ANTHROPIC_API_KEY"] = key
        for thread in threads:
            if thread is not None:
                thread.join(10)
        self.assertEqual(Range.rounds, 3)                          # three rounds, then the run ended
        self.assertLess(time.time() - began, 8)                    # --interval 10 is ignored: it looks every 0.5 s
        self.assertEqual(len(model.requests), 2)                   # one decision: the same evidence is not sent twice
        self.assertEqual(made[0].sent, [("sinkhole", "micros0ft.com")])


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
