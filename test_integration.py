"""Cross-branch checks. All RangeClient requests go to the loopback simulator."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import agent
from mock_server import running_server, SAMPLE
from starter_kit.client import RangeClient


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "archive"
        for name in ("STATE", "TRIGGERS", "DONE"):
            ctx = patch.dict(getattr(agent, name), clear=True)
            ctx.start()
            self.addCleanup(ctx.stop)

    def test_live_day_accepts_busy_day_after_seven_baselines(self):
        baseline = {f"2026-11-0{d}": 900 for d in range(1, 8)}
        self.assertEqual(agent.live_day(baseline), "2026-11-08")
        self.assertEqual(agent.live_day({**baseline, "2026-11-08": 1800}), "2026-11-08")

    def test_window_replays_events_arriving_after_stats(self):
        with running_server() as server:
            client = agent.RecordingRangeClient(server.url, token="demo", record_dir=self.path)
            stats = client.stats()
            extra = {"_id": "late", "host": "FS-02", "source": "sysmon", "event_id": 11,
                     "timestamp": server.day + "T23:59:00Z"}
            server.events.append(extra)
            agent.gather_correlations(client, stats, client.poll_number)
            client.score()
            client.finish_recording()
        with running_server(self.path) as replay:
            client = RangeClient(replay.url, token="demo")
            window = client.logs_latest("sysmon", 200, since=server.day + "T00:00:00Z")
            self.assertEqual(window["results"][-1]["_id"], "late")

    def test_parallel_duplicate_pages_are_saved_once(self):
        client = agent.RecordingRangeClient("http://localhost", record_dir=self.path)
        page = {"results": [json.loads(row) for row in SAMPLE.read_text().splitlines()]}
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(client._save_page, [page] * 8))
        self.assertEqual(len(client.events_file.read_text().splitlines()), len(page["results"]))

    def test_new_activity_ends_cleanup_grace(self):
        host = agent.Host()
        host.certain = True
        host.add("malicious document", 4, "fixture")
        host.pids = {51: 1}
        st = {"hosts": {"employee": {"role": "workstation"}}, "cut": set()}
        suspects = {"employee": host}
        self.assertTrue(agent._may_wait(st, "employee", host, suspects))
        host.pids[52] = 62
        self.assertFalse(agent._may_wait(st, "employee", host, suspects))

    def test_urgent_action_through_cache_recorder_and_mock(self):
        with running_server() as server:
            server.hosts[0]["role"] = "webserver"
            server.events.append({"source": "sysmon", "_id": "server-process", "host": server.hosts[0]["id"],
                                  "timestamp": server.day + "T10:00:00Z", "event_id": 1,
                                  "parent_image": "w3wp.exe", "image": "cmd.exe", "user": "SYSTEM",
                                  "process_id": 817})
            raw = agent.RecordingRangeClient(server.url, token="demo", record_dir=self.path)
            client = agent.RunCache(raw)
            urgent = agent.gather_evidence(client)
            agent.act_now(client, urgent, lambda line: None)
            client.score()
            client.scorecard()
            raw.finish_recording()
            actions = [json.loads(x) for x in (self.path / "actions.jsonl").read_text().splitlines()]
            self.assertIn("/actions/isolate", {x["path"] for x in actions})
            self.assertIn("/actions/kill_process", {x["path"] for x in actions})
            self.assertTrue(all(a["ok"] and a["round"] == 1 for a in actions))
            self.assertTrue((self.path / "scorecard.json").is_file())
            self.assertFalse(server.decisions)

    def test_server_response_targets_only_the_matched_child_path(self):
        with running_server() as server:
            host = {"id": "WEB-01", "role": "webserver", "ip": "10.42.0.29",
                    "hostname": "web-01.corp.example", "isolated": False, "encrypted": False}
            server.hosts.append(host)
            base = {"source": "sysmon", "event_id": 1, "host": host["id"], "user": "SYSTEM",
                    "timestamp": server.day + "T10:00:00Z"}
            server.events.extend([
                dict(base, _id="script", process_id=817, parent_image="w3wp.exe",
                     image="powershell.exe", command_line=r"Start-Process 'C:\ProgramData\fixture.exe'"),
                dict(base, _id="match", process_id=818, parent_image="powershell.exe",
                     image=r"C:\ProgramData\fixture.exe"),
                dict(base, _id="other", process_id=819, parent_image="services.exe",
                     image=r"C:\Program Files\fixture.exe"),
            ])
            client = agent.RunCache(RangeClient(server.url, token="demo"))
            agent.act_now(client, agent.gather_evidence(client), lambda line: None)
            stopped = {body["pid"] for path, body in server.actions
                       if path == "/actions/kill_process" and body["host"] == host["id"]}
            self.assertEqual(stopped, {817, 818})

    def test_rollout_prioritizes_servers_and_keeps_domain_controller_online(self):
        with running_server() as server:
            server.hosts = [
                {"id": "WS", "role": "workstation"},
                {"id": "DC", "role": "dc"},
                {"id": "WEB", "role": "webserver"},
                {"id": "HIT", "role": "workstation", "encrypted": True},
                {"id": "CUT", "role": "fileserver", "isolated": True},
            ]
            state = {"cut": set(), "rows": {}}
            items = agent._rollout(RangeClient(server.url, token="demo"), state, set())
            self.assertEqual([a["args"]["host"] for a in items[0]["actions"]], ["WEB", "WS"])
            self.assertEqual(state["cut"], {"WEB"})
