"""Run with uv run --no-project python -B -m unittest -v."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import agent
import demo_bot
from mock_server import DEMO, SAMPLE, load_events, running_server
from starter_kit.client import LOG_KINDS, RangeClient, RangeError


class ClientTests(unittest.TestCase):
    def test_log_queries(self):
        with running_server() as mock:
            c = RangeClient(mock.url, token="demo")
            stats = c.stats()
            self.assertEqual(len(stats["by_day"]), 8)
            self.assertEqual(stats["total"], len(mock.events))
            self.assertEqual(set(stats["by_source"]), {"sysmon", "security", "zeek"})
            self.assertEqual(sum(stats["by_source"].values()), len(mock.events))
            for source in LOG_KINDS:
                count = c.logs(source, count_only=True)["count"]
                self.assertEqual(count, agent.source_counts(stats).get(source, 0))
            self.assertEqual(c.logs("network", limit=1)["results"][0]["source"], "zeek")
            self.assertEqual(c.logs("eventlog", limit=1)["results"][0]["source"], "security")
            first = c.logs("sysmon", limit=3)
            self.assertEqual(first["next_offset"], 3)
            second = c.logs("sysmon", limit=3, offset=first["next_offset"])
            self.assertEqual(first["results"] + second["results"], c.logs("sysmon", limit=6)["results"])
            latest = c.logs_latest("sysmon", 3, event_id=11)["results"]
            self.assertEqual(latest, c.logs("sysmon", event_id=11)["results"][-3:])
            filtered = c.logs("sysmon", since=mock.day, host="WS-14", event_id=1, contains="WScript")
            self.assertEqual(filtered["count"], 1)
            self.assertEqual(c.logs("eventlog", until=mock.day, count_only=True)["count"], 7)
            self.assertEqual(c.logs("eventlog", since=mock.day, group_by="event_id")["groups"],
                             {"4624": 3, "7045": 2})
            rows = c.host_logs("FS-02")["results"]
            self.assertEqual(rows, sorted(rows, key=lambda r: r["timestamp"], reverse=True))
            self.assertTrue(all(r["host"] == "FS-02" for r in rows))
            self.assertEqual(len(c.hosts()), 4)
            self.assertEqual(len(c.host("FS-02")["services"]), 1)

    def test_replay_lifecycle(self):
        with running_server() as mock:
            with self.assertRaisesRegex(RangeError, "403"):
                RangeClient(mock.url).stats()
            c = RangeClient(mock.url, api_key="demo")
            c.start_attack()
            rounds = []
            for tick in range(1, 5):
                self.assertEqual(c.score()["ticks"], tick)
                rounds.append([f["rule"] for item in agent.gather_correlations(c) for f in item["findings"]])
                if tick < 4:
                    with self.assertRaisesRegex(RangeError, "409"):
                        c.scorecard()
            self.assertEqual(c.scorecard()["outcome"], "done")
            self.assertEqual(rounds, [[], ["process"], ["process", "beacon", "lateral"],
                                      ["process", "beacon", "lateral", "service", "encryption"]])

    def test_only_repository_log_types(self):
        for line in SAMPLE.read_text().splitlines():
            row = json.loads(line)
            self.assertIn(row["source"], LOG_KINDS)
            self.assertIn((row["source"], row.get("event_id", row.get("log"))),
                          {("sysmon", 1), ("sysmon", 3), ("sysmon", 11),
                           ("eventlog", 4624), ("eventlog", 7045), ("network", "dns")})
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "test.jsonl"
            file.write_text('{"source":"unsupported"}\n')
            self.assertEqual(load_events(file), [])
            file.write_text('\n{}')
            with self.assertRaisesRegex(ValueError, "line 2"):
                load_events(file)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.hosts = json.loads((DEMO / "hosts.json").read_text())
        self.rows = load_events(SAMPLE)
        self.client = Mock()
        self.client.hosts.return_value = self.hosts
        self.client.host.return_value = {"services": []}
        self.client.stats.return_value = {"by_day": {"2026-12-23": 33},
                                          "by_source": dict.fromkeys(LOG_KINDS, 1)}
        self.client.logs_latest.side_effect = lambda source, n, **kw: {
            "results": [e for e in self.rows if e["source"] == source and e["timestamp"] >= kw["since"]]
        }

    def rules(self):
        return [f["rule"] for item in agent.gather_correlations(self.client) for f in item["findings"]]

    def test_benign_control(self):
        self.rows = [e for e in self.rows if e["host"] in ("BACKUP-01", "WS-09")]
        self.assertEqual(self.rules(), [])

    def test_renamed_hosts_and_duplicate_out_of_order_events(self):
        for h in self.hosts:
            h["id"] = "new-" + h["id"]
            h["hostname"] = h["hostname"].upper()
        for e in self.rows:
            e["host"] = e["host"].lower() + ".corp.example"
            if "process_id" in e:
                e["process_id"] += 9000
        self.rows = list(reversed(self.rows + self.rows))
        ev = agent.gather_correlations(self.client)
        self.assertEqual([i["host"] for i in ev], ["new-WS-14", "new-FS-02"])
        self.assertEqual(ev[0]["pids"], [13620])
        self.assertEqual(len(self.rules()), 5)
        self.assertEqual(ev[1]["persistence"], [])

    def test_pid_reuse_and_dns_isolation(self):
        dns = next(e for e in self.rows if e["source"] == "network" and e["host"] == "WS-14")
        dns["id.orig_h"] = "10.42.0.9"
        self.assertEqual(agent.gather_correlations(self.client)[0]["iocs"], ["203.0.113.41"])
        start = next(e for e in self.rows if e.get("process_id") == 4620)
        self.rows.append(dict(start, _id="restart", timestamp="2026-12-23T09:12:15Z",
                              parent_image="explorer.exe"))
        self.assertEqual(self.rules(), ["process", "encryption"])

    def test_logon_requires_matching_origin_and_service_account(self):
        login = next(e for e in self.rows if e.get("ip_address") == "10.42.0.14")
        login["target_user"] = "other"
        self.assertNotIn("service", self.rules())
        login["ip_address"] = "10.42.0.9"
        self.assertNotIn("lateral", self.rules())

    def test_file_pattern_requires_distinct_files_in_window(self):
        files = [e for e in self.rows if e.get("event_id") == 11 and e["host"] == "FS-02"]
        files[-1]["timestamp"] = "2026-12-23T09:14:00Z"
        self.assertNotIn("encryption", self.rules())
        files[-1]["timestamp"] = "2026-12-23T09:13:06Z"
        files[-1]["target_filename"] = files[0]["target_filename"]
        self.assertNotIn("encryption", self.rules())


class RecordingTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output = Path(folder.name) / "capture"

    def test_full_archive_and_offline_replay(self):
        first = demo_bot.run_demo(record_dir=self.output)
        saved = load_events(self.output / "telemetry.jsonl")
        self.assertEqual(saved, load_events(SAMPLE))
        self.assertEqual(len(saved), 54)
        self.assertEqual(len(first["events"]), 33)
        self.assertEqual(len((self.output / "rounds.jsonl").read_text().splitlines()), 4)
        before = {p.name: p.read_bytes() for p in self.output.iterdir()}
        # No fallback to the bundled hosts or logs during replay.
        with patch("mock_server.DEMO", self.output / "missing"):
            replay = demo_bot.run_demo(self.output)
        for key in ("events", "alerts", "evidence", "actions", "usage", "stdout"):
            self.assertEqual(first[key], replay[key], key)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.output.iterdir()})

    def test_single_read_only_snapshot_and_offline_replay(self):
        with running_server() as server:
            # Only the local test server needs a token for reads.
            client = agent.RecordingRangeClient(server.url, token="demo", dry_run=True,
                                                record_dir=self.output)
            with patch.object(demo_bot, "RecordingRangeClient", return_value=client) as create:
                directory = demo_bot.capture_snapshot(server.url + "/map/", self.output)
                create.assert_called_once_with(server.url, dry_run=True, record_dir=self.output)
            self.assertTrue(all(method == "GET" for method, _, _ in server.requests))
            self.assertEqual(sum(path == "/logs/stats" for _, path, _ in server.requests), 1)
            self.assertCountEqual(load_events(directory / "telemetry.jsonl"), server.live)
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(manifest["scope"], "snapshot")
        self.assertEqual(manifest["rounds"], 1)
        replay = demo_bot.run_demo(directory)
        self.assertEqual(replay["scope"], "snapshot")
        self.assertEqual(len(replay["alerts"]), 5)
        self.assertEqual(replay["stdout"].count("round "), 1)

    def test_supported_source_names_only(self):
        stats = {"by_source": {"zeek": 8, "security": 3, "weblog": 4, "dnssrv": 5,
                               "sysmon": 10, "cpu": 6, "other": 50}}
        self.assertEqual(agent.source_counts(stats),
                         {"network": 8, "eventlog": 3, "weblogs": 4, "dnsserver": 5, "sysmon": 10})
        stats["by_source"]["network"] = 9
        self.assertEqual(agent.source_counts(stats)["network"], 9)

    def test_all_sources_paging_overlapping_queries_and_private_files(self):
        with running_server() as server:
            # Exceed both the agent window and a full archival page.
            for source in LOG_KINDS:
                for i in range(1250 if source == "linux" else 1):
                    server.events.append({"source": source, "_id": f"{source}-{i}", "host": "WS-09",
                                          "timestamp": "2026-12-23T10:00:00Z"})
            client = agent.RecordingRangeClient(server.url, token="demo", api_key="private-header",
                                                record_dir=self.output)
            client.logs("sysmon", count_only=True)
            client.logs("sysmon", group_by="host")
            self.assertEqual(client.events_file.stat().st_size, 0)
            client.logs_latest("sysmon", 15)
            client.host_logs("WS-09", limit=20)
            client.logs_latest("sysmon", 15)
            self.assertTrue(load_events(client.events_file))
            client.finish_recording()
            self.assertTrue(any("offset=1000" in path for _, path, _ in server.requests))
            saved = load_events(client.events_file)
            self.assertCountEqual(saved, server.events)
            self.assertEqual({row["source"] for row in saved}, set(LOG_KINDS))
            data = "".join(p.read_text() for p in self.output.iterdir())
            self.assertNotIn("private-header", data)
            self.assertNotIn(server.url, data)
            self.assertEqual(self.output.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                agent.RecordingRangeClient(server.url, record_dir=self.output)

    def test_replay_preserves_host_state_and_round_count(self):
        with running_server() as server:
            client = agent.RecordingRangeClient(server.url, token="demo", record_dir=self.output)
            for isolated in (False, True):
                server.hosts[0]["isolated"] = isolated
                client.stats()
                client.hosts()
                client.host("FS-02")
                client.score()
            client.finish_recording()
        with running_server(self.output) as server:
            client = RangeClient(server.url, token="demo")
            client.start_attack()
            self.assertFalse(client.hosts()[0]["isolated"])
            with self.assertRaisesRegex(RangeError, "409"):
                client.scorecard()
            self.assertTrue(client.hosts()[0]["isolated"])
            self.assertEqual(client.host("FS-02")["services"][0]["id"], "art-evt-049")
            self.assertEqual(client.scorecard()["outcome"], "done")

    def test_refuse_incomplete_or_truncated_archives(self):
        with running_server() as server:
            client = agent.RecordingRangeClient(server.url, token="demo", record_dir=self.output)
            client.hosts()
            with patch.object(client, "logs", return_value={"results": [], "next_offset": None}):
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    client.finish_recording()
            with self.assertRaisesRegex(ValueError, "incomplete"):
                with running_server(self.output):
                    pass
            client.finish_recording()
        client.events_file.write_text("")
        with self.assertRaisesRegex(ValueError, "counts"):
            with running_server(self.output):
                pass


class SubmissionTests(unittest.TestCase):
    def test_real_cli_from_clean_directory(self):
        self.assertLessEqual((demo_bot.ROOT / "agent.py").stat().st_size, 256_000)
        with tempfile.TemporaryDirectory() as folder:
            report = demo_bot.run_demo(record_dir=Path(folder) / "capture")
        self.assertEqual(len(report["alerts"]), 5)
        ids = {e["_id"] for e in report["events"]}
        for finding in report["alerts"]:
            self.assertTrue(set(finding["event_refs"]) <= ids)
        calls = report["requests"]
        self.assertEqual([s for _, p, s in calls if p == "/sim/scorecard"], [409, 409, 409, 200])
        self.assertEqual(report["usage"][-1]["calls"], sum(p == "/v1/messages" for _, p, _ in calls))
        self.assertEqual(report["usage"][-1]["model"], "claude-haiku-5-5")
        declared = [body for path, body in report["actions"] if path == "/declare"]
        self.assertEqual(declared[0]["compromised_hosts"], ["WS-14"])
        self.assertEqual(declared[-1]["compromised_hosts"], ["FS-02", "WS-14"])
        self.assertEqual(declared[-1]["malicious_accounts"], ["CORP\\maya"])
        self.assertEqual(declared[-1]["iocs"], ["203.0.113.41", "sync.example.org"])
        self.assertEqual([path for path, _ in report["actions"]].count("/actions/sinkhole"), 1)
        self.assertEqual(report["actions"][-1], ("/actions/remove_persistence",
                         {"host": "FS-02", "artifact_id": "art-evt-049"}))

    def test_practice_token_and_unknown_flag(self):
        with running_server() as mock, tempfile.TemporaryDirectory() as folder:
            run = subprocess.run([sys.executable, "-B", "agent.py", "--api", mock.url,
                                  "--token", "demo", "--future-flag", "1", "--iterations", "1",
                                  "--record-dir", str(Path(folder) / "capture")],
                                 env={"PATH": os.defpath, "ANTHROPIC_API_KEY": "demo",
                                      "ANTHROPIC_BASE_URL": mock.url, "NO_PROXY": "127.0.0.1"},
                                 capture_output=True, text=True, timeout=10, check=True)
            self.assertIn("run over", run.stdout)
            self.assertTrue(mock.actions)

    def test_html_embeds_json_as_data(self):
        report = {"input": "</script><b>example</b>"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.html"
            demo_bot.write_html(path, report)
            page = path.read_text(encoding="utf-8")
        self.assertNotIn(report["input"], page)
        data = page.split('id="report">', 1)[1].split('</script>', 1)[0]
        self.assertEqual(json.loads(data), report)


if __name__ == "__main__":
    unittest.main()
