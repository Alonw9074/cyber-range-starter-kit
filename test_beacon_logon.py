"""Offline tests for the defender's Sysmon and Windows logon correlation."""
import contextlib
import io
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from starter_kit import skeleton_agent as agent


def stamp(seconds):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return (start + timedelta(seconds=seconds)).isoformat()


class BeaconLogonTests(unittest.TestCase):
    def setUp(self):
        self.start = dict(host="WS1", process_id=123, timestamp=stamp(0),
                          parent_image=r"C:\Office\WINWORD.EXE", image=r"C:\Windows\wscript.exe")
        self.login = dict(host="FS1", timestamp=stamp(48), ip_address="10.0.0.1",
                          target_user=r"CORP\employee", logon_type=3)
        self.rows = {1: [self.start], 4624: [self.login]}
        self.flows(11, 21, 32, 42)
        self.state = dict(rows=self.rows, said=set(), names={
            "ws1": "WS1", "ws1.example": "WS1", "10.0.0.1": "WS1",
            "fs1": "FS1", "10.0.0.2": "FS1", "203.0.113.12": "WS2",
        })

    def flows(self, *times):
        self.rows[3] = [dict(host="ws1.example", process_id=123, timestamp=stamp(t),
                             image=self.start["image"].upper(), destination_ip="203.0.113.41")
                        for t in times]

    def detect(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return agent._suspect_hosts(None, self.state)

    def signal(self):
        return self.detect()["WS1"].signals.get("source of lateral movement")

    def test_remote_logon_without_target_execution(self):
        # The source has an additional signal. The logon cannot prove account theft.
        self.rows[3].reverse()
        self.rows[3].append(self.rows[3][1])
        result = self.detect()
        reason = result["WS1"].signals["source of lateral movement"][1]
        for detail in ("WS1", "FS1", "123", "203.0.113.41", self.login["target_user"], "6s"):
            self.assertIn(detail, reason)
        self.assertFalse(result["FS1"].confirmed)
        self.assertFalse(result["FS1"].stolen)
        self.assertTrue(self.signal())
        self.assertEqual(len(self.state["said"]), 1)

    def test_logon_window_and_logon_types(self):
        for kind, second, expected in [(3, 41, False), (3, 42, True), ("10", 162, True),
                                       (10, 163, False), (2, 48, False)]:
            with self.subTest(kind=kind, second=second):
                self.login.update(logon_type=kind, timestamp=stamp(second))
                self.assertEqual(bool(self.signal()), expected)

    def test_confirmed_source_only(self):
        # The existing Office callback signal and the new logon signal corroborate each other.
        for flow in self.rows[3]:
            flow["host"] = self.start["host"]
        self.state.update(hosts={"WS1": {"role": "workstation"}, "FS1": {"role": "server"}},
                          cut=set())
        suspects = self.detect()
        self.assertTrue(suspects["WS1"].confirmed)
        with patch.dict(agent.TRIGGERS, clear=True), patch.dict(agent.DONE, clear=True):
            proposed = agent._urgent(None, self.state, suspects, set())
        self.assertEqual([item["host"] for item in proposed], ["WS1"])
        self.assertEqual({a["tool"] for a in proposed[0]["actions"]}, {"isolate", "kill_process"})

    def test_requires_office_parent_and_interpreter(self):
        for update in (dict(parent_image="explorer.exe"), dict(image="ordinary.exe")):
            with self.subTest(update=update):
                self.rows[1] = [dict(self.start, **update)]
                self.assertFalse(agent._office_beacons(self.state))

    def test_login_must_connect_different_known_hosts(self):
        for update in (dict(host="WS1"), dict(host="unknown"), dict(ip_address="10.0.0.2"),
                       dict(ip_address="10.0.0.9"), dict(ip_address="203.0.113.12"),
                       dict(target_user=""), dict(target_user="WS1$")):
            with self.subTest(update=update):
                self.rows[4624] = [dict(self.login, **update)]
                self.assertFalse(self.signal())

    def test_beacon_requires_four_regular_connections_within_five_minutes(self):
        for times, expected in [((10, 20, 30), False), ((10, 20, 30, 43), False),
                                ((10, 20, 32, 42), True), ((1, 5, 9, 13), False),
                                ((0, 61, 122, 183), False), ((120, 180, 240, 300), True),
                                ((271, 281, 291, 301), False)]:
            with self.subTest(times=times):
                self.flows(*times)
                self.login["timestamp"] = stamp(times[-1] + 1)
                self.assertEqual(bool(self.signal()), expected)

    def test_connections_cannot_be_mixed(self):
        for update in (dict(process_id=42), dict(host="FS1"), dict(image="other.exe"),
                       dict(destination_ip="203.0.113.42")):
            with self.subTest(update=update):
                self.flows(10, 20, 30, 40)
                self.rows[3][2].update(update)
                self.assertFalse(self.signal())

    def test_destination_must_be_external_and_outside_inventory(self):
        for dst in ("10.0.0.9", "203.0.113.12", "invalid"):
            with self.subTest(dst=dst):
                for row in self.rows[3]:
                    row["destination_ip"] = dst
                self.assertFalse(self.signal())

    def test_pid_reuse_starts_a_new_window(self):
        self.rows[1].append(dict(self.start, parent_image="explorer.exe",
                                 image="ordinary.exe", timestamp=stamp(25)))
        self.assertFalse(self.signal())

    def test_existing_remote_execution_rule_still_works_without_beacon(self):
        self.rows[3] = []
        self.rows[1] = [dict(host="FS1", process_id=456, timestamp=stamp(55),
                             parent_image="explorer.exe", image="ordinary.exe",
                             user=self.login["target_user"])]
        hosts = self.detect()
        self.assertIn("source of lateral movement", hosts["WS1"].signals)
        self.assertIn(self.login["target_user"], hosts["FS1"].stolen)


if __name__ == "__main__":
    unittest.main()
