"""Local fixture server for the starter kit's RangeClient and Messages API loop."""

import argparse
import json
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qsl, unquote, urlsplit

from starter_kit.client import LOG_KINDS

DEMO = Path(__file__).resolve().parent / "demo"
SAMPLE = DEMO / "telemetry.jsonl"
# The API returns these labels in stats and result rows. Requests still use LOG_KINDS.
SOURCE_LABELS = {"eventlog": "security", "network": "zeek", "weblogs": "weblog", "dnsserver": "dnssrv"}


def instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def load_events(path):
    with path.open(encoding="utf-8") as stream:
        return read_events(stream, path.name)


def read_events(stream, name):
    rows = []
    seen = set()
    for number, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if row["source"] not in LOG_KINDS:
                continue
            if not row["host"] or not row["_id"] or row["_id"] in seen:
                raise ValueError("missing host or duplicate/empty _id")
            instant(row["timestamp"])
            seen.add(row["_id"])
            rows.append(row)
        except (ValueError, KeyError, AttributeError, TypeError) as exc:
            raise ValueError(f"{name} line {number}: {exc}") from exc
    return sorted(rows, key=lambda r: instant(r["timestamp"]))


def select(rows, query):
    for key in ("source", "host", "event_id", "channel"):
        if key in query:
            rows = [r for r in rows if str(r.get(key)) == query[key]]
    if query.get("since"):
        start = instant(query["since"])
        rows = [r for r in rows if instant(r["timestamp"]) >= start]
    if query.get("until"):
        end = instant(query["until"])
        rows = [r for r in rows if instant(r["timestamp"]) < end]
    if query.get("contains"):
        text = query["contains"].casefold()
        rows = [r for r in rows if any(text in str(v).casefold() for v in r.values())]
    return rows


def counts(rows, field):
    if field == "source":
        return Counter(SOURCE_LABELS.get(r["source"], r["source"]) for r in rows)
    if field in ("day", "hour"):
        length = 10 if field == "day" else 13
        return Counter(r["timestamp"][:length] for r in rows)
    if field not in ("host", "event_id", "channel"):
        raise ValueError("unsupported group_by")
    return Counter(str(r.get(field, "")) for r in rows)


def page(rows, query):
    if query.get("group_by"):
        return {"count": len(rows), "groups": counts(rows, query["group_by"])}
    if query.get("count_only", "").lower() in ("1", "true"):
        return {"count": len(rows)}
    offset, limit = int(query.get("offset", 0)), int(query.get("limit", 200))
    if offset < 0 or limit < 1:
        raise ValueError("invalid offset or limit")
    end = offset + limit
    results = [dict(r, source=SOURCE_LABELS.get(r["source"], r["source"])) for r in rows[offset:end]]
    return {"count": len(rows), "returned": len(results), "offset": offset, "results": results,
            "next_offset": end if end < len(rows) else None}


class MockRange(HTTPServer):
    """A read-only log replay. The scorecard poll advances the clock once per agent round."""

    request_queue_size = 32

    def __init__(self, port=0, logs=SAMPLE):
        directory = logs if logs.is_dir() else DEMO
        self.hosts = json.loads((directory / "hosts.json").read_text(encoding="utf-8"))
        self.frames = []
        self.scope = "fixture"
        self.windows = {}
        if logs.is_dir():
            if not (logs / "manifest.json").exists():
                raise ValueError("incomplete capture, missing manifest.json")
            manifest = json.loads((logs / "manifest.json").read_text(encoding="utf-8"))
            self.scope = manifest.get("scope", "history")
            self.events = load_events(logs / "telemetry.jsonl")
            actual = Counter(r["source"] for r in self.events)
            if manifest.get("version") != 1 or any(actual[k] != manifest.get("counts", {}).get(k)
                                                    for k in LOG_KINDS):
                raise ValueError("recording version or event counts do not match manifest.json")
            if (logs / "rounds.jsonl").exists():
                inventory = self.hosts
                with (logs / "rounds.jsonl").open(encoding="utf-8") as stream:
                    for line in stream:
                        frame = json.loads(line)
                        inventory = frame.setdefault("hosts", inventory)
                        self.frames.append(frame)
            if manifest.get("rounds") != len(self.frames):
                raise ValueError("incomplete capture, missing round data")
            windows = logs / "windows.jsonl"
            if windows.exists():
                by_id = {row["_id"]: row for row in self.events}
                for line in windows.read_text(encoding="utf-8").splitlines():
                    w = json.loads(line)
                    key = (w["round"], w["kind"], w["since"])
                    try:
                        rows = [by_id[event_id] for event_id in w["ids"]]
                    except KeyError as exc:
                        raise ValueError("window references a missing event") from exc
                    if any(r["source"] != w["kind"] for r in rows):
                        raise ValueError("window source differs from event")
                    self.windows[key] = rows
        else:
            self.events = load_events(logs)
        self.rounds = len(self.frames) or 4
        self.day = self.events[-1]["timestamp"][:10] if self.events else ""
        self.live = [e for e in self.events if e["timestamp"].startswith(self.day)]
        self.requests = []
        self.reset()
        # Serve the complete snapshot until the local driver starts the staged replay.
        self.round = self.rounds
        super().__init__(("127.0.0.1", port), Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"

    def reset(self):
        self.round = 1
        self._visible_round = None
        self.actions = []
        self.decisions = []
        self.confirmed = {}
        self.usage = []
        self.finished = False

    def visible(self):
        if self.frames:
            if self._visible_round == self.round:
                return self._visible_rows
            available = self.frames[self.round - 1]["counts"]
            seen = defaultdict(int)
            visible = []
            for row in self.events:
                source = row["source"]
                seen[source] += 1
                if seen[source] <= available.get(source, 0):
                    visible.append(row)
            self._visible_round, self._visible_rows = self.round, visible
            return visible
        if self.round == self.rounds or not self.live:
            return self.events
        start, end = instant(self.live[0]["timestamp"]), instant(self.live[-1]["timestamp"])
        cutoff = start + (end - start) * (self.round - 1) / 3
        return [r for r in self.events if instant(r["timestamp"]) <= cutoff]

    def get(self, path, query):
        frame = self.frames[self.round - 1] if self.frames else {}
        hosts = frame.get("hosts", self.hosts)
        if path == "/hosts":
            return 200, {"hosts": hosts}
        if path.startswith("/host/"):
            hid = unquote(path[6:])
            if hid in frame.get("details", {}):
                return 200, frame["details"][hid]
            host = next((h for h in hosts if h["id"] == hid), None)
            if not host:
                return 404, {"error": "unknown host"}
            detail = dict(host, processes=[], services=[], autoruns=[], scheduled_tasks=[],
                          local_users=[], connections=[])
            processes = {}
            for row in select(self.visible(), {"host": hid}):
                event = row["source"], row.get("event_id")
                if event == ("sysmon", 1):
                    processes[row["process_id"]] = {
                        "pid": row["process_id"], "image": row["image"], "path": row["image"]}
                elif event == ("sysmon", 3):
                    detail["connections"].append({"pid": row["process_id"],
                                                  "remote_addr": row["destination_ip"]})
                elif event == ("eventlog", 7045):
                    detail["services"].append({"id": "art-" + str(row["_id"]), "name": row["service_name"],
                                               "path": row["image_path"]})
            detail["processes"] = list(processes.values())
            return 200, detail
        if path == "/score":
            return 200, {"live_score": 50, "max_live_score": 50, "availability_now": 1.0,
                         "ticks": self.round, "attacker_won": False}
        if path == "/sim/scorecard":
            if self.round < self.rounds:
                self.round += 1
                return 409, {"error": "run in progress"}
            self.finished = True
            return 200, {"outcome": "done", "score_v2": 70, "mock": True}
        if path == "/logs/stats":
            rows = select(self.visible(), query)
            stats = {"by_"+k: counts(rows, k) for k in ("source", "host", "day")}
            return 200, dict(stats, total=len(rows))
        if path.startswith("/logs/host/"):
            host = unquote(path[len("/logs/host/"):])
            rows = select(self.visible(), dict(query, host=host))
            return 200, page(rows[::-1], query)
        if path.startswith("/logs/") and path[6:] in LOG_KINDS:
            window = self.windows.get((self.round, path[6:], query.get("since")))
            if window is not None and set(query) <= {"since", "offset", "limit", "count_only"}:
                # Reproduce the submitted detector's latest-200 query even when
                # the range appended events after the initial stats request.
                if query.get("limit") == "200" and "offset" in query:
                    return 200, page(window, dict(query, offset=0))
            rows = select(self.visible(), dict(query, source=path[6:]))
            return 200, page(rows, query)
        return 404, {"error": "unsupported endpoint"}

    def messages(self, body):
        """Only the model is scripted. Its tool inputs come from the agent's HTTP evidence."""
        messages = body["messages"]
        blocks = []
        if len(messages) == 1:
            # A cache decision contains NEW and/or KNOWN BAD lists.
            evidence = []
            for section in messages[0]["content"].split("\n\n"):
                label, payload = section.split("\n", 1)
                batch = json.loads(payload)
                evidence.extend(batch)
                if label.startswith("NEW"):
                    for item in batch:
                        high = any(f["severity"] in ("high", "critical") for f in item.get("findings", []))
                        blocks.append({"type": "tool_use", "id": "judge-" + item["id"],
                                       "name": "record_verdict",
                                       "input": {"evidence_id": item["id"], "confidence": 0.9,
                                                 "label": "malicious" if high else "suspicious",
                                                 "rationale": "Scripted replay verdict"}})
            self.decisions.append(evidence)
            confirmed = [item for item in evidence if any(
                f["severity"] in ("high", "critical") for f in item.get("findings", []))]
            if confirmed:
                self.confirmed.update((i["host"], i) for i in confirmed)
                confirmed = list(self.confirmed.values())
                iocs = sorted({ioc for item in confirmed for ioc in item["iocs"]})
                users = sorted({user for item in confirmed for user in item["accounts"]})
                report = {"compromised_hosts": sorted(item["host"] for item in confirmed),
                          "iocs": iocs, "malicious_accounts": users}
                blocks.append({"type": "tool_use", "id": "report", "name": "declare",
                               "input": report})
                for item in confirmed:
                    for artifact in item.get("persistence", []):
                        blocks.append({"type": "tool_use", "id": f"service-{len(blocks)}",
                                       "name": "remove_persistence",
                                       "input": {"host": item["host"], "artifact_id": artifact}})
                    # The agent supplies a domain only after matching a DNS response to the beacon.
                    for domain in item["iocs"]:
                        if (any(c.isalpha() for c in domain) and "." in domain
                                and ("/actions/sinkhole", {"ioc": domain}) not in self.actions):
                            blocks.append({"type": "tool_use", "id": f"dns-{len(blocks)}",
                                           "name": "sinkhole", "input": {"domain": domain}})
        return {"content": blocks, "usage": {"input_tokens": 0, "output_tokens": 0}}

    def post(self, path, body):
        if path == "/sim/start":
            self.reset()
            return 200, {"running": True}
        if path == "/v1/messages":
            return 200, self.messages(body)
        if path == "/sim/ai_spend":
            self.usage.append(body)
            return 200, {"ok": True}
        if path in ("/declare", "/actions/sinkhole", "/actions/remove_persistence",
                    "/actions/isolate", "/actions/unisolate", "/actions/kill_process",
                    "/actions/block_ioc", "/actions/reset_credentials", "/actions/disable_account"):
            self.actions.append((path, body))
            return 200, {"ok": True, "mock": True}
        return 404, {"error": "unsupported endpoint"}


class Handler(BaseHTTPRequestHandler):
    def respond(self):
        request = urlsplit(self.path)
        path = request.path
        if path == "/v1/messages":
            allowed = self.headers.get("x-api-key") == "demo"
        else:
            allowed = (self.headers.get("x-team-key") == "demo"
                       or self.headers.get("X-Org-Token") == "demo")
        try:
            if not allowed:
                status, result = 403, {"error": "use the local demo token"}
            elif self.command == "GET":
                status, result = self.server.get(path, dict(parse_qsl(request.query)))
            else:
                size = int(self.headers.get("Content-Length", 0))
                status, result = self.server.post(path, json.loads(self.rfile.read(size)))
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            status, result = 400, {"error": str(exc)}
        self.server.requests.append((self.command, self.path, status))
        data = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = respond

    def log_message(self, *args):
        pass


@contextmanager
def running_server(logs=SAMPLE):
    with MockRange(logs=logs) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8101)
    parser.add_argument("--logs", type=Path, default=SAMPLE, help="fixture JSONL or recorded run directory")
    args = parser.parse_args()
    with MockRange(args.port, args.logs) as server:
        print(f"Local range and model at {server.url} (demo credentials, scripted scores)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
