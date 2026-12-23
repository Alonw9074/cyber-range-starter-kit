"""Run agent.py against a replay of real range logs, with NO model, and write a report page.

    python -m fake_run.snapshot <range url>     (once: copies the logs to fake_run/snapshot/)
    python -m fake_run.run                      (from the repo root)  ->  fake_run/report.html

What is real: the logs (a copy of a range's own records) and agent.py: its cache, its
decision loop, its verdict and action handling.
What is not: the attack (injected by fake_run/world.py, because the copied live day had
none), the detection (below: "anything seen on the live day"), and the judge. The judge is a
script that stands where the Messages API would be, so no key and no network are used; its
verdicts were written by hand and say nothing about how a real model would judge.
"""
import json
import pathlib
import re
import sys

import agent
from agent import JudgmentStore, evidence
from fake_run.world import PAGE_LIMIT, ROUNDS, FakeRange

HERE = pathlib.Path(__file__).parent
EVENTLOG_IDS = (4624, 7045, 4698)


# -- demo detection --------------------------------------------------------------------
# Deliberately naive: every distinct activity seen since the live day began is evidence.
# It leaves the filtering to the cache, which is the thing being shown.
def mask(text):
    """Remove what differs from one user or one file server to the next, so the same
    activity by another person is the same identity."""
    text = re.sub(r"(?i)(c:\\\\?users\\\\?)[^\\]+", lambda m: m.group(1) + "<user>", text)
    return re.sub(r"\\\\[A-Za-z][\w .-]*\\[\w$.-]+", lambda m: "\\\\<server>\\<share>", text)


def to_evidence(record, host_id, raw=False):
    """One log record -> one evidence item, or None when the demo does not use that record.

    ``raw`` builds the identity from the exact text instead (used only to measure how much
    the masking and the choice of fields matter)."""
    m = (lambda s: s) if raw else mask
    e, target = record.get("event_id"), host_id(record["host"])
    if record["source"] == "sysmon":
        if e == 1:
            return evidence("process", {"image": m(record["image"]), "command_line": m(record["command_line"]),
                                        "parent_image": m(record["parent_image"])},
                            target=target, pid=record["process_id"], user=record["user"])
        if e == 22:
            return evidence("domain", {"value": record["query_name"]}, first_host=record["host"],
                            asked_by=record["image"].rsplit("\\", 1)[-1])
        if e == 3 and not record["destination_ip"].startswith("10."):
            return evidence("ip", {"value": record["destination_ip"]}, first_host=record["host"],
                            port=record["destination_port"], used_by=record["image"].rsplit("\\", 1)[-1])
        if e == 10:
            return evidence("access", {"source_image": m(record["source_image"]), "target_image": record["target_image"],
                                       "granted_access": record["granted_access"]}, target=target)
    elif record["source"] == "security":
        if e == 4624:
            return evidence("logon", {"user": record["target_user"], "logon_type": record["logon_type"],
                                      "from": record["ip_address"]}, target=target)
        if e == 7045:
            return evidence("service", {"service_name": record["service_name"], "image_path": m(record["image_path"]),
                                        "installed_by": record["subject_user"]}, target=target)
        if e == 4698:
            identity = {"command": m(record["command"]), "created_by": record["subject_user"]}
            if raw:
                identity["task_name"] = record["task_name"]
            return evidence("task", identity, target=target, task_name=record["task_name"])
    return None


def answers_of(record):
    """Addresses a DNS answer names: known destinations of a known domain."""
    return [a.strip() for a in str(record.get("query_results", "")).replace(";", ",").split(",") if a.strip()]


class DemoDetection:
    def __init__(self, client):
        self.ids = {h["hostname"]: h["id"] for h in client.hosts()}
        self.live_day = max(client.stats()["by_day"])
        self.cursor = {pull: self.live_day for pull in self._pulls()}
        self.seen_records = set()
        self.sightings = {}                 # sighting id -> evidence item

    @staticmethod
    def _pulls():
        return [("sysmon", None)] + [("eventlog", e) for e in EVENTLOG_IDS]

    def host_id(self, hostname):
        return self.ids.get(hostname, hostname)

    @staticmethod
    def _pages(client, kind, event_id, **window):
        offset = 0
        while offset is not None:
            page = client.logs(kind, event_id=event_id, limit=PAGE_LIMIT, offset=offset, **window)
            for record in page["results"]:
                yield record
            offset = page["next_offset"]

    def baseline(self, client):
        """Everything before the live day, read once."""
        items = []
        for kind, event_id in self._pulls():
            for record in self._pages(client, kind, event_id, until=self.live_day):
                item = to_evidence(record, self.host_id)
                if item:
                    items.append(item)
                if record["source"] == "sysmon" and record["event_id"] == 22:
                    items += [evidence("ip", {"value": a}) for a in answers_of(record) if not a.startswith("10.")]
        return items

    def gather(self, client):
        """Everything seen so far on the live day; only records newer than last round are pulled."""
        for pull in self._pulls():
            newest = self.cursor[pull]
            for record in self._pages(client, pull[0], pull[1], since=newest):
                newest = max(newest, record["timestamp"])
                if record["_id"] in self.seen_records:      # `since` is inclusive: the edge comes twice
                    continue
                self.seen_records.add(record["_id"])
                item = to_evidence(record, self.host_id)
                if item:
                    known = self.sightings.setdefault(item["id"], item)
                    known["seen"] = known.get("seen", 0) + 1
                    known.setdefault("first_seen", record["timestamp"])
            self.cursor[pull] = newest
        return list(self.sightings.values())


# -- the scripted judge ----------------------------------------------------------------
# (kind, text to find in the identity, label, confidence, rationale, act on it?)
SCRIPT = [
    ("process", "downloadstring", "malicious", 0.95, "Hidden PowerShell, started by Word, that downloads a script and runs it.", True),
    ("process", "comsvcs.dll", "malicious", 0.97, "Dumps the memory of the credential store to a file.", False),
    ("process", "delete shadows", "malicious", 0.95, "Deletes the backups Windows keeps, the usual step before encrypting.", True),
    ("process", "wupdmgr.exe", "malicious", 0.90, "A program named like a Windows updater, running from a user or temp folder.", True),
    ("task", "wupdmgr.exe", "malicious", 0.92, "A task named like a Windows update task that runs a program from a user or temp folder.", False),
    ("domain", "office-telemetry", "malicious", 0.88, "Only contacted by PowerShell and by the fake updater.", True),
    ("domain", "cdn-edge-cache", "malicious", 0.85, "First seen today, contacted only by the fake updater.", True),
    ("ip", "203.0.113.45", "malicious", 0.90, "The address behind the first beacon domain.", True),
    ("ip", "198.51.100.77", "malicious", 0.85, "The address behind the second beacon domain.", True),
    ("logon", "administrator", "suspicious", 0.6, "The administrator logging on from a machine that never did so before.", False),
    ("logon", "", "benign", 0.6, "A user logging on from a machine they had not used before; nothing else points at it.", False),
]
ACTION_FOR = {
    "process": lambda i: ("kill_process", {"host": i["target"], "pid": i["pid"]}),
    "domain": lambda i: ("sinkhole", {"domain": i["identity"]["value"]}),
    "ip": lambda i: ("block_ioc", {"ioc": i["identity"]["value"]}),
}


def script_for(item):
    text = json.dumps(item["identity"]).lower()
    for kind, needle, label, confidence, rationale, act in SCRIPT:
        if kind == item["kind"] and needle in text:
            return label, confidence, rationale, act and kind in ACTION_FOR
    return "suspicious", 0.4, "Not covered by the script.", False


class ScriptedJudge:
    """Stands where the Messages API would be (it replaces ``agent._post``)."""

    def __init__(self):
        self.calls = []            # one entry per question put to the judge
        self.requests = 0
        self.overhead = 0
        self.pending = None

    @staticmethod
    def _sections(content):
        found, decoder = {"new": [], "known_bad": []}, json.JSONDecoder()
        for header, key in (("NEW (", "new"), ("KNOWN BAD (", "known_bad")):
            at = content.find(header)
            if at >= 0:
                found[key] = decoder.raw_decode(content, content.index("[", content.index(":\n", at)))[0]
        return found

    def __call__(self, url, headers, body):
        self.requests += 1
        size = len(json.dumps(body))
        usage = {"input_tokens": size // 4, "output_tokens": 0}
        last = body["messages"][-1]["content"]
        if not isinstance(last, str):                      # tool results coming back: note them, finish
            for call, result in zip(self.pending["tool_calls"], last):
                call["result"] = json.loads(result["content"])
            self.pending["input_chars"] += size
            return {"usage": usage, "content": [{"type": "text", "text": "Done."}]}
        asked = self._sections(last)
        tool_calls = []
        for item in asked["new"]:
            label, confidence, rationale, act = script_for(item)
            tool_calls.append({"for": item["id"], "name": "record_verdict", "input": {
                "evidence_id": item["id"], "label": label, "confidence": confidence, "rationale": rationale}})
            if act and label == "malicious":
                name, args = ACTION_FOR[item["kind"]](item)
                tool_calls.append({"for": item["id"], "name": name, "input": args})
        for item in asked["known_bad"]:
            if item["known_verdict"]["label"] == "malicious" and script_for(item)[3]:
                name, args = ACTION_FOR[item["kind"]](item)
                tool_calls.append({"for": item["id"], "name": name, "input": args})
        self.pending = {"new": [i["id"] for i in asked["new"]], "known_bad": [i["id"] for i in asked["known_bad"]],
                        "tool_calls": tool_calls, "input_chars": size, "evidence_chars": len(last)}
        self.overhead = size - len(last)        # instructions + tool list: sent with every request
        self.calls.append(self.pending)
        content = [{"type": "tool_use", "id": "t%d" % n, "name": c["name"], "input": c["input"]}
                   for n, c in enumerate(tool_calls)]
        usage["output_tokens"] = len(json.dumps(content)) // 4
        return {"usage": usage, "content": content}


# -- the run ---------------------------------------------------------------------------
def describe(item):
    i, base = item["identity"], lambda path: path.rsplit("\\", 1)[-1]
    kind = item["kind"]
    if kind == "process":
        return {"title": i["command_line"], "sub": "%s, started by %s" % (base(i["image"]), base(i["parent_image"]))}
    if kind == "domain":
        return {"title": i["value"], "sub": "first asked for by %s on %s" % (item.get("asked_by"), item.get("first_host"))}
    if kind == "ip":
        return {"title": i["value"], "sub": "first contacted by %s on %s" % (item.get("used_by"), item.get("first_host"))}
    if kind == "logon":
        return {"title": "%s logs on from %s" % (i["user"], i["from"]), "sub": "logon type %s" % i["logon_type"]}
    if kind == "service":
        return {"title": "service %s installed by %s" % (i["service_name"], i["installed_by"]), "sub": i["image_path"]}
    if kind == "task":
        return {"title": i["command"], "sub": "scheduled task %s, created by %s" % (item.get("task_name"), i["created_by"])}
    return {"title": "%s opens %s" % (base(i["source_image"]), base(i["target_image"])), "sub": "access %s" % i["granted_access"]}


def novelty_by_day(recording, host_id):
    """How much of an ordinary day looks new, under two ways of naming an activity."""
    days = {}
    for rows in recording.records.values():
        for r in rows:
            if not r.get("_injected") and r["timestamp"][:10] < recording.meta["live_day"]:
                days.setdefault(r["timestamp"][:10], []).append(r)
    out, earlier = [], {True: set(), False: set()}
    for n, day in enumerate(sorted(days)):
        row = {"day": day, "earlier_days": n}
        for raw in (True, False):
            today = set()
            for r in days[day]:
                item = to_evidence(r, host_id, raw=raw)
                if item:
                    today.add(agent.identity_key(item["kind"], item["identity"]))
            row["exact" if raw else "normalised"] = {"seen": len(today), "new": len(today - earlier[raw])}
            earlier[raw] |= today
        if n:
            out.append(row)
    return out


TABLES = ("blacklist", "clearances", "baseline", "sightings", "actions")


def dump_database(db):
    """Every table of the cache, whole, for the report page; and a copy on disk.

    The copy holds all five tables so they can be looked at. The agent's own file keeps
    only the first two: the rest is one run's state, which it holds in memory."""
    tables = {}
    for name in TABLES:
        cur = db.execute("SELECT * FROM %s ORDER BY at, rowid" % name)
        tables[name] = {"columns": [c[0] for c in cur.description], "rows": [list(r) for r in cur]}
    target = HERE / "cache.db"
    if target.exists():
        target.unlink()
    db.commit()
    db.execute("ATTACH DATABASE ? AS export", (str(target),))
    for name in TABLES:
        db.execute("CREATE TABLE export.%s AS SELECT * FROM %s" % (name, name))
    db.commit()
    db.execute("DETACH DATABASE export")
    return tables


def main():
    rng = FakeRange()
    rec = rng.rec
    judge = ScriptedJudge()
    store = JudgmentStore()
    quiet = lambda _line: None
    agent._post = judge
    decide = lambda plan: agent.decide_anthropic("no-key", "scripted-judge", plan, rng, quiet, store)

    detection = DemoDetection(rng)
    baseline_items = detection.baseline(rng)
    baseline_identities = store.learn_baseline(baseline_items)
    baseline_queries = list(rng.queries)
    names = {h["id"]: h["hostname"] for h in rec.hosts}
    roles = {h["id"]: h["role"] for h in rec.hosts}
    injected = {}                           # sighting id -> when the injected record happened
    for _kind, record in rec.injected:
        item = to_evidence(record, detection.host_id)
        if item:
            injected.setdefault(item["id"], record["timestamp"])
    own = set()                             # sightings the range's own live-day records produce
    for records in rec.records.values():
        for record in records:
            if not record.get("_injected") and record["timestamp"] >= rec.meta["live_day"]:
                item = to_evidence(record, detection.host_id)
                if item:
                    own.add(item["id"])
    source = lambda sid: "range" if sid not in injected else "both" if sid in own else "injected"

    seen, rows, rounds = set(), {}, []
    no_cache_items, no_cache_chars, no_cache_calls, last_list = 0, 0, 0, None
    while rng.round < ROUNDS:
        n = rng.next_round()
        queries_before, calls_before, actions_before = len(rng.queries), len(judge.calls), len(rng.actions)
        items = detection.gather(rng)
        plans = agent.decide_round(store, items, decide, say=quiet)

        fates = {}
        for plan in plans:                      # the follow-up plan overrides "waiting"
            fates.update(plan["fates"])
        first_time = []
        for item in items:
            sid = item["id"]
            if sid not in seen:
                seen.add(sid)
                rows[sid] = dict(describe(item), id=sid, kind=item["kind"], round=n, first_seen=item["first_seen"],
                                 where=names.get(item["target"], "network-wide"), role=roles.get(item["target"], ""), path=[plans[0]["fates"][sid]],
                                 truth=source(sid), verdict=None, actions=[])
                first_time.append(sid)
            row = rows[sid]
            if fates.get(sid) and fates[sid] != row["path"][-1] and fates[sid] != "skipped":
                row["path"].append(fates[sid])
        for call in judge.calls[calls_before:]:
            for tool in call["tool_calls"]:
                row = rows[tool["for"]]
                if tool["name"] == "record_verdict":
                    row["verdict"] = {k: tool["input"][k] for k in ("label", "confidence", "rationale")}
                else:
                    args = dict(tool["input"])
                    if "host" in args:
                        args["host"] = names.get(args["host"], args["host"])
                    row["actions"].append({"round": n, "action": tool["name"], "args": args,
                                           "sent": not tool["result"].get("already_done", False)})

        # What the same evidence would cost with no cache: the skeleton re-sends its whole
        # list whenever the list changes. Counted after the baseline filter, to be fair.
        flagged = sorted(sid for sid, r in rows.items() if r["path"][0] != "cleared_baseline")
        if flagged and flagged != last_list:
            last_list = flagged
            no_cache_calls += 1
            no_cache_items += len(flagged)
            no_cache_chars += len(json.dumps([detection.sightings[sid] for sid in flagged], indent=2))

        rounds.append({
            "n": n, "at": rng.now[11:16],
            "records_read": sum(q["records"] for q in rng.queries[queries_before:]),
            "queries": len(rng.queries) - queries_before,
            "first_seen": len(first_time),
            "from_range": sum(1 for sid in first_time if rows[sid]["truth"] == "range"),
            "judge_calls": len(judge.calls) - calls_before,
            "actions_sent": len(rng.actions) - actions_before,
            "evidence_total": len(items),
        })
        try:
            rng.scorecard()
            break
        except agent.RangeError:
            pass

    for sid, when in injected.items():      # show an injected step at its own time, not the range's
        rows[sid]["first_seen"] = when
        rows[sid]["round"] = next(k for k in range(1, ROUNDS + 1) if when <= rec.round_end(k).strftime("%Y-%m-%dT%H:%M:%SZ"))

    table = lambda sql: [dict(zip([c[0] for c in cur.description], r)) for cur in [store.db.execute(sql)] for r in cur]
    shown = [r for r in rows.values() if r["path"][0] != "cleared_baseline" or r["truth"] != "range"]
    by_first = {}
    for r in rows.values():
        by_first[r["path"][0]] = by_first.get(r["path"][0], 0) + 1
    actions = [dict(a, args=dict(a["args"], **({"host": names.get(a["args"]["host"], a["args"]["host"])}
                                             if "host" in a["args"] else {}))) for a in rng.actions]
    live_real = sum(1 for rws in rec.records.values() for r in rws
                    if not r.get("_injected") and r["timestamp"] >= rec.meta["live_day"])
    report = {
        "world": {"hosts": len(rec.hosts), "rounds": ROUNDS, "live_day": rec.meta["live_day"],
                  "baseline_from": rec.meta["baseline_from"], "newest": rec.meta["newest_record"],
                  "taken_at": rec.meta["taken_at"], "range_total": rec.meta["range_total"],
                  "copied": rec.copied, "copied_by_source": rec.meta["copied"], "live_real_records": live_real,
                  "injected_records": len(rec.injected), "snapshot_requests": rec.meta["requests"],
                  "round_minutes": round(rec.step.total_seconds() / 60, 1)},
        "baseline": {"items": len(baseline_items), "identities": baseline_identities,
                     "records_read": sum(q["records"] for q in baseline_queries), "queries": len(baseline_queries)},
        "novelty": novelty_by_day(rec, detection.host_id),
        "rounds": rounds,
        "sightings": sorted(shown, key=lambda r: (r["round"], r["first_seen"])),
        "totals": {
            "sightings": len(rows), "by_first_fate": by_first,
            "from_range": sum(1 for r in rows.values() if r["truth"] == "range"),
            "from_range_not_baseline": sum(1 for r in rows.values()
                                           if r["truth"] == "range" and r["path"][0] != "cleared_baseline"),
            "records_read_live": sum(r["records_read"] for r in rounds),
            "queries_live": sum(r["queries"] for r in rounds),
            "verdicts": sum(1 for r in rows.values() if r["verdict"]),
            "judge_calls": len(judge.calls), "judge_requests": judge.requests,
            "judge_chars": sum(c["input_chars"] for c in judge.calls),
            "judge_evidence_chars": sum(c["evidence_chars"] for c in judge.calls),
            "overhead_chars": judge.overhead,
            "items_sent": sum(len(c["new"]) + len(c["known_bad"]) for c in judge.calls),
            "no_cache_items": no_cache_items, "no_cache_chars": no_cache_chars, "no_cache_calls": no_cache_calls,
            "per_sighting_items": sum(1 for r in rows.values() if r["path"][0] != "cleared_baseline"),
            "actions_sent": len(rng.actions),
            "actions_held": sum(1 for r in rows.values() for a in r["actions"] if not a["sent"]),
        },
        "cache": {
            "blacklist": table("SELECT kind, fields, label, confidence, rationale, hits FROM blacklist ORDER BY at"),
            "clearances": table("SELECT kind, fields, confidence, rationale, hits FROM clearances ORDER BY at"),
            "baseline_by_kind": table("SELECT kind, count(*) AS identities FROM baseline "
                                      "GROUP BY kind ORDER BY 2 DESC"),
            "actions": actions,
        },
        "db": dump_database(store.db),
        "host_names": names,
    }
    store.close()
    (HERE / "trace.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    template = (HERE / "site_template.html").read_text(encoding="utf-8")
    page = template.replace("/*__REPORT__*/null", json.dumps(report).replace("</", "<\\/"))
    (HERE / "report.html").write_text(page, encoding="utf-8")
    return report


if __name__ == "__main__":
    out = main()
    t = out["totals"]
    print("sightings on the live day: %d  %s" % (t["sightings"], json.dumps(t["by_first_fate"])))
    print("judge: %d calls, %d items sent (%d verdicts); no cache: %d items; one-per-sighting: %d" % (
        t["judge_calls"], t["items_sent"], t["verdicts"], t["no_cache_items"], t["per_sighting_items"]))
    print("actions sent: %d (held back as already done: %d)" % (t["actions_sent"], t["actions_held"]))
    print("wrote %s" % (HERE / "report.html"))
    sys.exit(0)
