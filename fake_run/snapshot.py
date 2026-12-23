"""Save a copy of a range's logs to disk, so the fake run can replay real records.

    python -m fake_run.snapshot <range url> [--days 3]
    python -m fake_run.snapshot <range url> --hosts-only     (add host details to a copy)

Read-only: it only sends GET requests to /hosts, /host/* and /logs/*, never an action, and it never
starts, stops or resets anything. It reads the last ``--days`` baseline days plus the live
day (the newest day in the range's own statistics) for the sources the demo detection uses.
The copy goes to fake_run/snapshot/, which is kept out of git: it is someone's range data.

Mind the cost on a range you are scored on: every page read here is a query.
"""
import argparse
import datetime
import json
import pathlib
import time
import urllib.parse
import urllib.request

OUT = pathlib.Path(__file__).parent / "snapshot"
PAGE = 2000                      # the API refuses a larger limit
# what to copy: (kind, event id or None for all)
WANTED = [("sysmon", None), ("eventlog", None), ("defender", None), ("network", None), ("dnsserver", None)]


def get(base, path, **query):
    url = base.rstrip("/") + path
    clean = {k: v for k, v in query.items() if v is not None}
    if clean:
        url += "?" + urllib.parse.urlencode(clean)
    req = urllib.request.Request(url, headers={"user-agent": "range-snapshot"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                return json.loads(resp.read())
        except OSError:
            if attempt == 3:
                raise
            time.sleep(1.5 * (attempt + 1))


def pull(base, kind, event_id, since, until, counter):
    rows, offset = [], 0
    while offset is not None:
        page = get(base, "/logs/" + kind, event_id=event_id, since=since, until=until, limit=PAGE, offset=offset)
        counter[0] += 1
        rows += page["results"]
        offset = page.get("next_offset")
        time.sleep(0.25)
    return rows


def copy_host_details(base, hosts, counter):
    """Each host's processes, autostarts, services and tasks, as they are right now."""
    details = {}
    for h in hosts:
        details[h["id"]] = get(base, "/host/" + urllib.parse.quote(h["id"]))
        counter[0] += 1
        time.sleep(0.25)
    (OUT / "host_details.json").write_text(json.dumps(details), encoding="utf-8")
    return details


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("url", help="the range's base URL")
    p.add_argument("--days", type=int, default=3, help="baseline days to copy (the newest ones)")
    p.add_argument("--hosts-only", action="store_true",
                   help="only copy the host details (the logs already copied are left alone)")
    args = p.parse_args()

    OUT.mkdir(exist_ok=True)
    requests = [0]
    hosts = get(args.url, "/hosts")["hosts"]
    if args.hosts_only:
        copy_host_details(args.url, hosts, requests)
        print("host details of %d hosts in %d requests" % (len(hosts), requests[0] + 1))
        return
    copy_host_details(args.url, hosts, requests)
    stats = get(args.url, "/logs/stats")
    requests[0] += 2
    days = sorted(stats["by_day"])
    live_day = days[-1]
    first = (datetime.date.fromisoformat(live_day) - datetime.timedelta(days=args.days)).isoformat()
    first = max(first, days[0])
    records = {}
    for kind, event_id in WANTED:
        got = pull(args.url, kind, event_id, first, None, requests)
        records.setdefault(kind, []).extend(got)
        print("%-9s %-5s %7d records" % (kind, event_id or "all", len(got)), flush=True)
    for kind, rows in records.items():
        rows.sort(key=lambda r: (r["timestamp"], r.get("_id", 0)))
        (OUT / (kind + ".json")).write_text(json.dumps(rows), encoding="utf-8")
    newest = max(r["timestamp"] for rows in records.values() for r in rows)
    meta = {"taken_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "live_day": live_day, "baseline_from": first, "newest_record": newest, "requests": requests[0],
            "range_total": stats["total"], "by_day": stats["by_day"],
            "copied": {k: len(v) for k, v in records.items()}}
    (OUT / "hosts.json").write_text(json.dumps(hosts), encoding="utf-8")
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    print(json.dumps(meta["copied"]), "in", requests[0], "requests; live day", live_day, "up to", newest)


if __name__ == "__main__":
    main()
