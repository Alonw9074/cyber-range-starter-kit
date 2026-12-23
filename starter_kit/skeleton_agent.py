"""AI (LLM) defender skeleton — the file you build your agent on. Standard library only.

It reads the logs, hands the model a compact bundle of EVIDENCE, and lets the model
decide which containment actions to take through the range API (block_ioc / isolate /
reset_credentials / remove_persistence). No SDK needed — the model is called over plain
HTTP (urllib), so the whole thing stays dependency-free.

Set ANTHROPIC_BASE_URL (the gateway on your team card) and ANTHROPIC_API_KEY (your team's key), then run
(--token is the range token the organizer gave you — it both starts/replays the attack and authorizes
your defender actions):
        python -m starter_kit.skeleton_agent --api $RANGE_API --token $TOKEN

Tip: instead of exporting those each time, drop them in a starter_kit/.env file (RANGE_API=..., TOKEN=...,
ANTHROPIC_BASE_URL=..., ANTHROPIC_API_KEY=...) — it's auto-loaded on startup. An already-exported shell
variable takes precedence over .env, and the agent prints a note if that's hiding a .env value.

It is a STARTER: `gather_evidence` returns nothing, so the agent takes no action and
scores 0 — that's your day-zero baseline. YOUR JOB is to build the detection in
gather_evidence: discover what the attack does from the logs and surface the malicious
hosts / indicators / artifacts / accounts; the model only ever decides from what you give
it. We do NOT tell you what the attack looks like — see QUICKSTART.md for the hunting method.
"""
import argparse
import ipaddress
import json
import os
import pathlib
import re
import time
import urllib.request
from collections import Counter, defaultdict

from .client import RangeClient, RangeError


def load_dotenv():
    """Read KEY=value lines from a .env (stdlib, no dependencies) so you can keep your range URL,
    token and ANTHROPIC_* in a file instead of exporting them every shell. Looked for next to this
    package (starter_kit/.env) and in the current directory.

    An already-set environment variable WINS — we never override an explicit `export` or an inline
    `VAR=... python ...` (that's the usual .env convention). So if a value in .env is being ignored,
    it's because your shell already has that variable set to something else: we print a note naming
    the variable (not its value) so you can spot it — `unset <VAR>` to let the .env value through.
    """
    seen = set()
    for path in (pathlib.Path(__file__).with_name(".env"), pathlib.Path(".env")):
        try:
            resolved = path.resolve()
            if resolved in seen:          # starter_kit/.env and ./.env can be the same file
                continue
            seen.add(resolved)
            lines = path.read_text().splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if not key:
                continue
            if key in os.environ:
                if os.environ[key] != val:
                    print(f"[skeleton] note: {key} is already set in your environment, so the .env "
                          f"value is ignored (run `unset {key}` to use .env). {path}")
                continue
            os.environ[key] = val

SYSTEM = (
    "You are a SOC defender agent for a simulated company. You are given EVIDENCE your "
    "detection has flagged as malicious. Decide containment actions with the tools. Guidance:\n"
    "- block_ioc a malicious external indicator (IP/domain). It costs NO availability, and if "
    "it's the attacker's channel it can contain them everywhere at once — a strong first move.\n"
    "- reset_credentials a compromised account; remove_persistence a malicious artifact.\n"
    "- isolate a host only when nothing else contains it — it COSTS business availability.\n"
    "- Be surgical: act only on what the evidence actually implicates, not every external "
    "IP. A wrong action still costs you. If the evidence is thin, take no action and wait."
)

# EVERY response action the defender has (the full client surface). Each entry is
# (name, description, properties, required) where properties is JSON-schema for the args.
_STR = lambda desc: {"type": "string", "description": desc}
_INT = lambda desc: {"type": "integer", "description": desc}
_ARR = lambda desc: {"type": "array", "items": {"type": "string"}, "description": desc}
TOOLS = [
    ("block_ioc", "Block an IP or domain network-wide. No availability cost; if it's the attacker's "
     "channel it can contain them everywhere at once — a strong first move.",
     {"ioc": _STR("the IP address or domain to block")}, ["ioc"]),
    ("sinkhole", "DNS-sinkhole a malicious domain. Surgical and free on availability — prefer this over "
     "block_ioc when a bad domain rides a shared/CDN address you don't want to block wholesale.",
     {"domain": _STR("the domain to sinkhole")}, ["domain"]),
    ("remove_persistence", "Remove a malicious persistence artifact (autorun / scheduled task / service) "
     "from a host. Denies re-entry. Artifact ids come from c.host(id).",
     {"host": _STR("host id/name"), "artifact_id": _STR("the artifact id")}, ["host", "artifact_id"]),
    ("kill_process", "Kill a specific process by PID on a host.",
     {"host": _STR("host id/name"), "pid": _INT("the process id")}, ["host", "pid"]),
    ("reset_credentials", "Invalidate a compromised password (e.g. CORP\\\\jdoe) so it stops working. "
     "Stays charged for credentials already exposed even after you reset them.",
     {"user": _STR("the account to reset")}, ["user"]),
    ("disable_account", "Disable an account entirely so it cannot authenticate at all.",
     {"user": _STR("the account to disable")}, ["user"]),
    ("isolate", "Full network cut on a host — stops spread to/from it but COSTS availability. Last resort. "
     "Never isolate a server / the DC unless you have no other option (isolating the DC takes the whole "
     "domain offline).",
     {"host": _STR("host id/name")}, ["host"]),
    ("unisolate", "Re-connect a host you previously isolated.",
     {"host": _STR("host id/name")}, ["host"]),
    ("shutdown_all", "EMERGENCY ONLY: isolate every host at once. MAXIMUM availability cost — it only "
     "caps catastrophic loss and is never a winning move.",
     {}, []),
    ("declare", "Report what you believe you found (hosts / indicators / accounts). Scored separately; it "
     "has NO containment effect, so it never substitutes for acting.",
     {"compromised_hosts": _ARR("host ids you believe are compromised"),
      "iocs": _ARR("malicious indicators (IPs/domains)"),
      "malicious_accounts": _ARR("compromised accounts")}, []),
]


def run_tool(client, name, args, say):
    try:
        if   name == "block_ioc":          r = client.block_ioc(args["ioc"])
        elif name == "sinkhole":           r = client.sinkhole(args["domain"])
        elif name == "remove_persistence": r = client.remove_persistence(args["host"], args["artifact_id"])
        elif name == "kill_process":       r = client.kill_process(args["host"], int(args["pid"]))
        elif name == "reset_credentials":  r = client.reset_credentials(args["user"])
        elif name == "disable_account":    r = client.disable_account(args["user"])
        elif name == "isolate":            r = client.isolate(args["host"])
        elif name == "unisolate":          r = client.unisolate(args["host"])
        elif name == "shutdown_all":       r = client.shutdown_all()
        elif name == "declare":            r = client.declare(**{k: args[k] for k in
                                               ("compromised_hosts", "iocs", "malicious_accounts") if k in args})
        else:                              return {"error": f"unknown tool {name}"}
        say(f"  [AI] {name} {json.dumps(args)}")
        return r
    except Exception as e:
        return {"error": str(e)}


# -- evidence (THIS IS THE PART YOU BUILD) ---------------------------------------------
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
USER_WRITABLE = ("\\appdata\\", "\\temp\\", "\\programdata\\", "\\users\\public\\")
RARE = 2   # seen on this many hosts or fewer = anomalous
KINDS = ("processes", "autoruns", "services", "scheduled_tasks")                    # GUESS


def is_external(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in INTERNAL)


def signature(item):
    """What the thing is, with per-machine noise removed so identical software matches."""
    text = " ".join(str(item[k]) for k in ("name", "path", "command", "command_line", "image")
                    if item.get(k)).lower()                                         # GUESS
    text = re.sub(r"users\\+(?!public)[^\\]+", "users\\\\*", text)
    return re.sub(r"\d+", "#", text)


def rare_on_hosts(client):
    """host -> list of (kind, item) that few of its peers have."""
    hosts = client.hosts()
    role_size = Counter(h["role"] for h in hosts)
    # a role with only a few machines is pooled, otherwise everything on it looks unique
    group = {h["id"]: h["role"] if role_size[h["role"]] >= 4 else "small-roles" for h in hosts}

    owners = defaultdict(set)
    found = []
    for h in hosts:
        detail = client.host(h["id"])
        for kind in KINDS:
            for item in detail.get(kind, []):
                sig = signature(item)
                if sig:
                    key = (group[h["id"]], kind, sig)
                    owners[key].add(h["id"])
                    found.append((h["id"], kind, item, key))
    if not found:
        print("  [detect] nothing readable on any host; check KINDS and signature() fields")

    rare = defaultdict(list)
    for host, kind, item, key in found:
        if len(owners[key]) <= RARE:
            rare[host].append((kind, item))
    return rare


def rare_destinations(client):
    """host -> outside addresses that few hosts contact and nobody contacted before today."""
    days = client.stats().get("by_day")
    if not days:
        return {}
    live_day = max(days)
    talkers = defaultdict(set)
    for r in client.logs_latest("network", 2000, since=live_day).get("logs", []):   # GUESS
        host, ip = r.get("host"), r.get("dest_ip", "")                              # GUESS
        if host and is_external(ip):
            talkers[ip].add(host)
    if not talkers:
        print("  [detect] no usable outbound records; check the network field names")

    out = defaultdict(list)
    for ip, hosts in sorted(talkers.items()):
        if len(hosts) > RARE:
            continue
        if client.logs("network", contains=ip, until=live_day, count_only=True)["count"]:
            continue
        for host in hosts:
            out[host].append(ip)
    return out


def action_for(host, kind, item):
    """The run_tool call that removes this item, if it has the needed id."""
    if kind == "processes":
        if "pid" in item:
            return {"tool": "kill_process", "args": {"host": host, "pid": item["pid"]}}
    elif "id" in item:
        return {"tool": "remove_persistence", "args": {"host": host, "artifact_id": item["id"]}}
    return None


def gather_evidence(client):
    """Anomaly first: find what is rare, investigate those hosts, act only when clues agree."""
    rare = rare_on_hosts(client)
    dests = rare_destinations(client)

    evidence = []
    for host in sorted(set(rare) | set(dests)):
        items = rare.get(host, [])
        ips = dests.get(host, [])
        risky = [(k, i) for k, i in items
                 if any(f in str(i).lower().replace("\\\\", "\\") for f in USER_WRITABLE)]

        # rare on its own is only a lead; it needs a second, different clue
        if not (risky and (ips or len({k for k, _ in risky}) > 1)):
            print(f"  [lead] {host}: {len(items)} rare item(s), rare destinations {ips}")
            continue

        actions = [{"tool": "block_ioc", "args": {"ioc": ip}} for ip in ips]
        actions += [a for a in (action_for(host, k, i) for k, i in risky) if a]
        evidence.append({
            "host": host,
            "anomalies": sorted(f"rare {k}: {signature(i)[:200]}" for k, i in risky),
            "new_destinations": ips,
            "actions": actions,
        })
    return evidence


# -- LLM transports (stdlib HTTP) ------------------------------------------------------
def _post(url, headers, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


# cumulative token usage across the whole engagement — reported to the range for cost display
AI_USAGE = {"input_tokens": 0, "output_tokens": 0, "calls": 0}


def decide_anthropic(key, model, evidence, client, say, rounds=4):
    """Anthropic Messages API directly (no SDK). Tool-use loop."""
    tools = [{"name": n, "description": d,
              "input_schema": {"type": "object", "properties": props, "required": req}}
             for n, d, props, req in TOOLS]
    msgs = [{"role": "user", "content": "Evidence (contain it):\n" + json.dumps(evidence, indent=2)}]
    hdr = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    for _ in range(rounds):
        resp = _post(os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/") + "/v1/messages", hdr,
                     {"model": model, "max_tokens": 1024, "system": SYSTEM, "tools": tools, "messages": msgs})
        u = resp.get("usage", {})          # track tokens so the range can show your AI cost
        AI_USAGE["input_tokens"] += u.get("input_tokens", 0)
        AI_USAGE["output_tokens"] += u.get("output_tokens", 0)
        AI_USAGE["calls"] += 1
        blocks = resp.get("content", [])
        tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
        if not tool_uses:
            return
        msgs.append({"role": "assistant", "content": blocks})
        msgs.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": b["id"],
             "content": json.dumps(run_tool(client, b["name"], b.get("input", {}), say))} for b in tool_uses]})


def main():
    load_dotenv()   # pick up starter_kit/.env (or ./.env) before the argparse defaults read os.environ
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default=os.environ.get("RANGE_API", "http://localhost:8000"))
    p.add_argument("--token", default=os.environ.get("TOKEN", ""),
                   help="your range token (x-org-token) — the one the organizer gave you; "
                        "starts/replays the attack AND authorizes defender actions. Use this.")
    p.add_argument("--api-key", default=os.environ.get("RANGE_KEY", ""),
                   help="team key (x-team-key) — only if your range is configured with per-team keys "
                        "(e.g. the scored eval); normally leave unset and use --token")
    p.add_argument("--model", default="claude-haiku-5-5", help="Anthropic model")
    p.add_argument("--interval", type=float, default=5)
    p.add_argument("--iterations", type=int, default=0, help="0 = until you stop it")
    # parse_known_args (not parse_args) so an unexpected flag the harness adds never CRASHES the
    # agent on startup -- a crash is silently scored as a loss. Unknown flags are ignored, noted.
    args, unknown = p.parse_known_args()
    if unknown:
        print(f"[skeleton] ignoring unrecognized args: {unknown}", flush=True)

    # The range accepts EITHER a team key (x-team-key) OR the driver/org token (x-org-token); pass
    # both so the agent authenticates whether the harness supplies --api-key or --token.
    client = RangeClient(args.api, api_key=args.api_key, token=args.token)
    anth = os.environ.get("ANTHROPIC_API_KEY", "")
    if not anth:
        raise SystemExit("set ANTHROPIC_API_KEY to run the AI agent")
    print(f"[brain] Anthropic API model={args.model}")
    decide = lambda ev: decide_anthropic(anth, args.model, ev, client, print)

    last = None
    n = 0
    while args.iterations == 0 or n < args.iterations:
        n += 1
        try:
            ev = gather_evidence(client)
            sig = json.dumps(ev, sort_keys=True)
            if ev and sig != last:          # only pay for a decision on NEW evidence
                last = sig
                decide(ev)
                # report cumulative AI cost so the range can show it on the score modal + report
                try:
                    client.report_ai_usage(args.model, AI_USAGE["input_tokens"],
                                           AI_USAGE["output_tokens"], AI_USAGE["calls"])
                except RangeError as e:
                    print(f"  (AI-cost report failed: {e} — cost will show 'not reported')")
            s = client.score()
            print(f"round {n}: live {s['live_score']}/{s['max_live_score']} "
                  f"(availability now {s['availability_now']})  evidence: {len(ev)} host(s)")
            # Stop once the RUN is over -- for ANY reason: attacker won, OR you evicted/contained
            # it, OR it gave up (stalled). /score only reveals `attacker_won` (it deliberately
            # hides "evicted"/"contained" so it can't be used as a live oracle), so an agent that
            # only checks attacker_won keeps looping forever after a *successful* defence. The
            # scorecard is the real signal: it returns 409 while the run is live and the full
            # 0-100 grade once it has ended -- so a successful call means "the round is over".
            try:
                card = client.scorecard()
                print(f"run over — score_v2 {card.get('score_v2', '?')}, "
                      f"outcome {card.get('outcome', '?')}. Stopping.")
                break
            except RangeError as e:
                # 409 = still live (normal, keep defending). 403 = your --token isn't this range's
                # driver token, so run-end can NEVER be detected and the agent loops forever -- warn
                # loudly instead of silently swallowing it (also means you can't start/stop/reset).
                if "403" in str(e):
                    print("  [!] scorecard 403 — your --token is missing or not this range's driver "
                          "token; run-end can't be detected (and you can't start/stop/reset). Fix --token.")
        except RangeError as e:
            print(f"round {n}: {e}")
        # Floor the loop at 0.5s so --interval 0 can't BUSY-LOOP: each round opens a fresh
        # connection, and with no pause (esp. several agents in parallel) that exhausts the host's
        # ephemeral ports (errno 49) and takes the whole eval down. 0.5s is still ~2 rounds/sec.
        time.sleep(max(args.interval, 0.5))


if __name__ == "__main__":
    main()
