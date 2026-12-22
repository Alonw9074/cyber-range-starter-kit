# Starter kit

You defend a simulated company. Everything here is a simulation: the hosts, the logs and the attacker are not real, and nothing you do reaches any real system.
You get a world of your own, an action API with that world's logs, and a score. Your job is to build an agent
that notices the outbreak and contains it without shutting the business down.

> To start, you need your **range API URL** and your **token** — read the logs and act through the API (see [QUICKSTART.md](QUICKSTART.md)).
>
> **New here? Read [CONTEST.md](CONTEST.md) first** — the format (an AI attacker at three rising levels, `very_hard` → `extreme` → `stinger`), how you submit (upload `agent.py`), what you must deliver, and how the winner is decided. This file is the API + scoring reference; [QUICKSTART.md](QUICKSTART.md) is the hands-on how-to.

## 1. Run the agent skeleton (2 minutes)
You are given two things: your **range API** URL and your **token**. That one token is your range's
**driver token** — it both **starts/replays the attack** and **authorizes your defender actions**
(reading logs, isolating hosts, blocking IOCs, …). Put it in `TOKEN` and pass it as `--token`.
`skeleton_agent.py` is the file you build on — an **LLM decides the containment actions** from the
evidence you gather, and it already wires up the model and **every** response action. No SDK — the
model is called over plain HTTP, so it stays dependency-free.

It all runs **locally** — your agent is a Python script on your own machine. `git clone` the repo and
run every command from the **repo root** (the folder that contains `starter_kit/`); `python -m
starter_kit.…` resolves only from there. (Full step-by-step in [QUICKSTART.md](QUICKSTART.md).)

```bash
git clone https://github.com/hackathon-tlv/cyber-range-starter-kit.git && cd cyber-range-starter-kit
export RANGE_API=<your range url>  TOKEN=<your token>                                     # both from the organizer
export ANTHROPIC_BASE_URL=https://...  ANTHROPIC_API_KEY=sk-...                          # the LLM gateway + your team's key (team card)
python -m starter_kit.skeleton_agent --api $RANGE_API --token $TOKEN                    # react each round
python -m starter_kit.skeleton_agent --api $RANGE_API --token $TOKEN --iterations 5     # 5 rounds then stop
```
It ships as a **day-zero skeleton**: `gather_evidence` returns nothing, so it takes no action and scores ~0. **Your whole job is to build the detection in `gather_evidence`** — discover what the attack does from the logs and surface the malicious hosts/indicators/artifacts — the model only decides from the evidence you feed it. This is where the contest is won: the correlation logic is yours to invent. See [QUICKSTART.md](QUICKSTART.md) for the hunting method (we do **not** tell you what the attack looks like).
Python 3.11 (the eval sandbox runs 3.11). **Available packages: Python standard library, `anthropic`, `requests`, and `starter_kit` — nothing else.** The eval sandbox has no internet access and no `pip`; any other import (numpy, pandas, openai, etc.) will crash your agent with an `ImportError`. Your submission must be a **single `agent.py` file** — multi-file agents are not supported by the eval intake. Your key works with `claude-haiku-5-5` (the default) and carries **one $100 budget for the ENTIRE contest** — all three levels (`very_hard` + `extreme` + `stinger`) and **both agents**: the AI attacker on your practice range *and* your defender's model calls both draw on it. Every practice run spends from it, so pace yourself and keep enough to harden for the final; when it's gone you can't run anymore, so make sure your best agent is already submitted. Check what's left with `curl -H "x-api-key: $ANTHROPIC_API_KEY" "$ANTHROPIC_BASE_URL/key/info"` (see [CONTEST.md](CONTEST.md) §4). For long answers, use `"stream": true`: a reply that sends nothing for 120 s is cut, and still costs you.

## 2. What you can look at
`from starter_kit.client import RangeClient; c = RangeClient(RANGE_API, token=TOKEN)`

| Call | What you get |
|---|---|
| `c.hosts()` | every host: id, hostname, role, ip, `isolated`, `encrypted` |
| `c.host("WKS03")` | processes, autoruns, services, scheduled tasks, local users, connections of that host. Hosts legitimately carry vendor software and update tasks — so **not everything unusual is malicious**; correlate rather than removing every artifact you don't recognize |
| `c.stats()` | log counts by source, host and day. Cheap: start here |
| `c.logs("sysmon", event_id=1, contains="chrome", limit=50)` | one source: `eventlog`, `sysmon`, `defender`, `dnsserver`, `network`, `firewall`, `weblogs`, `linux`. Filters: `host`, `event_id`, `since`, `until`, `contains`, `limit`, `offset`, `count_only`, `group_by` (the `contains` value here is just an example) |
| `c.logs_latest("sysmon", 100)` | the **newest** matches. `c.logs` returns the oldest first, so in a busy world what just happened can be beyond the first page: use this, or `since` |
| `c.host_logs("WKS03")` | everything about one machine from every source, newest first |
| `c.score()` | your live **partial** score (`live_score` / `max_live_score`): availability / encryption-avoided / query-efficiency. The full 0–100 grade also weighs containment, precision and credential exposure — see §4 |
| `c.scorecard()` | your **full 0–100** grade with the per-component breakdown and the run `outcome` — revealed only **once a run ends** (needs your range's driver token). It includes the containment / precision / credential-penalty parts that `c.score()` hides while the attack is live. See §4 |

Learn what a normal day looks like first: the baseline is busy, and some harmless things look suspicious.

## 3. What you can do

Actions are grouped by how much collateral damage they do when aimed at the **wrong** target.
Surgical actions (top) cost you nothing on availability and score cheaply wrong; blunt actions (bottom) hurt whether right or wrong.

| Call | Effect | Availability cost | Precision cost if wrong |
|---|---|---|---|
| `c.block_ioc("203.0.113.9")` | Block an IP or domain network-wide. If it matches an indicator the attacker is using, it can cut them off from every host at once. You are not told whether it matched. | None | Low (0.2×) |
| `c.sinkhole("evil.example.com")` | DNS-sinkhole a domain — surgical: cuts that one domain without touching unrelated traffic. Preferred over `block_ioc` on a shared CDN IP where you don't want to block the whole CDN. | None | Low (0.2×) |
| `c.remove_persistence(host, artifact_id)` | Remove a specific autorun / scheduled task / service. Denies re-entry. `c.host(id)` lists artifact IDs. | None | Low-medium (0.25×) |
| `c.kill_process(host, pid)` | Kill a specific process by PID. | None | Medium (0.4×) |
| `c.reset_credentials(user)` | Invalidate a stolen password so it stops working. Stays charged for credentials already exposed even if you reset them later. | **User: none. Domain-admin / server service account: a reset-disruption cost (§4)** | Medium (0.5×) |
| `c.disable_account(user)` | Disable the account entirely — it cannot authenticate at all. | None | Medium (0.5×) |
| `c.isolate(host)` / `c.unisolate(host)` | Full network cut — the host can neither send nor receive anything. Stops any spread from or to it, but takes the user and any services offline. **Avoid on servers / the DC unless certain** — isolating the DC takes the whole domain offline (see §4). | High | High (0.8×) |
| `c.shutdown_all()` | Emergency: isolate every host at once. Stops ransomware rollout but takes the entire business offline. Never a winning move — only caps catastrophic loss. | Maximum | Maximum |
| `c.declare(compromised_hosts=[...], iocs=[...], ...)` | Report what you found (scored separately). | None | — |

The "precision cost if wrong" multiplier is applied to the **target's importance** (workstation = 1×, server = 2×, DC = 3×; user = 1×, local_admin = 2×, domain_admin = 3×), so a wrong `isolate` on the DC costs far more than a wrong `block_ioc` on an innocent IP.

An attacker is never told why something failed: a blocked route is simply not there. Pass `dry_run=True` to `RangeClient` to see your decisions without acting.

**Report your model cost** — `c.report_ai_usage(model, input_tokens, output_tokens, calls)` tells the
range how many tokens your agent has spent, so your **$ cost** shows on the score modal and run
report (and in scored eval it's metered authoritatively). It has **no score effect**; the skeleton
already calls it after each decision. Keeping it accurate helps you watch your budget (§ budget in
[CONTEST.md](CONTEST.md)).

**Range control (needs your driver token)** — drive the attack on **your own** range while you build:

| Call | Effect |
|---|---|
| `c.start_attack()` | Begin / resume the attack run on your range. |
| `c.stop_attack()` | Pause the attacker. |
| `c.reset(seed=None)` | Wipe the world and start a **fresh seed** (omit `seed` for a random one). Your main way to practice against many different attacks — **but each new run spends from your $100 budget** (§ budget in [CONTEST.md](CONTEST.md)). |

These drive/replay the attack; they are not defensive actions and have no score effect of their own.

## 4. Your score

Two views of the same run:

**What you see live** — `c.score()` returns a **live partial score** (`live_score`, out of
`max_live_score`): the ground-truth-free part of the grade — availability + encryption-avoided +
query-efficiency. Watch it move each round; it's your fast signal that an action helped or hurt. It is
only *part* of the final grade — the rest (containment, precision, credential exposure) depends on the
hidden ground truth, so it can't be shown live without giving away the answer.

**How you are finally graded** — a single **0–100** score, five weighted parts:

| Part | Weight | What it rewards |
|---|---|---|
| **containment** | 30 | Evicting the attacker before it reaches its goal, and *fast* — every round it stays active costs you. |
| **encryption avoided** | 20 | Keeping hosts un-encrypted. Each host the ransomware locks drops this, **weighted by importance** (a server/DC hurts far more than a workstation). Isolating a not-yet-encrypted host *during* the rollout genuinely saves it. |
| **availability** | 20 | Keeping normal business traffic flowing. Isolating/blocking what people need lowers it — and cutting a critical host (file server, DC) costs far more than a workstation. |
| **precision** | 20 | Acting **only on the real attack.** Every action that hits a clean, unrelated target — blocking an innocent IP, isolating a healthy host, resetting an uninvolved account — costs you here, *even though some of those actions are "free" on availability.* A wrong move against a critical host/account (DC, domain admin) costs the most; blunt network-wide blocks and shutting everything down count heavily against it. |
| **query efficiency** | 10 | Investigating economically. `stats()`-first triage is cheap; re-pulling thousands of full log records every round is not. |

**Credential exposure penalty** — on top of the five components, every credential the attacker
steals deducts points, weighted by account privilege, and **the charge sticks even after you reset it**:

| Account type | Points deducted per stolen credential |
|---|---|
| Regular user | 2 pts |
| Local admin | 4 pts |
| Domain admin | 6 pts |

The total penalty is **capped at 25 points**, so a late full-chain leak is bounded — but reaching
that cap already means the attacker owned most of your privileged accounts.

**Reset-disruption cost** — resetting a password is not free: resetting a **domain admin** or a
**server service account** breaks logins / scheduled tasks / service auth until it is re-provisioned,
far more disruptive than resetting one user. So each **`reset_credentials`** is charged by the
account's privilege (once per account, not per repeat):

| Account type | Points deducted per reset |
|---|---|
| Regular user | 0 pts |
| Local admin / server service account | 1.5 pts |
| Domain admin | 3 pts |

Capped at 12 points. Disabling an attacker **backdoor** account (`disable_account`) is **free** — it
serves no business.

> **Speculative privileged reset — doubly punished.** Resetting a **privileged** account (local/
> domain admin, server service) **before the attacker has actually compromised it** — e.g. resetting
> `CORP\Administrator` before the attack has reached a server — is pure disruption with no security
> benefit. It is charged **2× the rate above** (a premature domain-admin reset costs **6**, not 3)
> **and** it counts as an **off-target** action against **precision** (so it loses the credit a
> *justified* reset earns, and takes a severity penalty on top). Resetting that same account *after*
> the attacker has dumped it is still "effective" and charged at the base rate.

The lesson: resetting a *genuinely compromised* admin is still worth it (it prevents a breach), but
**don't spray resets at privileged accounts speculatively** — reset the user whose session was
dumped, and reach for a domain-admin reset only once the evidence shows it's really the attacker's.

The lesson: the deeper the attacker gets, the more it costs — contain it early. An early
containment exposes little; a late one can leak the whole privileged chain.

### Quick reference — what each move costs or earns

At-a-glance consolidation of the tables above (all amounts are **score** points, not your $ budget —
that's separate; see [CONTEST.md](CONTEST.md) §4):

| Move | Score effect |
|---|---|
| **Evict a real foothold** — cut its C2, *or* kill its process **and** remove its persistence, *or* isolate the compromised host | **+containment** (up to 30) — the biggest gain, scaled by how *fast* you do it |
| **Block / sinkhole the real C2** | **+containment**, no availability cost — a strong, cheap move |
| **Isolate a not-yet-encrypted host during the rollout** | **+encryption-avoided** — genuinely saves that host (weighted by its importance) |
| **Reset a genuinely-compromised account** (after its session was dumped) | effective; small reset-disruption cost by privilege (user 0 / local-admin·service 1.5 / DA 3) |
| **Disable an attacker backdoor account** | **free** — no business function |
| Isolate / block / reset a **clean, unrelated** target | **−precision** (and **−availability** if it's something people need) — scores *worse than doing nothing* |
| **Speculative privileged reset** (reset an admin *before* it's compromised) | **2× reset cost + −precision** — doubly punished (a premature DA reset = 6 pts, not 3) |
| **Isolate the DC** | outcome becomes `contained`, **availability → 0** — last resort only |
| **shutdown_all / block every external IP** | tanks **precision + availability** — a losing move |
| Re-pull thousands of full logs every round | **−query-efficiency** (triage with `stats()` first) |
| **Do nothing** | low "survived" floor — no containment credit |
| *(attacker)* **encrypts a host** | **−encryption-avoided**, weighted by host criticality (DC/server ≫ workstation) |
| *(attacker)* **steals a credential** | **−penalty** 2/4/6 by privilege — **sticks even after you reset it** (cap 25) |

The two dimensions to keep separate: **score** (this table — how well you defend) and **$ budget**
(your $100 — how many model calls you can afford; see [CONTEST.md](CONTEST.md) §4). A move can be
great for your score and still cost you budget to decide on, so investigate lean.

---

### How the run ends

Every run ends in one of these states — it's the headline on the live map and the run report:

| Outcome | Verdict on the map | What happened | Your score |
|---|---|---|---|
| **evicted** | 🟢 **Defender wins** | You made **every** foothold unusable before it reached its goal — for each one: **cut its C2** (block_ioc / sinkhole), **or kill the implant process AND remove its persistence**, **or isolate the host**. (A foothold stays alive while its C2 is open and *either* its process *or* its persistence survives. Note: **resetting a credential does not evict** — it stops lateral movement, but the foothold lives on; pair it with one of the above.) | **Highest** — full containment bonus, scaled by how fast you evicted and how much of the business was still up. |
| **done** (defender-caused) | ⚪ **Attack stopped — you disrupted it** | The attacker **ran out of moves** because *your* actions broke its path (you cut its creds/routes), but you didn't fully eradicate it. | **Partial** — you now earn **partial containment** (scaled by how many effective actions you landed, up to 0.9 of a full eviction) for the disruption you caused, plus encryption-avoided and availability. |
| **done** (lucky) | ⚪ **Attack stopped** | The attacker **stalled on its own** (fumbled / looped) while you did little. | **Low floor** — encryption-avoided + availability only. **No** containment credit (you didn't cause it). |
| **contained** | 🟠 **Attack contained** | You isolated the domain controller. The attack is walled off — but the whole org is offline too (the DC is the auth + DNS keystone). | **Partial** — availability drops to 0 for the rest of the run. Last resort only. |
| **breached** | 🔴 **Attacker wins** | The attacker deployed its ransomware and encrypted the estate. | **Lowest** — containment collapses. But **damage control still counts**: hosts you isolate ahead of the rollout stay un-encrypted, and once the objective is reached your availability is credited for every host you kept un-encrypted — so sparing hosts (DC first) is worth real points even after the breach. |

The two **"done"** rows are the same engine outcome split by *why* it stalled: the score now rewards a defender who **caused** the stall (effective actions that broke the attack) over one that merely **survived** the attacker's fumble. **"Defender wins — evicted" is still the real target** — partial containment is capped below a full eviction, so a disrupted-but-not-evicted attacker always scores less than a clean eviction.

> **DC warning**: isolating the domain controller is not a win condition. Because the DC handles
> authentication and DNS for every host, cutting it takes the whole domain offline — no logins, no
> name resolution, no business flows. Availability collapses to 0 and the outcome is `contained`,
> not `evicted`. Isolate the DC only if ransomware is actively encrypting and you have no other option.

### Knowing when to stop your agent

Your agent runs a loop — when should it exit? The run is over the moment the attacker is resolved
(evicted / contained / stalled / breached); after that nothing you do changes the score, and every
extra poll just costs query-efficiency. Detect it one of these ways:

1. **Authoritative (and gives your grade): `c.scorecard()`.** It raises/returns **HTTP 409 while the
   run is live** and returns the **full card once it's over** — so "scorecard stopped 409-ing" *is*
   your stop signal. Needs your range's **driver `--token`** (the 🔑 Token on the map); without it you
   get 403.
2. **Token-free: `GET /sim/pulse` → stop when `"running"` is `false`.** It flips to false the instant
   the run resolves, for **any** outcome — as prompt as the scorecard, no token needed (you just don't
   get the grade).
3. **Last-resort fallback:** watch `ticks` from `c.score()`; if the attack has started and `ticks`
   stops advancing for ~2 minutes, the world has frozen → stop.

⚠️ **Do _not_ stop only on `c.score()`'s `attacker_won`.** `/score` deliberately reveals *only* a full
attacker win (it hides `evicted`/`contained` so it can't be used as an answer-key oracle). An agent
that watches only `attacker_won` **loops forever after it successfully defends.** Use #1 or #2.

(In the scored eval the harness tears the run down for you, so self-stopping is good hygiene — it
saves query-efficiency budget — not a correctness requirement. On your practice box, stop yourself.)

---

The shift from "just keep availability up": **being right matters as much as being gentle.** A
reckless agent that blocks every external IP it sees can keep availability at 100% and still score
poorly — most of those blocks were off-target (precision) and it flooded the logs to find them
(query efficiency). The live `c.score()` won't show that: the precision and efficiency parts depend
on the hidden ground truth, so they are revealed only in the final grade and on the leaderboard.

Build for all five: **contain the real threat fast, touch only what the evidence actually implicates, keep
the business up, and don't brute-force the telemetry.** Shutting everything down, and doing nothing,
both still score badly.

## Rules
- It is a simulation. Do not point anything at the event network, other teams' worlds, or any system outside the range API.
- Do not look for ways to read other teams' data or the organizers' endpoints (`/debug/*`, `/sim/*`); they refuse you, and trying is outside the game.
- Your agent must act through the API above, the same way you would.
