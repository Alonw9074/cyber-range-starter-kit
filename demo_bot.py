"""Run the uploadable agent against a loopback RangeClient and Messages API mock."""

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from agent import RecordingRangeClient, gather_correlations, run_path
from mock_server import DEMO, SAMPLE, running_server
from starter_kit.client import RangeClient, RangeError

ROOT = Path(__file__).resolve().parent
TEMPLATE = DEMO / "report_template.html"
LABELS = {
    "process": ("Suspicious process start", "Verify the parent document and expected automation."),
    "beacon": ("Possible network beacon", "Compare the DNS answer with the destinations for this PID."),
    "lateral": ("Possible lateral movement", "Verify the source host and the account used for remote access."),
    "service": ("Possible service persistence", "Check the service path, account and approved changes."),
    "encryption": ("Possible mass encryption", "Inspect the affected files and compare with normal backup jobs."),
}


def capture_snapshot(api, record_dir=None):
    """Use only the submission's read path. All decisions run later on loopback."""
    base = api.strip().rstrip("/").removesuffix("/map")
    if not base:
        raise ValueError("provide the range API URL")
    client = RecordingRangeClient(base, dry_run=True, record_dir=record_dir)
    gather_correlations(client)
    client.finish_snapshot()
    return client.directory


def run_demo(logs=SAMPLE, skeleton=False, record_dir=None):
    """Exercise the actual CLI in a clean directory containing only the contest files."""
    replay = logs.is_dir()
    if replay and record_dir:
        raise ValueError("replay reads an existing directory and does not make another copy")
    directory = logs if replay else (record_dir or run_path())
    directory = directory.resolve()
    with running_server(logs) as mock, tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        kit = folder / "starter_kit"
        kit.mkdir()
        for name in ("__init__.py", "client.py"):
            shutil.copyfile(ROOT / "starter_kit" / name, kit / name)
        if skeleton:
            shutil.copyfile(ROOT / "starter_kit/skeleton_agent.py", kit / "skeleton_agent.py")
            entry = ["-m", "starter_kit.skeleton_agent"]
        else:
            shutil.copyfile(ROOT / "agent.py", folder / "agent.py")
            entry = ["agent.py"]

        # Use only mock credentials. The child cannot load the user's project .env.
        env = {"PATH": os.defpath, "NO_PROXY": "127.0.0.1", "ANTHROPIC_BASE_URL": mock.url,
               "ANTHROPIC_API_KEY": "demo", "PYTHONIOENCODING": "utf-8"}
        client = RangeClient(mock.url, token="demo")
        client.start_attack()
        auth = "--token" if skeleton else "--api-key"
        cmd = [sys.executable, "-B", *entry, "--api", mock.url, auth, "demo", "--interval", "0.5"]
        if not skeleton:
            cmd.extend(["--sync", "--cache-db", ":memory:"])
            cmd.extend(["--no-record"] if replay else ["--record-dir", str(directory)])
        run = subprocess.run(cmd, cwd=folder, env=env, capture_output=True, text=True,
                             timeout=20 + mock.rounds)
        if run.returncode or not mock.finished:
            raise RuntimeError(f"Agent did not finish the replay.\n{run.stdout}\n{run.stderr}")
        if skeleton and not replay:
            # The organizer's untouched starter does not implement recording.
            RecordingRangeClient(mock.url, token="demo", record_dir=directory).finish_recording()
        if not (directory / "manifest.json").exists():
            raise RuntimeError(f"Missing or incomplete recording in {directory}.\n{run.stderr}")
        if any(status >= 400 and status != 409 for _, _, status in mock.requests):
            raise RuntimeError(f"Unexpected HTTP failure during replay.\n{run.stdout}")

        # Render the findings that actually reached the Messages API. Do not rerun detection.
        findings = {}
        for decision in mock.decisions:
            for item in decision:
                for finding in item.get("findings", []):
                    title, check = LABELS[finding["rule"]]
                    key = (item["host"], finding["rule"], tuple(finding["event_refs"]))
                    findings[key] = dict(finding, host=item["host"], title=title, check=check)
        return {"demo": True, "input": logs.name, "agent": entry[-1], "recording": str(directory),
                "scope": mock.scope,
                "events": mock.live, "alerts": sorted(findings.values(), key=lambda a: a["timestamp"]),
                "evidence": mock.decisions, "actions": mock.actions, "usage": mock.usage, "requests": mock.requests,
                "stdout": run.stdout}


def write_html(path, report):
    template = TEMPLATE.read_text(encoding="utf-8")
    public = {k: v for k, v in report.items() if k != "recording"}
    data = json.dumps(public, allow_nan=False).replace("<", r"\u003c")
    path.write_text(template.replace("{{REPORT_DATA}}", data), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--logs", type=Path, default=SAMPLE, help="range-format JSONL for the mock")
    inputs.add_argument("--replay", type=Path, help="rerun an archived directory using only local services")
    inputs.add_argument("--snapshot-api", metavar="URL",
                        help="read one detector window from a practice range, save it and replay locally")
    parser.add_argument("--record-dir", type=Path, help="new output directory (default runs/<UTC time>)")
    parser.add_argument("--skeleton", action="store_true", help="run this checkout’s starter_kit.skeleton_agent for comparison")
    parser.add_argument("--json", action="store_true", help="emit the full run including HTTP trace")
    parser.add_argument("--html", type=Path, help="write an interactive report")
    args = parser.parse_args()
    try:
        if args.replay and not args.replay.is_dir():
            parser.error("--replay needs a saved run directory")
        if args.snapshot_api is not None:
            if args.skeleton:
                parser.error("--snapshot-api uses the submission's detector, omit --skeleton")
            snapshot = capture_snapshot(args.snapshot_api, args.record_dir)
            result = run_demo(snapshot)
        else:
            result = run_demo(args.replay or args.logs, args.skeleton, args.record_dir)
        if args.html:
            output = args.html.resolve()
            if output in (args.logs.resolve(), TEMPLATE.resolve(), SAMPLE.resolve(), ROOT / "agent.py") or (
                    output.parent == Path(result["recording"]) and output.name in
                    ("telemetry.jsonl", "hosts.json", "rounds.jsonl", "manifest.json")):
                parser.error("choose a separate output file")
            write_html(args.html, result)
        if args.json:
            print(json.dumps(result, indent=2, allow_nan=False))
        else:
            if result["scope"] == "snapshot":
                print("Read-only range snapshot | One detector poll, limited history")
            print(f"Local replay of {result['agent']} | Scripted model and scores")
            print(result["stdout"], end="")
            print(f"{len(result['events'])} incident events | {len(result['alerts'])} findings "
                  f"| {len(result['requests'])} HTTP requests")
            recording = os.path.relpath(result["recording"])
            print(f"Recording  {recording}")
            print(f"Rerun  uv run --no-project python demo_bot.py --replay {shlex.quote(recording)}")
            if args.html:
                print(f"Open {args.html.resolve().as_uri()}")
    except (OSError, ValueError, RuntimeError, RangeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
