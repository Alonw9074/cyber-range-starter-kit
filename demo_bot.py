"""Run the uploadable agent against a loopback RangeClient and Messages API mock."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mock_server import DEMO, SAMPLE, running_server
from starter_kit.client import RangeClient

ROOT = Path(__file__).resolve().parent
TEMPLATE = DEMO / "report_template.html"
LABELS = {
    "process": ("Suspicious process start", "Verify the parent document and expected automation."),
    "beacon": ("Possible network beacon", "Compare the DNS answer with the destinations for this PID."),
    "lateral": ("Possible lateral movement", "Verify the source host and the account used for remote access."),
    "service": ("Possible service persistence", "Check the service path, account and approved changes."),
    "encryption": ("Possible mass encryption", "Inspect the affected files and compare with normal backup jobs."),
}


def run_demo(logs=SAMPLE, skeleton=False):
    """Exercise the actual CLI in a clean directory containing only the contest files."""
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
        run = subprocess.run(cmd, cwd=folder, env=env, capture_output=True, text=True, timeout=20)
        if run.returncode or not mock.finished:
            raise RuntimeError(f"Agent did not finish the replay.\n{run.stdout}\n{run.stderr}")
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
        return {"demo": True, "input": logs.name, "agent": entry[-1],
                "events": mock.live, "alerts": sorted(findings.values(), key=lambda a: a["timestamp"]),
                "evidence": mock.decisions, "actions": mock.actions, "usage": mock.usage, "requests": mock.requests,
                "stdout": run.stdout}


def write_html(path, report):
    template = TEMPLATE.read_text(encoding="utf-8")
    data = json.dumps(report, allow_nan=False).replace("<", r"\u003c")
    path.write_text(template.replace("{{REPORT_DATA}}", data), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, default=SAMPLE, help="range-format JSONL for the mock")
    parser.add_argument("--skeleton", action="store_true", help="run this checkout’s starter_kit.skeleton_agent for comparison")
    parser.add_argument("--json", action="store_true", help="emit the full run including HTTP trace")
    parser.add_argument("--html", type=Path, help="write an interactive report")
    args = parser.parse_args()
    try:
        result = run_demo(args.logs, args.skeleton)
        if args.html:
            if args.html.resolve() in (args.logs.resolve(), TEMPLATE.resolve(), SAMPLE.resolve(),
                                        ROOT / "agent.py"):
                parser.error("choose a separate output file")
            write_html(args.html, result)
        if args.json:
            print(json.dumps(result, indent=2, allow_nan=False))
        else:
            print(f"Local replay of {result['agent']} | Scripted model and scores")
            print(result["stdout"], end="")
            print(f"{len(result['events'])} incident events | {len(result['alerts'])} findings "
                  f"| {len(result['requests'])} HTTP requests")
            if args.html:
                print(f"Open {args.html.resolve().as_uri()}")
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
