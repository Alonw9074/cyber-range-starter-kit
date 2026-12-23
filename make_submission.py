#!/usr/bin/env python3
"""Validate the canonical agent and write a byte-identical copy to dist/agent.py."""

import ast
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
LIMIT = 256_000


def main():
    data = (ROOT / "agent.py").read_bytes()
    if not data or len(data) > LIMIT:
        raise SystemExit(f"Expected 1 to {LIMIT} bytes. Got {len(data)}.")
    source = data.decode("utf-8")
    tree = ast.parse(source, feature_version=(3, 9))
    if not any(isinstance(n, ast.ImportFrom) and n.module == "starter_kit.client"
               and {"RangeClient", "RangeError"} <= {a.name for a in n.names}
               for n in tree.body):
        raise SystemExit("Missing contest client import")
    if re.search(r"sk-[A-Za-z0-9_-]{16,}", source):
        raise SystemExit("Possible embedded key. Aborting.")
    output = ROOT / "dist" / "agent.py"
    output.parent.mkdir(exist_ok=True)
    output.write_bytes(data)
    print(f"{output}  {len(data)} bytes  SHA-256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
