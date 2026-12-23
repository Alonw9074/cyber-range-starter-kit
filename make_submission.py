#!/usr/bin/env python3
"""Build agent.py, the file we upload, from starter_kit/skeleton_agent.py. It uploads nothing.

    python3 make_submission.py

Always edit skeleton_agent.py and run this again, so the two never differ.
"""
import ast
import hashlib
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
RELATIVE = "from .client import RangeClient, RangeError"
LIMIT = 256 * 1024      # the organizers refuse larger files

with open(os.path.join(HERE, "starter_kit", "skeleton_agent.py"), encoding="utf-8") as f:
    source = f.read()
if source.count(RELATIVE) != 1:
    raise SystemExit("the client import in skeleton_agent.py changed; update RELATIVE here")
source = source.replace(RELATIVE, "from starter_kit.client import RangeClient, RangeError")

ast.parse(source, feature_version=(3, 9))       # the eval machine runs Python 3.9
if re.search(r"sk-[A-Za-z0-9_-]{16,}", source):
    raise SystemExit("this looks like it contains a key; not writing agent.py")
data = source.encode("utf-8")
if len(data) > LIMIT:
    raise SystemExit(f"{len(data)} bytes is over the {LIMIT} byte limit")
with open(os.path.join(HERE, "agent.py"), "wb") as f:
    f.write(data)
print(f"agent.py: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}")
