#!/usr/bin/env python3
"""Print the gateway image's rev: sha256 over gateway/sources.txt's files.

    python3 scripts/gateway_rev.py [repo root]

Each file contributes ``<path>\\0<len>\\0<bytes>`` in the listed order, with
CRLF normalised to LF so a Windows checkout gives the same rev. The rev
changes exactly when the gateway image's inputs change (its Dockerfile, which
pins the base by digest, and the sources it copies), so publish.yml reuses
``bdh-gateway:rev-<rev[:12]>`` when it exists and a supervisor-only release
keeps the running gateway.
"""
import hashlib
import sys
from pathlib import Path


def sources(root):
    lines = (Path(root) / "gateway" / "sources.txt").read_text().splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def rev(root="."):
    h = hashlib.sha256()
    for rel in sources(root):
        data = (Path(root) / rel).read_bytes().replace(b"\r\n", b"\n")
        h.update(rel.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
    return h.hexdigest()


if __name__ == "__main__":
    print(rev(sys.argv[1] if len(sys.argv) > 1 else "."))
