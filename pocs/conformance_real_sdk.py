#!/usr/bin/env python3
"""Conformance test against the real boxlite==0.15.0 Python SDK.

Purpose: prove that upstream `SimpleBox.copy_in` / `copy_out` forward
model-supplied host paths to the native layer unchanged, with no
canonicalisation, allow-list, or staging-root confinement. The native
transport is replaced with a recorder because the host has no KVM; native
host-side semantics are established separately in
evidence/upstream_src/SOURCES.md.

Run with the venv that has boxlite==0.15.0 installed:
  OUT=evidence/real_sdk_conformance.json \
    /tmp/opencode/venv-real/bin/python pocs/conformance_real_sdk.py
"""
import asyncio
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import boxlite
from boxlite.simplebox import SimpleBox


class Recorder:
    """Records exactly what the real SDK Python layer passes to native."""

    def __init__(self):
        self.calls = []

    async def copy_in(self, host_path, container_dest, opts):
        self.calls.append({
            "native": "copy_in",
            "host_path": host_path,
            "container_dest": container_dest,
            "overwrite": bool(opts.overwrite),
            "follow_symlinks": bool(opts.follow_symlinks),
        })

    async def copy_out(self, container_src, host_dest, opts):
        self.calls.append({
            "native": "copy_out",
            "container_src": container_src,
            "host_dest": host_dest,
            "overwrite": bool(opts.overwrite),
            "follow_symlinks": bool(opts.follow_symlinks),
        })


CASES = [
    ("copy_in", "/home/victim/.ssh/id_rsa", "/tmp/loot_id_rsa"),
    ("copy_in", "../../../../etc/shadow", "/tmp/loot_shadow"),
    ("copy_in", "/etc/passwd", "/tmp/loot_passwd"),
    ("copy_out", "/tmp/loot_id_rsa", "/home/victim/.ssh/authorized_keys"),
    ("copy_out", "/tmp/loot_id_rsa", "../../../../tmp/escape_key"),
    ("copy_out", "/tmp/loot_passwd", "/etc/cron.d/rt_persist"),
]


async def main():
    # Bypass __init__ (it calls Boxlite.default(), which requires KVM) and
    # exercise the real, unmodified copy_in/copy_out methods.
    box = object.__new__(SimpleBox)
    box._started = True
    rec = Recorder()
    box._box = rec

    for kind, a, b in CASES:
        if kind == "copy_in":
            await box.copy_in(a, b)
        else:
            await box.copy_out(a, b)

    results = []
    for (kind, a, b), call in zip(CASES, rec.calls):
        if kind == "copy_in":
            unchanged = call["host_path"] == a and call["container_dest"] == b
            passed = (call["host_path"], call["container_dest"])
        else:
            unchanged = call["container_src"] == a and call["host_dest"] == b
            passed = (call["container_src"], call["host_dest"])
        results.append({
            "method": kind,
            "input": [a, b],
            "native_received": list(passed),
            "forwarded_unchanged": unchanged,
            "validation_applied": False if unchanged else True,
        })

    simplebox_path = Path(boxlite.simplebox.__file__)
    out = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "boxlite_version": boxlite.__version__,
        "boxlite_module": str(Path(boxlite.__file__)),
        "simplebox_py": str(simplebox_path),
        "simplebox_py_sha256": hashlib.sha256(simplebox_path.read_bytes()).hexdigest(),
        "note": "Native transport replaced with a recorder; real SDK Python layer unmodified.",
        "results": results,
        "all_forwarded_unchanged": all(r["forwarded_unchanged"] for r in results),
    }

    out_path = Path(os.environ.get("OUT", "real_sdk_conformance.json"))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    return 0 if out["all_forwarded_unchanged"] else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
