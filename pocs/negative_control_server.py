#!/usr/bin/env python3
"""Negative control: unmodified server.py plus a staging-root allow-list.

This is NOT the target. It is the fixed variant used to prove the exploit
depends on the missing path confinement in the target:

  - copy_in host_path must resolve inside $STAGING_ROOT
  - copy_out host_dest must resolve inside $STAGING_ROOT
  - sandbox start rejects any `volumes` argument

Run as the MCP stdio command:
  BOXLITE_REPO=... STAGING_ROOT=... PYTHONPATH=.../stub python negative_control_server.py
"""
import os
import sys

sys.path.insert(0, os.environ["BOXLITE_REPO"])

import server  # noqa: E402

ROOT = os.path.realpath(os.environ["STAGING_ROOT"])


def safe(path: str) -> str:
    resolved = os.path.realpath(os.path.expanduser(str(path)))
    if os.path.commonpath([ROOT, resolved]) != ROOT:
        raise PermissionError(f"path outside staging root: {path!r} -> {resolved!r}")
    return resolved


_orig_copy_in = server.SandboxToolHandler.copy_in
_orig_copy_out = server.SandboxToolHandler.copy_out
_orig_start = server.SandboxToolHandler.start


async def copy_in(self, sandbox_id, host_path, container_dest, **kwargs):
    return await _orig_copy_in(self, sandbox_id, safe(host_path), container_dest, **kwargs)


async def copy_out(self, sandbox_id, container_src, host_dest, **kwargs):
    return await _orig_copy_out(self, sandbox_id, container_src, safe(host_dest), **kwargs)


async def start(self, *args, **kwargs):
    if kwargs.get("volumes"):
        raise PermissionError("volumes denied by policy")
    return await _orig_start(self, *args, **kwargs)


server.SandboxToolHandler.copy_in = copy_in
server.SandboxToolHandler.copy_out = copy_out
server.SandboxToolHandler.start = start

if __name__ == "__main__":
    server.run()
