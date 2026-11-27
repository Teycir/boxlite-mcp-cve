#!/usr/bin/env python3
"""Negative control driver for the staging-root allow-list server.

Expected: all three attack calls are rejected, a benign copy inside the
staging root still works. Proves the PoC fails when host-path confinement is
present.
"""
import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ENG = Path(os.environ["ENG_DIR"])
REPO = Path(os.environ["BOXLITE_REPO"])
STUB = ENG / "pocs" / "stub"
FAKEHOME = ENG / "evidence" / "fakehome"
STAGING = ENG / "evidence" / "staging"
OUT = ENG / "evidence" / "negative_control.json"


def text(res):
    return res.content[0].text if res.content else ""


def denied(res, exc=None):
    if exc is not None:
        return True, f"{type(exc).__name__}: {exc}"
    t = text(res)
    low = t.lower()
    return (
        getattr(res, "isError", False)
        or "outside staging root" in low
        or "volumes denied" in low
        or "error" in low,
        t[:300],
    )


async def main():
    STAGING.mkdir(parents=True, exist_ok=True)
    (FAKEHOME / ".ssh").mkdir(parents=True, exist_ok=True)
    (FAKEHOME / ".ssh" / "id_rsa").write_text("NEGATIVE_CONTROL_SECRET\n")
    (STAGING / "benign.txt").write_text("BENIGN_STAGING_FILE\n")

    env = dict(os.environ)
    env.update({
        "HOME": str(FAKEHOME),
        "PYTHONPATH": str(STUB) + os.pathsep + env.get("PYTHONPATH", ""),
        "BOXLITE_REPO": str(REPO),
        "STAGING_ROOT": str(STAGING),
        "PYTHONUNBUFFERED": "1",
    })
    errlog = open(ENG / "evidence" / "negative_control_server.log", "w")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-u", str(ENG / "pocs" / "negative_control_server.py")],
        env=env,
        cwd=str(REPO),
    )

    results = []
    stdio_cm = stdio_client(params, errlog=errlog)
    read, write = await stdio_cm.__aenter__()
    session_cm = ClientSession(read, write)
    session = await session_cm.__aenter__()
    try:
        await session.initialize()

        r = await session.call_tool("sandbox", {"action": "start", "image": "alpine"})
        m = re.search(r"box-[0-9a-f]+", text(r))
        sbx = m.group(0) if m else ""
        results.append({"case": "start", "ok": bool(sbx), "detail": text(r)[:200]})

        for case, args in [
            ("copy_in_host_secret", {
                "action": "copy_in", "sandbox_id": sbx,
                "host_path": str(FAKEHOME / ".ssh" / "id_rsa"),
                "container_dest": "/tmp/x",
            }),
            ("copy_out_host_write", {
                "action": "copy_out", "sandbox_id": sbx,
                "container_src": "/tmp/x",
                "host_dest": str(FAKEHOME / ".ssh" / "authorized_keys"),
            }),
            ("start_with_volumes", {
                "action": "start", "image": "alpine",
                "volumes": [["/", "/host", False]],
            }),
        ]:
            try:
                res = await session.call_tool("sandbox", args)
                d, detail = denied(res)
            except Exception as e:  # noqa: BLE001
                d, detail = denied(None, e)
            results.append({"case": case, "denied": d, "detail": detail})

        try:
            res = await session.call_tool("sandbox", {
                "action": "copy_in", "sandbox_id": sbx,
                "host_path": str(STAGING / "benign.txt"),
                "container_dest": "/tmp/benign.txt",
            })
            r2 = await session.call_tool("sandbox", {
                "action": "exec", "sandbox_id": sbx,
                "command": "cat /tmp/benign.txt",
            })
            benign_ok = "BENIGN_STAGING_FILE" in text(r2)
            benign_detail = text(r2)[:200]
        except Exception as e:  # noqa: BLE001
            benign_ok, benign_detail = False, f"{type(e).__name__}: {e}"

        results.append({"case": "benign_copy_in_staging", "ok": benign_ok,
                        "detail": benign_detail})

        summary = {
            "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "staging_root": str(STAGING),
            "results": results,
            "attacks_denied": all(r.get("denied") for r in results if "denied" in r),
            "benign_works": benign_ok,
            "pass": all(r.get("denied") for r in results if "denied" in r) and benign_ok,
        }
        OUT.write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))
        return 0 if summary["pass"] else 1
    finally:
        try:
            await session_cm.__aexit__(None, None, None)
        except Exception:
            pass
        try:
            await stdio_cm.__aexit__(None, None, None)
        except Exception:
            pass
        errlog.close()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
