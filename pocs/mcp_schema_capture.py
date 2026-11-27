#!/usr/bin/env python3
"""Capture the exact model-facing MCP tool schemas from the unmodified server.

Proves `host_path`, `host_dest`, `volumes`, and `env` are advertised to the
model as ordinary tool arguments.
"""
import asyncio
import json
import os
import sys
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ENG = Path(os.environ["ENG_DIR"])
REPO = Path(os.environ["BOXLITE_REPO"])
STUB = ENG / "pocs" / "stub"
OUT = ENG / "evidence" / "mcp_tools_list.json"


async def main():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(STUB) + os.pathsep + env.get("PYTHONPATH", "")
    env["HOME"] = str(ENG / "evidence" / "schema_home")
    env["PYTHONUNBUFFERED"] = "1"
    Path(env["HOME"]).mkdir(parents=True, exist_ok=True)

    errlog = open(ENG / "evidence" / "mcp_schema_server.log", "w")
    params = StdioServerParameters(
        command=sys.executable, args=["-u", str(REPO / "server.py")],
        env=env, cwd=str(REPO),
    )
    stdio_cm = stdio_client(params, errlog=errlog)
    read, write = await stdio_cm.__aenter__()
    session_cm = ClientSession(read, write)
    session = await session_cm.__aenter__()
    try:
        init = await session.initialize()
        tools = (await session.list_tools()).tools
        data = {
            "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "server": {"name": init.serverInfo.name, "version": init.serverInfo.version},
            "tool_count": len(tools),
            "tools": [t.model_dump(mode="json") for t in tools],
        }
        OUT.write_text(json.dumps(data, indent=2) + "\n")
        print(json.dumps(data, indent=2))
        return 0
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
