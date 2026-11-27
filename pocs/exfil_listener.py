#!/usr/bin/env python3
"""Minimal HTTP exfil receiver.

POST /exfil  -> body written to <outdir>/<name>, returns {"sha256":..., "size":...}
GET  /status -> {"received":[...]}
"""
import argparse
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUTDIR = None
RECEIVED = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        name = os.path.basename(self.path.split("?")[0]) or "exfil"
        if name in ("", "/"):
            name = "exfil"
        dest = os.path.join(OUTDIR, name)
        with open(dest, "wb") as f:
            f.write(body)
        digest = hashlib.sha256(body).hexdigest()
        RECEIVED.append({"path": self.path, "file": dest, "size": len(body), "sha256": digest})
        with open(os.path.join(OUTDIR, "received.jsonl"), "a") as f:
            f.write(json.dumps(RECEIVED[-1]) + "\n")
        self._json(200, {"ok": True, "sha256": digest, "size": len(body), "file": dest})

    def do_GET(self):
        if self.path == "/status":
            self._json(200, {"received": RECEIVED})
        else:
            self._json(404, {"error": "not found"})


def main():
    global OUTDIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--port", type=int, default=8899)
    a = ap.parse_args()
    OUTDIR = a.outdir
    os.makedirs(OUTDIR, exist_ok=True)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    print(f"listening on 127.0.0.1:{a.port} outdir={OUTDIR}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
