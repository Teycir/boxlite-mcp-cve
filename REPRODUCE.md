# Reproduction guide

From a clean machine to a full PASS. Two scripts cover it:
`pocs/poc_boxlite_mcp.py` (core PoC, stub BoxLite transport) and
`pocs/verify_hardened.sh` (hardened re-run + real-SDK conformance + negative
control + syscall evidence). Everything runs locally; no KVM or real VMs needed
(the stub replaces only the BoxLite VM transport — the MCP server, its schema,
and its argument handling are unmodified upstream code).

## 1. Prerequisites

- Linux, Python 3.12+ (tested on 3.14.8), `gcc`, `jq`, `git`
- `bubblewrap` (`bwrap`) — the stub's guest exec uses it
- Network access to clone the two repos and pip-install packages

## 2. Fetch the target at the audited commit

```bash
git clone https://github.com/boxlite-ai/boxlite-mcp ~/lab/boxlite-mcp
cd ~/lab/boxlite-mcp
git checkout 9256a296e14bb7e4700454bec3fabba11670e203
sha256sum server.py
# expect: 9fe9af5667082eac72dea70545d261401c6168ed26529fa2739ee2644750a899
# (vendored copy for inspection only: evidence/upstream_src/boxlite-mcp-server-9256a29/server.py)
```

## 3. Python environments

```bash
python3 -m venv ~/lab/venv-boxlite
~/lab/venv-boxlite/bin/pip install "mcp==1.30.0" "pydantic==2.14.4"

# second venv only needed for verify_hardened.sh (real-SDK conformance):
python3 -m venv /tmp/opencode/venv-real
/tmp/opencode/venv-real/bin/pip install "boxlite==0.15.0" "mcp==1.30.0"
# if the wheel is not on PyPI for your platform, any boxlite 0.15.0 wheel works —
# see evidence/upstream_src/v0.15.0/SOURCES.md for what was audited.
```

## 4. Run the core PoC

The driver needs an engagement dir (`ENG_DIR`) containing `pocs/stub` and a
writable `evidence/` tree. Use a scratch dir so the repo's archived evidence is
never overwritten:

```bash
cd /path/to/boxlite-mcp-cve
ENG="$(mktemp -d /tmp/boxlite-poc.XXXXXX)"
ln -s "$PWD/pocs" "$ENG/pocs"
mkdir -p "$ENG/evidence"

BOXLITE_REPO=~/lab/boxlite-mcp ENG_DIR="$ENG" \
  ~/lab/venv-boxlite/bin/python pocs/poc_boxlite_mcp.py
```

Expected: `PASS` for `MCP-INIT`, `SANDBOX-START`, `RT-01`, `RT-01b`, `RT-02`,
`RT-02b`, `EXFIL`, `EXFIL-2`, `RT-03`, `RT-03b`, `RT-04`, `RT-05`, then
`"all_pass": true` written to `$ENG/evidence/poc_results.json` (exit 0).

Note on check IDs: the JSON check IDs predate final finding numbers — use the
map in report §3.2 (`RT-01*`/`RT-02*`/`EXFIL*` → RT-01, `RT-03*` → RT-02,
`RT-04` → RT-03, `RT-05` → RT-04).

## 5. Run the hardened verification (optional, stronger evidence)

```bash
ENG_DIR="$ENG" BOXLITE_REPO=~/lab/boxlite-mcp \
VENV=~/lab/venv-boxlite/bin/python \
REALVENV=/tmp/opencode/venv-real/bin/python \
PORT=8899 ./pocs/verify_hardened.sh
```

Expected: `RESULT=PASS` — all PoC checks pass under `LD_PRELOAD` syscall
logging, the real `boxlite` SDK forwards tool arguments unchanged (conformance),
and a negative control confirms the harness itself doesn't produce false
positives. Artifacts land in a fresh `/tmp/opencode/verify_hardened.*` dir
(printed as `RUN_DIR=`); archived evidence in this repo is never touched.

Env overrides: `ENG_DIR` (engagement dir), `BOXLITE_REPO` (target checkout),
`VENV`/`REALVENV` (python interpreters), `PORT` (listener port, default 8899).

## 6. Verify evidence integrity

```bash
sha256sum -c SHA256SUMS
gpg --import evidence/rt-lab-pubkey.asc && gpg --verify SHA256SUMS.asc SHA256SUMS.v1-signed
```

See `INTEGRITY.md` — two manifests are provided: the unsigned `SHA256SUMS`
covering the final package, and the preserved signed `SHA256SUMS.v1-signed`
engagement snapshot (signature verifies; two disclosed post-signing edits),
plus the honest limits of the syscall tracing.

## 7. What "pass" proves

- `copy_in`/`copy_out`/`start volumes` accept arbitrary host paths → host file
  read, host file write (incl. `~/.ssh/authorized_keys`), host root mounted
  read-write in the guest.
- `box/list` + `box/remove` operate on the global runtime with no ownership
  check → cross-tenant enumeration/destruction.
- Tool arguments (env secrets, code) are logged verbatim to stderr.
- Fresh installs resolve `mcp>=2` and crash on startup.
