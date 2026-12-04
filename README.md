# boxlite-mcp — MCP sandbox escape: arbitrary host file read/write, path mount, cross-tenant box control

`boxlite-mcp` is an MCP server that gives AI agents `computer`, `browser`,
`code_interpreter`, and `sandbox` tools backed by BoxLite micro-VMs. Its stated
security model is "full freedom inside, complete safety outside." The server
performs **no confinement of host-side path arguments**: three tool actions accept
model-controlled host filesystem paths and forward them to host-side SDK
operations, letting the model (or anything that prompt-injects it) read SSH keys
and cloud credentials, write `~/.ssh/authorized_keys`, and mount `/` read-write
into the guest — defeating the product's core isolation claim.

| | |
|---|---|
| Package | `boxlite-mcp` (PyPI) |
| Source | `github.com/boxlite-ai/boxlite-mcp` |
| Audited | commit `9256a296e14bb7e4700454bec3fabba11670e203` (2026-02-09); `server.py` sha256 `9fe9af56…a899` |
| Affected | `server.py` byte-identical in 0.2.5 and 0.3.0 (latest at audit time) |
| Severity | Critical — RT-01/RT-02 CVSS 3.1 **9.6**; RT-03 **8.3**; RT-04 **5.5**; RT-05 **3.7** |
| CWE | CWE-22, CWE-668, CWE-73, CWE-639, CWE-862, CWE-532, CWE-312, CWE-1104 |
| CVE | pending — uniqueness verified (§5.4 of report); scope: CVE request covers RT-01/RT-02 (RT-03 optional); RT-04/RT-05 filed as upstream bugs, not CVEs |
| Reported by | Teycir ([github.com/Teycir](https://github.com/Teycir)) |
| Status | All 5 findings verified live over the real MCP stdio protocol; VulnCheck submitted 2026-12-04 (report `02c349d8-24dc-4b1c-b5ed-ea375ac9473d`, RT-01+RT-02 merged); vendor response pending |

## Findings

| ID | Severity | Title |
|----|----------|-------|
| RT-01 | Critical 9.6 | Arbitrary host file read/write via `sandbox` `copy_in`/`copy_out` (`host_path`, `host_dest` unchecked) |
| RT-02 | Critical 9.6 | Arbitrary host path mount into guest via `sandbox start` `volumes` |
| RT-03 | High 8.3 | Cross-tenant box enumeration and destruction via `box` tool (no ownership check) |
| RT-04 | Medium 5.5 | Model-supplied secrets and code logged verbatim to stderr — upstream bug report, not a CVE request |
| RT-05 | Low 3.7 | Unbounded `mcp>=1.0.0` dependency breaks server on mcp 2.x — upstream bug report, not a CVE request |

Host secrets were exfiltrated to a loopback HTTP listener and hashes matched
byte-for-byte; a hardened re-run reproduced the same results under
`LD_PRELOAD` syscall tracing of the server process, a real-SDK conformance
test, and a patched-server negative control (see `INTEGRITY.md` for manifest
verification and known limitations).

## Reproduce

Full from-scratch instructions (clone target at pinned commit, build venvs, run
both PoCs, expected output): **[REPRODUCE.md](REPRODUCE.md)**.

Quick version:

```bash
./pocs/verify_hardened.sh   # one-command hardened verification (needs env setup first)
```

The PoC drives the unmodified upstream `server.py` over real MCP stdio; a local
`boxlite` stand-in (`pocs/stub`) replaces only the VM transport. See report §2.2
for the exact test environment (Python 3.14.8, `mcp==1.30.0`).

## Evidence

| Path | Contents |
|---|---|
| `report_20261127_222056.md` | Full assessment report (rev 4, FINAL) |
| `REPRODUCE.md` | From-scratch reproduction guide |
| `INTEGRITY.md` | Manifest verification, disclosed discrepancies, proof limits |
| `evidence/poc_results.json` | PoC check results (`RT-01`…`EXFIL-2` check IDs — see report §3.2 map) |
| `evidence/hardened/` | Hardened re-run: syscall log, negative control, exfiltrated artifacts |
| `evidence/loot/`, `evidence/exfil_received/` | Exfiltrated test secrets (fake `HOME`, dummy keys) |
| `evidence/upstream_src/` | Pinned `boxlite` SDK sources (v0.5.10, v0.15.0) proving host-path handling, plus the audited `boxlite-mcp` `server.py` + `pyproject.toml` @ `9256a29` (`boxlite-mcp-server-9256a29/`) |
| `evidence/prior_art_verification.txt`, `static_analysis.txt` | Uniqueness / static-analysis notes |
| `SHA256SUMS` | Unsigned manifest covering the full final package (see `INTEGRITY.md`) |
| `SHA256SUMS.v1-signed`, `SHA256SUMS.asc` | Original signed engagement-snapshot manifest (signature still verifies; two post-signing edits disclosed in `INTEGRITY.md`) |
| `report.sha256` | Report hash |
| `cve-submission/` | CVE submission pack (in progress) |
| `cna/` | CNA outreach notes |
| `assignedCVE/` | Assigned CVE record (when issued) |

## Timeline

| Date (UTC) | Event |
|---|---|
| 2026-11-27 | Assessment executed; report rev 1 (RT-01…RT-05 verified live) |
| 2026-11-27 22:32 | Rev 2: §5.4 prior-art / CVE-uniqueness verification added |
| 2026-11-27 22:41 | Rev 3: §5.5 proof hardening; evidence inventory |
| 2026-11-27 22:44 | Rev 4 (FINAL): reproduction/clarity pass |
| 2026-11-28 | Evidence repo published (this repository) |
| 2026-11-27 23:39 | Vendor notice emailed to `support@boxlite.ai` (Message-ID in `cna/contact-log.md`; sent copy `cna/vendor-notice-20261127T233946Z.eml`) |
| 2026-12-03 14:39 | Fix re-check: upstream `main` HEAD == audited `9256a29`; `server.py` byte-identical; feature branch touches only `README.md`/`pyproject.toml`; no fix |
| — | Vendor response: pending (no fixed deadline; upstream re-check 2026-12-03: unchanged) |
| 2026-12-04 | **VulnCheck submission received** — tracker `02c349d8-24dc-4b1c-b5ed-ea375ac9473d`, covering RT-01 + RT-02 (merged: no host-path confinement — copy_in/copy_out arbitrary file R/W + volumes arbitrary host mount) |
| — | CVE assignment: pending |

## Disclosure

Vendor notified `2026-11-27T23:39:46Z` at `support@boxlite.ai` with the full
evidence pack attached (sent copy: `cna/vendor-notice-20261127T233946Z.eml`,
Message-ID in `cna/contact-log.md`). Prior-art and CVE-uniqueness verification
completed 2026-11-27 (`evidence/prior_art_verification.txt`). No fixed
disclosure deadline is stated to the vendor. VulnCheck CNA submission filed
2026-12-04 (report `02c349d8-24dc-4b1c-b5ed-ea375ac9473d`) covering the
RT-01/RT-02 sandbox-escape pair; MITRE remains a fallback if VulnCheck stalls.
