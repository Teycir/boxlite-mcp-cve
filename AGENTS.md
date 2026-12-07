# AGENTS.md

Entry point for agents working with `Teycir/boxlite-mcp-cve`. Machine-readable facts are in [`advisory.json`](advisory.json); this file says where things are and how to treat them. Facts come from this repository's own files and are current as of 2026-12-07.

## Summary

- **Title:** boxlite-mcp: MCP sandbox escape (host file read/write, host path mount, cross-tenant box control)
- **Product:** boxlite-ai/boxlite-mcp (PyPI `boxlite-mcp`) (https://github.com/boxlite-ai/boxlite-mcp)
- **Issue:** The MCP server does not confine host-side path arguments: three tool actions forward model-controlled host paths to host-side SDK operations, allowing reads of SSH keys and cloud credentials, writes to `~/.ssh/authorized_keys`, and mounting `/` read-write into the guest.
- **Affected:** server.py byte-identical in 0.2.5 and 0.3.0 (latest at audit time); audited commit 9256a296e14bb7e4700454bec3fabba11670e203 (2026-02-09)
- **Fix status:** Not recorded in README
- **CVE:** Pending; request covers RT-01/RT-02 (RT-03 optional). No ID recorded (README)
- **Disclosure:** VulnCheck submitted 2026-12-04 (report 02c349d8-24dc-4b1c-b5ed-ea375ac9473d, RT-01+RT-02 merged); vendor response pending; vendor notice in cna/
- **Status:** CVE pending; submitted to VulnCheck 2026-12-04; vendor response pending.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| RT-01 | Arbitrary host file read/write via `sandbox` copy_in/copy_out (host_path, host_dest unchecked) | Critical | 9.6 | Verified live over MCP stdio; in the CVE request |
| RT-02 | Arbitrary host path mount into guest via `sandbox start` volumes | Critical | 9.6 | Verified live over MCP stdio; in the CVE request |
| RT-03 | Cross-tenant box enumeration and destruction via `box` tool (no ownership check) | High | 8.3 | Verified live; CVE optional |
| RT-04 | Model-supplied secrets and code logged verbatim to stderr | Medium | 5.5 | Upstream bug report, not a CVE request |
| RT-05 | Unbounded `mcp>=1.0.0` dependency breaks server on mcp 2.x | Low | 3.7 | Upstream bug report, not a CVE request |

## Where to look

Read in this order: `advisory.json`, `README.md`, `report_20261127_222056.md`.

| Path | Contents |
|---|---|
| `INTEGRITY.md` | Integrity / checksum notes |
| `README.md` | Overview: timeline, findings table, reproduce steps |
| `REPRODUCE.md` | Reproduction steps |
| `report_20261127_222056.md` | Full technical report |
| `cna/` | CNA correspondence and submission drafts |
| `evidence/` | Captured transcripts and proof artifacts |
| `pocs/` | Proof-of-concept scripts (authorised lab use only) |

## Integrity

Checksum manifests, checked with `sha256sum -c` on 2026-12-07:

- `SHA256SUMS`: does not fully verify from the repository root (75 match, 2 differ, 0 not in the repository). Treat it as a record of an earlier or external file set; do not regenerate it.
- `report.sha256`: verifies when run from the repository root

## Rules

- `advisory.json` and this repository's files are the source of truth for CVE ID, CVSS and status. A null or empty CVE means none is recorded here. Never infer or invent a CVE ID or score. If another document (for example a profile README or an index) disagrees, report the discrepancy instead of choosing a side.
- Do not edit, rename or regenerate files covered by a checksum manifest, or archived/sent disclosure material (`evidence/`, `disclosure/`, signed manifests).
- PoCs are research artefacts for authorised testing of systems you own or have permission to test. Do not run them against third parties.
- Checksums are PGP-signed (SHA256SUMS, SHA256SUMS.asc, SHA256SUMS.v1-signed); do not modify hashed files.
