# Integrity & proof-hardening notes

## Manifest verification

`SHA256SUMS` covers the engagement snapshot (evidence, pocs, report). It is
signed by the lab evidence key (`SHA256SUMS.asc`, ed25519, fingerprint
`A2EB9C7B12A0B29D468DB880149D6351127C91DD`, public key in
`evidence/rt-lab-pubkey.asc`).

```bash
sha256sum -c SHA256SUMS                              # all files OK
gpg --import evidence/rt-lab-pubkey.asc              # once
gpg --verify SHA256SUMS.asc SHA256SUMS               # "Good signature"
```

## Known manifest discrepancy (disclosed)

`./report_20261127_222056.md` in `SHA256SUMS` hashes the rev-3 report
(`22d08242…`); the shipped file is rev 4 (`523a0435…`), finalized at
2026-11-27T22:44:33Z — about two minutes after the manifest was signed
(22:42Z). The delta is the rev-4 "repro/clarity" pass (TOC, environment table,
quick start, check-ID map). All evidence files verify OK. The private signing
key is not in this repo, so the manifest cannot be re-signed here; this note
records the discrepancy rather than silently regenerating hashes.

Repo-only additions not covered by the manifest: `README.md`, `REPRODUCE.md`,
`INTEGRITY.md`, `LICENSE`, `cve-submission/`, `cna/`, `assignedCVE/`, and the
`verify_hardened.sh` rebuild-into-run-dir change.

Post-publication errata (2026-11-28, report rev 4.1): RT-03 CVSS corrected
from `C:H/I:H/A:H`/8.1 (vector–score mismatch; that vector computes to 8.8) to
`C:L/I:H/A:H`/8.3, matching the described impact. Recorded in the report's
revision history; severity unchanged (High).

## What the hardened run proves — and its limits

Independent-of-stub evidence chain:

1. **Real SDK conformance** (`pocs/conformance_real_sdk.py`): the actual
   `boxlite==0.15.0` Python layer forwards `host_path`/`host_dest`/`volumes`
   to native unchanged — no canonicalisation or allow-list.
2. **Pinned upstream source** (`evidence/upstream_src/`): tagged sources for
   v0.5.10 and v0.15.0 with sha256 inventory (`SOURCES.md`) showing host-side
   copy/mount semantics.
3. **OS-level syscall trace** (`pocs/syscall_log.c` via `LD_PRELOAD`): records
   the *server process's* own `open`/`read`/`write`/`connect`/`copy_file_range`
   on the secret paths — proving the unmodified `server.py` (not just the stub)
   touches host secrets.
4. **Negative control** (`pocs/negative_control_server.py` + driver): a
   patched variant enforcing a staging-root allow-list rejects all three
   attack calls while a benign in-root copy still works — the PoC detects the
   vulnerability class, not a harness artifact.

Limits, stated honestly:

- `LD_PRELOAD` intercepts libc wrappers; a component issuing raw `syscall(2)`
  instructions would not appear in `syscall_full.log`. Python-level file I/O
  (what `server.py` and the stub use) goes through libc and is covered.
- The stub replaces the BoxLite VM transport (no `/dev/kvm` on the test host);
  items 1–2 above cover the gap between stub and real SDK semantics.
- The conformance recorder replaces the *native* layer; native host-side
  behaviour is established by the pinned sources, not executed.
