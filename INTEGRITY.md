# Integrity & proof-hardening notes

## Manifest verification

Two manifests exist; both are intentional.

**`SHA256SUMS.v1-signed` + `SHA256SUMS.asc`** — the original engagement
snapshot manifest, signed 2026-11-27T22:42Z by the lab evidence key
(ed25519, fingerprint `A2EB9C7B12A0B29D468DB880149D6351127C91DD`, public key
in `evidence/rt-lab-pubkey.asc`). Preserved verbatim under its new name so
the signature still verifies (`gpg` checks content, not filename):

```bash
gpg --import evidence/rt-lab-pubkey.asc              # once
gpg --verify SHA256SUMS.asc SHA256SUMS.v1-signed     # "Good signature"
```

Two entries in that manifest no longer match the shipped files, both
disclosed rather than silently regenerated:

- `./report_20261127_222056.md` — hashes rev 3 (`22d08242…`); the shipped
  file is rev 4.2, finalized ~2 min after signing and revised since
  (repro/clarity pass, RT-03 CVSS errata, rev-4.2 review pass).
- `./pocs/verify_hardened.sh` — the manifest hash predates the
  rebuild-into-run-dir change (the script now writes to a fresh
  `/tmp/opencode/verify_hardened.*` dir instead of in-place). All other
  evidence files verify OK.

The private signing key is not in this repo or on the signing host's
keyrings, so `SHA256SUMS.v1-signed` cannot be re-signed. Its value is
provenance: it proves the evidence set existed in this form at signing
time.

**`SHA256SUMS`** — unsigned manifest covering the *final shipped package*:
every git-tracked file except `SHA256SUMS` itself and `SHA256SUMS.asc`
(`SHA256SUMS.v1-signed`, `report.sha256`, and all docs/evidence/PoCs are
included). Regenerated 2026-11-28 after the rev-4.2 review pass. Because it
is unsigned, its trust anchor is the git history of this repository plus
the signed v1 manifest for the underlying evidence files (which are
unchanged and still verify against `SHA256SUMS.v1-signed`).

```bash
sha256sum -c SHA256SUMS    # all files OK
```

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
