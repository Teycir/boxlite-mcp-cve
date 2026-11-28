# Vendor notice — boxlite-mcp sandbox escape (RT-01…RT-05)

**Primary channel:** GitHub Private Vulnerability Reporting is enabled on
`boxlite-ai/boxlite-mcp` — file there first:
<https://github.com/boxlite-ai/boxlite-mcp/security/advisories/new>

**Email fallback:** `support@boxlite.ai` (org contact). No SECURITY.md exists on
`boxlite-mcp`; the parent `boxlite-ai/boxlite` repo documents private reporting.

Keep the sent copy / advisory URL and timestamps — the CNA will ask for them.

---

## PVR / email body

Subject:

```
Security report: boxlite-mcp MCP tools allow arbitrary host file access, host path mount, and cross-tenant box control
```

Body:

```
Hello BoxLite team,

I am reporting five security issues in boxlite-mcp (PyPI), verified against
commit 9256a296e14bb7e4700454bec3fabba11670e203 — server.py is byte-identical
in 0.2.5 and 0.3.0 (latest). Private vulnerability reporting is enabled on the
repository, so I am filing here; this email is the fallback copy.

Summary
-------
The MCP server forwards model-controlled host filesystem paths to host-side
SDK operations with no confinement, defeating the product's "full freedom
inside, complete safety outside" isolation claim:

- RT-01 (Critical, CVSS 9.6): sandbox copy_in/copy_out accept arbitrary
  host_path/host_dest -> read ~/.ssh/id_rsa, ~/.aws/credentials, write
  ~/.ssh/authorized_keys (persistence).
- RT-02 (Critical, CVSS 9.6): sandbox start volumes mounts arbitrary host
  paths (incl. /) read-write into the guest.
- RT-03 (High, CVSS 8.3): box list/box remove operate on the global runtime
  with no session/tenant ownership check -> enumerate and destroy other
  agents' boxes.
- RT-04 (Medium, CVSS 5.5): every tool call logs arguments verbatim to
  stderr, including env secrets and code.
- RT-05 (Low, CVSS 3.7): unbounded mcp>=1.0.0 dependency crashes on mcp 2.x.

All findings were reproduced live over the real MCP stdio protocol against
the unmodified server.py. Host secrets were exfiltrated to a loopback
listener with matching hashes. A hardened re-run under LD_PRELOAD syscall
tracing of the server process, a conformance test against the real
boxlite==0.15.0 SDK (arguments forwarded unchanged), pinned upstream sources,
and a patched-server negative control are included in the evidence pack.

Reproduction
------------
See REPRODUCE.md in the attached package: clone the repo at the pinned
commit, create the venv (mcp==1.30.0, pydantic==2.14.4), run
pocs/poc_boxlite_mcp.py — all checks PASS. pocs/verify_hardened.sh runs the
full hardened verification. No KVM required (the PoC stubs only the VM
transport; server.py and its argument handling are unmodified).

Suggested fixes
---------------
- Remove model control of host paths: copy APIs must use a server-chosen,
  pre-authorised staging directory; resolve and reject anything outside it.
- Remove the volumes parameter from the model-facing schema, or enforce a
  host-path allow-list with read-only defaults.
- Scope box/list and box/remove to boxes owned by the current session.
- Redact env/command/code arguments from logs.
- Pin mcp<2 and boxlite to a tested range; add a lockfile.

I plan to request a CVE via the CNA process for RT-01 and RT-02 (RT-03 as an
additional or separate CVE at the CNA's discretion, since it additionally
requires multiple agents sharing one runtime). RT-04 and RT-05 I will file
as ordinary bug reports, not CVE requests. I will give you a reasonable
window to respond and am happy to answer questions, review a patch, or
delay publication until a fix ships — just let me know your timeline.

Regards,
Teycir
https://github.com/Teycir
```

## After sending

- Record: channel used, timestamp (UTC), advisory URL or Message-ID.
- Update `cna/contact-log.md` and the README Timeline row "Vendor notice".
- No fixed deadline is stated to the vendor (per disclosure policy). If the
  vendor is unresponsive after a reasonable window, proceed to CNA submission
  (VulDB / VulnCheck / MITRE via web form), then publish this repo.
