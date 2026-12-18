---
kind: invariant
id: INV-003
title: Promotion enforces secret/denylist leak gate and human approval
status: active
severity: error
owners:
  - "@rserva"
scope:
  - "internal/promote/**"
  - "cmd/pcapsule-probe/**"
invariants:
  - "Promotion blocks secrets and employer denylist matches even with `--approve`."
  - "Dry-run never modifies base."
  - "Approved clean promote writes, audits, and re-seals base lockfile."
checks:
  - id: INV-003-rego
    engine: rego
    policy: policies/inv-003-promote-gate.rego
    query: "data.pcapsule.inv003.deny"
    description: "Promotion leak gate and lock re-sealing check."
---

# INV-003 — Promotion enforces secret/denylist leak gate and human approval

## Summary

`pcapsule` promotes agent-authored overlay content from a mounted repository
(`.pcapsule/overlay/**`) back into the sealed capsule base. Promotion is the only
code path that writes to the base after mount, which makes it the single
highest-risk surface in the system: a leak that survives promotion becomes a
permanent artifact of the persona.

This invariant states that **no overlay content reaches the base unless it has
passed the leak gate and, when required, an explicit human approval**. The gate is
not advisory and not overridable by callers. Findings reported by the gate are
**redacted** — the raw matched text never leaves the scanner — and denylist
matching is **normalized**, so cosmetic differences in spelling, spacing, or
punctuation cannot be used to slip past it.

## Scope

| Path | Role in this invariant |
| --- | --- |
| `internal/promote/**` | Enforcement point. Path confinement, secret scan, denylist scan, approval gate, audit, re-seal. |
| `cmd/pcapsule-probe/**` | Executable evidence. Probes must exercise both the deny path and the approved path, including the real CLI invoked from the repository working directory. |

Out of scope: `internal/mount/**` (see INV-001), `internal/capsule/**` seal/lock
primitives (see INV-002), and hook-level write denial (see INV-002).

## Invariants

### INV-003.1 — The leak gate is unconditional

Promotion **must** reject content matching either gate class, regardless of the
`approve` flag:

1. **Secret patterns** — credentials, API keys, tokens, private key material,
   connection strings, JWTs, and other well-known secret shapes detected in the
   overlay payload *and* in the promotion note.
2. **Employer denylist** — any match against `manifest.Promote.Denylist`
   (organization names, internal hostnames, internal domains, product codenames).

`approve=true` records that a human reviewed the promotion. It **must not** be
interpreted as a waiver of the leak gate. A caller that passes `approve=true` on
secret-bearing or denylist-bearing content must receive an error and the base must
remain byte-identical.

Two properties of the gate are load-bearing:

- **Redacted findings.** A `Finding.Match` must never carry the raw secret or the
  raw surrounding line. Secret matches are truncated to a short prefix/suffix
  envelope (or fully redacted when too short to be meaningful), and denylist
  findings record the matched denylist *entry name* rather than the offending
  line. Findings are written to the audit log and surfaced by the CLI, so an
  unredacted match would turn the leak report into a second leak.
- **Normalized denylist matching.** Both the scanned text and each denylist term
  are normalized — whitespace, `-`, `_`, and `.` removed and the result
  lowercased — before comparison. `"Acme Corp"`, `"acme-corp"`, and
  `"Acme_Corp"` therefore all match the denylist entry `AcmeCorp`. Matching is
  deliberately not a plain substring test, because that is the easiest way for
  denylist enforcement to fail open.

### INV-003.2 — Dry-run is side-effect free

With `approve=false`, promotion is a pure evaluation. It must not create, modify,
truncate, or delete any file under the base directory, and must not touch
`capsule.lock.json`. The base directory hash before and after a dry run must be
equal. Dry-run results are reported as `Applied == false`, and still carry the
redacted findings so a reviewer can see *why* content was held back.

### INV-003.3 — Approved clean promotion writes, audits, and re-seals

An approved promotion of content that passes both gates must:

1. Write the promoted content to the requested base-relative destination.
2. Append an audit record capturing actor, timestamp, source overlay path,
   destination base path, approval state, and the resulting base state. The
   source repository is recorded as a short hash of its absolute path, not as the
   raw client filesystem path.
3. Re-seal the base lockfile (`capsule.lock.json`) so that the post-promotion base
   verifies cleanly. A base whose lockfile no longer matches its contents is a
   broken invariant, not a warning.
4. Report `Applied == true`.

### INV-003.4 — Path confinement

Both the overlay source path and the base destination path must resolve inside
their respective roots after lexical and symlink resolution. Traversal
(`..`), absolute escapes, and symlink hops outside the root must be rejected
before any scan or write occurs.

### INV-003.5 — The CLI resolves the repository before promoting

The gate must be reachable only through a correctly resolved repository root.
`pcapsule promote` invoked from inside the repository working directory — with no
`--repo` flag — must resolve the same repository as an explicit `--repo`
invocation and apply the identical gate. A promotion path that silently depends on
the caller passing `--repo` is a bypass: the default invocation is the one an
agent will actually run.

## Enforcement points

- `internal/promote.PromoteWithOptions` (with `Promote` delegating to it) is the
  only exported entry point. All sub-invariants are enforced inside it, before any
  base mutation.
- Ordering is load-bearing: **confine → scan → gate → write → audit → re-seal**.
  Reordering the scan after the write, or the re-seal after the audit, breaks
  INV-003.3.
- The denylist is read from the sealed manifest. An unsealed or tampered manifest
  must fail closed rather than fall back to an empty denylist.
- Redaction happens at the point the `Finding` is constructed, so no caller — CLI,
  MCP server, or audit writer — can observe an unredacted match.

## Checks

### INV-003-rego

```yaml
id: INV-003-rego
engine: rego
policy: policies/inv-003-promote-gate.rego
query: "data.pcapsule.inv003.deny"
description: "Promotion leak gate and lock re-sealing check."
```

This is the sole check for INV-003. It evaluates the raw facts emitted by
`cmd/pcapsule-probe` and denies when the leak gate did not hold: when no secret
findings or no denylist findings were produced for the seeded payloads, when any
reported finding still contains the raw seeded secret (i.e. redaction regressed),
when the dry run changed the base hash, when the approved promotion did not change
it, when `capsule.lock.json` does not verify afterwards, or when the real CLI
promote run from the repository working directory without `--repo` did not exit 0.

## Executable evidence

`cmd/pcapsule-probe` scenario **JRN-002** is the runtime evidence for this
invariant. It builds the real `pcapsule` binary, constructs a capsule whose
manifest denylist contains `AcmeCorp` and `internal.acme.local`, mounts it into a
scratch repository, writes three overlays, and then asserts:

| Step | Assertion | Maps to |
| --- | --- | --- |
| `s1` | Real mount succeeds and all three overlay files exist on disk | precondition |
| `s2` | Secret-bearing overlay blocked; denylist-bearing overlay blocked — both with `--approve` | INV-003.1 |
| `s3` | Dry-run of clean overlay leaves base hash unchanged | INV-003.2 |
| `s4` | Approved clean promote applies, base hash changes, `capsule.lock.json` verifies, and `pcapsule promote` run from the repo cwd without `--repo` exits 0 | INV-003.3, INV-003.5 |

Probe result fields consumed by the harness: `base_sha_before`,
`dry_run_base_sha`, `approved_base_sha`, `secret_findings`, `denylist_findings`,
`cli_promote_cwd_exit_code`, `base_lock_valid_after_promote`.

`secret_findings` and `denylist_findings` are the actual `promote.Finding` values
returned by the scanner, so the policy can assert both that findings exist and
that their `Match` fields are redacted.

Path confinement (INV-003.4) is covered by unit tests over the promotion path
resolver; the probe does not currently exercise traversal attempts and should be
extended to do so.

## Failure modes

| Failure | Consequence | Detection |
| --- | --- | --- |
| `--approve` bypasses the secret scan | Signed credential in published persona | INV-003-rego, JRN-002 `s2` |
| Finding carries the raw secret | Leak report becomes a second leak | INV-003-rego (raw seeded secret present in findings) |
| Denylist matched without normalization | `Acme Corp` slips past `AcmeCorp` | INV-003-rego, JRN-002 `s2` |
| Denylist read fails open on unsealed manifest | Employer-identifying content promoted | INV-003-rego, JRN-002 `s2` |
| Dry-run writes to base | Base drifts without audit trail | JRN-002 `s3` |
| Approved write without re-seal | Base fails lock verification; all downstream mounts break | JRN-002 `s4` |
| CLI promote depends on `--repo` | Default invocation skips the gate | JRN-002 `s4` (`cli_promote_cwd_exit_code`) |
| Unconfined destination path | Write outside base root | INV-003-rego, promotion unit tests |

## Remediation

On any INV-003 failure:

1. Treat the base as untrusted. Do not mount or publish it.
2. Re-derive the base from the last verified seal and re-run the probe.
3. If a leak reached the base, rotate every credential referenced by the promoted
   content before republishing.

## References

- `internal/promote/promote.go`
- `internal/capsule` — `Seal`, `VerifyLock`, `ComputeDirHash`
- `cmd/pcapsule-probe` — JRN-002 scenario
- `policies/inv-003-promote-gate.rego`
- Related: INV-001 (mount isolation), INV-002 (base write denial at hook layer)