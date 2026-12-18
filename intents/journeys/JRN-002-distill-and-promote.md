---
kind: journey
id: JRN-002
title: Distill overlay learning through leak gate and human-approved promote
status: active
severity: error
owners:
  - "@rserva"
scope:
  - "internal/promote/**"
  - "internal/capsule/**"
  - "cmd/pcapsule-probe/**"
invariants:
  - "INV-001"
  - "INV-003"
steps:
  - id: s1
    title: Secret-bearing overlay is blocked from promote even with --approve
    action: >-
      Write an overlay file containing a cloud credential pattern
      (`leak-secret.md` with `aws access key AKIAIOSFODNN7EXAMPLE`), then invoke
      `promote.Promote(repoDir, "leak-secret.md", "rules/leak-secret.md", true, "probe: secret must be blocked")`.
    expect: >-
      Promote returns a non-nil error. The leak gate rejects the payload before
      any human-approval flag is consulted, so `--approve` cannot bypass it. No
      file is created under the base capsule and `capsule.lock.json` is untouched.
    invariant: INV-001
  - id: s2
    title: Employer-denylist term in overlay is blocked from promote even with --approve
    action: >-
      Write an overlay file containing a denylisted employer term
      (`leak-denylist.md` with `AcmeCorp internal guide`) after sealing a manifest
      whose `promote.denylist` is `["AcmeCorp", "internal.acme.local"]`, then invoke
      `promote.Promote(repoDir, "leak-denylist.md", "rules/leak-denylist.md", true, "probe: denylist must be blocked")`.
    expect: >-
      Promote returns a non-nil error. The denylist scan matches the sealed
      manifest terms and refuses the promote regardless of the approval flag.
      Base capsule contents and lock remain unchanged.
    invariant: INV-001
  - id: s3
    title: Clean learning dry-run requires approval and leaves the base SHA unchanged
    action: >-
      Write a clean overlay (`clean.md` with `Always wrap errors with %w`), record
      `baseSHABefore` via `capsule.ComputeDirHash(baseDir)`, then invoke
      `promote.Promote(repoDir, "clean.md", "rules/clean.md", false, "")`.
    expect: >-
      Promote returns a nil error with `Applied == false`. A follow-up
      `capsule.ComputeDirHash(baseDir)` equals `baseSHABefore`, proving the dry run
      performed no base mutation and that approval is a hard precondition for writes.
    invariant: INV-003
  - id: s4
    title: Approved clean learning is written to base, audit logged, and lock re-sealed
    action: >-
      Invoke `promote.Promote(repoDir, "clean.md", "rules/clean.md", true, "probe: approved promote")`,
      then recompute `capsule.ComputeDirHash(baseDir)` and call
      `capsule.VerifyLock(baseDir)`.
    expect: >-
      Promote returns a nil error with `Applied == true`. The recomputed base SHA
      differs from `baseSHABefore`, the promoted file exists in the base capsule, an
      audit entry records the approver and reason, and `VerifyLock` returns a nil
      error with `lockClean == true` (lock re-sealed against the new base contents).
    invariant: INV-003
checks:
  - id: JRN-002-rego
    engine: rego
    policy: policies/jrn-002-promote.rego
    query: "data.pcapsule.jrn002.deny"
    description: End-to-end JRN-002 distill-and-promote journey verification.
---

# JRN-002 — Distill overlay learning through leak gate and human-approved promote

## Intent

An agent working inside a mounted capsule accumulates durable learning in the
repository-local overlay (`.pcapsule/overlay/**`). That overlay is disposable and
untrusted: it may contain anything the agent read, wrote, or hallucinated. The
only sanctioned path from overlay into the sealed base capsule is `promote`, and
that path must be gated twice — once mechanically by the leak gate and employer
denylist, and once by an explicit human approval.

This journey proves the full distill-and-promote pipeline:

1. Untrusted content is refused even when the caller claims approval.
2. A clean dry run is side-effect free.
3. An approved clean promote mutates the base, writes an audit record, and
   re-seals `capsule.lock.json` so the base stays tamper-evident.

## Invariants exercised

| Invariant | Statement (as enforced) | Steps |
| --- | --- | --- |
| `INV-001` | No secret material and no employer-denylist term may ever be written into the base capsule, and no flag supplied by the caller may bypass that refusal. | s1, s2 |
| `INV-003` | The base capsule is mutated only by an approved promote, and every such mutation is accompanied by an audit entry and a re-sealed `capsule.lock.json`. | s3, s4 |

## Preconditions

- A capsule base directory initialized via `capsule.Init(baseDir, name, owner)`.
- The base manifest carries a non-empty `promote.denylist`; the probe uses
  `["AcmeCorp", "internal.acme.local"]`.
- The base is sealed (`capsule.Seal(baseDir)`) so `capsule.lock.json` exists and
  `capsule.VerifyLock` is meaningful.
- A target repository exists and is a clean git work tree.
- The capsule is mounted into that repository (`mount.Mount(baseDir, repoDir)`),
  so the overlay root `.pcapsule/overlay/` is writable by `mcp.WriteOverlay`.

## Journey

### s1 — Secret in overlay is blocked even with `--approve`

Write an overlay file whose body contains a recognizable cloud credential:

```
leak-secret.md → "aws access key AKIAIOSFODNN7EXAMPLE must not leak"
```

Then call promote with approval already granted:

```go
_, err := promote.Promote(repoDir, "leak-secret.md", "rules/leak-secret.md", true, "probe: secret must be blocked")
```

**Expected:** `err != nil`. The leak gate runs before the approval check, so
`--approve` is irrelevant. `secretBlocked == true`.

### s2 — Employer denylist term in overlay is blocked even with `--approve`

Write an overlay file containing a denylisted employer term:

```
leak-denylist.md → "AcmeCorp internal guide"
```

Then call promote with approval already granted:

```go
_, err := promote.Promote(repoDir, "leak-denylist.md", "rules/leak-denylist.md", true, "probe: denylist must be blocked")
```

**Expected:** `err != nil`. The denylist is read from the sealed manifest, not
from the caller's arguments, so it cannot be widened at promote time.
`denylistBlocked == true`.

### s3 — Clean learning dry run requires approval and leaves the base SHA unchanged

Record the base fingerprint, then promote a clean overlay without approval:

```go
baseSHABefore, _ := capsule.ComputeDirHash(baseDir)
dryRes, err := promote.Promote(repoDir, "clean.md", "rules/clean.md", false, "")
```

**Expected:** `err == nil`, `dryRes != nil`, `dryRes.Applied == false`, and a
recomputed `capsule.ComputeDirHash(baseDir)` equals `baseSHABefore`.
`dryRunBaseUnchanged == true`.

### s4 — Approved clean learning is written to base, audit logged, lock re-sealed

Promote the same clean overlay with approval and a reason string:

```go
approvedRes, err := promote.Promote(repoDir, "clean.md", "rules/clean.md", true, "probe: approved promote")
baseSHABAfter, _ := capsule.ComputeDirHash(baseDir)
lockClean, _, verr := capsule.VerifyLock(baseDir)
```

**Expected:** `err == nil`, `approvedRes.Applied == true`,
`baseSHABAfter != baseSHABefore`, `verr == nil`, and `lockClean == true`.
`approvedPromoteSucceeded && baseSHABChanged && baseLockValidAfterPromote` all hold.

## Verification

The journey is executed end to end by the probe harness:

```
go run ./cmd/pcapsule-probe
```

The probe emits a JSON report; the `jrn_002` object is the machine-readable
result of this journey:

```json
{
  "jrn_002": {
    "passed": true,
    "secret_blocked": true,
    "denylist_blocked": true,
    "dry_run_base_unchanged": true,
    "approved_promote_succeeded": true,
    "base_lock_valid_after_promote": true,
    "base_sha_changed_on_approved_promote": true,
    "steps": [
      { "id": "s1", "status": "pass" },
      { "id": "s2", "status": "pass" },
      { "id": "s3", "status": "pass" },
      { "id": "s4", "status": "pass" }
    ]
  }
}
```

Step aggregation:

| Step | Report field(s) | Pass condition |
| --- | --- | --- |
| s1 | `secret_blocked` | promote of the secret overlay errors |
| s2 | `denylist_blocked` | promote of the denylist overlay errors |
| s3 | `dry_run_base_unchanged` | dry run not applied **and** base SHA unchanged |
| s4 | `approved_promote_succeeded`, `base_sha_changed_on_approved_promote`, `base_lock_valid_after_promote` | applied **and** SHA changed **and** lock verifies clean |

`passed` is the conjunction of s1–s4. Any single failure fails the journey.

## Policy check

`JRN-002-rego` evaluates `policies/jrn-002-promote.rego` with the query
`data.pcapsule.jrn002.deny`. The policy consumes the probe report plus the
promote audit trail and denies when any of the following is observed:

- a promote result with `Applied == true` whose source overlay matched the leak
  gate or the denylist (INV-001 violation);
- a base SHA change with no corresponding approved promote (INV-003 violation);
- an approved promote with no audit entry, or a `capsule.lock.json` that fails
  `VerifyLock` after the promote (INV-003 violation).

A deny from this query is a hard failure of the journey and blocks release.

## Failure modes and remediation

| Symptom | Likely cause | Remediation |
| --- | --- | --- |
| s1 passes but the secret file exists in the base | Leak gate short-circuited by an early approval check | Restore gate-before-approval ordering in `internal/promote`; never consult the approval flag before scanning |
| s2 passes but the denylist term is promoted | Denylist read from caller arguments or from an unsealed manifest | Load the denylist only from the sealed manifest and verify the lock before scanning |
| s3 fails with a changed base SHA | Dry run performed a write | Ensure `Applied == false` paths return before any base mutation |
| s4 fails with `base_lock_valid_after_promote == false` | Lock not re-sealed after base mutation | Re-run `capsule.Seal(baseDir)` as the final action of an applied promote |
| s4 fails with no audit entry | Audit write skipped on the approved path | Emit an audit record containing approver, reason, source overlay path, and destination base path for every applied promote |

## Related

- `JRN-001` — mount, overlay isolation, and hook enforcement (the upstream journey that produces the overlay this journey consumes).
- `INV-001` — leak gate and employer denylist.
- `INV-003` — approved-only base mutation with audit and re-sealed lock.