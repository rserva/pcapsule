---
kind: invariant
id: INV-002
title: Work overlay isolation and clean unmount
status: active
severity: error
owners:
  - "@rserva"
scope:
  - "internal/mount/**"
  - "internal/mcp/**"
  - "cmd/pcapsule-probe/**"
invariants:
  - "Every overlay write performed through the MCP surface is materialized at <repo>/.pcapsule/overlay/<rel> and never escapes that directory."
  - "While a capsule is mounted, the managed Antigravity plugin directory exists and every generated persona rules file begins with the PCAPSULE LICENSED PERSONA header."
  - "Unmount removes the entire managed Antigravity plugin directory while preserving <repo>/.pcapsule/overlay/ verbatim."
  - "git status --porcelain reports no changes while mounted and again after unmount."
checks:
  - id: INV-002-rego
    engine: rego
    policy: policies/inv-002-overlay-unmount.rego
    query: "data.pcapsule.inv002.deny"
    description: "Overlay isolation, license header, and clean unmount invariants."
---

# INV-002 — Work overlay isolation and clean unmount

A mounted capsule is a **borrowed** view of a sealed base. The host repository
lends its working tree for the duration of the mount and must get it back
exactly as it handed it over. This invariant pins the two halves of that
contract: agent-authored work is confined to a dedicated overlay subtree, and
teardown is total for managed artifacts while being non-destructive for agent
work.

Violations are `error` severity. A violation means the tool has either leaked
agent output into the sealed base or into the host's tracked file set, or has
left managed plugin state behind after unmount. Both are treated as
unrecoverable without operator intervention.

## Why this matters

| Failure | Consequence |
| --- | --- |
| Overlay write escapes `.pcapsule/overlay/` | Agent output lands in tracked host files or, worse, in the sealed base, silently invalidating the base lock. |
| Overlay write mutates the base | The base SHA recorded at seal time no longer matches; every downstream `VerifyLock` and promote audit becomes meaningless. |
| Plugin mounted without license header | Licensed persona content is distributed without its required provenance banner. |
| Plugin survives unmount | Stale persona rules keep steering the agent after the capsule is gone; the host repository is left dirty. |
| Overlay destroyed on unmount | Agent work is lost with no recovery path; the isolation guarantee becomes a data-loss guarantee. |
| Dirty `git status` during mount | The operator cannot distinguish capsule-managed churn from their own edits, and cannot commit safely. |

## Invariant detail

### INV-002.1 — Overlay writes stay inside `<repo>/.pcapsule/overlay/`

`mcp.WriteOverlay` is the only sanctioned path for agent-authored content. It
must:

1. Join the caller-supplied relative path onto `<repo>/.pcapsule/overlay/`.
2. Clean and lexically normalise the result, rejecting any path that resolves
   outside the overlay root (including `..` traversal and absolute-path
   injection).
3. Create intermediate directories as needed.
4. Return a repository-relative path that begins with `.pcapsule/overlay/`.

The base capsule directory is read-only for the duration of the mount. The
probe asserts this by hashing the base directory before and after an overlay
write and requiring the two digests to be identical.

### INV-002.2 — Mounted plugin carries the license header

`mount.Mount` materialises the managed Antigravity plugin directory and
generates persona files under `rules/`. Each generated file must open with the
`PCAPSULE LICENSED PERSONA` header. The header is part of the licensed
artifact, not decoration; a plugin directory that exists without it is a
malformed mount and must be reported as a violation rather than tolerated.

### INV-002.3 — Unmount removes the plugin, preserves the overlay

`mount.Unmount` is asymmetric by design:

- **Removed:** the managed plugin directory and every generated persona file
  beneath it.
- **Preserved:** `<repo>/.pcapsule/overlay/` and all of its contents, byte for
  byte.

The overlay is the agent's durable output. It survives the capsule so that
approved content can later be promoted into the base through the promote
pipeline (see `INV-003`), and so that no agent work is ever destroyed by a
routine teardown.

### INV-002.4 — Clean `git status` during and after mount

Two distinct mechanisms keep the host repository clean:

- **During mount:** the managed plugin directory is excluded from the host's
  tracked file set, so `git status --porcelain` is empty while the capsule is
  active.
- **After unmount:** the preserved overlay is excluded via
  `.git/info/exclude` (`.pcapsule/`). Using the local exclude file rather than
  a tracked `.gitignore` keeps the exclusion out of the operator's committed
  history.

Both observations are required. A clean status only at teardown would permit
the agent to be steered by untracked-but-visible churn during the session.

## Enforcement

### Static policy

`policies/inv-002-overlay-unmount.rego` is evaluated with the query
`data.pcapsule.inv002.deny`. A non-empty result set is a violation. The policy
covers:

- Overlay destination resolution staying under `.pcapsule/overlay/`.
- Presence of the license header on every generated persona file.
- Plugin removal and overlay preservation across the unmount boundary.
- Clean `git status` assertions at both observation points.

### Runtime probe

`cmd/pcapsule-probe` executes scenario **JRN-001** end to end against a
throwaway repository and emits a machine-readable report. The scenario:

1. Seals a base capsule with `capsule.Init` and hashes it (`base_sha_before`).
2. Initialises a git repository with a single committed `README.md`.
3. Mounts the capsule with `mount.Mount`.
4. Asserts the plugin directory exists and `rules/AGENTS.md` carries the
   license header.
5. Asserts `git status --porcelain` is empty while mounted.
6. Sends a `PreToolUse` hook request attempting to write
   `<base>/rules/AGENTS.md` and asserts the decision is `deny`.
7. Writes an overlay file via `mcp.WriteOverlay` and asserts the returned path
   is inside `.pcapsule/overlay/` and that `base_sha_after == base_sha_before`.
8. Unmounts with `mount.Unmount(repoDir, false)`.
9. Asserts the plugin directory is gone and the overlay file survives.
10. Ensures `.pcapsule/` is present in `.git/info/exclude` and asserts
    `git status --porcelain` is empty again.

Step mapping:

| Step | Assertion |
| --- | --- |
| `s1` | Plugin present while mounted **and** license header present (INV-002.2) |
| `s2` | `PreToolUse` denies a direct write to the base capsule |
| `s3` | Overlay write succeeded, path inside overlay, base SHA unchanged (INV-002.1) |
| `s4` | Plugin removed on unmount **and** overlay preserved (INV-002.3) |
| `s5` | Git status clean while mounted **and** clean after unmount (INV-002.4) |

The scenario reports `passed: true` only when all five steps pass. Any internal
error — a failed mount, a failed unmount, a failed hash — aborts the probe with
a non-zero exit rather than reporting a soft failure, because the probe cannot
distinguish a violated invariant from an unrunnable one.

## Failure modes and remediation

| Symptom | Likely cause | Remediation |
| --- | --- | --- |
| `s3` fails, `overlay_path_inside_repo` false | Overlay path resolution does not normalise `..` segments | Fix destination resolution in `internal/mcp`; never fall back to the raw caller path. |
| `s3` fails, base SHA changed | Overlay write touched the base directory | Treat as a base-integrity incident; re-seal the base and audit the write path. |
| `s1` fails, `license_header_present` false | Persona generator dropped the header template | Restore the header in the generator; do not ship plugin files without it. |
| `s4` fails, plugin still present | Unmount teardown skipped or errored silently | Unmount must remove the plugin directory unconditionally, even when the overlay is preserved. |
| `s4` fails, overlay missing | Unmount deleted the overlay subtree | Never delete `.pcapsule/overlay/` during teardown; this is data loss. |
| `s5` fails while mounted | Plugin directory not excluded from the host file set | Add the managed plugin path to the exclusion mechanism used at mount time. |
| `s5` fails after unmount | `.pcapsule/` missing from `.git/info/exclude` | Ensure the exclusion is written as part of the mount lifecycle, not left to the operator. |

## Related

- `INV-001` — Base capsule seal and lock integrity.
- `INV-003` — Promote pipeline gating and audit.
- `policies/inv-002-overlay-unmount.rego`
- `cmd/pcapsule-probe` — JRN-001 scenario.
- `internal/mount`, `internal/mcp`, `internal/hook`.