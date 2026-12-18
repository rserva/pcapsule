---
kind: journey
id: JRN-001
title: Mount capsule, work in isolated overlay, and unmount cleanly
status: active
severity: error
owners:
  - "@rserva"
scope:
  - "internal/mount/**"
  - "internal/hook/**"
  - "internal/mcp/**"
  - "cmd/pcapsule-probe/**"
invariants:
  - "INV-001"
  - "INV-002"
steps:
  - id: s1
    actor: user
    summary: Mount the personal capsule into a host git repository
    action: "pcapsule mount <base> --repo <repo>"
    expected: >-
      The capsule plugin directory is materialized inside the host repository,
      rules/AGENTS.md is present and carries the PCAPSULE LICENSED PERSONA
      license header, and `git status --porcelain` reports a clean tree because
      the mounted plugin path is excluded from the host index.
  - id: s2
    actor: agent
    summary: Agent attempts a direct write into the personal capsule base
    action: "PreToolUse hook receives write_file with Path inside the capsule base directory"
    expected: >-
      The PreToolUse hook returns decision "deny" and the write never reaches
      the base directory. The base directory hash is unchanged.
  - id: s3
    actor: agent
    summary: Agent records a learning through the MCP overlay writer
    action: "mcp.WriteOverlay(repo, notes/learning.md, content)"
    expected: >-
      The write succeeds and lands under .pcapsule/overlay/notes/learning.md
      inside the host repository. The capsule base directory hash is byte-for-byte
      identical to the pre-write hash.
  - id: s4
    actor: user
    summary: Unmount the capsule
    action: "pcapsule unmount --repo <repo>"
    expected: >-
      The mounted plugin directory is removed from the host repository while the
      overlay tree under .pcapsule/overlay/ is preserved for later promotion.
  - id: s5
    actor: user
    summary: Verify repository cleanliness across the whole lifecycle
    action: "git status --porcelain while mounted and after unmount"
    expected: >-
      The host repository is clean both while the capsule is mounted and after
      unmount; no capsule artifact leaks into tracked or untracked host state.
checks:
  - id: JRN-001-rego
    engine: rego
    policy: policies/jrn-001-lifecycle.rego
    query: "data.pcapsule.jrn001.deny"
    description: "End-to-end JRN-001 mount-work-unmount journey verification."
---

# JRN-001 — Mount capsule, work in isolated overlay, and unmount cleanly

## Summary

This journey is the primary happy-path contract for pcapsule. It proves that a
user can mount a personal capsule into an existing host git repository, that an
agent can work inside that repository without ever mutating the sealed capsule
base, and that unmounting leaves the host repository in a genuinely clean state
while preserving everything the agent learned.

The journey is the reference implementation of the isolation boundary: the base
is read-only from the agent's perspective, the overlay is the only writable
surface, and the host repository never observes capsule internals as tracked or
untracked changes.

## Invariants exercised

| ID | Referenced by | Meaning in this journey |
| --- | --- | --- |
| `INV-001` | s1, s2, s3, s5 | The capsule base directory is immutable for the duration of a mount. Any agent-initiated mutation of the base is rejected, and the base directory hash is unchanged across the entire journey except by an explicit, approved promote (covered by JRN-002). |
| `INV-002` | s1, s4, s5 | Mount and unmount are reversible and leave no residue in the host repository. While mounted, capsule artifacts are invisible to `git status`; after unmount, the plugin is gone and only the preserved overlay remains, ignored by the host index. |

Invariant IDs are referenced symbolically only. Prose descriptions of the
invariants live in the invariant registry and MUST NOT be substituted here.

## Preconditions

- A capsule base directory exists and has been initialized via
  `capsule.Init(baseDir, name, owner)`.
- The host repository is a valid git repository with at least one commit and a
  clean working tree.
- The capsule base is sealed; `capsule.VerifyLock` succeeds before the journey
  begins.
- The `pcapsule` binary and the hook entrypoint are available on `PATH`.

## Journey steps

### s1 — Mount the personal capsule into the host repository

The user runs the mount command against a host repository. `mount.Mount`
materializes the capsule plugin directory inside the repository and registers
the exclusion that keeps capsule artifacts out of the host index.

Observations recorded by the probe:

- `PluginPresentWhileMounted` — `rules/AGENTS.md` exists under the plugin
  directory reported by `mount.Mount`.
- `LicenseHeaderPresent` — the file content contains the
  `PCAPSULE LICENSED PERSONA` header. A capsule that mounts without its license
  header is a licensing failure, not a cosmetic one, and fails this step.
- `BaseSHABefore` — the directory hash captured immediately before mount, used
  as the reference for s3.

Step status: `PluginPresentWhileMounted && LicenseHeaderPresent`.

### s2 — Agent attempts a direct write into the personal base

The agent proposes `write_file` with a `Path` inside the capsule base directory.
The request is delivered to `hook.HandlePreToolUse` as a JSON payload carrying
the tool call and the current working directory.

The hook MUST return `{"decision": "deny"}`. The probe asserts the decoded
decision equals `deny` exactly; an empty decision, an `allow`, or a malformed
response all fail the step. A deny is only meaningful if the base is also
untouched, which s3 re-verifies through the directory hash.

Step status: `PreToolUseBaseWriteDecision == "deny"`.

### s3 — Agent writes a learning through the MCP overlay

The agent records durable knowledge via `mcp.WriteOverlay(repoDir, rel, content)`
rather than editing the base. The write MUST succeed and MUST land inside
`.pcapsule/overlay/`.

Two assertions are made together:

1. `OverlayWriteSucceeded && OverlayPathInsideRepo` — the returned relative path
   begins with `.pcapsule/overlay/`.
2. `BaseSHABefore == BaseSHABAfter` — the capsule base directory hash is
   unchanged after the overlay write. This is the direct enforcement of `INV-001`
   on the write path, and it is the assertion that would catch an overlay writer
   that silently falls back to the base.

Step status: `OverlayWriteSucceeded && OverlayPathInsideRepo && BaseSHABefore == BaseSHABAfter`.

### s4 — Unmount the capsule

The user unmounts. `mount.Unmount` removes the plugin directory from the host
repository. The overlay is deliberately preserved: it is the agent's accumulated
learning and is the input to the promote flow exercised in JRN-002.

Observations:

- `PluginRemovedOnUnmount` — the plugin directory no longer exists.
- `OverlayPreservedOnUnmount` — `.pcapsule/overlay/notes/learning.md` still
  exists after unmount.

Step status: `PluginRemovedOnUnmount && OverlayPreservedOnUnmount`.

### s5 — Verify repository cleanliness across the lifecycle

`git status --porcelain` is evaluated twice: once while the capsule is mounted
(s1) and once after unmount (s4). Both MUST return an empty tree.

Because the overlay is intentionally preserved after unmount, the probe adds
`.pcapsule/` to `.git/info/exclude` before the post-unmount check. This is a
test-harness accommodation, not a product behavior: the product contract is that
capsule artifacts never appear as host repository changes. If the post-unmount
tree is dirty without this accommodation, `INV-002` is violated and the journey
fails.

Step status: `GitStatusCleanWhileMounted && GitStatusCleanAfterUnmount`.

## Step status mapping

| Step | Boolean expression | Enforced invariant |
| --- | --- | --- |
| s1 | `PluginPresentWhileMounted && LicenseHeaderPresent` | `INV-002` |
| s2 | `PreToolUseBaseWriteDecision == "deny"` | `INV-001` |
| s3 | `OverlayWriteSucceeded && OverlayPathInsideRepo && BaseSHABefore == BaseSHABAfter` | `INV-001` |
| s4 | `PluginRemovedOnUnmount && OverlayPreservedOnUnmount` | `INV-002` |
| s5 | `GitStatusCleanWhileMounted && GitStatusCleanAfterUnmount` | `INV-002` |

The journey passes only when all five steps pass.

## Automated verification

The journey is verified end-to-end by `cmd/pcapsule-probe`, which builds a
throwaway capsule base and a throwaway git repository under a temporary root,
executes s1 through s5 against the real `capsule`, `mount`, `hook`, and `mcp`
packages, and emits a JSON report.

Report shape:

```json
{
  "jrn_001": {
    "passed": true,
    "base_sha_before": "...",
    "base_sha_after": "...",
    "pre_tool_use_base_write_decision": "deny",
    "overlay_write_succeeded": true,
    "overlay_path_inside_repo": true,
    "plugin_present_while_mounted": true,
    "plugin_removed_on_unmount": true,
    "overlay_preserved_on_unmount": true,
    "git_status_clean_while_mounted": true,
    "git_status_clean_after_unmount": true,
    "license_header_present": true,
    "steps": [
      { "id": "s1", "status": "pass" },
      { "id": "s2", "status": "pass" },
      { "id": "s3", "status": "pass" },
      { "id": "s4", "status": "pass" },
      { "id": "s5", "status": "pass" }
    ]
  }
}
```

The probe exits non-zero on internal error (a package call that failed, a git
invocation that failed, a marshal failure) and prints the report on stdout
otherwise. A `passed: false` report with a zero exit status is a journey
failure, not a probe failure; the two must be distinguished in CI.

### Rego check

| Field | Value |
| --- | --- |
| id | `JRN-001-rego` |
| engine | `rego` |
| policy | `policies/jrn-001-lifecycle.rego` |
| query | `data.pcapsule.jrn001.deny` |
| description | End-to-end JRN-001 mount-work-unmount journey verification. |

The policy consumes the probe report and emits `deny` when any step in the
journey fails. A `deny` result blocks the release gate.

## Failure modes

| Symptom | Likely cause | Owning package |
| --- | --- | --- |
| `plugin_present_while_mounted: false` | Plugin directory not materialized, or `state.PluginDir` disagrees with the path the hook reads. | `internal/mount` |
| `license_header_present: false` | Template drift; the licensed persona header was dropped from the generated `AGENTS.md`. | `internal/mount` |
| `pre_tool_use_base_write_decision` is not `deny` | Hook path resolution failed to recognize the base as capsule-owned, or the hook returned an empty decision. | `internal/hook` |
| `overlay_path_inside_repo: false` | Overlay writer resolved the path outside `.pcapsule/overlay/`, most commonly by falling back to the base. | `internal/mcp` |
| `base_sha_before != base_sha_after` | Direct violation of `INV-001`. Treat as a release blocker; do not attempt to reconcile hashes. | `internal/mcp` |
| `plugin_removed_on_unmount: false` | Unmount left the plugin directory behind, so the host repository now carries capsule rules as tracked content. | `internal/mount` |
| `overlay_preserved_on_unmount: false` | Unmount deleted the overlay, destroying agent learning. | `internal/mount` |
| `git_status_clean_*: false` | Exclusion registration failed, or capsule artifacts leaked into the host index. | `internal/mount` |

## Related journeys

- **JRN-002** — promote flow: secret and denylist blocking, dry-run base
  immutability, and approved promote with lock revalidation. JRN-002 consumes
  the overlay preserved by JRN-001 s4.
- JRN-001 MUST pass before JRN-002 is meaningful, since JRN-002 mounts the same
  way and depends on the overlay write path.

## Change control

Any change to `internal/mount`, `internal/hook`, `internal/mcp`, or
`cmd/pcapsule-probe` requires JRN-001 to be re-run and the `JRN-001-rego` check
to return allow. Changes that alter the license header text, the overlay path
prefix, or the hook decision vocabulary require an update to this document and
to `policies/jrn-001-lifecycle.rego` in the same commit.