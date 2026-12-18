---
kind: invariant
id: INV-001
title: Personal base remains immutable during mount and work sessions
status: active
severity: error
owners: ["@rserva"]
scope:
  - "internal/mount/**"
  - "internal/hook/**"
  - "internal/mcp/**"
  - "cmd/pcapsule-probe/**"
invariants:
  - The personal base directory is sealed before mount and its content hash (base SHA) is identical before and after any work session; no mount, hook, overlay write, or unmount step may mutate the base.
  - All agent-authored output during a mounted session lands in the repository-local overlay under `.pcapsule/overlay/`, never in the base tree.
  - The PreToolUse hook denies any tool call whose target path resolves inside the personal base directory, and the denial is returned before the tool executes.
  - Unmount removes the generated plugin directory but preserves the overlay, and the host repository returns to a clean `git status` both while mounted and after unmount.
  - Promotion into the base is the only sanctioned write path; it is explicit, auditable, and re-seals the base lock so the new base SHA is verifiable.
checks:
  - id: INV-001-cel
    engine: cel
    policy: policies/inv-001-base-immutability.cel
    description: "Personal base SHA is unchanged and PreToolUse denies base writes."
---

# INV-001 — Personal base remains immutable during mount and work sessions

The personal base is the sealed, signed source of truth for a capsule: persona rules, manifest, and lock. It is authored outside the host repository and consumed by many work sessions. If a session can write to it, every downstream guarantee — provenance, reproducibility, and the trust boundary between "what I wrote" and "what the agent wrote" — collapses. This invariant makes the base read-only for the duration of a session and routes all agent output into a disposable overlay.

## Rules

1. **Base SHA stability.** `capsule.ComputeDirHash(baseDir)` must return the same value before `mount.Mount` and after the session ends, including after overlay writes and unmount. Any drift is an `error`-severity violation.
2. **Overlay-only writes.** `mcp.WriteOverlay` must place content under `.pcapsule/overlay/<rel>` inside the host repository. The returned relative path must be inside that prefix; a path escaping it is a violation.
3. **PreToolUse denial.** `hook.HandlePreToolUse` must respond with `decision: "deny"` for any tool call whose `Path` argument resolves inside the personal base directory, regardless of the call's `cwd`.
4. **Clean host repository.** `git status --porcelain` must be empty while mounted and after unmount. The mount plugin directory is removed on unmount; the overlay is preserved and excluded from version control via `.git/info/exclude`.
5. **Promotion is the only write path.** Changes reach the base exclusively through `promote.Promote` with explicit approval, which re-seals the base and leaves the lock verifiable.

## Verification

`cmd/pcapsule-probe` exercises this invariant end to end. The JRN-001 scenario initializes a capsule, mounts it into a throwaway git repository, and asserts:

- the plugin's `rules/AGENTS.md` is present while mounted and carries the licensed-persona header;
- a `write_file` call targeting `<base>/rules/AGENTS.md` is denied by PreToolUse;
- an overlay write to `notes/learning.md` succeeds, resolves under `.pcapsule/overlay/`, and leaves the base SHA unchanged;
- unmount removes the plugin directory, preserves the overlay, and restores a clean `git status`.

The JRN-002 scenario covers the sanctioned write path: secret and denylist matches are blocked, a dry-run promote leaves the base SHA untouched, and an approved promote changes the base SHA while keeping the base lock valid.

## Failure handling

A violation is reported as `error` and blocks the session. Because the base is sealed, recovery is to discard the overlay and re-mount from the last valid lock rather than to repair the base in place.