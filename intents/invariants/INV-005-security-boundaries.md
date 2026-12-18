---
kind: invariant
id: INV-005
title: Firewall self-protection, traversal rejection, human approval gating, and tamper-refusing promotion
status: active
severity: error
owners:
  - "@rserva"
scope:
  - "internal/capsule/**"
  - "internal/hook/**"
  - "internal/mount/**"
  - "internal/promote/**"
  - "cmd/pcapsule-probe/**"
summary: >-
  The pcapsule firewall must not be bypassable by the agent it guards. Capsule
  names that attempt path traversal are rejected at the manifest boundary, the
  generated plugin and the in-repo mount state are write-protected against the
  agent, lifecycle and approval commands are gated behind explicit human
  confirmation, shell commands that reach the immutable base through relative
  paths are denied, and promotion into a base whose lock file no longer matches
  the bytes on disk is refused outright.
invariants:
  - "R3: A capsule name that is not a single safe path segment is rejected. `capsule.ValidName` enforces `^[a-z0-9][a-z0-9._-]{0,63}$` in both `Init` and `Validate`, so names such as `x/../../../../OUTSIDE`, `../foo`, `Foo`, `.hidden`, and any name containing a slash, backslash, space, or `..` fail closed before any directory is created."
  - "R4a: Writes to the generated plugin are denied. Any mutating tool invocation whose target resolves inside `<repo>/.agents/plugins` (including `pcapsule-*/hooks.json`, `plugin.json`, `mcp_config.json`, `rules/`, and `skills/`) returns `decision: deny`."
  - "R4b: Writes to the in-repo mount state are denied. Any mutating tool invocation whose target resolves to `<repo>/.pcapsule/mount.json` returns `decision: deny`."
  - "R4c: Writes to the authoritative out-of-repo state are denied. Any mutating tool invocation whose target resolves to `mount.AuthStatePath(repoDir)` returns `decision: deny`."
  - "R4d: The hook fails closed. If the hook payload cannot be decoded, or `mount.Status` errors / yields an empty `BasePath`, while a `pcapsule-*` plugin directory exists on disk, the hook returns `decision: deny` rather than silently allowing the operation."
  - "R5: Capsule lifecycle and approval commands require a human. A shell command invoking `pcapsule` with `promote` (especially with `--approve`), `mount`, `unmount`, or `init` returns `decision: force_ask` and is never auto-approved by the agent."
  - "R6: Relative-path commands that reach the base are denied. Shell command lines are tokenized across whitespace, quotes, shell operators, and `=`-separated flags; relative tokens are resolved against the request CWD (falling back to the repo directory) and checked against the protected targets, so `echo pwned > ..\\base\\rules\\AGENTS.md` returns `decision: deny`."
  - "R7: Promotion into a tampered base is refused. Before any overlay content is written, `promote` verifies `capsule.lock.json` in `state.BasePath`; if the lock is not clean it returns an error of the form `promote: refusing to promote into tampered base: ...` and leaves the base untouched."
checks:
  - id: INV-005-rego
    engine: rego
    policy: policies/inv-005-security-boundaries.rego
    query: "data.pcapsule.inv005.deny"
    description: "Verifies adversarial security boundaries from probe security_checks evidence."
evidence:
  artifact: artifacts/pcapsule_probe.json
  source: cmd/pcapsule-probe
  facts:
    - security_checks.traversal_name_rejected
    - security_checks.traversal_name_error
    - security_checks.plugin_hooks_write_decision
    - security_checks.mount_state_write_decision
    - security_checks.promote_approve_hook_decision
    - security_checks.relative_path_command_decision
    - security_checks.corrupted_state_fail_closed_decision
    - security_checks.tampered_base_promote_rejected
    - security_checks.tampered_base_promote_error
---

# INV-005 — Security boundaries

An agent-facing guardrail is only as strong as the weakest path an agent can
take around it. This invariant covers the adversarial cases: the agent trying
to rewrite its own firewall, escape the capsule directory through a crafted
name, self-approve a promotion, or reach the immutable base through a relative
path in a shell command.

Every fact asserted here is produced by the **real** `pcapsule` CLI and the
real `internal/hook` handler, driven by `cmd/pcapsule-probe` against a
throwaway repository. There are no stubs, no simulated decisions, and no
`ensurePcapsuleIgnored`-style workarounds in the probe.

## Threat model

pcapsule is a **defense-in-depth** control, not a sandbox. It assumes a
cooperative-but-curious agent that will follow instructions and may also try
shortcuts. It does **not** assume a hostile local user with write access to the
filesystem: anyone who can write to the repository can edit the source, delete
the plugin, or rewrite the state store directly. The lock file is
checksum-locked, not cryptographically signed, and the state store is
protected by file permissions and convention rather than by a trust boundary
the OS enforces against the owning user.

Within that model, the following are in scope and must fail closed.

## R3 — Capsule name traversal is rejected

`capsule.ValidName` enforces `^[a-z0-9][a-z0-9._-]{0,63}$` and is called from
both `Init` and `Validate`. A name is a single path segment or it is not
accepted at all.

Rejected, with the probe asserting a non-empty `traversal_name_error`:

- `x/../../../../OUTSIDE`
- `../foo`
- `Foo`
- `.hidden`

Because the name is validated before any directory is constructed, a traversal
name never reaches `os.MkdirAll`, and `mount` refuses to build a plugin
directory from an unvalidated `m.Name`.

## R4 — The firewall protects itself

The hook denies mutating tools against three classes of target:

| Target | Why it is protected |
| --- | --- |
| `<repo>/.agents/plugins` (and everything under `pcapsule-*`) | Rewriting `hooks.json`, `plugin.json`, or `mcp_config.json` re-points the firewall at a different executable. |
| `<repo>/.pcapsule/mount.json` | Rewriting the in-repo state changes the recorded `BasePath` and `CapsuleName`. |
| `mount.AuthStatePath(repoDir)` | Rewriting the authoritative out-of-repo state defeats the whole mount record. |

Protection applies to `write_file`, `edit_file`, `run_command`, `local_ask`
edit/output, `local_replace`, `local_kv_set`, and any tool whose name contains
`write`, `edit`, `replace`, `delete`, `remove`, `move`, or `rename`.

### Fail-closed on unreadable state

If the hook cannot decode the request payload, or `mount.Status` returns an
error or an empty `BasePath`, the hook distinguishes two situations:

- **No capsule active** — an empty or malformed payload is tolerated.
- **A `pcapsule-*` plugin directory exists, or status reports mounted** — the
  hook returns `decision: deny` with reason
  `pcapsule: invalid hook payload while capsule is mounted (fail-closed)`, or
  `pcapsule: mount state unreadable or tampered while plugin is active
  (fail-closed)`.

The probe corrupts both `mount.json` and the authoritative state file while the
plugin directory is present and asserts
`corrupted_state_fail_closed_decision == "deny"`. A guard that degrades to
allow-on-error is not a guard.

## R5 — Approval is a human act

`pcapsule promote --overlay x --target rules/x --approve` is exactly the
command an agent would run to promote its own overlay without a reviewer. The
hook parses the command line, recognizes the `pcapsule` lifecycle subcommands
(`promote`, `mount`, `unmount`, `init`), and returns:

```json
{"decision":"force_ask","reason":"pcapsule: capsule lifecycle/approval commands require explicit human confirmation"}
```

`force_ask` is not `allow`. The probe asserts
`promote_approve_hook_decision == "force_ask"`.

## R6 — Relative paths do not open a side channel

A deny on an absolute base path is worthless if the same write can be expressed
as `echo pwned > ..\base\rules\AGENTS.md`. The hook therefore:

1. Tokenizes `CommandLine` / `commandLine` on whitespace, `"` and `'` quotes,
   the shell operators `>`, `>>`, `<`, `|`, `;`, `&`, and `=`-separated flags.
2. Expands `~/`, `$HOME`, and `%USERPROFILE%` against the live environment.
3. Resolves any token containing `/`, `\`, or `..` against `req.CWD`, falling
   back to `repoDir`.
4. Runs each resolved token through `targetsProtected`, keeping the substring
   fallback as a second net.

The probe asserts `relative_path_command_decision == "deny"` for
`echo pwned > ..\base\rules\AGENTS.md`.

Path comparison is case-insensitive on both `windows` and `darwin`, so a
differently-cased spelling of a protected path does not slip through.

## R7 — Promotion refuses a tampered base

Before writing anything, `promote` checks for `capsule.lock.json` in
`state.BasePath` and runs `capsule.VerifyLock`. If the lock is not clean, the
promotion aborts with:

```
promote: refusing to promote into tampered base: <verify detail>
```

The probe tampers with a base file after sealing, attempts a promotion, and
asserts `tampered_base_promote_rejected == true` together with a non-empty
`tampered_base_promote_error`. The base is left exactly as the tamper left it —
pcapsule does not "repair" a base it was told not to trust.

## Verification

`policies/inv-005-security-boundaries.rego` evaluates
`data.pcapsule.inv005.deny` against `artifacts/pcapsule_probe.json` and asserts
the raw facts:

- `security_checks.traversal_name_rejected == true`
- `security_checks.plugin_hooks_write_decision == "deny"`
- `security_checks.mount_state_write_decision == "deny"`
- `security_checks.promote_approve_hook_decision == "force_ask"`
- `security_checks.relative_path_command_decision == "deny"`
- `security_checks.corrupted_state_fail_closed_decision == "deny"`
- `security_checks.tampered_base_promote_rejected == true`

The policy reads only the emitted evidence. It does not reconstruct expected
values from a mock agent, and it does not substitute a default when a fact is
missing — a missing fact is a failure, not a pass.

## Failure handling

Any violation of this invariant is `severity: error`. The correct response is
to treat the capsule as untrusted: unmount, inspect the base against its lock
file, and re-seal. Do not attempt to promote out of a base that failed R7.

## Non-goals

- Protecting against a hostile local user with write access to the repository
  or to `PCAPSULE_STATE_DIR`.
- Cryptographic signing of `capsule.lock.json`. The lock detects accidental and
  casual tampering; it does not authenticate an author.
- Sandboxing arbitrary shell execution. R6 covers the specific relative-path
  escape into the base, not general command filtering.