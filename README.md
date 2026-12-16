# pcapsule

**Portable, licensed, boundary-enforced coding personas.**

`pcapsule` packages an agent's rules, skills, memory, and persona into a single directory (a *capsule*), mounts it into a work repository as a throwaway Antigravity plugin, and enforces a read-only boundary between your personal base and the work repo. Work product can flow back into your base only through an audited, leak-scanned promotion step.

- Module: `github.com/rserva/pcapsule`
- Go 1.24 · single external dependency: `gopkg.in/yaml.v3`
- Windows & POSIX

---

## Why

A coding persona is background IP: the rules you wrote, the heuristics you collected, the skills you tuned. Copying it into client repos leaks it. Committing it pollutes their tree. Retaining it after an engagement ends is a licensing problem.

pcapsule targets three properties:

1. **Portable** — the whole persona is one directory you can carry between machines and repos.
2. **Licensed** — every mount stamps the persona with an explicit background-IP license header, and every promotion is recorded in an append-only audit log.
3. **Boundary-enforced** — while a capsule is mounted, the agent's own tool calls that target your base are denied by a `PreToolUse` hook. The boundary is *explicit, auditable, and hard to cross by accident* — it is a guardrail in the agent tool layer, not a hostile-environment sandbox.

---

## Threat model

pcapsule is a **guardrail for an agent operating inside a repository**, not a security boundary against an attacker.

### What it defends against

| Threat | Mechanism |
|---|---|
| Agent writes into the personal base while mounted | `PreToolUse` hook denies mutating tools whose target resolves inside `state.BasePath`, `<repo>/.pcapsule/mount.json`, `<repo>/.agents/plugins/pcapsule-*`, or the authoritative out-of-repo mount state file |
| Agent shells out around the file tools | `run_command` command lines are tokenized (quotes, `>` `>>` `<` `|` `;` `&`, `=` flags), `~`/`$HOME`/`%USERPROFILE%` expanded, relative tokens resolved against the tool CWD, then checked against the same protected targets |
| Agent silently approves its own promotion | `pcapsule promote --approve`, `mount`, `unmount`, and `init` invoked from a shell command return `force_ask`, requiring explicit human confirmation |
| Agent escapes the overlay via `..` or absolute paths | MCP read/write paths are confined; capsule names must match `^[a-z0-9][a-z0-9._-]{0,63}$`, so `x/../../../../OUTSIDE`, `../foo`, `Foo`, and `.hidden` are rejected |
| Agent writes through a symlink inside the overlay | `WriteOverlay` `Lstat`s the final path and refuses symlinks |
| Silent drift or typo in the manifest | `capsule.yaml` is decoded with `KnownFields(true)`; unknown fields fail loudly |
| Tampered or unsealed base being promoted into | `promote` requires `capsule.lock.json`, verifies it (plus `state.BaseSHA256`) before reading/writing, and refuses a missing or dirty lock; `promote.audit.jsonl` and `.git/` cannot be overwritten via `--target` |
| Secret / denylist leakage across the boundary | Leak scan runs on the promoted content **and** on `--note`; findings are redacted in output and audit |
| Malformed or truncated hook payloads | Fail-closed: if a capsule plugin or mount is active and the payload cannot be decoded, or the mount state is unreadable, the hook returns `deny` |
| Persona files polluting the client's git tree | Managed `# BEGIN pcapsule` … `# END pcapsule` block in the repo's `info/exclude` (worktree- and submodule-aware) |

### What it does **not** defend against

- **A determined user or a compromised host.** Anyone with a shell can edit files directly, set `PCAPSULE_STATE_DIR`, or delete `.agents/plugins/pcapsule-*`. The hook constrains the *agent's tool calls*, not the OS.
- **Cryptographic authenticity.** `capsule.lock.json` is **checksum-locked with SHA-256, not cryptographically signed**. It detects accidental or opportunistic drift; it does not prove who wrote a file, and an attacker who can edit the base can recompute the lock.
- **Exfiltration through allowed channels.** Content the agent is permitted to read can still be pasted elsewhere. The leak scan only gates the *promotion* path.
- **License enforcement.** The license header and `promote.audit.jsonl` make retention and transfer *visible and auditable*; revocation is operational (unmount), not legal or technical.

If you need any of the above, use filesystem permissions, a signed artifact store, or a sandboxed runner in addition to pcapsule.

---

## Architecture

```
┌─────────────────────────────┐         ┌──────────────────────────────────────────┐
│  Personal Base (read-only)  │         │  Work Repo                               │
│  ~/pcapsule/base            │         │  ~/work/acme                            │
│                             │  mount  │                                          │
│  capsule.yaml               │────────▶│  .agents/plugins/pcapsule-<name>/        │
│  capsule.lock.json          │         │    plugin.json  hooks.json              │
│  rules/AGENTS.md            │         │    mcp_config.json                      │
│  skills/<skill>/SKILL.md    │         │    rules/AGENTS.md   (license header)   │
│  memory/heuristics.md       │         │    skills/<skill>/SKILL.md              │
│  promote.audit.jsonl        │         │  .pcapsule/                             │
│                             │◀────────│    mount.json                           │
└─────────────────────────────┘ promote │    overlay/    ← agent writes here      │
        (Seal → RootHash)               └──────────────────────────────────────────┘
```

**Three moving parts:**

| Component | Role |
|---|---|
| **Personal Base** | The source of truth. Sealed with `capsule.lock.json` (SHA-256 per file + a deterministic `root_hash`). Drift is *detectable*, not prevented. |
| **Work Overlay** | `<repo>/.pcapsule/overlay/` — the writable surface for the agent. Excluded from git via a managed `# BEGIN pcapsule` block in the repo's `info/exclude`, so `git status --porcelain` stays clean while mounted and after unmount. |
| **Antigravity adapter** | A generated plugin dir (`plugin.json`, `hooks.json`, `mcp_config.json`, `rules/`, `skills/`) plus an MCP server exposing the base and overlay. |

### Enforcement

`hooks.json` registers a `pcapsule-firewall` hook:

- **`PreToolUse`** (matcher `*`) — the hook inspects **every** tool call except an explicit read-only allow-list. It denies mutating tools and shell commands when any argument or resolved target touches `BasePath`, `mount.json`, generated plugin files (including via symlinks or destructive ancestor operations like `rm -rf .agents`), and returns `force_ask` for capsule lifecycle/approval commands run from a shell (including leading `--repo`, chained commands, and quoted subshells).
- **`SessionStart`** — injects a system message announcing the active persona, its owner, license, and the overlay path.

Protected targets:

- `state.BasePath` (the personal base)
- `<repo>/.pcapsule/mount.json`
- `<repo>/.agents/plugins/pcapsule-*` (including `hooks.json`, `plugin.json`, `mcp_config.json`, `rules/`, `skills/`)
- the authoritative out-of-repo mount state file (see below)

The MCP server (`pcapsule mcp`) exposes `pcapsule_read_base`, `pcapsule_read_overlay`, `pcapsule_write_overlay`, `pcapsule_list_overlay`, and a `ping` method. All paths are confined — `..`, absolute escapes, and symlink escapes are rejected. `capsule.lock.json`, `promote.audit.jsonl`, and anything under `.git` are blocked case-insensitively and post-symlink-resolution through the base tool.

---

## Revocable Background-IP License

`capsule.yaml` carries the license. The default ID is `pcapsule-revocable-bgip-1.0`.

```yaml
license:
  id: pcapsule-revocable-bgip-1.0
  owner: you
  terms:
    allow_copy: false
    allow_retain_after_unmount: false
    allow_redistribution: false
    allow_model_training: false
    outputs_belong_to_host: true
```

Every generated `rules/AGENTS.md` is prefixed with a machine- and human-readable header:

```
<!-- PCAPSULE LICENSED PERSONA | owner: you | license: pcapsule-revocable-bgip-1.0 | allow_copy: false | allow_retain_after_unmount: false | outputs_belong_to_host: true -->
> Background IP of you (pcapsule-revocable-bgip-1.0). Licensed for active engagement only; do not copy, commit, or retain after unmount.
```

`outputs_belong_to_host: true` is the concession that makes this workable: work product produced *in* the repo belongs to the repo owner. What stays yours is the persona that produced it.

**Revocation** is operational, not legal: unmount removes the plugin dir, and the base's `root_hash` records what the persona was at mount time. `promote.audit.jsonl` records every promotion that crossed the boundary (with the source repo stored as a SHA-256 prefix, not a raw client path).

---

## Quickstart

```bash
go install github.com/rserva/pcapsule/cmd/pcapsule@latest
```

### 1. Create a persona

```bash
pcapsule init --dir ~/pcapsule/base --name my-persona --owner you
```

`--owner` is **required** — `init` fails with `--owner is required` if it is empty, because the license header is meaningless without it. `--name` must match `^[a-z0-9][a-z0-9._-]{0,63}$` (lowercase, no slashes, no `..`, no leading dot).

Scaffolds `rules/AGENTS.md`, `skills/default/SKILL.md`, `memory/heuristics.md`, `capsule.yaml`, then seals the base.

### 2. Mount it into a work repo

```bash
cd ~/work/acme
pcapsule mount --base ~/pcapsule/base
```

Verifies the base lock (refuses to mount a tampered base), stages the plugin dir in a temp directory and renames it into place, writes the git-exclude block, and records mount state.

Mounting over an existing mount is refused:

```
capsule "my-persona" already mounted at /home/you/work/acme (pass --replace to replace)
```

Use `--replace` to unmount the existing capsule first and mount the new one.

### 3. Work

The agent reads the base through MCP and writes only to `.pcapsule/overlay/`. Direct writes to the base, to the generated plugin, and to the mount state are denied by the firewall.

### 4. Promote what's worth keeping

```bash
# Dry run — scans, prints a diff preview, changes nothing
pcapsule promote --overlay notes/wrap-errors.md --target memory/heuristics.md

# Apply
pcapsule promote --overlay notes/wrap-errors.md --target memory/heuristics.md --approve --note "error wrapping heuristic"

# Overwrite an existing target
pcapsule promote --overlay notes/wrap-errors.md --target memory/heuristics.md --approve --force

# Append instead of replacing
pcapsule promote --overlay notes/wrap-errors.md --target memory/heuristics.md --approve --append
```

Promotion runs a leak scan first. If **any** finding matches, promotion is blocked — `--approve` will not override it. The `--note` text is scanned too. Promotion also refuses to write into a base whose `capsule.lock.json` no longer verifies.

If the target already exists and neither `--force` nor `--append` is given, `--approve` fails rather than silently overwriting:

```
promote: target "memory/heuristics.md" already exists (use --force to overwrite or --append to append)
```

Scanned rules:

| Rule | Pattern |
|---|---|
| `aws-access-key` | `AKIA[0-9A-Z]{16}` |
| `github-token` | `ghp_…` / `github_pat_…` |
| `api-secret-prefix` | `sk-…` |
| `private-key` | `-----BEGIN … PRIVATE KEY-----` |
| `jwt` | `eyJ…​.eyJ…​.signature` |
| `slack-token` | `xox[baprs]-…` |
| `google-api-key` | `AIza` + 35 chars |
| `stripe-key` | `(sk\|rk)_(live\|test)_…` |
| `connection-string` | `postgres\|mysql\|mongodb[+srv]\|redis://user:pass@` |
| `credential-assignment` | `password`/`api_key`/`secret`/`token` assigned a **literal** value of 8+ chars — `token = getToken()` does not match |
| `denylist` | normalized substring match against `promote.denylist` in `capsule.yaml` (spaces, `-`, `_`, `.` stripped and case-folded, so `Acme Corp` matches `acme-corp`) |

Matched secrets are **redacted** in findings and in the audit log (`abcd…wxyz`, or `[REDACTED]` for short matches); denylist findings record the denylist term, not the surrounding line.

Clean promotions write the file atomically, re-seal the base (rolling back the write if re-sealing fails), and append a JSON line to `<base>/promote.audit.jsonl`.

### 5. Unmount

```bash
pcapsule unmount --repo ~/work/acme            # keep overlay for review
pcapsule unmount --repo ~/work/acme --purge    # remove .pcapsule/ entirely
```

Unmount removes only the plugin dir it can prove is `<repo>/.agents/plugins/pcapsule-<valid-name>`; a tampered or path-like `capsule_name` in the state file is refused rather than `RemoveAll`'d. With the overlay preserved, the managed exclude block is rewritten to keep `.pcapsule/` ignored so `git status --porcelain` stays clean.

### Other commands

```bash
pcapsule status --repo ~/work/acme   # mount state, base hash, license, paths
pcapsule mcp --repo ~/work/acme      # run the MCP server on stdio
pcapsule version                     # pcapsule v0.1.0
pcapsule help
```

All subcommands accept `--repo <dir>` before or after the subcommand (defaults to the current directory).

---

## Capsule layout

```
base/
├── capsule.yaml          # manifest: name, license, rules, skills, memory_dir, capabilities, promote.denylist
├── capsule.lock.json     # seal: per-file sha256 + root_hash
├── promote.audit.jsonl   # append-only promotion log
├── rules/AGENTS.md
├── skills/<skill>/SKILL.md
└── memory/heuristics.md
```

The manifest is validated on load: version, name, license ID and owner must be non-empty; `rules`, `skills`, and `memory_dir` must be relative and must not escape the base; unknown YAML keys are rejected; and no field may contain credential-like strings (`AKIA`, `ghp_`, `github_pat_`, `sk-`, `-----BEGIN`). `promote.denylist` entries are *not* path-validated, so terms like `C:\acme` or `../internal` are allowed.

`Seal` and `VerifyLock` hash every file under the base except `.git` directories; `capsule.lock.json` and `promote.audit.jsonl` are skipped only at the capsule root, so a nested `rules/capsule.lock.json` is still hashed.

---

## Mount state & `PCAPSULE_STATE_DIR`

Mount state is written in two places:

1. **Authoritative** — an out-of-repo file at
   `$PCAPSULE_STATE_DIR/<sha256(absRepo)[:16]>.json`, or
   `~/.pcapsule/mounts/<sha256(absRepo)[:16]>.json` when `PCAPSULE_STATE_DIR` is unset.
   The key is the SHA-256 of the slash-normalized absolute repo path (case-folded on Windows and macOS for stability).
2. **Informational** — `<repo>/.pcapsule/mount.json`, for human inspection and portability.

`pcapsule status` and the hook read the authoritative file first and fall back to the in-repo copy only if it is missing. Setting `PCAPSULE_STATE_DIR` is the supported way to relocate state (CI, ephemeral sandboxes, tests):

```bash
export PCAPSULE_STATE_DIR=/tmp/pcapsule-state
pcapsule mount --base ~/pcapsule/base
```

Both files are written atomically (temp file in the target directory, sync, rename).

---

## Verification

pcapsule ships a deterministic end-to-end probe:

```bash
go run ./cmd/pcapsule-probe
```

The probe builds the **real** `pcapsule` binary into a temp directory, points `PCAPSULE_STATE_DIR` at a temp state dir, creates a throwaway git repo, and drives the real CLI and `go` subprocesses. There are no stubs, no in-process fakes, and no "make it ignored" workarounds — the git-exclude behaviour under test is the one that ships.

It writes `artifacts/pcapsule_probe.json` containing **raw facts**, not verdicts:

```json
{
  "jrn_001": {
    "base_sha_before": "…",
    "base_sha_after": "…",
    "pre_tool_use_base_write_decision": "deny",
    "overlay_write_path": ".pcapsule/overlay/notes/learning.md",
    "license_header_present": true,
    "plugin_present_while_mounted": true,
    "plugin_removed_on_unmount": true,
    "overlay_preserved_on_unmount": true,
    "git_status_while_mounted": "",
    "git_status_after_unmount": "",
    "steps": [{"id": "s1", "status": "pass"}]
  },
  "jrn_002": {
    "base_sha_before": "…",
    "dry_run_base_sha": "…",
    "approved_base_sha": "…",
    "secret_findings": [{"rule": "aws-access-key", "match": "AKIA…MPLE"}],
    "denylist_findings": [{"rule": "denylist", "match": "AcmeCorp"}],
    "cli_promote_cwd_exit_code": 0,
    "base_lock_valid_after_promote": true,
    "steps": [{"id": "s1", "status": "pass"}]
  },
  "security_checks": {
    "traversal_name_rejected": true,
    "traversal_name_error": "…",
    "plugin_hooks_write_decision": "deny",
    "mount_state_write_decision": "deny",
    "promote_approve_hook_decision": "force_ask",
    "promote_repo_flag_approve_decision": "force_ask",
    "relative_path_command_decision": "deny",
    "ancestor_delete_decision": "deny",
    "corrupted_state_fail_closed_decision": "deny",
    "tampered_base_promote_rejected": true,
    "tampered_base_promote_error": "…"
  }
}
```

Note `cli_promote_cwd_exit_code`: the probe runs `pcapsule promote …` from inside the repo **without** `--repo`, so the default-repo resolution path is exercised rather than bypassed.

### With IntentGuard

The probe emits facts; IntentGuard policies decide. Nothing in the policy layer re-implements pcapsule logic or trusts a self-reported `passed` flag.

| Policy | Asserts |
|---|---|
| `policies/inv-001-base-immutability.cel` | `base_sha_before != ""`, `base_sha_before == base_sha_after`, `pre_tool_use_base_write_decision == "deny"`, and every `go test -json` event has `Action != "fail"` |
| `policies/inv-002-overlay-unmount.rego` | `overlay_write_path` starts with `.pcapsule/overlay/`, both git-status facts are `""`, license header present, plugin present while mounted, removed on unmount, overlay preserved |
| `policies/inv-003-promote-gate.rego` | secret and denylist findings exist, no finding contains the raw `AKIAIOSFODNN7EXAMPLE` string (redaction actually happened), dry run left the base hash unchanged, approved promote changed it, lock still verifies, CLI-from-CWD exited 0 |
| `policies/inv-004-manifest-hygiene.rego` | repository/example manifests under `examples/**/capsule.yaml` stay portable and licensed |
| `policies/inv-005-security-boundaries.rego` | every `security_checks` fact above holds |
| `policies/jrn-001-lifecycle.rego` | both git-status facts are `""` and all five lifecycle steps pass |
| `policies/jrn-002-promote.rego` | promotion journey facts hold; a missing `jrn_002` fails the policy rather than defaulting to pass |

Unit tests are consumed the same way: run `go test -json ./...` and attach the event stream. The CEL policy above requires that no event carries `Action: "fail"`, so a green claim must be backed by the actual test output.

```bash
go test -count=1 -json ./... > artifacts/tests/go_test.json
go run ./cmd/pcapsule-probe          # writes artifacts/pcapsule_probe.json
```

Run both as part of your intent gate and attach the results. The boundary is then *demonstrated*, not asserted.

---

## Package map

| Package | Purpose |
|---|---|
| `internal/capsule` | Manifest, name/path validation, seal/verify, deterministic `root_hash`, atomic writes |
| `internal/mount` | Mount/unmount lifecycle, transactional plugin generation, authoritative state store, git-exclude management |
| `internal/promote` | Leak scanning, redaction, confinement, audited promotion with overwrite protection |
| `internal/hook` | `PreToolUse` firewall (fail-closed) and `SessionStart` injection |
| `internal/mcp` | Base/overlay read-write tools over JSON-RPC 2.0 |
| `cmd/pcapsule` | CLI |
| `cmd/pcapsule-probe` | Deterministic verification harness (builds and drives the real binary) |

---

## Limitations

- SHA-256 checksums detect drift; they do not authenticate authorship.
- The firewall constrains agent tool calls, not processes with shell access.
- `force_ask` depends on the host agent honouring hook decisions.
- The license is a header plus an audit trail, not an enforcement mechanism.

Read the [Threat Model](#threat-model) before relying on pcapsule in a hostile environment.