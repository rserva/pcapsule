---
kind: invariant
id: INV-004
title: Portable, credential-free, and explicitly licensed capsule manifests
status: active
severity: error
owners:
  - "@rserva"
scope:
  - "internal/capsule/**"
  - "examples/**/capsule.yaml"
invariants:
  - "INV-004 governs the capsule manifests committed to this repository — examples/**/capsule.yaml, matched by repo_config_globs — not manifests generated at runtime by capsule.Init or copied into a host repository; the licensing clauses (R1) apply to the repository example manifests, while the schema clauses (R2, R3, R4) are enforced by capsule.Validate for every manifest the module loads."
  - "Every capsule.yaml under examples/**/capsule.yaml declares a non-empty license.id and a non-empty license.owner."
  - "Every capsule.yaml under examples/**/capsule.yaml sets license.terms.allow_copy: false and license.terms.outputs_belong_to_host: true."
  - "Every capsule manifest name is a valid slug matching ^[a-z0-9][a-z0-9._-]{0,63}$ (capsule.ValidName), so no manifest name may contain slashes, '..' segments, uppercase letters, spaces, or a leading dot."
  - "Every capsule manifest is decoded with strict YAML (yaml.Decoder with KnownFields(true)); unknown fields and typos fail loudly instead of being silently ignored."
  - "Every asset path referenced by a capsule manifest (rules, skills, memory_dir) is relative and portable: no leading '/', no Windows drive letters or UNC prefixes, and no '..' segments that escape the capsule root."
  - "No capsule manifest contains credential-like tokens (AKIA, ghp_, github_pat_, sk-, -----BEGIN) in any field, including name, license, rules, skills, memory_dir, capabilities, and promote."
checks:
  - id: INV-004-rego
    engine: rego
    policy: policies/inv-004-manifest-hygiene.rego
    query: "data.pcapsule.inv004.deny"
    description: "Capsule manifests are portable, credential-free, and licensed."
---

# INV-004 — Portable, credential-free, and explicitly licensed capsule manifests

## Summary

A capsule is a portable, licensed unit of background IP: rules, skills, and memory that an
agent mounts into a host repository for the duration of an engagement. Because a capsule is
copied between machines, mounted into third-party repositories, and promoted back into a
durable base, its manifest (`capsule.yaml`) is the single most consequential file in the
`pcapsule` module.

INV-004 makes four guarantees about capsule manifests:

1. **It is licensed.** The manifest names an owner and a license, and states the default
   restrictive terms (`allow_copy: false`, `outputs_belong_to_host: true`).
2. **It is portable.** Every path it references resolves inside the capsule root on both
   Windows and POSIX, with no absolute paths, drive letters, UNC prefixes, or `..` escapes.
3. **It is credential-free.** No secret-shaped token appears anywhere in the manifest, so a
   capsule can be sealed, hashed, shared, and audited without leaking host credentials.
4. **It is well-formed.** The manifest name is a valid slug and the YAML is decoded strictly,
   so a typo in a field name is a hard error rather than a silently ignored setting.

Violation of any clause is a **blocking** finding (`severity: error`).

## Scope and applicability

INV-004 has two halves that are enforced by different mechanisms, and it is important not to
conflate them.

**Repository example manifests (the policy half).** The policy engine loads capsule manifests
through `repo_config_globs`, which matches `examples/**/capsule.yaml`. Those are the manifests
this repository commits, reviews, and ships as reference material, and they are the subject of
`INV-004-rego`. The licensing clauses (R1) — a non-empty `license.id`, a non-empty
`license.owner`, `allow_copy: false`, and `outputs_belong_to_host: true` — are asserted against
those committed example manifests. They are repository policy: an example manifest is the
template a consumer copies, so it must model the restrictive default terms rather than a
permissive one.

**Every manifest the module loads (the runtime half).** `capsule.Load` → `capsule.Validate`
runs against *any* `capsule.yaml`, including one produced by `capsule.Init` in a temporary
directory, one copied into a host repository, and one read back from a sealed base. The schema
clauses — a valid slug name (R4), strict YAML decoding (R4), relative and portable asset paths
(R2), and credential-free content (R3) — are enforced there, and `INV-004-rego` mirrors them so
a regression in either place is caught.

Manifests that `capsule.Init` generates at runtime, and the plugin-side copies that
`internal/mount` renders into `<repo>/.agents/plugins/pcapsule-<name>/`, are **out of scope**
for the R1 licensing assertions: they are derived artifacts, not committed repository config.
They inherit R1 transitively because `mount.Mount` renders the license header block from an
already-validated manifest.

## Normative requirements

Let `m` be a parsed `capsule.Manifest` (see `internal/capsule/capsule.go`).

### R1 — Licensing is explicit and non-empty

Applies to every `examples/**/capsule.yaml` matched by `repo_config_globs`, and is enforced at
runtime for every manifest the module loads.

- `m.License.ID != ""`
- `m.License.Owner != ""`
- `m.License.Terms.AllowCopy == false`
- `m.License.Terms.OutputsBelongToHost == true`

The canonical license identifier produced by `capsule.Init` is
`pcapsule-revocable-bgip-1.0`. A manifest may reference a different license id, but it must
reference one, and it must not weaken the two mandatory terms above. `allow_retain_after_unmount`,
`allow_redistribution`, and `allow_model_training` are permitted to vary; the mount-time license
header block in `internal/mount` renders them verbatim, so they must be truthful.

### R2 — Paths are relative and portable

For every entry `p` in `m.Rules`, `m.Skills`, and for `m.MemoryDir`:

- `p` must not begin with `/` or `\`.
- `p` must not match a Windows drive prefix (`^[A-Za-z]:[\\/]`) or a UNC prefix (`^\\\\`).
- Splitting `p` on `/` and `\` must yield no `..` segment, and the cleaned path must not
  escape the capsule root.
- Comparison and storage use forward slashes (`filepath.ToSlash`); on Windows, path matching
  is case-insensitive but the stored form remains slash-normalized.

`m.Version` must be `>= 1`; this is a precondition for `capsule.Validate` and is enforced
alongside R2.

Note that R2 applies to *asset* paths only. `m.Capabilities` and `m.Promote.Denylist` are
opaque identifiers, not filesystem paths, and are deliberately exempt: a denylist entry such as
`C:\acme` or `../internal` names a string to block, not a location to read.

### R3 — No credential-like tokens

No field of the manifest may contain a substring matching any of:

| Token | Meaning |
| --- | --- |
| `AKIA` | AWS access key id prefix |
| `ghp_` | GitHub personal access token |
| `github_pat_` | GitHub fine-grained PAT |
| `sk-` | OpenAI-style API secret prefix |
| `-----BEGIN` | PEM private key header |

The scan is case-sensitive and substring-based, matching the implementation in
`capsule.Validate`. It is deliberately conservative: a false positive is cheaper than a
leaked key in a sealed, hash-pinned manifest.

### R4 — Valid slug name and strict decoding

- `m.Name` must satisfy `capsule.ValidName`, i.e. match `^[a-z0-9][a-z0-9._-]{0,63}$`.
  Rejected: `x/../../../../OUTSIDE`, `../foo`, `Foo`, `.hidden`, any name containing a space,
  a slash, an uppercase letter, or a leading dot. `capsule.Init` and `capsule.Validate` both
  call `ValidName`, so a malformed name cannot be created or adopted.
- The manifest must decode with strict YAML:

  ```go
  dec := yaml.NewDecoder(bytes.NewReader(data))
  dec.KnownFields(true)
  ```

  An unknown field (a typo such as `memroy_dir`, or a field renamed upstream) is a hard error.
  Silent field dropping would let a manifest appear to configure something it does not, which
  would break the `RootHash` contract and the license header rendering at the same time.

## Rationale

- **Licensing.** Capsules carry background IP. Without a mandatory owner and license id, the
  mount-time header injected into `<pluginDir>/rules/AGENTS.md` cannot assert provenance, and
  `Unmount` cannot honestly tell the host that retained persona content is unauthorized.
  `allow_copy: false` and `outputs_belong_to_host: true` are the two terms the host runtime
  relies on; inverting them silently converts a licensed engagement into an unlicensed copy.
  Because `examples/**/capsule.yaml` is what consumers copy, the repository's own examples must
  carry the restrictive default rather than a permissive one.
- **Portability.** A capsule sealed on Windows and mounted on Linux (or vice versa) must
  resolve identically. Absolute paths and `..` escapes break `Seal`/`VerifyLock` determinism,
  break the `RootHash` contract, and — worst case — allow a manifest to point `rules` or
  `memory_dir` at files outside the capsule, which `mount.Mount` would then copy into the host
  repository's `.agents/plugins/` tree.
- **Credential hygiene.** `capsule.Seal` hashes every file in the base and `promote` appends to
  `promote.audit.jsonl`. A credential in `capsule.yaml` would be replicated into lockfiles,
  audit logs, and every mounted plugin directory. The manifest is the one place where a
  credential is trivially preventable, so it is prevented here; runtime content is covered by
  `internal/promote`'s `Scan` denylist and secret rules.
- **Slug and strict decoding.** The manifest name becomes a directory name
  (`.agents/plugins/pcapsule-<name>`) and a mount-state key. A name containing `/` or `..` is a
  path traversal primitive; an uppercase name is a case-collision hazard on Windows and macOS.
  Strict decoding exists because a manifest is a security-relevant config file: a misspelled
  key must fail loudly, not degrade into an unconfigured default.

## Enforcement

### Static (this invariant)

`INV-004-rego` evaluates every capsule manifest supplied to the policy engine — in practice the
`examples/**/capsule.yaml` files loaded via `repo_config_globs` — and emits a deny set. The
policy is expected to consume manifests in the following shape:

```json
{
  "path": "examples/acme/capsule.yaml",
  "manifest": {
    "version": 1,
    "name": "acme",
    "license": {
      "id": "pcapsule-revocable-bgip-1.0",
      "owner": "rserva",
      "terms": {
        "allow_copy": false,
        "allow_retain_after_unmount": false,
        "allow_redistribution": false,
        "allow_model_training": false,
        "outputs_belong_to_host": true
      }
    },
    "rules": ["rules/AGENTS.md"],
    "skills": ["skills"],
    "memory_dir": "memory",
    "capabilities": ["repo.read", "tests.run"],
    "promote": { "denylist": [] }
  }
}
```

Query: `data.pcapsule.inv004.deny`. A non-empty result is a violation. Each deny object should
carry `msg`, `path`, and `clause` (`R1` | `R2` | `R3` | `R4`) so remediation is mechanical.

Run locally:

```sh
opa eval -d policies/inv-004-manifest-hygiene.rego \
  -i build/manifests.json \
  "data.pcapsule.inv004.deny"
```

### Runtime (defense in depth)

The same clauses are enforced in code, so a manifest that slips past the policy still fails
closed:

- `capsule.Load` → `capsule.Validate` rejects R1/R2/R3/R4 violations before any mount, including
  the `capsule.ValidName` check on `m.Name` and strict YAML decoding with `KnownFields(true)`.
- `capsule.Init` calls `capsule.ValidName` on the requested name, so a traversal-shaped name
  (`x/../../../../OUTSIDE`) cannot be created in the first place.
- `capsule.Seal` refuses to produce a `capsule.lock.json` for an invalid manifest.
- `mount.Mount` calls `capsule.Load` first and refuses to mount an unvalidated or tampered base.
- `mount.Mount` re-checks `capsule.ValidName(m.Name)` before constructing the plugin directory,
  and renders the license header block from the validated manifest, so R1 terms are always
  visible to the host agent.

## Compliant example

```yaml
version: 1
name: acme
license:
  id: pcapsule-revocable-bgip-1.0
  owner: rserva
  terms:
    allow_copy: false
    allow_retain_after_unmount: false
    allow_redistribution: false
    allow_model_training: false
    outputs_belong_to_host: true
rules:
  - rules/AGENTS.md
skills:
  - skills
memory_dir: memory
capabilities:
  - repo.read
  - tests.run
promote:
  denylist:
    - AcmeCorp
    - internal.acme.local
```

## Non-compliant examples

```yaml
# R1 violation — no owner, copy permitted
license:
  id: ""
  owner: ""
  terms:
    allow_copy: true
    outputs_belong_to_host: false
```

```yaml
# R2 violation — absolute and escaping paths
rules:
  - /home/rserva/personal/AGENTS.md
  - C:\Users\ryans\secrets\AGENTS.md
  - ../../../etc/passwd
memory_dir: ../shared-memory
```

```yaml
# R3 violation — credential-shaped token in a manifest field
rules:
  - "rules/AKIAIOSFODNN7EXAMPLE.md"
```

```yaml
# R4 violation — invalid slug name and an unknown field
name: Acme/Corp
memroy_dir: memory
```

## Failure modes

| Symptom | Likely clause | Where it surfaces |
| --- | --- | --- |
| `capsule: license.id is required` | R1 | `capsule.Load` / `capsule.Validate` |
| `capsule: license.owner is required` | R1 | `capsule.Load` / `capsule.Validate` |
| `capsule: allow_copy must be false` | R1 | `INV-004-rego` deny set |
| `capsule: outputs_belong_to_host must be true` | R1 | `INV-004-rego` deny set |
| `capsule: path escapes capsule root` | R2 | `capsule.Validate`, `mount.Mount` |
| `capsule: manifest contains credential-like token` | R3 | `capsule.Validate`, `INV-004-rego` |
| `capsule: invalid capsule name` | R4 | `capsule.Init`, `capsule.Validate`, `mount.Mount` |
| `yaml: unmarshal errors: field memroy_dir not found in type ...` | R4 | `capsule.Load` (strict decoding) |

## Verification

```sh
go test ./internal/capsule/... ./internal/mount/... ./internal/promote/...
go run ./cmd/pcapsule-probe
```

`cmd/pcapsule-probe` exercises the runtime half of this invariant end to end: it initializes a
capsule in a temporary directory, mounts it into a temporary git repository, asserts the license
header is present in `.agents/plugins/pcapsule-<name>/rules/AGENTS.md`, asserts the base hash is
unchanged after a denied write, asserts a traversal-shaped name is rejected by `pcapsule init`,
and asserts the plugin directory is removed on unmount while the overlay survives.

## Remediation

1. Set `license.id` and `license.owner` to real values; do not leave placeholders.
2. Restore `license.terms.allow_copy: false` and `license.terms.outputs_belong_to_host: true`.
3. Rewrite every asset path as a slash-normalized path relative to the capsule root
   (`rules/AGENTS.md`, `skills`, `memory`). Never use `..`, absolute paths, or drive letters.
   Denylist entries are exempt — they are strings to block, not paths to resolve.
4. Remove any credential-shaped token. If a real secret was committed, rotate it — deleting it
   from the manifest does not un-leak it, and `capsule.lock.json` history may retain the hash.
5. Rename the capsule to a valid slug (`^[a-z0-9][a-z0-9._-]{0,63}$`) and fix any misspelled
   keys; strict decoding will reject the file until both are correct.
6. Re-seal the capsule (`capsule.Seal`) so `capsule.lock.json` reflects the corrected manifest,
   then re-run `INV-004-rego`.

## Related

- `internal/capsule` — `Init`, `Load`, `Validate`, `ValidName`, `Seal`, `VerifyLock`, `ComputeDirHash`
- `internal/mount` — license header block rendered into `<pluginDir>/rules/AGENTS.md`
- `internal/promote` — runtime secret and denylist scanning of promoted overlay content
- `policies/inv-004-manifest-hygiene.rego` — the policy implementing this invariant
- `cmd/pcapsule-probe` — deterministic end-to-end evidence for `jrn_001` and `jrn_002`