---
name: intent-review
description: Run an Independent Intent Review in Antigravity. Loads active intent documents from intents/invariants/*.md and intents/journeys/*.md, executes intentguard verify --probes, delegates engine: agent checks to an isolated research subagent that never sees the implementing agent's reasoning, returns structured pass/fail/escalate findings with exact file/line/evidence, and routes any required intent or policy change through a human escalation proposal.
---

# IntentGuard — Independent Intent Review

Use this skill whenever a change has been implemented (or is about to be merged) and you must determine whether the implementation actually satisfies the **declared intents** — not whether it "looks correct."

The review is **independent by construction**: the reviewer must not inherit the implementer's assumptions.

---

## 0. Non-negotiable rules

1. **Never trust the conversation.** Do not reuse the implementing agent's reasoning, plan, tool output, or "I already verified this" claims as evidence.
2. **Never edit an intent, invariant, journey, CEL policy, or Rego policy to make a check pass.** Those are protected paths. Changes to them require a human-approved escalation proposal (Section 5).
3. **Every finding must cite a real file, a real line, and real evidence.** A finding without a citation is not a finding — it is a guess.
4. **Ambiguity is `escalate`, not `pass`.** If the evidence does not settle the question, say so.
5. **Windows paths are normalized.** All cited paths use forward slashes (`intents/invariants/no-secrets.md`), never backslashes.

---

## 1. Preflight

Confirm the toolchain and that the intent lockfile has not been tampered with.

```bash
intentguard list
intentguard check-lock
```

- `check-lock` exit `0` → lockfile matches on-disk hashes. Continue.
- `check-lock` exit `2` → **STOP.** `intent.lock.json` does not match the protected files. Report tamper, do not review, and ask a human to re-run `intentguard lock --approver <name> --reason <msg>` after confirming the change is legitimate.

Read `intentguard.yaml` for the configured `intents_dir`, `lockfile`, `proposals_dir`, `audit_log`, and `evidence` probe set.

---

## 2. Load the active intents

Read every markdown intent document under:

- `intents/invariants/*.md`
- `intents/journeys/*.md`

For each document capture:

| Field | Meaning |
|---|---|
| `kind` | `invariant` or `journey` |
| `id` | Stable identifier used by `propose --intent` |
| `status` | Only `active` intents gate the review. `draft` is advisory; `deprecated` is ignored. |
| `severity` | `error` (blocking) or `warn` (advisory) |
| `owners` | Who must approve an escalation |
| `scope` | Glob list of implementation files this intent governs |
| `invariants` | Prose statements of the rule |
| `steps` | Journey steps: `id`, `actor`, `action`, `expects` |
| `checks` | `id`, `engine` (`cel` \| `rego` \| `agent`), `policy`, `expr`, `query`, `description`, `rubric`, `mock_expect` |

**Keep the prose and the `rubric` verbatim.** These are the only intent-side text you are allowed to hand to a subagent.

---

## 3. Run the deterministic checks

```bash
intentguard verify --probes
```

Flags:

- `--probes` — run the configured evidence probes (`evidence.probes`) before evaluating, so `runtime`, `tests`, and `repo` evidence is fresh.
- `--skip-agent` — skip `engine: agent` checks entirely (use only when you will run Section 4 manually).
- `--agent-backend mock|openai-compat|command` — override the agent reviewer backend.
- `--format text|json|markdown` — output shape. Prefer `--format json` when you need to parse results programmatically.

Exit codes:

| Code | Meaning | Action |
|---|---|---|
| `0` | All checks passed | Continue to Section 4 for agent-backed checks |
| `1` | One or more checks failed | Collect violations, continue to Section 4, then Section 6 |
| `2` | Lockfile mismatch | STOP — return to Section 1 |

`engine: cel` and `engine: rego` results are **deterministic and authoritative**. Do not re-litigate them. Record their `CheckResult.Violations` (`file`, `line`, `claim`, `evidence`) as-is.

`engine: agent` results from the built-in backend are a **first pass only**. Section 4 replaces them with an isolated review.

---

## 4. Isolated agent review (`engine: agent` checks)

For every check whose `engine` is `agent`, spawn an **isolated `research` subagent** via `invoke_subagent`.

### 4.1 What you may pass

ONLY these three things:

1. The intent's **human-readable prose** — `title`, `invariants` (or journey `steps`), and `description`.
2. The check's **`rubric`** — verbatim, unedited.
3. The **scoped implementation files** — the files matched by the intent's `scope` globs — plus the **`git diff`** for the change under review.

### 4.2 What you must NOT pass

- The implementing agent's reasoning, plan, chain-of-thought, or self-assessment.
- Prior conversation history, prior tool results, or prior "this is done" claims.
- Your own interpretation, suspicion, or hypothesis about where the bug is.
- The results of other checks (this leaks the expected verdict).
- Any file outside the intent's `scope`.

Leaking any of the above produces **confirmation bias** and invalidates the review. If you catch yourself writing "the agent said X" into the subagent prompt, delete it.

### 4.3 Subagent invocation

```
invoke_subagent(
  type="research",
  description="Independent intent review: <intent-id> / <check-id>",
  prompt=<rendered template below>
)
```

Spawn **one subagent per intent** (not per check) so the reviewer sees the whole intent, but **never** reuse a subagent across unrelated intents or across review rounds.

### 4.4 Subagent prompt template

```
You are an independent reviewer. You have no prior context about this change and
you must not assume the implementation is correct.

## Intent under review
ID: {{intent.id}}
Title: {{intent.title}}
Kind: {{intent.kind}}
Severity: {{intent.severity}}

Prose:
{{intent.invariants OR intent.steps, verbatim}}

## Check to evaluate
Check ID: {{check.id}}
Rubric:
{{check.rubric, verbatim}}

## Scope
{{intent.scope globs}}

## Files in scope
{{full contents of each scoped file, prefixed with its forward-slash path}}

## Diff under review
{{git diff -- <scoped paths>}}

## Required output
For each rubric criterion, return a finding with:
- status: pass | fail | escalate
- file: forward-slash relative path
- line: integer line number (or null if the finding is about absence)
- claim: the specific rubric criterion being judged
- evidence: the exact quoted source lines or diff hunk that justify the status

Rules:
- Cite real lines from the files above. Do not paraphrase code as evidence.
- If the evidence is insufficient to decide, return status "escalate" and state
  exactly what is missing.
- Do not propose code changes. Do not suggest editing the intent or policy.
- Do not assume intent from the diff; judge the diff against the rubric only.
```

### 4.5 Collecting subagent output

Merge subagent findings into the same `CheckResult` shape used by the deterministic engines:

```json
{
  "intent_id": "no-secrets-in-logs",
  "intent_title": "No secrets in logs",
  "intent_kind": "invariant",
  "check_id": "agent-log-scrub",
  "engine": "agent",
  "status": "fail",
  "severity": "error",
  "summary": "2 of 3 rubric criteria satisfied; request logging path leaks Authorization header.",
  "violations": [
    {
      "file": "internal/hook/hook.go",
      "line": 142,
      "claim": "No credential material is written to the audit log",
      "evidence": "auditLog.Write(req.Headers[\"Authorization\"])"
    }
  ],
  "requires_intent_change": false,
  "duration_ms": 8421
}
```

If a subagent returns unstructured prose, **re-spawn it once** with the output contract restated. If it still fails to produce citations, mark the check `escalate` with summary "agent reviewer produced uncited findings."

---

## 5. When the implementation would require changing an intent or policy

If a check fails **because the intent, journey, CEL expression, or Rego policy is wrong or too strict** — not because the code is wrong — you must **not** edit it. Protected paths include:

- `intents/**`
- `policies/**`
- `intentguard.yaml`
- `intent.lock.json`
- `.agents/hooks.json`
- `.agents/rules/intentguard.md`

Instead, create a human escalation proposal.

### 5.1 Create the proposal

Write the proposed replacement content to a scratch file first, then:

```bash
intentguard propose \
  --intent <intent-id> \
  --target <protected/path.md> \
  --rationale "Why the current intent/policy blocks a correct implementation" \
  --proposed-file <scratch-file> \
  --by <your-name>
```

Or inline for short changes:

```bash
intentguard propose \
  --intent <intent-id> \
  --target policies/intents.cel \
  --rationale "CEL expr rejects the new paginated response shape" \
  --proposed-content "<new policy text>" \
  --by <your-name>
```

This writes:

- `.intentguard/proposals/<id>.json` — machine-readable `Proposal` (`status: "open"`, `base_sha256`, `proposed_content`, `diff_preview`)
- `.intentguard/proposals/<id>.md` — human-readable review packet
- an appended JSON line in `.intentguard/audit.jsonl`

### 5.2 Wait for a human

**Stop. Do not proceed.** Report the proposal ID and the diff preview to the human and wait.

```bash
intentguard proposals list
intentguard proposals show <id>
```

A human runs one of:

```bash
intentguard approve <id> --approver <name> --note "acknowledged tradeoff"
intentguard reject  <id> --reviewer <name> --reason "intent is correct; fix the code"
```

### 5.3 After approval

`intentguard approve` applies the proposed content to the target path and re-seals `intent.lock.json` automatically. After `approve` succeeds:

1. Run `intentguard check-lock` to confirm the lockfile is clean.
2. Re-run `intentguard verify --probes` from Section 3.

An `open` or `rejected` proposal is **not** permission to edit a protected path.

---

## 6. Final verdict

Aggregate every `CheckResult` and emit one report.

| Condition | Verdict |
|---|---|
| All checks `pass`, no lock drift | **APPROVED** |
| Any `severity: error` check `fail` | **BLOCKED** — list violations with file/line/evidence |
| Any check `escalate` | **NEEDS HUMAN** — state precisely what evidence is missing |
| Fix requires touching a protected path | **ESCALATED** — emit proposal ID, wait |
| `severity: warn` failures only | **APPROVED WITH WARNINGS** |

Report format:

```
Intent Review — <date>
Lockfile: OK | TAMPERED
Intents reviewed: N active (M invariants, K journeys)
Checks: P pass / F fail / E escalate / S skipped

FAIL
  [no-secrets-in-logs / agent-log-scrub] error
    internal/hook/hook.go:142
    claim: No credential material is written to the audit log
    evidence: auditLog.Write(req.Headers["Authorization"])

ESCALATE
  [checkout-journey / agent-cart-total] warn
    Missing: no test fixture for multi-currency carts; rubric criterion 3 undecidable.

PROPOSALS
  PROP-20260101-120000-a1b2 (open) — policies/intents.cel — awaiting human approval
```

For machine consumption, use `intentguard verify --probes --format json` and merge your agent findings into that structure.

---

## 7. Anti-patterns

- ❌ Passing the implementer's summary into the subagent prompt.
- ❌ Reusing one subagent across multiple review rounds (it accumulates bias).
- ❌ Marking `escalate` as `pass` to unblock a merge.
- ❌ Editing `intents/**` or `policies/**` locally "just to test."
- ❌ Citing a file without a line number, or a line without quoted evidence.
- ❌ Reporting `APPROVED` while a proposal is still `open`.
- ❌ Using backslash paths on Windows in findings or proposal targets.

---

## 8. Quick reference

```bash
intentguard list
intentguard check-lock
intentguard verify --probes --format json
intentguard verify --probes --skip-agent          # deterministic only
intentguard propose --intent <id> --target <path> --rationale <msg> --proposed-file <f> --by <name>
intentguard proposals list
intentguard proposals show <id>
intentguard approve <id> --approver <name> --note <msg>
intentguard reject  <id> --reviewer <name> --reason <msg>
intentguard lock --approver <name> --reason <msg>
intentguard install-hooks                          # writes .git/hooks/pre-commit
```

Exit codes: `0` pass · `1` check failure · `2` lockfile mismatch.