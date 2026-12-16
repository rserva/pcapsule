# IntentGuard Workspace Rules

1. **Invariants and User Journeys are authoritative**: Before modifying any subsystem, read the matching documents in `intents/invariants/` and `intents/journeys/`.
2. **Never edit protected intent or policy files directly**: Files under `intents/`, `policies/`, `intentguard.yaml`, `intent.lock.json`, `.agents/hooks.json`, and `.agents/rules/intentguard.md` require human review and approval.
3. **Escalate to a human when an intent or policy must change**:
   - Propose a change with:
     `intentguard propose --intent <ID> --target <path> --rationale "<why>" --proposed-file <draft>`
   - Report the proposal ID to the user and stop for human review (`intentguard approve <ID> --approver <name>`).
4. **Verify after implementation**: Run `intentguard verify --probes` after implementing or changing code, and fix any CEL, Rego, or Independent Reviewer violations before finishing.
