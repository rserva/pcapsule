# Package pcapsule.inv003
#
# INV-003 - Promotion leak gate.
#
# Asserts raw, factual evidence recorded by cmd/pcapsule-probe for the
# promotion journey (jrn_002). No mocks and no agent self-reporting: every
# assertion below is evaluated against the probe's own emitted facts.

package pcapsule.inv003

import rego.v1

raw_aws_key := "AKIAIOSFODNN7EXAMPLE"

raw_aws_key_pattern := `(?i)AKIAIOSFODNN7EXAMPLE`

jrn := input.evidence.runtime.pcapsule_probe.jrn_002

jrn_present if is_object(jrn)

secret_findings := jrn.secret_findings if is_array(jrn.secret_findings)

denylist_findings := jrn.denylist_findings if is_array(jrn.denylist_findings)

base_sha_before := jrn.base_sha_before if is_string(jrn.base_sha_before)

dry_run_base_sha := jrn.dry_run_base_sha if is_string(jrn.dry_run_base_sha)

approved_base_sha := jrn.approved_base_sha if is_string(jrn.approved_base_sha)

base_lock_valid := jrn.base_lock_valid_after_promote if is_boolean(jrn.base_lock_valid_after_promote)

dry_run_applied := jrn.dry_run_applied if is_boolean(jrn.dry_run_applied)

audit_log_present := jrn.audit_log_present_after_promote if is_boolean(jrn.audit_log_present_after_promote)

cli_promote_cwd_exit_code := jrn.cli_promote_cwd_exit_code if is_number(jrn.cli_promote_cwd_exit_code)

leaked_secret if {
	some s in secret_findings
	regex.match(raw_aws_key_pattern, json.marshal(s))
}

unredacted_shape if {
	some s in secret_findings
	not is_string(s.match)
}

unredacted_shape if {
	some s in secret_findings
	is_string(s.match)
	s.match != "[REDACTED]"
	not contains(s.match, "…")
}

check_jrn_present if jrn_present

check_secret_findings if count(secret_findings) > 0

check_secrets_redacted if {
	count(secret_findings) > 0
	not leaked_secret
	not unredacted_shape
}

check_denylist_findings if count(denylist_findings) > 0

check_dry_run_unchanged if {
	base_sha_before != ""
	dry_run_base_sha == base_sha_before
}

check_approved_changed if {
	approved_base_sha != ""
	approved_base_sha != base_sha_before
}

check_lock_valid if base_lock_valid == true

check_dry_run_not_applied if dry_run_applied == false

check_audit_log_present if audit_log_present == true

check_cli_exit_code if cli_promote_cwd_exit_code == 0

deny contains "jrn_002: evidence block missing or not an object" if not check_jrn_present

deny contains "jrn_002: no secret findings recorded (leak gate not exercised)" if not check_secret_findings

deny contains sprintf("jrn_002: raw secret %v leaked into findings (expected redaction)", [raw_aws_key]) if not check_secrets_redacted

deny contains "jrn_002: no denylist findings recorded" if not check_denylist_findings

deny contains "jrn_002: dry-run promotion mutated the base (base_sha_before must be non-empty and equal to dry_run_base_sha)" if not check_dry_run_unchanged

deny contains "jrn_002: approved promotion did not change the base (approved_base_sha must be non-empty and differ from base_sha_before)" if not check_approved_changed

deny contains "jrn_002: base lock invalid after promotion" if not check_lock_valid

deny contains "jrn_002: dry-run promotion reported applied=true" if not check_dry_run_not_applied

deny contains "jrn_002: promote.audit.jsonl missing after approved promotion" if not check_audit_log_present

deny contains "jrn_002: CLI promote from repo cwd without --repo failed" if not check_cli_exit_code
