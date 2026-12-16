package pcapsule.jrn002

import rego.v1

# Root of the JRN-002 probe evidence.
#
# There is deliberately NO `{}` default sentinel on this lookup: when
# input.evidence.runtime.pcapsule_probe.jrn_002 is absent (or any intermediate
# key is absent) `probe` is undefined rather than an empty object, so the
# presence checks below turn a missing evidence block into an explicit denial
# instead of a silent, vacuous pass.
probe := input.evidence.runtime.pcapsule_probe.jrn_002

# Steps emitted by the probe. A missing "steps" key resolves to a non-array
# sentinel so the shape checks below deny rather than going undefined.
steps := object.get(probe, "steps", "<missing steps>")

# The probe evidence root must be present.
deny contains msg if {
	not is_object(input.evidence.runtime.pcapsule_probe)
	msg := "pcapsule: probe evidence missing: expected an object at input.evidence.runtime.pcapsule_probe"
}

# The JRN-002 evidence block must be present and well formed.
deny contains msg if {
	not is_object(probe)
	msg := "pcapsule: JRN-002 evidence missing or malformed: expected an object at input.evidence.runtime.pcapsule_probe.jrn_002"
}

# The probe must emit a step array.
deny contains msg if {
	is_object(probe)
	not is_array(steps)
	msg := sprintf("pcapsule: JRN-002 steps must be an array, got %v", [steps])
}

required_step_ids := {"s1", "s2", "s3", "s4"}

observed_step_ids contains step.id if {
	is_array(steps)
	some step in steps
	is_object(step)
	is_string(step.id)
}

# The probe must emit all four named steps.
deny contains msg if {
	is_array(steps)
	some id in required_step_ids
	not (id in observed_step_ids)
	msg := sprintf("pcapsule: JRN-002 missing required step %q", [id])
}

# Every emitted step must be an object.
deny contains msg if {
	is_array(steps)
	some step in steps
	not is_object(step)
	msg := sprintf("pcapsule: JRN-002 step entries must be objects, got %v", [step])
}

# Every emitted step must report status "pass".
deny contains msg if {
	is_array(steps)
	some step in steps
	is_object(step)
	not step.status = "pass"
	msg := sprintf(
		"pcapsule: JRN-002 step %v did not pass (status=%v)",
		[object.get(step, "id", "<missing id>"), object.get(step, "status", "<missing status>")],
	)
}

# The real CLI promote run from the repository working directory (no --repo
# flag) must have exited 0. A missing key is undefined, so `not` denies.
deny contains msg if {
	is_object(probe)
	not probe.cli_promote_cwd_exit_code = 0
	msg := sprintf(
		"pcapsule: JRN-002 CLI promote from repo cwd did not exit 0 (cli_promote_cwd_exit_code=%v)",
		[object.get(probe, "cli_promote_cwd_exit_code", "<missing>")],
	)
}

# Raw promotion facts must hold independently of self-reported step statuses.
deny contains msg if {
	is_object(probe)
	count(object.get(probe, "secret_findings", [])) == 0
	msg := "pcapsule: JRN-002 recorded zero secret findings"
}

deny contains msg if {
	is_object(probe)
	count(object.get(probe, "denylist_findings", [])) == 0
	msg := "pcapsule: JRN-002 recorded zero denylist findings"
}

dry_run_ok if {
	is_string(probe.base_sha_before)
	probe.base_sha_before != ""
	probe.dry_run_base_sha == probe.base_sha_before
	probe.dry_run_applied == false
}

approved_ok if {
	is_string(probe.approved_base_sha)
	probe.approved_base_sha != ""
	probe.approved_base_sha != probe.base_sha_before
	probe.base_lock_valid_after_promote == true
	probe.audit_log_present_after_promote == true
}

deny contains msg if {
	is_object(probe)
	not dry_run_ok
	msg := "pcapsule: JRN-002 dry-run promotion must leave base unchanged and applied=false"
}

deny contains msg if {
	is_object(probe)
	not approved_ok
	msg := "pcapsule: JRN-002 approved promotion must update base hash, re-seal lockfile, and write promote.audit.jsonl"
}