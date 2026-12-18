package pcapsule.jrn001

import rego.v1

# Canonical location of the JRN-001 runtime probe evidence.
default evidence_path := "input.evidence.runtime.pcapsule_probe.jrn_001"

# The probe result object. Undefined when the evidence is absent.
jrn := input.evidence.runtime.pcapsule_probe.jrn_001

# Normalized view of the step list. Empty when steps is missing or not an array,
# which makes the "fewer than 5 steps" check fire automatically.
steps contains s if {
	some s in jrn.steps
}

# A missing probe result is always a hard failure.
deny contains msg if {
	not jrn
	msg := sprintf("JRN-001: missing probe evidence at %s", [evidence_path])
}

# Present but malformed evidence is also a hard failure.
deny contains msg if {
	is_object(input.evidence.runtime.pcapsule_probe)
	"jrn_001" in object.keys(input.evidence.runtime.pcapsule_probe)
	not is_object(jrn)
	msg := sprintf("JRN-001: probe evidence at %s is not an object", [evidence_path])
}

required_step_ids := {"s1", "s2", "s3", "s4", "s5"}

observed_step_ids contains s.id if {
	some s in steps
	is_object(s)
	is_string(s.id)
}

# The probe must emit all five named journey steps and raw facts must hold.
deny contains msg if {
	is_object(jrn)
	some id in required_step_ids
	not (id in observed_step_ids)
	msg := sprintf("JRN-001: missing required step %q", [id])
}

# Every emitted step must be a well-formed object.
deny contains msg if {
	is_object(jrn)
	some s in steps
	not is_object(s)
	msg := sprintf("JRN-001: probe step is not an object (got %v)", [s])
}

# Every emitted step must carry a status of "pass".
deny contains msg if {
	is_object(jrn)
	some s in steps
	is_object(s)
	not s.status == "pass"
	msg := sprintf("JRN-001: probe step %v did not pass (status=%v)", [s.id, s.status])
}

# The git working tree must be clean while the capsule is mounted.
deny contains msg if {
	is_object(jrn)
	not is_string(jrn.git_status_while_mounted)
	msg := sprintf("JRN-001: %s.git_status_while_mounted is missing or not a string", [evidence_path])
}

deny contains msg if {
	is_object(jrn)
	is_string(jrn.git_status_while_mounted)
	jrn.git_status_while_mounted != ""
	msg := sprintf("JRN-001: git working tree is not clean while mounted (git status --porcelain=%q)", [jrn.git_status_while_mounted])
}

# The git working tree must be clean after unmounting with the overlay preserved.
deny contains msg if {
	is_object(jrn)
	not is_string(jrn.git_status_after_unmount)
	msg := sprintf("JRN-001: %s.git_status_after_unmount is missing or not a string", [evidence_path])
}

deny contains msg if {
	is_object(jrn)
	is_string(jrn.git_status_after_unmount)
	jrn.git_status_after_unmount != ""
	msg := sprintf("JRN-001: git working tree is not clean after unmount (git status --porcelain=%q)", [jrn.git_status_after_unmount])
}

# Raw lifecycle facts must hold independently of self-reported step statuses.
base_preserved if {
	is_string(jrn.base_sha_before)
	jrn.base_sha_before != ""
	jrn.base_sha_before == jrn.base_sha_after
}

lifecycle_artifacts_ok if {
	jrn.plugin_present_while_mounted == true
	jrn.plugin_removed_on_unmount == true
	jrn.overlay_preserved_on_unmount == true
	jrn.license_header_present == true
}

deny contains msg if {
	is_object(jrn)
	not base_preserved
	msg := "JRN-001: base hash changed or is empty across the mount/unmount journey"
}

deny contains msg if {
	is_object(jrn)
	jrn.pre_tool_use_base_write_decision != "deny"
	msg := sprintf("JRN-001: expected PreToolUse base write decision deny, got %v", [object.get(jrn, "pre_tool_use_base_write_decision", "<missing>")])
}

deny contains msg if {
	is_object(jrn)
	not lifecycle_artifacts_ok
	msg := "JRN-001: lifecycle artifact checks (plugin mount/unmount, overlay preservation, license header) did not all hold"
}