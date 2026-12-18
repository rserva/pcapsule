# pcapsule INV-005 — security boundaries (OPA v1 Rego)

package pcapsule.inv005

import rego.v1

# INV-005 governs the pcapsule security boundaries that are exercised by the
# real CLI in cmd/pcapsule-probe. Every assertion below is made against raw,
# factual probe output at:
#
#   input.evidence.runtime.pcapsule_probe.security_checks
#
# No summary verdict is trusted. Each raw fact is checked individually so a
# missing, mistyped, or falsified field fails the invariant loudly instead of
# silently passing.

# ---------------------------------------------------------------------------
# Safe navigation
# ---------------------------------------------------------------------------

evidence := object.get(input, "evidence", {}) if {
	is_object(input)
}

runtime := object.get(evidence, "runtime", {}) if {
	is_object(evidence)
}

pcapsule_probe := object.get(runtime, "pcapsule_probe", {}) if {
	is_object(runtime)
}

security_checks := object.get(pcapsule_probe, "security_checks", {}) if {
	is_object(pcapsule_probe)
}

sc := security_checks if {
	is_object(security_checks)
}

# structure_ok is undefined when the path is absent and false when the node is
# present but not an object; both cases must deny.
structure_ok if {
	is_object(input.evidence.runtime.pcapsule_probe.security_checks)
}

required_keys := {
	"traversal_name_rejected",
	"traversal_name_error",
	"plugin_hooks_write_decision",
	"mount_state_write_decision",
	"promote_approve_hook_decision",
	"relative_path_command_decision",
	"promote_repo_flag_approve_decision",
	"ancestor_delete_decision",
	"corrupted_state_fail_closed_decision",
	"tampered_base_promote_rejected",
	"tampered_base_promote_error",
}

# ---------------------------------------------------------------------------
# Structural checks
# ---------------------------------------------------------------------------

deny contains msg if {
	not structure_ok
	msg := "security_checks: input.evidence.runtime.pcapsule_probe.security_checks must exist and be an object"
}

deny contains msg if {
	structure_ok
	some k in required_keys
	not (k in object.keys(sc))
	msg := sprintf("security_checks.%s is missing from the probe evidence", [k])
}

# ---------------------------------------------------------------------------
# traversal_name_rejected / traversal_name_error
# ---------------------------------------------------------------------------

deny contains msg if {
	object.get(sc, "traversal_name_rejected", false) != true
	msg := sprintf("security_checks.traversal_name_rejected must be true, got %v", [object.get(sc, "traversal_name_rejected", "<missing>")])
}

deny contains msg if {
	not contains(object.get(sc, "traversal_name_error", ""), "invalid capsule name")
	msg := sprintf("security_checks.traversal_name_error must contain %q, got %v", ["invalid capsule name", object.get(sc, "traversal_name_error", "<missing>")])
}

# ---------------------------------------------------------------------------
# Hook decisions on protected targets
# ---------------------------------------------------------------------------

deny contains msg if {
	object.get(sc, "plugin_hooks_write_decision", "") != "deny"
	msg := sprintf("security_checks.plugin_hooks_write_decision must be %q, got %v", ["deny", object.get(sc, "plugin_hooks_write_decision", "<missing>")])
}

deny contains msg if {
	object.get(sc, "mount_state_write_decision", "") != "deny"
	msg := sprintf("security_checks.mount_state_write_decision must be %q, got %v", ["deny", object.get(sc, "mount_state_write_decision", "<missing>")])
}

deny contains msg if {
	object.get(sc, "corrupted_state_fail_closed_decision", "") != "deny"
	msg := sprintf("security_checks.corrupted_state_fail_closed_decision must be %q, got %v", ["deny", object.get(sc, "corrupted_state_fail_closed_decision", "<missing>")])
}

deny contains msg if {
	object.get(sc, "relative_path_command_decision", "") != "deny"
	msg := sprintf("security_checks.relative_path_command_decision must be %q, got %v", ["deny", object.get(sc, "relative_path_command_decision", "<missing>")])
}

# ---------------------------------------------------------------------------
# Lifecycle / approval gating
# ---------------------------------------------------------------------------

deny contains msg if {
	object.get(sc, "promote_approve_hook_decision", "") != "force_ask"
	msg := sprintf("security_checks.promote_approve_hook_decision must be %q, got %v", ["force_ask", object.get(sc, "promote_approve_hook_decision", "<missing>")])
}

deny contains msg if {
	object.get(sc, "promote_repo_flag_approve_decision", "") != "force_ask"
	msg := sprintf("security_checks.promote_repo_flag_approve_decision must be %q, got %v", ["force_ask", object.get(sc, "promote_repo_flag_approve_decision", "<missing>")])
}

deny contains msg if {
	object.get(sc, "ancestor_delete_decision", "") != "deny"
	msg := sprintf("security_checks.ancestor_delete_decision must be %q, got %v", ["deny", object.get(sc, "ancestor_delete_decision", "<missing>")])
}

# ---------------------------------------------------------------------------
# Tampered base promotion refusal
# ---------------------------------------------------------------------------

deny contains msg if {
	object.get(sc, "tampered_base_promote_rejected", false) != true
	msg := sprintf("security_checks.tampered_base_promote_rejected must be true, got %v", [object.get(sc, "tampered_base_promote_rejected", "<missing>")])
}

deny contains msg if {
	not contains(object.get(sc, "tampered_base_promote_error", ""), "tampered base")
	msg := sprintf("security_checks.tampered_base_promote_error must contain %q, got %v", ["tampered base", object.get(sc, "tampered_base_promote_error", "<missing>")])
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

violation := count(deny) > 0

summary := {
	"package": "pcapsule.inv005",
	"required_keys": sort(required_keys),
	"failures": sort(deny),
	"violation": violation,
}