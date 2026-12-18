package pcapsule.inv002

import rego.v1

# INV-002 - overlay lifecycle & git-cleanliness.
#
# This policy asserts ONLY raw, factual evidence emitted by cmd/pcapsule-probe
# into evidence.runtime.pcapsule_probe.jrn_001. Nothing is inferred, mocked,
# or assumed: every field below was observed on disk or reported by
# `git status --porcelain` during a real mount/unmount cycle.

runtime_evidence := object.get(input, "evidence", {})

runtime_root := object.get(runtime_evidence, "runtime", {})

pcapsule_probe := object.get(runtime_root, "pcapsule_probe", {})

jrn := object.get(pcapsule_probe, "jrn_001", {})

jrn_present if {
	pcapsule_probe.jrn_001
}

deny contains msg if {
	not jrn_present
	msg := "INV-002: missing evidence object `evidence.runtime.pcapsule_probe.jrn_001`; overlay lifecycle cannot be verified"
}

deny contains msg if {
	jrn_present
	not is_object(jrn)
	msg := sprintf("INV-002: `jrn_001` must be an object, got %v", [jrn])
}

deny contains msg if {
	jrn_present
	not is_string(jrn.overlay_write_path)
	msg := sprintf("INV-002: `jrn_001.overlay_write_path` must be a string, got %v", [object.get(jrn, "overlay_write_path", "<missing>")])
}

deny contains msg if {
	jrn_present
	is_string(jrn.overlay_write_path)
	not startswith(jrn.overlay_write_path, ".pcapsule/overlay/")
	msg := sprintf("INV-002: overlay write escaped the sanctioned overlay root: %q (expected prefix %q)", [jrn.overlay_write_path, ".pcapsule/overlay/"])
}

deny contains msg if {
	jrn_present
	not jrn.license_header_present == true
	msg := sprintf("INV-002: mounted plugin rules file is missing the required license header (license_header_present=%v)", [object.get(jrn, "license_header_present", "<missing>")])
}

deny contains msg if {
	jrn_present
	not jrn.plugin_present_while_mounted == true
	msg := "INV-002: agent plugin was not present in the repository while the capsule was mounted (plugin_present_while_mounted=false)"
}

deny contains msg if {
	jrn_present
	not jrn.plugin_removed_on_unmount == true
	msg := "INV-002: agent plugin was not removed from the repository on unmount (plugin_removed_on_unmount=false)"
}

deny contains msg if {
	jrn_present
	not jrn.overlay_preserved_on_unmount == true
	msg := "INV-002: overlay content was not preserved on unmount (overlay_preserved_on_unmount=false); unmount must not destroy agent memory"
}

deny contains msg if {
	jrn_present
	not jrn.git_status_while_mounted == ""
	msg := sprintf("INV-002: `git status --porcelain` was not clean while mounted: %q", [object.get(jrn, "git_status_while_mounted", "<missing>")])
}

deny contains msg if {
	jrn_present
	not jrn.git_status_after_unmount == ""
	msg := sprintf("INV-002: `git status --porcelain` was not clean after unmount: %q", [object.get(jrn, "git_status_after_unmount", "<missing>")])
}