package pcapsule.inv004

# INV-004 - pcapsule capsule manifest licensing and path-safety invariants.
#
# Every capsule.yaml manifest discovered under input.evidence.repo.configs must
# declare a complete, non-copyable license whose outputs belong to the host, and
# must not declare paths that escape the capsule root or embed credential-like
# material anywhere in the serialized manifest.

import rego.v1

credential_patterns := [
	`AKIA[0-9A-Z]{16}`,
	`(?:ghp_|github_pat_)[A-Za-z0-9_]{10,}`,
	`\bsk-[A-Za-z0-9_-]{12,}`,
	`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`,
]

# All config keys that look like a capsule manifest.
capsule_paths contains path if {
	some path, cfg in input.evidence.repo.configs
	endswith(path, "capsule.yaml")
}

# Manifest object for a given capsule.yaml key.
capsule_config(path) := cfg if {
	cfg := input.evidence.repo.configs[path]
	endswith(path, "capsule.yaml")
}

nonempty_string(s) if {
	is_string(s)
	trim_space(s) != ""
}

# 1. At least one capsule.yaml manifest must exist.
deny contains msg if {
	count(capsule_paths) == 0
	msg := "pcapsule: no capsule.yaml manifest found in input.evidence.repo.configs"
}

# 2a. Manifest version and capsule name must be valid.
deny contains msg if {
	some path in capsule_paths
	cfg := capsule_config(path)
	not (cfg.version >= 1)
	msg := sprintf("pcapsule: %s must declare version >= 1", [path])
}

deny contains msg if {
	some path in capsule_paths
	cfg := capsule_config(path)
	not regex.match(`^[a-z0-9][a-z0-9._-]{0,63}$`, object.get(cfg, "name", ""))
	msg := sprintf("pcapsule: %s must declare a valid capsule name matching ^[a-z0-9][a-z0-9._-]{0,63}$", [path])
}

# 2b. License identity must be present and non-empty.
deny contains msg if {
	some path in capsule_paths
	cfg := capsule_config(path)
	not nonempty_string(cfg.license.id)
	msg := sprintf("pcapsule: %s must declare a non-empty license.id", [path])
}

deny contains msg if {
	some path in capsule_paths
	cfg := capsule_config(path)
	not nonempty_string(cfg.license.owner)
	msg := sprintf("pcapsule: %s must declare a non-empty license.owner", [path])
}

# 2b. License terms must forbid copying and keep outputs on the host.
deny contains msg if {
	some path in capsule_paths
	cfg := capsule_config(path)
	not (cfg.license.terms.allow_copy == false)
	msg := sprintf("pcapsule: %s must set license.terms.allow_copy to false", [path])
}

deny contains msg if {
	some path in capsule_paths
	cfg := capsule_config(path)
	not (cfg.license.terms.outputs_belong_to_host == true)
	msg := sprintf("pcapsule: %s must set license.terms.outputs_belong_to_host to true", [path])
}

# Declared [manifest_path, entry] pairs from rules, skills, and memory_dir.
declared_paths contains [path, entry] if {
	some path in capsule_paths
	cfg := capsule_config(path)
	is_array(cfg.rules)
	some entry in cfg.rules
	is_string(entry)
}

declared_paths contains [path, entry] if {
	some path in capsule_paths
	cfg := capsule_config(path)
	is_array(cfg.skills)
	some entry in cfg.skills
	is_string(entry)
}

declared_paths contains [path, entry] if {
	some path in capsule_paths
	cfg := capsule_config(path)
	is_string(cfg.memory_dir)
	cfg.memory_dir != ""
	entry := cfg.memory_dir
}

# 2c. No absolute, escaping, or drive-qualified declared paths.
deny contains msg if {
	some [path, entry] in declared_paths
	startswith(entry, "/")
	msg := sprintf("pcapsule: %s declares absolute path %q; use capsule-relative paths", [path, entry])
}

deny contains msg if {
	some [path, entry] in declared_paths
	startswith(entry, `\`)
	msg := sprintf("pcapsule: %s declares backslash/UNC absolute path %q; use capsule-relative paths", [path, entry])
}

deny contains msg if {
	some [path, entry] in declared_paths
	contains(entry, "..")
	msg := sprintf("pcapsule: %s declares path %q that escapes the capsule root via '..'", [path, entry])
}

deny contains msg if {
	some [path, entry] in declared_paths
	regex.match(`^[A-Za-z]:`, entry)
	msg := sprintf("pcapsule: %s declares drive-qualified path %q; use capsule-relative paths", [path, entry])
}

# 2d. No credential-like material anywhere in the serialized manifest.
deny contains msg if {
	some path in capsule_paths
	cfg := capsule_config(path)
	serialized := json.marshal(cfg)
	some pattern in credential_patterns
	regex.match(pattern, serialized)
	msg := sprintf("pcapsule: %s contains credential-like pattern %q", [path, pattern])
}