# Personal Go Heuristics

- Always normalize Windows/POSIX paths with `filepath.ToSlash` before comparing policy globs.
- Prefer deterministic JSON/YAML serialization for lockfiles and audit records.
