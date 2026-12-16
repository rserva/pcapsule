// Package capsule implements the on-disk representation of a pcapsule: a
// licensed, content-addressed bundle of agent rules, skills and memory that
// can be sealed with a lockfile, mounted into a host repository, and verified
// against tampering.
//
// All paths inside a capsule are expressed as slash-normalized, relative
// paths. Helpers in this package reject absolute paths and any traversal that
// would escape the capsule root.
package capsule

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Well-known file names and versions used by the capsule format.
const (
	// ManifestFile is the YAML manifest at the capsule root.
	ManifestFile = "capsule.yaml"
	// LockFile is the deterministic content lockfile written by Seal.
	LockFile = "capsule.lock.json"
	// AuditFile records approved promotions; it is excluded from hashing.
	AuditFile = "promote.audit.jsonl"
	// LockVersion is the current lockfile schema version.
	LockVersion = 1
	// DefaultLicenseID is the license stamped onto freshly initialised capsules.
	DefaultLicenseID = "pcapsule-revocable-bgip-1.0"
)

// LicenseTerms describes what the licensee may and may not do with the
// capsule's background IP.
type LicenseTerms struct {
	AllowCopy               bool `yaml:"allow_copy" json:"allow_copy"`
	AllowRetainAfterUnmount bool `yaml:"allow_retain_after_unmount" json:"allow_retain_after_unmount"`
	AllowRedistribution     bool `yaml:"allow_redistribution" json:"allow_redistribution"`
	AllowModelTraining      bool `yaml:"allow_model_training" json:"allow_model_training"`
	OutputsBelongToHost     bool `yaml:"outputs_belong_to_host" json:"outputs_belong_to_host"`
}

// License identifies the licensor and the terms attached to a capsule.
type License struct {
	ID    string       `yaml:"id" json:"id"`
	Owner string       `yaml:"owner" json:"owner"`
	Terms LicenseTerms `yaml:"terms" json:"terms"`
}

// PromoteConfig tunes the leak/denylist scan applied before promotion.
type PromoteConfig struct {
	Denylist []string `yaml:"denylist" json:"denylist"`
}

// Manifest is the parsed contents of capsule.yaml.
type Manifest struct {
	Version      int           `yaml:"version" json:"version"`
	Name         string        `yaml:"name" json:"name"`
	License      License       `yaml:"license" json:"license"`
	Rules        []string      `yaml:"rules" json:"rules"`
	Skills       []string      `yaml:"skills" json:"skills"`
	MemoryDir    string        `yaml:"memory_dir" json:"memory_dir"`
	Capabilities []string      `yaml:"capabilities" json:"capabilities"`
	Promote      PromoteConfig `yaml:"promote" json:"promote"`
}

// LockEntry is a single hashed file inside a sealed capsule.
type LockEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Lockfile is the deterministic snapshot of a capsule's contents.
type Lockfile struct {
	Version  int         `json:"version"`
	Capsule  string      `json:"capsule"`
	RootHash string      `json:"root_hash"`
	Entries  []LockEntry `json:"entries"`
}

// credentialPatterns are the secret shapes that must never appear in a
// manifest.
var credentialPatterns = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`(?:ghp_|github_pat_)[A-Za-z0-9_]{10,}`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{12,}`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`),
}

var driveLetter = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// validName is the conservative capsule identity grammar: lowercase alphanumerics
// first, then at most 63 further lowercase alphanumerics, dots, underscores or
// dashes. Slashes, backslashes, "..", uppercase letters, spaces and leading
// dots are all rejected so a capsule name can never become a path.
var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidName reports whether name is a safe capsule identifier. It is used to
// guard every place where a capsule name is turned into a filesystem path.
func ValidName(name string) bool {
	return validName.MatchString(name)
}

// Init creates a new capsule skeleton at baseDir, writes capsule.yaml and
// seals the result. It rejects empty name or owner values and any name that is
// not a safe capsule identifier.
func Init(baseDir, name, owner string) error {
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" {
		return errors.New("capsule: name must not be empty")
	}
	if !ValidName(trimmedName) {
		return fmt.Errorf("capsule: invalid capsule name %q: must match %s", name, validName.String())
	}
	if strings.TrimSpace(owner) == "" {
		return errors.New("capsule: owner must not be empty")
	}
	if strings.TrimSpace(baseDir) == "" {
		return errors.New("capsule: base directory must not be empty")
	}
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return fmt.Errorf("capsule: create base dir: %w", err)
	}

	scaffold := []struct {
		rel     string
		content string
	}{
		{"rules/AGENTS.md", fmt.Sprintf("# %s agent rules\n\nOwner: %s\nLicense: %s\n\nThis capsule is licensed background IP. It is read-only while mounted;\nwrite work product to the host overlay and promote it explicitly.\n", trimmedName, owner, DefaultLicenseID)},
		{"skills/default/SKILL.md", "---\nname: default\ndescription: Default pcapsule skill scaffold.\n---\n\n# default\n\nDescribe the reusable procedure here.\n"},
		{"memory/heuristics.md", "# Heuristics\n\nDurable, de-identified learnings only. Never store credentials or client data.\n"},
	}
	for _, f := range scaffold {
		if err := writeText(filepath.Join(baseDir, filepath.FromSlash(f.rel)), f.content); err != nil {
			return err
		}
	}

	m := &Manifest{
		Version: 1,
		Name:    trimmedName,
		License: License{
			ID:    DefaultLicenseID,
			Owner: owner,
			Terms: LicenseTerms{
				AllowCopy:               false,
				AllowRetainAfterUnmount: false,
				AllowRedistribution:     false,
				AllowModelTraining:      false,
				OutputsBelongToHost:     true,
			},
		},
		Rules:        []string{"rules/AGENTS.md"},
		Skills:       []string{"skills"},
		MemoryDir:    "memory",
		Capabilities: []string{"repo.read", "tests.run"},
	}
	data, err := yaml.Marshal(m)
	if err != nil {
		return fmt.Errorf("capsule: marshal manifest: %w", err)
	}
	if err := writeText(filepath.Join(baseDir, ManifestFile), string(data)); err != nil {
		return err
	}

	_, err = Seal(baseDir)
	return err
}

// Load reads and validates the manifest at baseDir. Decoding is strict: unknown
// fields (typos such as "rulez" or "denylistt") fail loudly instead of being
// silently ignored.
func Load(baseDir string) (*Manifest, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("capsule: base directory must not be empty")
	}
	data, err := os.ReadFile(filepath.Join(baseDir, ManifestFile))
	if err != nil {
		return nil, fmt.Errorf("capsule: read %s: %w", ManifestFile, err)
	}
	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("capsule: parse %s: %w", ManifestFile, err)
	}
	if err := Validate(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate checks structural invariants of m: version, identity fields,
// relative non-escaping paths, and the absence of credential-like strings.
//
// Only fields that are resolved as paths inside the capsule (rules, skills and
// memory_dir) are required to be relative. Capabilities and promote denylist
// entries are opaque identifiers and may legitimately look like paths
// (for example "C:\acme" or "../internal").
func Validate(m *Manifest) error {
	if m == nil {
		return errors.New("capsule: nil manifest")
	}
	if m.Version < 1 {
		return fmt.Errorf("capsule: version must be >= 1, got %d", m.Version)
	}
	if strings.TrimSpace(m.Name) == "" {
		return errors.New("capsule: manifest name must not be empty")
	}
	if !ValidName(strings.TrimSpace(m.Name)) {
		return fmt.Errorf("capsule: invalid capsule name %q: must match %s", m.Name, validName.String())
	}
	if strings.TrimSpace(m.License.ID) == "" {
		return errors.New("capsule: license id must not be empty")
	}
	if strings.TrimSpace(m.License.Owner) == "" {
		return errors.New("capsule: license owner must not be empty")
	}
	if m.License.Terms.AllowCopy {
		return errors.New("capsule: license terms must not allow copying")
	}
	if !m.License.Terms.OutputsBelongToHost {
		return errors.New("capsule: license terms must assign outputs to the host")
	}

	groups := [][]string{m.Rules, m.Skills, {m.MemoryDir}}
	for _, group := range groups {
		for _, p := range group {
			if strings.TrimSpace(p) == "" {
				continue
			}
			if err := checkRelPath(p); err != nil {
				return fmt.Errorf("capsule: %w", err)
			}
		}
	}

	for _, s := range manifestStrings(m) {
		if hit := findCredential(s); hit != "" {
			return fmt.Errorf("capsule: manifest contains credential-like string %q", hit)
		}
	}
	return nil
}

// Seal hashes every file in baseDir, writes capsule.lock.json and returns the
// resulting lockfile.
func Seal(baseDir string) (*Lockfile, error) {
	m, err := Load(baseDir)
	if err != nil {
		return nil, err
	}
	entries, err := scanFiles(baseDir)
	if err != nil {
		return nil, err
	}
	root, err := rootHash(entries)
	if err != nil {
		return nil, err
	}
	lf := &Lockfile{
		Version:  LockVersion,
		Capsule:  m.Name,
		RootHash: root,
		Entries:  entries,
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("capsule: marshal lockfile: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(baseDir, LockFile), append(data, '\n'), 0o644); err != nil {
		return nil, err
	}
	return lf, nil
}

// VerifyLock compares capsule.lock.json against the current contents of
// baseDir. It returns (true, nil, nil) when clean, otherwise (false, diffs,
// nil) with human-readable descriptions of every difference.
func VerifyLock(baseDir string) (bool, []string, error) {
	data, err := os.ReadFile(filepath.Join(baseDir, LockFile))
	if err != nil {
		return false, nil, fmt.Errorf("capsule: read %s: %w", LockFile, err)
	}
	var lf Lockfile
	if err := json.Unmarshal(data, &lf); err != nil {
		return false, nil, fmt.Errorf("capsule: parse %s: %w", LockFile, err)
	}
	current, err := scanFiles(baseDir)
	if err != nil {
		return false, nil, err
	}

	diffs := diffEntries(lf.Entries, current)
	root, err := rootHash(current)
	if err != nil {
		return false, nil, err
	}
	if root != lf.RootHash {
		diffs = append(diffs, fmt.Sprintf("root hash mismatch: lock=%s disk=%s", lf.RootHash, root))
	}
	if len(diffs) == 0 {
		return true, nil, nil
	}
	sort.Strings(diffs)
	return false, diffs, nil
}

// ComputeDirHash returns the deterministic root hash over all capsule files,
// excluding .git, capsule.lock.json and promote.audit.jsonl.
func ComputeDirHash(baseDir string) (string, error) {
	entries, err := scanFiles(baseDir)
	if err != nil {
		return "", err
	}
	return rootHash(entries)
}

// Confine resolves relPath strictly inside baseDir, rejecting absolute paths
// and any traversal that escapes the root. The returned path is absolute.
//
// Both baseDir and the deepest existing ancestor of the resolved target are
// canonicalized with filepath.EvalSymlinks before the containment check, so a
// symlink planted inside the capsule cannot escape the real base directory and
// platforms whose temp roots are symlinked (macOS "/var" -> "/private/var")
// still resolve correctly.
func Confine(baseDir, relPath string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", errors.New("capsule: base directory must not be empty")
	}
	slash := filepath.ToSlash(strings.TrimSpace(relPath))
	if slash == "" {
		return "", errors.New("capsule: path must not be empty")
	}
	if err := checkRelPath(slash); err != nil {
		return "", err
	}
	clean := path.Clean(slash)
	abs, err := filepath.Abs(filepath.Join(baseDir, filepath.FromSlash(clean)))
	if err != nil {
		return "", fmt.Errorf("capsule: resolve %q: %w", relPath, err)
	}
	realBase, err := resolveRealPath(baseDir)
	if err != nil {
		return "", err
	}
	realTarget, err := resolveRealPath(abs)
	if err != nil {
		return "", err
	}
	if !strictlyInside(realBase, realTarget) {
		return "", fmt.Errorf("capsule: path %q escapes the capsule root", relPath)
	}
	return realTarget, nil
}

// resolveRealPath returns the symlink-canonicalized form of p. When p does not
// exist yet, the walk continues upward through filepath.Dir until an existing
// ancestor is found; that ancestor is canonicalized with filepath.EvalSymlinks
// and the remaining suffix segments are re-attached in reverse order, so
// callers can confine paths whose intermediate directories have not been
// created yet (for example "notes/2026/entry.md").
func resolveRealPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("capsule: resolve %q: %w", p, err)
	}
	var suffix []string
	remaining := abs
	for {
		if real, err := filepath.EvalSymlinks(remaining); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				real = filepath.Join(real, suffix[i])
			}
			return real, nil
		}
		parent := filepath.Dir(remaining)
		if parent == remaining {
			return "", fmt.Errorf("capsule: resolve %q: no existing ancestor could be resolved", p)
		}
		suffix = append(suffix, filepath.Base(remaining))
		remaining = parent
	}
}

// strictlyInside reports whether child lies strictly inside dir. The check is
// case-insensitive on platforms whose default filesystem semantics are
// case-insensitive (Windows and macOS).
func strictlyInside(dir, child string) bool {
	rel, err := filepath.Rel(dir, child)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return false
	}
	if !caseInsensitiveFS() {
		return true
	}
	return strings.HasPrefix(pathKey(child), strings.TrimSuffix(pathKey(dir), "/")+"/")
}

// caseInsensitiveFS reports whether the current platform's default filesystem
// semantics are case-insensitive.
func caseInsensitiveFS() bool {
	return runtime.GOOS == "windows" || runtime.GOOS == "darwin"
}

// pathKey normalizes p for case-insensitive comparison.
func pathKey(p string) string {
	slash := filepath.ToSlash(p)
	if caseInsensitiveFS() {
		return strings.ToLower(slash)
	}
	return slash
}

// checkRelPath rejects empty, absolute and ".."-escaping paths. Backslashes are
// normalized to forward slashes on every OS so POSIX builds also catch
// Windows-style escapes such as "..\secret" or "rules\..\..\x".
func checkRelPath(p string) error {
	slash := strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(p)), "\\", "/")
	if slash == "" {
		return errors.New("path must not be empty")
	}
	if isAbsPath(slash) {
		return fmt.Errorf("path %q must be relative to the capsule root", p)
	}
	for _, seg := range strings.Split(path.Clean(slash), "/") {
		if seg == ".." {
			return fmt.Errorf("path %q escapes the capsule root", p)
		}
	}
	return nil
}

// isAbsPath reports whether s is absolute on any platform: a leading "/" or
// "\", a Windows drive-letter prefix (including drive-relative forms such as
// "C:foo"), or a platform-native absolute path. The drive-letter check is no
// longer gated on runtime.GOOS, so a manifest cannot smuggle a Windows path
// into a POSIX build.
func isAbsPath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
		return true
	}
	slash := strings.ReplaceAll(s, "\\", "/")
	if strings.HasPrefix(slash, "/") {
		return true
	}
	if driveLetter.MatchString(s) || driveLetter.MatchString(slash) || hasDrivePrefix(s) || hasDrivePrefix(slash) {
		return true
	}
	return filepath.IsAbs(s)
}

// hasDrivePrefix reports whether s starts with a Windows drive letter followed
// by a colon, covering both "C:/dir" and drive-relative "C:dir" forms.
func hasDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// manifestStrings returns every string field of m that could carry a secret.
func manifestStrings(m *Manifest) []string {
	out := []string{m.Name, m.License.ID, m.License.Owner, m.MemoryDir}
	out = append(out, m.Rules...)
	out = append(out, m.Skills...)
	out = append(out, m.Capabilities...)
	out = append(out, m.Promote.Denylist...)
	return out
}

// findCredential returns the first credential-like substring of s, or "".
func findCredential(s string) string {
	for _, re := range credentialPatterns {
		if hit := re.FindString(s); hit != "" {
			return hit
		}
	}
	return ""
}

// scanFiles walks baseDir and returns deterministically sorted lock entries.
//
// ".git" directories are skipped at any depth. The lockfile and audit file are
// skipped only at the capsule root, so a same-named file inside a subdirectory
// (for example "rules/capsule.lock.json") is still hashed.
//
// Symlinks are rejected with an explicit error rather than silently skipped, so
// Seal and VerifyLock fail loudly when a symlink is planted inside the capsule
// (including a symlinked baseDir root, which WalkDir reports via Lstat).
func scanFiles(baseDir string) ([]LockEntry, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("capsule: base directory must not be empty")
	}
	var entries []LockEntry
	err := filepath.WalkDir(baseDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Only directories and regular files may be hashed. Symlinks, FIFOs,
		// sockets and device nodes are rejected loudly so Seal and VerifyLock
		// fail instead of silently locking a non-regular entry.
		if !d.IsDir() && !d.Type().IsRegular() {
			kind := "irregular"
			switch {
			case d.Type()&fs.ModeSymlink != 0:
				kind = "symlink"
			case d.Type()&fs.ModeNamedPipe != 0:
				kind = "fifo"
			case d.Type()&fs.ModeSocket != 0:
				kind = "socket"
			case d.Type()&fs.ModeDevice != 0 || d.Type()&fs.ModeCharDevice != 0:
				kind = "device"
			}
			return fmt.Errorf("capsule: refusing to hash non-regular %s %q", kind, p)
		}
		if d.IsDir() {
			if p != baseDir && d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("capsule: refusing symlink %s", p)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := relSlash(baseDir, p)
		if err != nil {
			return err
		}
		if rel == LockFile || rel == AuditFile {
			return nil
		}
		sum, size, err := hashFile(p)
		if err != nil {
			return err
		}
		entries = append(entries, LockEntry{Path: rel, SHA256: sum, Size: size})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("capsule: scan %s: %w", baseDir, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

// relSlash returns the slash-normalized path of p relative to baseDir.
func relSlash(baseDir, p string) (string, error) {
	rel, err := filepath.Rel(baseDir, p)
	if err != nil {
		return "", err
	}
	slash := filepath.ToSlash(rel)
	if slash == ".." || strings.HasPrefix(slash, "../") {
		return "", fmt.Errorf("capsule: file %q escapes the capsule root", p)
	}
	return slash, nil
}

// hashFile returns the SHA-256 hex digest and size of the file at p.
func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("capsule: hash %s: %w", p, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// rootHash folds sorted entries into a single deterministic digest.
//
// Each entry is framed as "<len(path)>:<path>\x00<sha256>\n" so that filenames
// containing newlines, colons or NUL-adjacent bytes cannot collide with a
// neighbouring entry's framing.
func rootHash(entries []LockEntry) (string, error) {
	h := sha256.New()
	for _, e := range entries {
		if _, err := fmt.Fprintf(h, "%d:%s\x00%s\n", len(e.Path), e.Path, e.SHA256); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// diffEntries describes added, removed and modified files between two
// entry sets.
func diffEntries(want, have []LockEntry) []string {
	wantIdx := make(map[string]LockEntry, len(want))
	for _, e := range want {
		wantIdx[e.Path] = e
	}
	haveIdx := make(map[string]LockEntry, len(have))
	for _, e := range have {
		haveIdx[e.Path] = e
	}

	var diffs []string
	for _, e := range want {
		cur, ok := haveIdx[e.Path]
		if !ok {
			diffs = append(diffs, "removed: "+e.Path)
			continue
		}
		if cur.SHA256 != e.SHA256 || cur.Size != e.Size {
			diffs = append(diffs, fmt.Sprintf("modified: %s (sha256 %s -> %s, size %d -> %d)", e.Path, e.SHA256, cur.SHA256, e.Size, cur.Size))
		}
	}
	for _, e := range have {
		if _, ok := wantIdx[e.Path]; !ok {
			diffs = append(diffs, "added: "+e.Path)
		}
	}
	return diffs
}

// writeText writes content to path atomically, creating parent directories as
// needed.
func writeText(path, content string) error {
	return writeFileAtomic(path, []byte(content), 0o644)
}

// writeFileAtomic writes data to path by creating a temporary file in the
// destination directory, syncing it, and renaming it over path. The temporary
// file is removed if any step fails, so readers never observe a partially
// written manifest, lockfile or state file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("capsule: create dir for %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("capsule: create temp file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("capsule: write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("capsule: sync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("capsule: close %s: %w", path, err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("capsule: chmod %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("capsule: rename %s: %w", path, err)
	}
	return nil
}
