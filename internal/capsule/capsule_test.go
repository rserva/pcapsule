package capsule

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const testOwner = "ryans"

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
}

func removeTestFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("Remove(%q): %v", path, err)
	}
}

func readFileIfExists(t *testing.T, path string) ([]byte, bool) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false
		}
		t.Fatalf("ReadFile(%q): %v", path, err)
	}
	return raw, true
}

func sha256OfBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sha256OfFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", path, err)
	}
	return sha256OfBytes(raw)
}

func readLockfile(t *testing.T, baseDir string) Lockfile {
	t.Helper()
	raw, ok := readFileIfExists(t, filepath.Join(baseDir, "capsule.lock.json"))
	if !ok {
		t.Fatalf("expected lockfile at %s to exist", filepath.Join(baseDir, "capsule.lock.json"))
	}
	var lf Lockfile
	if err := json.Unmarshal(raw, &lf); err != nil {
		t.Fatalf("unmarshal lockfile: %v", err)
	}
	return lf
}

func newInitBase(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "base")
	if err := Init(dir, "personal", testOwner); err != nil {
		t.Fatalf("Init(%q): %v", dir, err)
	}
	return dir
}

func validManifest() *Manifest {
	return &Manifest{
		Version: 1,
		Name:    "personal",
		License: License{
			ID:    "pcapsule-revocable-bgip-1.0",
			Owner: testOwner,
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
		Promote:      PromoteConfig{Denylist: []string{"AcmeCorp", "internal.acme.local"}},
	}
}

func assertHex64(t *testing.T, label, value string) {
	t.Helper()
	if len(value) != 64 {
		t.Fatalf("%s: expected 64 char hex digest, got %d chars (%q)", label, len(value), value)
	}
	if _, err := hex.DecodeString(value); err != nil {
		t.Fatalf("%s: not valid hex: %v", label, err)
	}
}

func TestInitCreatesExpectedFiles(t *testing.T) {
	base := newInitBase(t)

	want := []string{
		filepath.Join("rules", "AGENTS.md"),
		filepath.Join("skills", "default", "SKILL.md"),
		filepath.Join("memory", "heuristics.md"),
		"capsule.yaml",
		"capsule.lock.json",
	}
	for _, rel := range want {
		if _, ok := readFileIfExists(t, filepath.Join(base, filepath.FromSlash(rel))); !ok {
			t.Errorf("Init did not create %s", rel)
		}
	}
}

func TestInitWritesManifestDefaults(t *testing.T) {
	base := newInitBase(t)

	m, err := Load(base)
	if err != nil {
		t.Fatalf("Load(%q): %v", base, err)
	}
	if m.Version != 1 {
		t.Errorf("Version = %d, want 1", m.Version)
	}
	if m.Name != "personal" {
		t.Errorf("Name = %q, want %q", m.Name, "personal")
	}
	if m.License.ID != "pcapsule-revocable-bgip-1.0" {
		t.Errorf("License.ID = %q, want %q", m.License.ID, "pcapsule-revocable-bgip-1.0")
	}
	if m.License.Owner != testOwner {
		t.Errorf("License.Owner = %q, want %q", m.License.Owner, testOwner)
	}
	if m.License.Terms.AllowCopy {
		t.Error("AllowCopy = true, want false")
	}
	if m.License.Terms.AllowRetainAfterUnmount {
		t.Error("AllowRetainAfterUnmount = true, want false")
	}
	if m.License.Terms.AllowRedistribution {
		t.Error("AllowRedistribution = true, want false")
	}
	if m.License.Terms.AllowModelTraining {
		t.Error("AllowModelTraining = true, want false")
	}
	if !m.License.Terms.OutputsBelongToHost {
		t.Error("OutputsBelongToHost = false, want true")
	}
	if len(m.Rules) != 1 || m.Rules[0] != "rules/AGENTS.md" {
		t.Errorf("Rules = %#v, want [rules/AGENTS.md]", m.Rules)
	}
	if len(m.Skills) != 1 || m.Skills[0] != "skills" {
		t.Errorf("Skills = %#v, want [skills]", m.Skills)
	}
	if m.MemoryDir != "memory" {
		t.Errorf("MemoryDir = %q, want %q", m.MemoryDir, "memory")
	}
	if len(m.Capabilities) != 2 || m.Capabilities[0] != "repo.read" || m.Capabilities[1] != "tests.run" {
		t.Errorf("Capabilities = %#v, want [repo.read tests.run]", m.Capabilities)
	}
}

func TestInitRejectsEmptyName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "base")
	if err := Init(dir, "", testOwner); err == nil {
		t.Fatal("Init with empty name: expected error, got nil")
	}
}

func TestInitRejectsEmptyOwner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "base")
	if err := Init(dir, "personal", ""); err == nil {
		t.Fatal("Init with empty owner: expected error, got nil")
	}
}

func TestInitSealsBase(t *testing.T) {
	base := newInitBase(t)

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Fatalf("VerifyLock after Init = false, want true; diffs=%v", diffs)
	}
	if len(diffs) != 0 {
		t.Errorf("VerifyLock diffs = %v, want empty", diffs)
	}
}

func TestLoadMissingManifest(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("Load on directory without capsule.yaml: expected error, got nil")
	}
}

func TestLoadValidManifest(t *testing.T) {
	dir := t.TempDir()
	raw, err := yaml.Marshal(validManifest())
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	m, err := Load(dir)
	if err != nil {
		t.Fatalf("Load(%q): %v", dir, err)
	}
	if m.Name != "personal" {
		t.Errorf("Name = %q, want %q", m.Name, "personal")
	}
	if len(m.Promote.Denylist) != 2 || m.Promote.Denylist[0] != "AcmeCorp" {
		t.Errorf("Promote.Denylist = %#v, want [AcmeCorp internal.acme.local]", m.Promote.Denylist)
	}
}

func TestLoadRejectsInvalidManifest(t *testing.T) {
	dir := t.TempDir()
	m := validManifest()
	m.Version = 0
	raw, err := yaml.Marshal(m)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load with invalid manifest: expected error, got nil")
	}
}

func TestValidateValid(t *testing.T) {
	if err := Validate(validManifest()); err != nil {
		t.Fatalf("Validate(valid): %v", err)
	}
}

func TestValidateRejectsBadVersion(t *testing.T) {
	for _, v := range []int{0, -1} {
		m := validManifest()
		m.Version = v
		if err := Validate(m); err == nil {
			t.Errorf("Validate with Version=%d: expected error, got nil", v)
		}
	}
}

func TestValidateRejectsEmptyName(t *testing.T) {
	m := validManifest()
	m.Name = ""
	if err := Validate(m); err == nil {
		t.Fatal("Validate with empty Name: expected error, got nil")
	}
}

func TestValidateRejectsEmptyLicenseFields(t *testing.T) {
	byID := validManifest()
	byID.License.ID = ""
	if err := Validate(byID); err == nil {
		t.Error("Validate with empty License.ID: expected error, got nil")
	}

	byOwner := validManifest()
	byOwner.License.Owner = ""
	if err := Validate(byOwner); err == nil {
		t.Error("Validate with empty License.Owner: expected error, got nil")
	}
}

func TestValidateRejectsAbsoluteRulePath(t *testing.T) {
	m := validManifest()
	m.Rules = []string{filepath.Join(t.TempDir(), "AGENTS.md")}
	if err := Validate(m); err == nil {
		t.Fatalf("Validate with absolute Rules entry %q: expected error, got nil", m.Rules[0])
	}
}

func TestValidateRejectsAbsoluteSkillPath(t *testing.T) {
	m := validManifest()
	m.Skills = []string{filepath.Join(t.TempDir(), "skills")}
	if err := Validate(m); err == nil {
		t.Fatalf("Validate with absolute Skills entry %q: expected error, got nil", m.Skills[0])
	}
}

func TestValidateRejectsAbsoluteMemoryDir(t *testing.T) {
	m := validManifest()
	m.MemoryDir = filepath.Join(t.TempDir(), "memory")
	if err := Validate(m); err == nil {
		t.Fatalf("Validate with absolute MemoryDir %q: expected error, got nil", m.MemoryDir)
	}
}

func TestValidateRejectsWindowsAbsolutePaths(t *testing.T) {
	m := validManifest()
	m.Rules = []string{`C:\Windows\System32\drivers\etc\hosts`}
	if err := Validate(m); err == nil {
		t.Fatal("Validate with drive-letter Rules entry: expected error, got nil")
	}
}

func TestValidateRejectsDotDotEscape(t *testing.T) {
	rules := validManifest()
	rules.Rules = []string{"rules/../../../etc/passwd"}
	if err := Validate(rules); err == nil {
		t.Error("Validate with ..-escaping Rules entry: expected error, got nil")
	}

	skills := validManifest()
	skills.Skills = []string{"../outside-skills"}
	if err := Validate(skills); err == nil {
		t.Error("Validate with ..-escaping Skills entry: expected error, got nil")
	}

	memory := validManifest()
	memory.MemoryDir = "../memory"
	if err := Validate(memory); err == nil {
		t.Error("Validate with ..-escaping MemoryDir: expected error, got nil")
	}

	leading := validManifest()
	leading.Rules = []string{"../AGENTS.md"}
	if err := Validate(leading); err == nil {
		t.Error("Validate with leading .. Rules entry: expected error, got nil")
	}
}

func TestValidateRejectsCredentialLikeTokens(t *testing.T) {
	tokens := []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz123456",
		"github_pat_11ABCDEFGHIJKL0abcdefghijklmn",
		"sk-abcdefghijklmnopqrstuvwxyz123456",
		"-----BEGIN RSA PRIVATE KEY-----",
	}
	for _, token := range tokens {
		t.Run(token, func(t *testing.T) {
			inRules := validManifest()
			inRules.Rules = []string{"rules/" + token + ".md"}
			if err := Validate(inRules); err == nil {
				t.Errorf("Validate with credential token %q in Rules: expected error, got nil", token)
			}

			inName := validManifest()
			inName.Name = "capsule-" + token
			if err := Validate(inName); err == nil {
				t.Errorf("Validate with credential token %q in Name: expected error, got nil", token)
			}

			inOwner := validManifest()
			inOwner.License.Owner = testOwner + "-" + token
			if err := Validate(inOwner); err == nil {
				t.Errorf("Validate with credential token %q in License.Owner: expected error, got nil", token)
			}
		})
	}
}

func TestValidateAllowsOrdinaryNestedPaths(t *testing.T) {
	m := validManifest()
	m.Rules = []string{"rules/AGENTS.md", "rules/sub/EXTRA.md"}
	m.Skills = []string{"skills", "skills/default"}
	m.MemoryDir = "memory/nested"
	if err := Validate(m); err != nil {
		t.Fatalf("Validate with ordinary nested paths: %v", err)
	}
}

func TestSealWritesLockfile(t *testing.T) {
	base := newInitBase(t)

	lf := readLockfile(t, base)
	if lf.Version != 1 {
		t.Errorf("lock Version = %d, want 1", lf.Version)
	}
	if lf.Capsule != "personal" {
		t.Errorf("lock Capsule = %q, want %q", lf.Capsule, "personal")
	}
	assertHex64(t, "lock RootHash", lf.RootHash)
	if len(lf.Entries) == 0 {
		t.Fatal("lock Entries is empty, want populated")
	}
}

func TestSealEntriesCoverManifestFiles(t *testing.T) {
	base := newInitBase(t)
	lf := readLockfile(t, base)

	got := map[string]LockEntry{}
	for _, e := range lf.Entries {
		got[e.Path] = e
	}
	for _, rel := range []string{"rules/AGENTS.md", "skills/default/SKILL.md", "memory/heuristics.md", "capsule.yaml"} {
		entry, ok := got[rel]
		if !ok {
			t.Errorf("lock entries missing %q (have %v)", rel, keysOf(lf.Entries))
			continue
		}
		assertHex64(t, "entry sha256 for "+rel, entry.SHA256)
		info, err := os.Stat(filepath.Join(base, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("Stat(%q): %v", rel, err)
		}
		if entry.Size != info.Size() {
			t.Errorf("entry size for %q = %d, want %d", rel, entry.Size, info.Size())
		}
		if entry.SHA256 != sha256OfFile(t, filepath.Join(base, filepath.FromSlash(rel))) {
			t.Errorf("entry sha256 for %q does not match file digest", rel)
		}
	}
}

func TestSealEntriesAreSortedAndSlashNormalized(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "skills", "zebra", "SKILL.md"), "# zebra\n")
	writeTestFile(t, filepath.Join(base, "skills", "alpha", "SKILL.md"), "# alpha\n")
	if _, err := Seal(base); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	lf := readLockfile(t, base)
	prev := ""
	for i, e := range lf.Entries {
		if strings.Contains(e.Path, "\\") {
			t.Errorf("entry %d path %q is not slash-normalized", i, e.Path)
		}
		if prev != "" && e.Path < prev {
			t.Errorf("entries not sorted at index %d: %q after %q", i, e.Path, prev)
		}
		prev = e.Path
	}
}

func TestSealSkipsIgnoredFiles(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "promote.audit.jsonl"), `{"timestamp":"2024-01-01T00:00:00Z"}`+"\n")
	if err := os.MkdirAll(filepath.Join(base, ".git"), 0o755); err != nil {
		t.Fatalf("MkdirAll(.git): %v", err)
	}
	writeTestFile(t, filepath.Join(base, ".git", "HEAD"), "ref: refs/heads/main\n")

	lf := readLockfile(t, base)
	for _, e := range lf.Entries {
		if e.Path == "capsule.lock.json" || e.Path == "promote.audit.jsonl" || strings.HasPrefix(e.Path, ".git/") {
			t.Errorf("lock entry %q should have been skipped", e.Path)
		}
	}
}

func TestSealIsDeterministic(t *testing.T) {
	base := newInitBase(t)

	first, err := Seal(base)
	if err != nil {
		t.Fatalf("Seal (first): %v", err)
	}
	second, err := Seal(base)
	if err != nil {
		t.Fatalf("Seal (second): %v", err)
	}
	if first.RootHash != second.RootHash {
		t.Errorf("RootHash not deterministic: %q != %q", first.RootHash, second.RootHash)
	}
	if len(first.Entries) != len(second.Entries) {
		t.Errorf("entry count changed between seals: %d != %d", len(first.Entries), len(second.Entries))
	}
}

func TestSealRejectsInvalidManifest(t *testing.T) {
	dir := t.TempDir()
	m := validManifest()
	m.License.Owner = ""
	raw, err := yaml.Marshal(m)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Seal(dir); err == nil {
		t.Fatal("Seal with invalid manifest: expected error, got nil")
	}
}

func TestVerifyLockCleanAfterInit(t *testing.T) {
	base := newInitBase(t)

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Fatalf("VerifyLock = false, want true; diffs=%v", diffs)
	}
	if len(diffs) != 0 {
		t.Errorf("diffs = %v, want none", diffs)
	}
}

func TestVerifyLockDetectsModifiedFile(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "rules", "AGENTS.md"), "# tampered persona\n")

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if ok {
		t.Fatal("VerifyLock = true after modifying rules/AGENTS.md, want false")
	}
	joined := strings.Join(diffs, "\n")
	if !strings.Contains(joined, "rules/AGENTS.md") {
		t.Errorf("diffs %v do not mention rules/AGENTS.md", diffs)
	}
	if !strings.Contains(strings.ToLower(joined), "modif") {
		t.Errorf("diffs %v do not describe a modification", diffs)
	}
}

func TestVerifyLockDetectsAddedFile(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "notes", "new.md"), "brand new note\n")

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if ok {
		t.Fatal("VerifyLock = true after adding notes/new.md, want false")
	}
	joined := strings.Join(diffs, "\n")
	if !strings.Contains(joined, "notes/new.md") {
		t.Errorf("diffs %v do not mention notes/new.md", diffs)
	}
	if !strings.Contains(strings.ToLower(joined), "add") {
		t.Errorf("diffs %v do not describe an addition", diffs)
	}
}

func TestVerifyLockDetectsRemovedFile(t *testing.T) {
	base := newInitBase(t)
	removeTestFile(t, filepath.Join(base, "memory", "heuristics.md"))

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if ok {
		t.Fatal("VerifyLock = true after removing memory/heuristics.md, want false")
	}
	joined := strings.Join(diffs, "\n")
	if !strings.Contains(joined, "memory/heuristics.md") {
		t.Errorf("diffs %v do not mention memory/heuristics.md", diffs)
	}
	if !strings.Contains(strings.ToLower(joined), "remov") {
		t.Errorf("diffs %v do not describe a removal", diffs)
	}
}

func TestVerifyLockDetectsMultipleChanges(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "rules", "AGENTS.md"), "# tampered\n")
	writeTestFile(t, filepath.Join(base, "extra.md"), "added\n")
	removeTestFile(t, filepath.Join(base, "memory", "heuristics.md"))

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if ok {
		t.Fatal("VerifyLock = true with modified/added/removed files, want false")
	}
	if len(diffs) < 3 {
		t.Errorf("diffs = %v, want at least 3 entries", diffs)
	}
}

func TestVerifyLockIgnoresAuditAndGitFiles(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "promote.audit.jsonl"), `{"timestamp":"2024-01-01T00:00:00Z"}`+"\n")
	if err := os.MkdirAll(filepath.Join(base, ".git"), 0o755); err != nil {
		t.Fatalf("MkdirAll(.git): %v", err)
	}
	writeTestFile(t, filepath.Join(base, ".git", "HEAD"), "ref: refs/heads/main\n")

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Fatalf("VerifyLock = false with only ignored files present, want true; diffs=%v", diffs)
	}
}

func TestVerifyLockCleanAfterReSeal(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "rules", "AGENTS.md"), "# tampered\n")

	if ok, _, err := VerifyLock(base); err != nil {
		t.Fatalf("VerifyLock: %v", err)
	} else if ok {
		t.Fatal("VerifyLock = true before re-seal, want false")
	}

	if _, err := Seal(base); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock after re-seal: %v", err)
	}
	if !ok {
		t.Fatalf("VerifyLock after re-seal = false, want true; diffs=%v", diffs)
	}
}

func TestVerifyLockMissingLockfile(t *testing.T) {
	dir := t.TempDir()
	m := validManifest()
	raw, err := yaml.Marshal(m)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := VerifyLock(dir); err == nil {
		t.Fatal("VerifyLock without capsule.lock.json: expected error, got nil")
	}
}

func TestComputeDirHashIgnoresLockAndAudit(t *testing.T) {
	base := newInitBase(t)

	before, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	assertHex64(t, "ComputeDirHash", before)

	writeTestFile(t, filepath.Join(base, "promote.audit.jsonl"), `{"timestamp":"2024-01-01T00:00:00Z"}`+"\n")
	writeTestFile(t, filepath.Join(base, "promote.audit.jsonl"), `{"timestamp":"2024-01-02T00:00:00Z"}`+"\n")

	after, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash after audit writes: %v", err)
	}
	if before != after {
		t.Errorf("ComputeDirHash changed after promote.audit.jsonl writes: %q != %q", before, after)
	}
}

func TestComputeDirHashIgnoresLockfileRewrites(t *testing.T) {
	base := newInitBase(t)

	before, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if _, err := Seal(base); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	after, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash after Seal: %v", err)
	}
	if before != after {
		t.Errorf("ComputeDirHash changed after Seal rewrote capsule.lock.json: %q != %q", before, after)
	}
}

func TestComputeDirHashIgnoresGitDirectory(t *testing.T) {
	base := newInitBase(t)

	before, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(base, ".git", "objects"), 0o755); err != nil {
		t.Fatalf("MkdirAll(.git/objects): %v", err)
	}
	writeTestFile(t, filepath.Join(base, ".git", "HEAD"), "ref: refs/heads/main\n")
	writeTestFile(t, filepath.Join(base, ".git", "objects", "ab", "cdef1234"), "binary\n")

	after, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash after .git writes: %v", err)
	}
	if before != after {
		t.Errorf("ComputeDirHash changed after .git writes: %q != %q", before, after)
	}
}

func TestComputeDirHashChangesOnContentChange(t *testing.T) {
	base := newInitBase(t)

	before, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	writeTestFile(t, filepath.Join(base, "memory", "heuristics.md"), "# different heuristics\n")

	after, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash after edit: %v", err)
	}
	if before == after {
		t.Errorf("ComputeDirHash unchanged after content edit (%q)", before)
	}
}

func TestComputeDirHashChangesOnNewFile(t *testing.T) {
	base := newInitBase(t)

	before, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	writeTestFile(t, filepath.Join(base, "skills", "extra", "SKILL.md"), "# extra\n")

	after, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash after add: %v", err)
	}
	if before == after {
		t.Errorf("ComputeDirHash unchanged after adding a file (%q)", before)
	}
}

func TestComputeDirHashMatchesLockRootHash(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "skills", "extra", "SKILL.md"), "# extra\n")

	lf, err := Seal(base)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	dh, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if lf.RootHash != dh {
		t.Errorf("lock RootHash %q != ComputeDirHash %q", lf.RootHash, dh)
	}
}

func TestComputeDirHashIsDeterministic(t *testing.T) {
	base := newInitBase(t)

	first, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash (first): %v", err)
	}
	second, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash (second): %v", err)
	}
	if first != second {
		t.Errorf("ComputeDirHash not deterministic: %q != %q", first, second)
	}
}

func TestComputeDirHashOrderIndependentOfCreationOrder(t *testing.T) {
	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	if err := Init(a, "personal", testOwner); err != nil {
		t.Fatalf("Init(a): %v", err)
	}
	if err := Init(b, "personal", testOwner); err != nil {
		t.Fatalf("Init(b): %v", err)
	}

	writeTestFile(t, filepath.Join(a, "skills", "zebra", "SKILL.md"), "# zebra\n")
	writeTestFile(t, filepath.Join(a, "skills", "alpha", "SKILL.md"), "# alpha\n")
	writeTestFile(t, filepath.Join(b, "skills", "alpha", "SKILL.md"), "# alpha\n")
	writeTestFile(t, filepath.Join(b, "skills", "zebra", "SKILL.md"), "# zebra\n")

	ha, err := ComputeDirHash(a)
	if err != nil {
		t.Fatalf("ComputeDirHash(a): %v", err)
	}
	hb, err := ComputeDirHash(b)
	if err != nil {
		t.Fatalf("ComputeDirHash(b): %v", err)
	}
	if ha != hb {
		t.Errorf("hashes differ for identically-contented trees: %q != %q", ha, hb)
	}
}

func TestValidNameAccepts(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"personal",
		"personal-capsule",
		"personal.capsule",
		"personal_capsule",
		"capsule2",
		"a1b2c3d4",
		"0.1.2",
		strings.Repeat("a", 64),
	}
	for _, name := range valid {
		if !ValidName(name) {
			t.Errorf("ValidName(%q) = false, want true", name)
		}
	}
}

func TestValidNameRejects(t *testing.T) {
	invalid := []string{
		"",
		"Foo",
		"PERSONAL",
		"myCapsule",
		".hidden",
		".",
		"..",
		"_leading",
		"-leading",
		"../foo",
		"../../foo",
		"x/../../../../OUTSIDE",
		"rules/AGENTS.md",
		"/absolute",
		`C:\acme`,
		"my capsule",
		"capsule\tname",
		"capsule\nname",
		"capsule name!",
		"capsule@home",
		"café",
		"capsule/",
		strings.Repeat("a", 65),
	}
	for _, name := range invalid {
		if ValidName(name) {
			t.Errorf("ValidName(%q) = true, want false", name)
		}
	}
}

func TestInitRejectsInvalidNames(t *testing.T) {
	invalid := []string{
		"x/../../../../OUTSIDE",
		"../foo",
		"Foo",
		".hidden",
		"my capsule",
		strings.Repeat("a", 65),
	}
	for _, name := range invalid {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "base")
			if err := Init(dir, name, testOwner); err == nil {
				t.Fatalf("Init with name %q: expected error, got nil", name)
			}
			if _, err := os.Stat(filepath.Join(dir, "capsule.yaml")); err == nil {
				t.Errorf("Init with name %q wrote capsule.yaml despite rejecting the name", name)
			}
		})
	}
}

func TestInitAcceptsValidName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "base")
	if err := Init(dir, "team-capsule.v2", testOwner); err != nil {
		t.Fatalf("Init with valid name: %v", err)
	}
	m, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if m.Name != "team-capsule.v2" {
		t.Errorf("Name = %q, want %q", m.Name, "team-capsule.v2")
	}
}

func TestValidateRejectsInvalidNames(t *testing.T) {
	invalid := []string{
		"x/../../../../OUTSIDE",
		"../foo",
		"Foo",
		".hidden",
		"my capsule",
		"capsule/inner",
		strings.Repeat("a", 65),
	}
	for _, name := range invalid {
		m := validManifest()
		m.Name = name
		if err := Validate(m); err == nil {
			t.Errorf("Validate with Name=%q: expected error, got nil", name)
		}
	}
}

func TestValidateAcceptsValidNames(t *testing.T) {
	for _, name := range []string{"personal", "team-capsule.v2", "capsule_1", "0"} {
		m := validManifest()
		m.Name = name
		if err := Validate(m); err != nil {
			t.Errorf("Validate with Name=%q: %v", name, err)
		}
	}
}

func TestLoadRejectsUnknownTopLevelField(t *testing.T) {
	dir := t.TempDir()
	raw, err := yaml.Marshal(validManifest())
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	raw = append(raw, []byte("capabilites:\n  - repo.read\n")...)
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load with misspelled top-level field: expected error, got nil")
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	dir := t.TempDir()
	raw, err := yaml.Marshal(validManifest())
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	raw = append(raw, []byte("totally_unknown_field: 1\n")...)
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load with unknown top-level field: expected error, got nil")
	}
}

func TestLoadAcceptsKnownFieldsOnly(t *testing.T) {
	dir := t.TempDir()
	raw, err := yaml.Marshal(validManifest())
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatalf("Load with only known fields: %v", err)
	}
}

func TestValidateAllowsPathLikeDenylistEntries(t *testing.T) {
	entries := []string{
		`C:\acme`,
		`D:\secrets\internal`,
		"../internal",
		"../../etc/passwd",
		"/etc/shadow",
		"AcmeCorp",
		"internal.acme.local",
	}
	m := validManifest()
	m.Promote.Denylist = entries
	if err := Validate(m); err != nil {
		t.Fatalf("Validate with path-like denylist entries %#v: %v", entries, err)
	}
}

func TestLoadPreservesPathLikeDenylist(t *testing.T) {
	dir := t.TempDir()
	m := validManifest()
	m.Promote.Denylist = []string{`C:\acme`, "../internal", "AcmeCorp"}
	raw, err := yaml.Marshal(m)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capsule.yaml"), raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	got, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Promote.Denylist) != 3 {
		t.Fatalf("Promote.Denylist = %#v, want 3 entries", got.Promote.Denylist)
	}
	want := []string{`C:\acme`, "../internal", "AcmeCorp"}
	for i, w := range want {
		if got.Promote.Denylist[i] != w {
			t.Errorf("Promote.Denylist[%d] = %q, want %q", i, got.Promote.Denylist[i], w)
		}
	}
}

func TestValidateRejectsWindowsDrivePathsOnAllOSes(t *testing.T) {
	base := t.TempDir()
	cases := []string{
		`C:\Windows\System32`,
		`c:\windows\system32`,
		`C:foo`,
		`c:foo`,
		`\\etc\passwd`,
		`..\..\etc\passwd`,
	}
	for _, target := range cases {
		if _, err := Confine(base, target); err == nil {
			t.Errorf("Confine(%q) on %s: expected error, got nil", target, runtime.GOOS)
		}
	}
}

func TestValidateRejectsPermissiveLicenseTerms(t *testing.T) {
	m := validManifest()
	m.License.Terms.AllowCopy = true
	if err := Validate(m); err == nil {
		t.Fatal("Validate with License.Terms.AllowCopy=true: expected error, got nil")
	}

	m = validManifest()
	m.License.Terms.OutputsBelongToHost = false
	if err := Validate(m); err == nil {
		t.Fatal("Validate with License.Terms.OutputsBelongToHost=false: expected error, got nil")
	}
}

func TestConfineResolvesSymlinkedBaseDir(t *testing.T) {
	root := t.TempDir()
	realBase := filepath.Join(root, "real-base")
	if err := os.MkdirAll(realBase, 0o755); err != nil {
		t.Fatalf("MkdirAll(realBase): %v", err)
	}
	linkBase := filepath.Join(root, "link-base")
	if err := os.Symlink(realBase, linkBase); err != nil {
		t.Skipf("os.Symlink unsupported on this platform: %v", err)
	}

	got, err := Confine(linkBase, "rules/AGENTS.md")
	if err != nil {
		t.Fatalf("Confine through symlinked baseDir: %v", err)
	}
	want, err := filepath.EvalSymlinks(realBase)
	if err != nil {
		t.Fatalf("EvalSymlinks(realBase): %v", err)
	}
	if !strings.HasPrefix(got, want+string(os.PathSeparator)) {
		t.Errorf("Confine = %q, want path inside %q", got, want)
	}

	// Relative paths whose parent directories do not exist yet must still
	// resolve through the symlinked base directory.
	nested, err := Confine(linkBase, "notes/2026/entry.md")
	if err != nil {
		t.Fatalf("Confine with missing ancestors through symlinked baseDir: %v", err)
	}
	if !strings.HasPrefix(nested, want+string(os.PathSeparator)) {
		t.Errorf("Confine = %q, want path inside %q", nested, want)
	}
}

func TestConfineRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(base, "rules"), 0o755); err != nil {
		t.Fatalf("MkdirAll(base): %v", err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatalf("MkdirAll(outside): %v", err)
	}
	link := filepath.Join(base, "rules", "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("os.Symlink unsupported on this platform: %v", err)
	}

	if _, err := Confine(base, "rules/escape/AGENTS.md"); err == nil {
		t.Fatal("Confine through escaping symlink: expected error, got nil")
	}
}

func TestSealAndVerifyLockRejectPlantedSymlink(t *testing.T) {
	base := newInitBase(t)
	link := filepath.Join(base, "rules", "planted.md")
	if err := os.Symlink(filepath.Join(base, "AGENTS.md"), link); err != nil {
		t.Skipf("os.Symlink unsupported on this platform: %v", err)
	}

	if _, err := Seal(base); err == nil {
		t.Fatal("Seal with planted symlink: expected error, got nil")
	}
	if ok, _, err := VerifyLock(base); err == nil && ok {
		t.Fatal("VerifyLock with planted symlink: expected error or non-clean, got clean")
	}
}

func TestSealHashesNestedLockfile(t *testing.T) {
	base := newInitBase(t)
	nested := filepath.Join(base, "rules", "capsule.lock.json")
	writeTestFile(t, nested, `{"version":1,"capsule":"personal","root_hash":"nested"}`+"\n")

	lf, err := Seal(base)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	got := map[string]LockEntry{}
	for _, e := range lf.Entries {
		got[e.Path] = e
	}
	entry, ok := got["rules/capsule.lock.json"]
	if !ok {
		t.Fatalf("lock entries missing rules/capsule.lock.json (have %v)", keysOf(lf.Entries))
	}
	assertHex64(t, "nested lock entry sha256", entry.SHA256)
	if entry.SHA256 != sha256OfFile(t, nested) {
		t.Error("nested lock entry sha256 does not match file digest")
	}
	info, err := os.Stat(nested)
	if err != nil {
		t.Fatalf("Stat(nested lockfile): %v", err)
	}
	if entry.Size != info.Size() {
		t.Errorf("nested lock entry size = %d, want %d", entry.Size, info.Size())
	}
}

func TestSealHashesNestedAuditFile(t *testing.T) {
	base := newInitBase(t)
	nested := filepath.Join(base, "rules", "promote.audit.jsonl")
	writeTestFile(t, nested, `{"timestamp":"2024-01-01T00:00:00Z"}`+"\n")

	lf, err := Seal(base)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	found := false
	for _, e := range lf.Entries {
		if e.Path == "rules/promote.audit.jsonl" {
			found = true
			if e.SHA256 != sha256OfFile(t, nested) {
				t.Error("nested audit entry sha256 does not match file digest")
			}
		}
		if e.Path == "promote.audit.jsonl" {
			t.Error("root promote.audit.jsonl should have been skipped")
		}
	}
	if !found {
		t.Errorf("lock entries missing rules/promote.audit.jsonl (have %v)", keysOf(lf.Entries))
	}
}

func TestVerifyLockDetectsNestedLockfileChange(t *testing.T) {
	base := newInitBase(t)
	nested := filepath.Join(base, "rules", "capsule.lock.json")
	writeTestFile(t, nested, `{"version":1}`+"\n")

	if _, err := Seal(base); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if ok, diffs, err := VerifyLock(base); err != nil {
		t.Fatalf("VerifyLock: %v", err)
	} else if !ok {
		t.Fatalf("VerifyLock = false before tampering, want true; diffs=%v", diffs)
	}

	writeTestFile(t, nested, `{"version":2}`+"\n")

	ok, diffs, err := VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if ok {
		t.Fatal("VerifyLock = true after modifying nested rules/capsule.lock.json, want false")
	}
	joined := strings.Join(diffs, "\n")
	if !strings.Contains(joined, "rules/capsule.lock.json") {
		t.Errorf("diffs %v do not mention rules/capsule.lock.json", diffs)
	}
}

func TestComputeDirHashIncludesNestedLockfile(t *testing.T) {
	base := newInitBase(t)

	before, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	writeTestFile(t, filepath.Join(base, "rules", "capsule.lock.json"), `{"version":1}`+"\n")

	after, err := ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash after nested lockfile write: %v", err)
	}
	if before == after {
		t.Errorf("ComputeDirHash unchanged after adding nested rules/capsule.lock.json (%q)", before)
	}
}

func TestSealSkipsNestedGitDirectories(t *testing.T) {
	base := newInitBase(t)
	writeTestFile(t, filepath.Join(base, "rules", ".git", "HEAD"), "ref: refs/heads/main\n")
	writeTestFile(t, filepath.Join(base, "skills", "default", ".git", "config"), "[core]\n")

	lf, err := Seal(base)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	for _, e := range lf.Entries {
		if e.Path == ".git" || strings.HasPrefix(e.Path, ".git/") || strings.Contains(e.Path, "/.git/") {
			t.Errorf("lock entry %q should have been skipped (nested .git)", e.Path)
		}
	}
}

func TestSealLeavesNoTempFiles(t *testing.T) {
	base := newInitBase(t)

	if _, err := Seal(base); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Seal(base); err != nil {
		t.Fatalf("Seal (second): %v", err)
	}

	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", base, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.Contains(name, ".tmp") || strings.HasSuffix(name, "~") || strings.HasPrefix(name, "capsule.lock.json.") {
			t.Errorf("Seal left temp file %q in capsule root", name)
		}
	}
}

func keysOf(entries []LockEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Path)
	}
	return out
}
