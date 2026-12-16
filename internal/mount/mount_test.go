package mount

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rserva/pcapsule/internal/capsule"
)

const (
	testCapsuleName = "personal-base"
	testOwner       = "ryans"
)

func slash(p string) string {
	return filepath.ToSlash(p)
}

// setStateDir isolates the authoritative out-of-repo mount state store for the
// duration of a single test. Without this, tests would read and write the real
// user's ~/.pcapsule/mounts directory and leak state between runs.
func setStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PCAPSULE_STATE_DIR", dir)
	return dir
}

func newCapsule(t *testing.T) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "base")
	if err := capsule.Init(base, testCapsuleName, testOwner); err != nil {
		t.Fatalf("capsule.Init(%q) returned error: %v", base, err)
	}
	return base
}

func newRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git", "info"), 0o755); err != nil {
		t.Fatalf("MkdirAll(.git/info): %v", err)
	}
	return repo
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func writeTextFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

func writeTestJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	writeTextFile(t, path, string(b)+"\n")
}

func readMountState(t *testing.T, path string) MountState {
	t.Helper()
	var st MountState
	if err := json.Unmarshal([]byte(readFile(t, path)), &st); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return st
}

func assertPathMissing(t *testing.T, path, what string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("%s still present at %s (stat err=%v)", what, path, err)
	}
}

func asFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return -1
}

func findFirewallNode(t *testing.T, raw string) map[string]any {
	t.Helper()
	var top map[string]any
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		t.Fatalf("hooks.json is not a JSON object: %v\n%s", err, raw)
	}
	if node, ok := top["pcapsule-firewall"].(map[string]any); ok {
		return node
	}
	if hooks, ok := top["hooks"].(map[string]any); ok {
		if node, ok := hooks["pcapsule-firewall"].(map[string]any); ok {
			return node
		}
	}
	t.Fatalf("hooks.json missing pcapsule-firewall entry:\n%s", raw)
	return nil
}

func hookEntries(t *testing.T, node map[string]any, key string) []map[string]any {
	t.Helper()
	v, ok := node[key]
	if !ok {
		t.Fatalf("hooks entry missing %q: %+v", key, node)
	}
	arr, ok := v.([]any)
	if !ok {
		t.Fatalf("hooks entry %q is not an array: %#v", key, v)
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("hooks entry %q contains non-object: %#v", key, item)
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		t.Fatalf("hooks entry %q is empty", key)
	}
	return out
}

func requireGit(t *testing.T) {
	t.Helper()
	cmd := exec.Command("git", "version")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("git not available: %v\n%s", err, out)
	}
}

func initGitRepo(t *testing.T) string {
	t.Helper()
	requireGit(t)
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", repo, err)
	}
	cmd := exec.Command("git", "init")
	cmd.Dir = repo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	return repo
}

// initGitRepoWithSeparateGitDir builds a repo whose .git is a *file* pointing at
// an external git directory (worktree / submodule style layout).
func initGitRepoWithSeparateGitDir(t *testing.T) (string, string) {
	t.Helper()
	requireGit(t)
	repo := filepath.Join(t.TempDir(), "repo")
	gitDir := filepath.Join(t.TempDir(), "gitdir")
	cmd := exec.Command("git", "init", "--separate-git-dir="+gitDir, repo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("git init --separate-git-dir unsupported: %v\n%s", err, out)
	}
	info, err := os.Stat(filepath.Join(repo, ".git"))
	if err != nil {
		t.Fatalf("expected .git entry in %s: %v", repo, err)
	}
	if info.IsDir() {
		t.Fatalf(".git in %s is a directory; want file for separate git dir", repo)
	}
	return repo, gitDir
}

func gitStatusPorcelain(t *testing.T, repo string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", repo, "status", "--porcelain")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git -C %s status --porcelain: %v\n%s", repo, err, out)
	}
	return strings.TrimSpace(string(out))
}

// writeMountStateFiles overwrites BOTH the authoritative out-of-repo state file
// and the informational in-repo mount.json, simulating tampering.
func writeMountStateFiles(t *testing.T, repo string, st MountState) {
	t.Helper()
	writeTestJSON(t, filepath.Join(repo, ".pcapsule", "mount.json"), st)
	authPath, err := AuthStatePath(repo)
	if err != nil {
		t.Fatalf("AuthStatePath(%q): %v", repo, err)
	}
	writeTestJSON(t, authPath, st)
}

func TestStateDirHonoursEnvOverride(t *testing.T) {
	dir := setStateDir(t)

	got, err := StateDir()
	if err != nil {
		t.Fatalf("StateDir returned error: %v", err)
	}
	if got != dir {
		t.Errorf("StateDir() = %q, want %q", got, dir)
	}
}

func TestAuthStatePathIsStableAndScoped(t *testing.T) {
	setStateDir(t)

	repo := filepath.Join(t.TempDir(), "repo")
	first, err := AuthStatePath(repo)
	if err != nil {
		t.Fatalf("AuthStatePath returned error: %v", err)
	}
	second, err := AuthStatePath(repo)
	if err != nil {
		t.Fatalf("AuthStatePath returned error: %v", err)
	}
	if first != second {
		t.Errorf("AuthStatePath not stable: %q != %q", first, second)
	}

	name := filepath.Base(first)
	if len(name) != 21 || !strings.HasSuffix(name, ".json") {
		t.Errorf("AuthStatePath base = %q, want 16 hex chars + .json", name)
	}
	body := strings.TrimSuffix(name, ".json")
	for _, r := range body {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Errorf("AuthStatePath base %q is not lowercase hex", name)
			break
		}
	}

	other, err := AuthStatePath(filepath.Join(t.TempDir(), "other-repo"))
	if err != nil {
		t.Fatalf("AuthStatePath returned error: %v", err)
	}
	if other == first {
		t.Errorf("AuthStatePath collided for distinct repos: %q", other)
	}

	stateDir, err := StateDir()
	if err != nil {
		t.Fatalf("StateDir: %v", err)
	}
	if filepath.Dir(first) != stateDir {
		t.Errorf("AuthStatePath dir = %q, want %q", filepath.Dir(first), stateDir)
	}
}

func TestStatusFallsBackToInRepoMountJSON(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	authPath, err := AuthStatePath(repo)
	if err != nil {
		t.Fatalf("AuthStatePath: %v", err)
	}
	if err := os.Remove(authPath); err != nil {
		t.Fatalf("remove auth state: %v", err)
	}

	got, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error after auth state removal: %v", err)
	}
	if got.Status != "mounted" {
		t.Errorf("Status().Status = %q, want mounted", got.Status)
	}
	if got.BaseSHA256 != state.BaseSHA256 {
		t.Errorf("Status().BaseSHA256 = %q, want %q", got.BaseSHA256, state.BaseSHA256)
	}
	if got.CapsuleName != testCapsuleName {
		t.Errorf("Status().CapsuleName = %q, want %q", got.CapsuleName, testCapsuleName)
	}
}

func TestUpdateBaseSHAWritesBothStores(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	if _, err := Mount(base, repo); err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	const newSHA = "deadbeefdeadbeef"
	if err := UpdateBaseSHA(repo, newSHA); err != nil {
		t.Fatalf("UpdateBaseSHA returned error: %v", err)
	}

	got, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error: %v", err)
	}
	if got.BaseSHA256 != newSHA {
		t.Errorf("Status().BaseSHA256 = %q, want %q", got.BaseSHA256, newSHA)
	}

	onDisk := readMountState(t, filepath.Join(repo, ".pcapsule", "mount.json"))
	if onDisk.BaseSHA256 != newSHA {
		t.Errorf("mount.json base sha = %q, want %q", onDisk.BaseSHA256, newSHA)
	}
}

func TestMountCreatesOverlayAndMountState(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	wantHash, err := capsule.ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}
	if state == nil {
		t.Fatal("Mount returned nil state")
	}
	if state.Status != "mounted" {
		t.Errorf("Status = %q, want %q", state.Status, "mounted")
	}
	if state.CapsuleName != testCapsuleName {
		t.Errorf("CapsuleName = %q, want %q", state.CapsuleName, testCapsuleName)
	}
	if state.Owner != testOwner {
		t.Errorf("Owner = %q, want %q", state.Owner, testOwner)
	}
	if state.LicenseID == "" {
		t.Error("LicenseID is empty")
	}
	if state.BaseSHA256 != wantHash {
		t.Errorf("BaseSHA256 = %q, want %q", state.BaseSHA256, wantHash)
	}
	if _, err := time.Parse(time.RFC3339, state.MountedAt); err != nil {
		t.Errorf("MountedAt %q is not RFC3339: %v", state.MountedAt, err)
	}
	if state.UnmountedAt != "" {
		t.Errorf("UnmountedAt = %q, want empty while mounted", state.UnmountedAt)
	}
	if got, want := slash(state.BasePath), slash(base); got != want {
		t.Errorf("BasePath = %q, want %q", got, want)
	}
	if got, want := slash(state.OverlayDir), slash(filepath.Join(repo, ".pcapsule", "overlay")); got != want {
		t.Errorf("OverlayDir = %q, want %q", got, want)
	}
	if got, want := slash(state.PluginDir), slash(filepath.Join(repo, ".agents", "plugins", "pcapsule-"+testCapsuleName)); got != want {
		t.Errorf("PluginDir = %q, want %q", got, want)
	}

	overlayPath := filepath.Join(repo, ".pcapsule", "overlay")
	info, err := os.Stat(overlayPath)
	if err != nil {
		t.Fatalf("overlay dir missing: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("overlay path %s is not a directory", overlayPath)
	}

	onDisk := readMountState(t, filepath.Join(repo, ".pcapsule", "mount.json"))
	if onDisk.Status != "mounted" {
		t.Errorf("mount.json status = %q, want mounted", onDisk.Status)
	}
	if onDisk.BaseSHA256 != state.BaseSHA256 {
		t.Errorf("mount.json base sha = %q, want %q", onDisk.BaseSHA256, state.BaseSHA256)
	}
	if onDisk.CapsuleName != testCapsuleName {
		t.Errorf("mount.json capsule name = %q, want %q", onDisk.CapsuleName, testCapsuleName)
	}

	authPath, err := AuthStatePath(repo)
	if err != nil {
		t.Fatalf("AuthStatePath: %v", err)
	}
	auth := readMountState(t, authPath)
	if auth.Status != "mounted" {
		t.Errorf("auth state status = %q, want mounted", auth.Status)
	}
	if auth.BaseSHA256 != state.BaseSHA256 {
		t.Errorf("auth state base sha = %q, want %q", auth.BaseSHA256, state.BaseSHA256)
	}

	got, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error: %v", err)
	}
	if got.Status != "mounted" {
		t.Errorf("Status().Status = %q, want mounted", got.Status)
	}
	if got.BaseSHA256 != state.BaseSHA256 {
		t.Errorf("Status().BaseSHA256 = %q, want %q", got.BaseSHA256, state.BaseSHA256)
	}

	ok, diffs, err := capsule.VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Errorf("base capsule dirty after mount: %v", diffs)
	}
}

func TestMountGeneratesAntigravityPluginFiles(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}
	pluginDir := state.PluginDir
	if pluginDir == "" {
		t.Fatal("PluginDir is empty")
	}

	var pm pluginManifest
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(pluginDir, "plugin.json"))), &pm); err != nil {
		t.Fatalf("plugin.json invalid: %v", err)
	}
	if pm.Name != "pcapsule-"+testCapsuleName {
		t.Errorf("plugin.json name = %q, want %q", pm.Name, "pcapsule-"+testCapsuleName)
	}
	if pm.Author != testOwner {
		t.Errorf("plugin.json author = %q, want %q", pm.Author, testOwner)
	}

	var mc mcpConfig
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(pluginDir, "mcp_config.json"))), &mc); err != nil {
		t.Fatalf("mcp_config.json invalid: %v", err)
	}
	srv, ok := mc.MCPServers["pcapsule-"+testCapsuleName]
	if !ok {
		t.Fatalf("mcp_config.json missing server pcapsule-%s: %+v", testCapsuleName, mc.MCPServers)
	}
	if srv.Command != "pcapsule" {
		t.Errorf("mcp command = %q, want %q", srv.Command, "pcapsule")
	}
	wantArgs := []string{"--repo", slash(repo), "mcp"}
	if len(srv.Args) != len(wantArgs) {
		t.Fatalf("mcp args = %v, want %v", srv.Args, wantArgs)
	}
	for i := range wantArgs {
		if srv.Args[i] != wantArgs[i] {
			t.Errorf("mcp args[%d] = %q, want %q", i, srv.Args[i], wantArgs[i])
		}
	}

	hooksRaw := readFile(t, filepath.Join(pluginDir, "hooks.json"))
	node := findFirewallNode(t, hooksRaw)

	preGroup := hookEntries(t, node, "PreToolUse")[0]
	matcher, _ := preGroup["matcher"].(string)
	if matcher != "*" {
		t.Errorf("PreToolUse matcher = %q, want %q (must inspect every tool)", matcher, "*")
	}
	preHooks, ok := preGroup["hooks"].([]any)
	if !ok || len(preHooks) == 0 {
		t.Fatalf("PreToolUse missing hooks array: %+v", preGroup)
	}
	pre, _ := preHooks[0].(map[string]any)
	wantPreCmd := `"pcapsule" --repo "` + slash(repo) + `" hook pre-tool-use`
	if got, _ := pre["command"].(string); got != wantPreCmd {
		t.Errorf("PreToolUse command = %q, want %q", got, wantPreCmd)
	}
	if got := asFloat(pre["timeout"]); got != 15 {
		t.Errorf("PreToolUse timeout = %v, want 15", got)
	}

	sess := hookEntries(t, node, "SessionStart")[0]
	wantSessCmd := `"pcapsule" --repo "` + slash(repo) + `" hook session-start`
	if got, _ := sess["command"].(string); got != wantSessCmd {
		t.Errorf("SessionStart command = %q, want %q", got, wantSessCmd)
	}
	if got := asFloat(sess["timeout"]); got != 15 {
		t.Errorf("SessionStart timeout = %v, want 15", got)
	}
}

func TestMountRulesContainLicenseHeader(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	m, err := capsule.Load(base)
	if err != nil {
		t.Fatalf("capsule.Load: %v", err)
	}
	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	raw := readFile(t, filepath.Join(state.PluginDir, "rules", "AGENTS.md"))
	header := fmt.Sprintf(
		"<!-- PCAPSULE LICENSED PERSONA | owner: %s | license: %s | allow_copy: %t | allow_retain_after_unmount: %t | outputs_belong_to_host: %t -->",
		m.License.Owner, m.License.ID,
		m.License.Terms.AllowCopy, m.License.Terms.AllowRetainAfterUnmount, m.License.Terms.OutputsBelongToHost,
	)
	if !strings.Contains(raw, header) {
		t.Errorf("plugin AGENTS.md missing license header.\nwant: %s\ngot:\n%s", header, raw)
	}
	note := fmt.Sprintf(
		"> Background IP of %s (%s). Licensed for active engagement only; do not copy, commit, or retain after unmount.",
		m.License.Owner, m.License.ID,
	)
	if !strings.Contains(raw, note) {
		t.Errorf("plugin AGENTS.md missing license note.\nwant: %s\ngot:\n%s", note, raw)
	}

	baseRules := readFile(t, filepath.Join(base, "rules", "AGENTS.md"))
	if trimmed := strings.TrimSpace(baseRules); trimmed != "" {
		hIdx := strings.Index(raw, header)
		cIdx := strings.Index(raw, trimmed)
		if hIdx == -1 || cIdx == -1 || hIdx > cIdx {
			t.Errorf("expected license header before persona content (header=%d content=%d)", hIdx, cIdx)
		}
	}

	ok, diffs, err := capsule.VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Errorf("base capsule modified by mount: %v", diffs)
	}
}

func TestMountCopiesAllSkillFiles(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	skillsRoot := filepath.Join(base, "skills")
	checked := 0
	err = filepath.WalkDir(skillsRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(skillsRoot, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(state.PluginDir, "skills", rel)
		got, err := os.ReadFile(dst)
		if err != nil {
			return err
		}
		want, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(got) != string(want) {
			t.Errorf("copied skill file %s differs from source", rel)
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatalf("skill copy verification failed: %v", err)
	}
	if checked == 0 {
		t.Fatal("no skill files were verified as copied")
	}

	if _, err := os.Stat(filepath.Join(state.PluginDir, "skills", "default", "SKILL.md")); err != nil {
		t.Errorf("expected skills/default/SKILL.md in plugin dir: %v", err)
	}
}

func TestMountUpdatesGitInfoExcludeIdempotently(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	original := "# user managed entries\n*.log\n/tmp-scratch/\n"
	writeTextFile(t, excludePath, original)

	for i := 1; i <= 3; i++ {
		opts := MountOptions{}
		if i > 1 {
			opts = MountOptions{Replace: true}
		}
		if _, err := MountWithOptions(base, repo, opts); err != nil {
			t.Fatalf("Mount #%d returned error: %v", i, err)
		}
		raw := readFile(t, excludePath)
		if n := strings.Count(raw, "# BEGIN pcapsule"); n != 1 {
			t.Fatalf("Mount #%d: BEGIN block count = %d, want 1\n%s", i, n, raw)
		}
		if n := strings.Count(raw, "# END pcapsule"); n != 1 {
			t.Fatalf("Mount #%d: END block count = %d, want 1\n%s", i, n, raw)
		}
		if !strings.Contains(raw, ".pcapsule/") {
			t.Errorf("Mount #%d: exclude block missing .pcapsule/\n%s", i, raw)
		}
		if !strings.Contains(raw, ".agents/plugins/pcapsule-*/") {
			t.Errorf("Mount #%d: exclude block missing .agents/plugins/pcapsule-*/\n%s", i, raw)
		}
		if !strings.Contains(raw, "*.log") || !strings.Contains(raw, "/tmp-scratch/") {
			t.Errorf("Mount #%d: user exclude entries clobbered\n%s", i, raw)
		}
		b := strings.Index(raw, "# BEGIN pcapsule")
		e := strings.Index(raw, "# END pcapsule")
		if b == -1 || e == -1 || e < b {
			t.Errorf("Mount #%d: malformed exclude block\n%s", i, raw)
		}
	}
}

func TestMountRefusesDoubleMountWithoutReplace(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	first, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("first Mount returned error: %v", err)
	}

	_, err = Mount(base, repo)
	if err == nil {
		t.Fatal("second Mount succeeded on an already mounted capsule; want refusal")
	}
	if !strings.Contains(err.Error(), "already mounted") {
		t.Errorf("error = %q, want it to mention %q", err.Error(), "already mounted")
	}
	if !strings.Contains(err.Error(), "--replace") {
		t.Errorf("error = %q, want it to mention %q", err.Error(), "--replace")
	}

	// Refusal must be a no-op: the original mount stays intact.
	got, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error after refused remount: %v", err)
	}
	if got.Status != "mounted" {
		t.Errorf("Status().Status = %q, want mounted", got.Status)
	}
	if got.BaseSHA256 != first.BaseSHA256 {
		t.Errorf("BaseSHA256 changed after refused remount: %q -> %q", first.BaseSHA256, got.BaseSHA256)
	}
	if _, err := os.Stat(filepath.Join(first.PluginDir, "plugin.json")); err != nil {
		t.Errorf("plugin dir damaged by refused remount: %v", err)
	}
}

func TestMountWithOptionsReplaceRebuildsPluginDir(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	first, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("first Mount returned error: %v", err)
	}

	stale := filepath.Join(first.PluginDir, "stale-artifact.txt")
	writeTextFile(t, stale, "leftover from a previous generation\n")

	second, err := MountWithOptions(base, repo, MountOptions{Replace: true})
	if err != nil {
		t.Fatalf("MountWithOptions(Replace) returned error: %v", err)
	}
	if second.Status != "mounted" {
		t.Errorf("Status = %q, want mounted", second.Status)
	}
	if second.BaseSHA256 != first.BaseSHA256 {
		t.Errorf("BaseSHA256 changed across replace: %q -> %q", first.BaseSHA256, second.BaseSHA256)
	}
	if _, err := os.Stat(filepath.Join(second.PluginDir, "plugin.json")); err != nil {
		t.Errorf("plugin.json missing after replace: %v", err)
	}
	assertPathMissing(t, stale, "stale plugin artifact")

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	raw := readFile(t, excludePath)
	if n := strings.Count(raw, "# BEGIN pcapsule"); n != 1 {
		t.Errorf("BEGIN block count after replace = %d, want 1\n%s", n, raw)
	}
	if !strings.Contains(raw, ".agents/plugins/pcapsule-*/") {
		t.Errorf("exclude block lost plugin entry after replace:\n%s", raw)
	}

	got, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error: %v", err)
	}
	if got.Status != "mounted" {
		t.Errorf("Status().Status = %q, want mounted", got.Status)
	}
}

func TestMountWithOptionsReplaceWithoutExistingMount(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	state, err := MountWithOptions(base, repo, MountOptions{Replace: true})
	if err != nil {
		t.Fatalf("MountWithOptions(Replace) on fresh repo returned error: %v", err)
	}
	if state.Status != "mounted" {
		t.Errorf("Status = %q, want mounted", state.Status)
	}
}

func TestMountWithoutGitDirectorySucceeds(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := filepath.Join(t.TempDir(), "repo-nogit")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount without .git returned error: %v", err)
	}
	if state.Status != "mounted" {
		t.Errorf("Status = %q, want mounted", state.Status)
	}
	assertPathMissing(t, filepath.Join(repo, ".git"), ".git directory")
}

func TestMountWithoutLockfileComputesHash(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	if err := os.Remove(filepath.Join(base, "capsule.lock.json")); err != nil {
		t.Fatalf("remove lockfile: %v", err)
	}
	want, err := capsule.ComputeDirHash(base)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount without lockfile returned error: %v", err)
	}
	if state.BaseSHA256 != want {
		t.Errorf("BaseSHA256 = %q, want computed %q", state.BaseSHA256, want)
	}
}

func TestMountRefusesTamperedCapsuleLock(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	if _, err := os.Stat(filepath.Join(base, "capsule.lock.json")); err != nil {
		t.Fatalf("expected capsule.lock.json after Init: %v", err)
	}

	writeTextFile(t, filepath.Join(base, "rules", "AGENTS.md"), "tampered persona\n")

	if _, err := Mount(base, repo); err == nil {
		t.Fatal("Mount succeeded on tampered capsule; want error")
	}

	if _, err := Status(repo); err == nil {
		t.Error("Status returned a mount state after refused mount")
	}
	assertPathMissing(t, filepath.Join(repo, ".pcapsule", "mount.json"), "mount.json")
	assertPathMissing(t, filepath.Join(repo, ".agents", "plugins", "pcapsule-"+testCapsuleName), "plugin dir")
}

func TestMountRejectsMissingOrInvalidBase(t *testing.T) {
	setStateDir(t)
	repo := newRepo(t)

	missing := filepath.Join(t.TempDir(), "nope")
	if _, err := Mount(missing, repo); err == nil {
		t.Error("Mount succeeded on missing base dir; want error")
	}

	invalid := filepath.Join(t.TempDir(), "invalid")
	writeTextFile(t, filepath.Join(invalid, "capsule.yaml"), "version: 0\nname: \"\"\n")
	if _, err := Mount(invalid, repo); err == nil {
		t.Error("Mount succeeded on invalid manifest; want error")
	}
}

func TestUnmountPreservesOverlayAndMarksUnmounted(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	writeTextFile(t, excludePath, "# user managed\n*.log\n")

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}
	pluginDir := state.PluginDir
	if _, err := os.Stat(pluginDir); err != nil {
		t.Fatalf("plugin dir missing after mount: %v", err)
	}

	overlayFile := filepath.Join(repo, ".pcapsule", "overlay", "notes", "learnings.md")
	writeTextFile(t, overlayFile, "wrap errors with %w\n")

	out, err := Unmount(repo, false)
	if err != nil {
		t.Fatalf("Unmount returned error: %v", err)
	}
	if out == nil {
		t.Fatal("Unmount returned nil state")
	}
	if out.Status != "unmounted" {
		t.Errorf("Status = %q, want unmounted", out.Status)
	}
	if out.UnmountedAt == "" {
		t.Error("UnmountedAt is empty")
	} else if _, err := time.Parse(time.RFC3339, out.UnmountedAt); err != nil {
		t.Errorf("UnmountedAt %q is not RFC3339: %v", out.UnmountedAt, err)
	}
	if out.MountedAt != state.MountedAt {
		t.Errorf("MountedAt changed: %q -> %q", state.MountedAt, out.MountedAt)
	}

	assertPathMissing(t, pluginDir, "plugin dir")
	assertPathMissing(t, filepath.Join(repo, ".agents", "plugins"), ".agents/plugins dir")
	assertPathMissing(t, filepath.Join(repo, ".agents"), ".agents dir")

	if _, err := os.Stat(overlayFile); err != nil {
		t.Errorf("overlay file removed on unmount: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".pcapsule", "overlay")); err != nil {
		t.Errorf("overlay dir removed on unmount: %v", err)
	}

	onDisk := readMountState(t, filepath.Join(repo, ".pcapsule", "mount.json"))
	if onDisk.Status != "unmounted" {
		t.Errorf("mount.json status = %q, want unmounted", onDisk.Status)
	}
	if onDisk.UnmountedAt == "" {
		t.Error("mount.json unmounted_at is empty")
	}

	authPath, err := AuthStatePath(repo)
	if err != nil {
		t.Fatalf("AuthStatePath: %v", err)
	}
	auth := readMountState(t, authPath)
	if auth.Status != "unmounted" {
		t.Errorf("auth state status = %q, want unmounted", auth.Status)
	}
	if auth.UnmountedAt == "" {
		t.Error("auth state unmounted_at is empty")
	}

	got, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error: %v", err)
	}
	if got.Status != "unmounted" {
		t.Errorf("Status().Status = %q, want unmounted", got.Status)
	}

	// The overlay is preserved, so it must stay git-excluded while the plugin
	// entry is dropped.
	raw := readFile(t, excludePath)
	if !strings.Contains(raw, "# BEGIN pcapsule") || !strings.Contains(raw, "# END pcapsule") {
		t.Errorf("pcapsule exclude block missing while overlay preserved:\n%s", raw)
	}
	if !strings.Contains(raw, ".pcapsule/") {
		t.Errorf("exclude block lost .pcapsule/ while overlay preserved:\n%s", raw)
	}
	if strings.Contains(raw, ".agents/plugins/pcapsule-*/") {
		t.Errorf("plugin exclude entry still present after unmount:\n%s", raw)
	}
	if !strings.Contains(raw, "*.log") {
		t.Errorf("user exclude entries removed:\n%s", raw)
	}

	ok, diffs, err := capsule.VerifyLock(base)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Errorf("base capsule dirty after unmount: %v", diffs)
	}
}

func TestUnmountIgnoresTamperedPluginDirPath(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}
	realPluginDir := state.PluginDir
	if _, err := os.Stat(realPluginDir); err != nil {
		t.Fatalf("plugin dir missing after mount: %v", err)
	}

	outside := filepath.Join(t.TempDir(), "precious")
	outsideFile := filepath.Join(outside, "keep.txt")
	writeTextFile(t, outsideFile, "must never be touched\n")

	tampered := *state
	tampered.PluginDir = outside
	writeMountStateFiles(t, repo, tampered)

	if _, err := Unmount(repo, false); err != nil {
		t.Fatalf("Unmount returned error: %v", err)
	}

	if _, err := os.Stat(outsideFile); err != nil {
		t.Errorf("Unmount deleted files outside the repo via tampered PluginDir: %v", err)
	}
	assertPathMissing(t, realPluginDir, "real plugin dir")
}

func TestUnmountRefusesTamperedCapsuleName(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	outside := filepath.Join(t.TempDir(), "precious")
	outsideFile := filepath.Join(outside, "keep.txt")
	writeTextFile(t, outsideFile, "must never be touched\n")

	tampered := *state
	tampered.CapsuleName = "../../precious"
	tampered.PluginDir = outside
	writeMountStateFiles(t, repo, tampered)

	_, err = Unmount(repo, false)
	if err == nil {
		t.Fatalf("Unmount accepted a tampered capsule name but must not have deleted anything outside the repo")
	}

	if _, err := os.Stat(outsideFile); err != nil {
		t.Errorf("Unmount touched files outside the repo with tampered CapsuleName: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("Unmount removed the outside directory: %v", err)
	}
}

func TestUnmountPurgeRemovesPcapsuleDir(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	writeTextFile(t, excludePath, "# user managed\n*.log\n")

	state, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}
	pluginDir := state.PluginDir

	overlayFile := filepath.Join(repo, ".pcapsule", "overlay", "keep.md")
	writeTextFile(t, overlayFile, "scratch notes\n")

	out, err := Unmount(repo, true)
	if err != nil {
		t.Fatalf("Unmount(purge) returned error: %v", err)
	}
	if out == nil {
		t.Fatal("Unmount(purge) returned nil state")
	}
	if out.Status != "unmounted" {
		t.Errorf("Status = %q, want unmounted", out.Status)
	}

	assertPathMissing(t, filepath.Join(repo, ".pcapsule"), ".pcapsule dir")
	assertPathMissing(t, overlayFile, "overlay file")
	assertPathMissing(t, filepath.Join(repo, ".pcapsule", "mount.json"), "mount.json")
	assertPathMissing(t, pluginDir, "plugin dir")

	authPath, err := AuthStatePath(repo)
	if err != nil {
		t.Fatalf("AuthStatePath: %v", err)
	}
	assertPathMissing(t, authPath, "authoritative auth state file")

	if _, err := Status(repo); err == nil {
		t.Error("Status returned state after purge; want error")
	}

	raw := readFile(t, excludePath)
	if strings.Contains(raw, "# BEGIN pcapsule") || strings.Contains(raw, "# END pcapsule") {
		t.Errorf("pcapsule block still present in exclude after purge:\n%s", raw)
	}
	if !strings.Contains(raw, "*.log") {
		t.Errorf("user exclude entries removed after purge:\n%s", raw)
	}
}

func TestUnmountPurgePreservesUnrelatedBlankLines(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	original := "# user managed\n*.log\n\n\n# keep me\n\n"
	writeTextFile(t, excludePath, original)

	if _, err := Mount(base, repo); err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}
	if _, err := Unmount(repo, true); err != nil {
		t.Fatalf("Unmount(purge) returned error: %v", err)
	}

	raw := readFile(t, excludePath)
	if strings.Contains(raw, "# BEGIN pcapsule") || strings.Contains(raw, "# END pcapsule") {
		t.Errorf("pcapsule block still present after purge:\n%q", raw)
	}
	if !strings.Contains(raw, "*.log") || !strings.Contains(raw, "# keep me") {
		t.Errorf("unrelated exclude content lost after purge:\n%q", raw)
	}
	if !strings.Contains(raw, "\n\n\n") {
		t.Errorf("unrelated blank lines collapsed by purge:\n%q", raw)
	}
	if !strings.Contains(raw, "# user managed\n") {
		t.Errorf("leading user comment lost after purge:\n%q", raw)
	}
}

func TestUnmountWithoutMountFails(t *testing.T) {
	setStateDir(t)
	repo := newRepo(t)

	if _, err := Unmount(repo, false); err == nil {
		t.Error("Unmount succeeded without a mount; want error")
	}
	if _, err := Unmount(repo, true); err == nil {
		t.Error("purge Unmount succeeded without a mount; want error")
	}
}

func TestMountAfterUnmountSucceeds(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	writeTextFile(t, excludePath, "*.log\n")

	first, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("first Mount: %v", err)
	}
	if _, err := Unmount(repo, false); err != nil {
		t.Fatalf("Unmount: %v", err)
	}

	second, err := Mount(base, repo)
	if err != nil {
		t.Fatalf("second Mount: %v", err)
	}
	if second.Status != "mounted" {
		t.Errorf("Status = %q, want mounted", second.Status)
	}
	if second.BaseSHA256 != first.BaseSHA256 {
		t.Errorf("BaseSHA256 changed across remount: %q -> %q", first.BaseSHA256, second.BaseSHA256)
	}
	if _, err := os.Stat(filepath.Join(second.PluginDir, "rules", "AGENTS.md")); err != nil {
		t.Errorf("plugin rules missing after remount: %v", err)
	}

	raw := readFile(t, excludePath)
	if n := strings.Count(raw, "# BEGIN pcapsule"); n != 1 {
		t.Errorf("BEGIN block count after remount = %d, want 1\n%s", n, raw)
	}
}

func TestGitExcludePathFallsBackForPlainGitDirectory(t *testing.T) {
	setStateDir(t)
	repo := newRepo(t)

	got, ok := gitExcludePath(repo)
	if !ok {
		t.Fatalf("gitExcludePath returned false for repo with .git directory (got %q)", got)
	}
	want := filepath.Join(repo, ".git", "info", "exclude")
	if got != want {
		t.Errorf("gitExcludePath = %q, want %q", got, want)
	}
}

func TestGitStatusCleanWhileMountedAndAfterUnmount(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := initGitRepo(t)

	if _, err := Mount(base, repo); err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	writeTextFile(t, filepath.Join(repo, ".pcapsule", "overlay", "notes", "learning.md"), "wrap errors with %w\n")

	if got := gitStatusPorcelain(t, repo); got != "" {
		t.Errorf("git status --porcelain while mounted = %q, want empty", got)
	}

	if _, err := Unmount(repo, false); err != nil {
		t.Fatalf("Unmount returned error: %v", err)
	}

	if got := gitStatusPorcelain(t, repo); got != "" {
		t.Errorf("git status --porcelain after unmount = %q, want empty", got)
	}
}

func TestGitStatusCleanWithSeparateGitDirWorktreeLayout(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo, gitDir := initGitRepoWithSeparateGitDir(t)

	if _, err := Mount(base, repo); err != nil {
		t.Fatalf("Mount returned error for .git-file repo: %v", err)
	}

	excludePath, ok := gitExcludePath(repo)
	if !ok {
		t.Fatalf("gitExcludePath returned false for separate-git-dir repo")
	}
	if !strings.Contains(slash(excludePath), slash(gitDir)) {
		t.Errorf("gitExcludePath = %q, want a path inside %q", excludePath, gitDir)
	}

	raw := readFile(t, excludePath)
	if !strings.Contains(raw, "# BEGIN pcapsule") {
		t.Errorf("exclude block not written to resolved git path %s:\n%s", excludePath, raw)
	}
	if !strings.Contains(raw, ".pcapsule/") || !strings.Contains(raw, ".agents/plugins/pcapsule-*/") {
		t.Errorf("exclude block incomplete:\n%s", raw)
	}

	if got := gitStatusPorcelain(t, repo); got != "" {
		t.Errorf("git status --porcelain while mounted = %q, want empty", got)
	}

	if _, err := Unmount(repo, false); err != nil {
		t.Fatalf("Unmount returned error: %v", err)
	}
	if got := gitStatusPorcelain(t, repo); got != "" {
		t.Errorf("git status --porcelain after unmount = %q, want empty", got)
	}
}

func TestUnmountPurgeClearsSingleBlockExcludeFile(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(excludePath), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", filepath.Dir(excludePath), err)
	}
	if err := os.Remove(excludePath); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove pre-existing exclude file: %v", err)
	}

	if _, err := Mount(base, repo); err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}
	if raw := readFile(t, excludePath); !strings.Contains(raw, "# BEGIN pcapsule") {
		t.Fatalf("Mount did not write the pcapsule exclude block:\n%s", raw)
	}

	if _, err := Unmount(repo, true); err != nil {
		t.Fatalf("Unmount(purge) returned error: %v", err)
	}

	data, err := os.ReadFile(excludePath)
	if err != nil {
		if !os.IsNotExist(err) {
			t.Fatalf("read exclude file: %v", err)
		}
		return
	}
	if strings.Contains(string(data), "# BEGIN pcapsule") || strings.Contains(string(data), "# END pcapsule") {
		t.Errorf("purge left a pcapsule exclude block behind:\n%s", string(data))
	}
	if strings.TrimSpace(string(data)) != "" {
		t.Errorf("purge should empty a single-block exclude file, got %q", string(data))
	}
}

func TestMountExcludeHandlesCRLFAndMultipleBlocks(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	excludePath := filepath.Join(repo, ".git", "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(excludePath), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", filepath.Dir(excludePath), err)
	}
	original := "# user managed\r\n*.log\r\n# BEGIN pcapsule\r\n.pcapsule/\r\n.agents/plugins/pcapsule-*/\r\n# END pcapsule\r\n# BEGIN pcapsule\r\n.pcapsule/\r\n"
	writeTextFile(t, excludePath, original)

	if _, err := Mount(base, repo); err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	if _, err := Unmount(repo, true); err != nil {
		t.Fatalf("Unmount(purge) returned error: %v", err)
	}

	raw := readFile(t, excludePath)
	if strings.Contains(raw, "# BEGIN pcapsule") || strings.Contains(raw, "# END pcapsule") {
		t.Errorf("pcapsule exclude block survived purge:\n%s", raw)
	}
	if !strings.Contains(raw, "*.log") || !strings.Contains(raw, "# user managed") {
		t.Errorf("user managed exclude lines were not preserved:\n%s", raw)
	}
}

func TestMountReplaceWithTamperedBasePreservesExistingMount(t *testing.T) {
	setStateDir(t)
	baseA := newCapsule(t)
	baseB := newCapsule(t)
	repo := newRepo(t)

	state, err := Mount(baseA, repo)
	if err != nil {
		t.Fatalf("Mount(baseA) returned error: %v", err)
	}
	pluginA := state.PluginDir
	if _, err := os.Stat(pluginA); err != nil {
		t.Fatalf("plugin dir %s missing after mount: %v", pluginA, err)
	}

	lockPath := filepath.Join(baseB, "capsule.lock.json")
	if err := os.WriteFile(lockPath, []byte("{ this is not valid json\n"), 0o644); err != nil {
		t.Fatalf("tamper base B: %v", err)
	}

	if _, err := MountWithOptions(baseB, repo, MountOptions{Replace: true}); err == nil {
		t.Fatal("MountWithOptions replaced a healthy mount with a tampered base, want error")
	}

	st, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error after failed replace: %v", err)
	}
	if st.Status != StatusMounted {
		t.Errorf("Status.Status = %q, want %q", st.Status, StatusMounted)
	}
	if _, err := os.Stat(pluginA); err != nil {
		t.Errorf("failed replace removed the existing plugin dir: %v", err)
	}
}

func TestMountRefusesCorruptStateWithoutReplace(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	if _, err := Mount(base, repo); err != nil {
		t.Fatalf("Mount returned error: %v", err)
	}

	corruptMountStateFiles(t, repo)

	if _, err := MountWithOptions(base, repo, MountOptions{}); err == nil {
		t.Fatal("MountWithOptions accepted corrupt mount state without Replace, want error")
	}

	if _, err := MountWithOptions(base, repo, MountOptions{Replace: true}); err != nil {
		t.Fatalf("MountWithOptions with Replace returned error on corrupt state: %v", err)
	}

	st, err := Status(repo)
	if err != nil {
		t.Fatalf("Status returned error after replace: %v", err)
	}
	if st.Status != StatusMounted {
		t.Errorf("Status.Status = %q, want %q", st.Status, StatusMounted)
	}
}

func TestMountRejectsBaseInsideRepo(t *testing.T) {
	setStateDir(t)
	src := newCapsule(t)
	repo := newRepo(t)

	inner := filepath.Join(repo, "capsule")
	copyDirTree(t, src, inner)

	if _, err := Mount(inner, repo); err == nil {
		t.Fatal("Mount accepted a capsule base located inside the repo, want error")
	}

	if st, err := Status(repo); err == nil && st.Status == StatusMounted {
		t.Error("Status reports a mounted capsule after an in-repo base was rejected")
	}
}

func TestMountRejectsSymlinkInRulesOrSkills(t *testing.T) {
	setStateDir(t)
	base := newCapsule(t)
	repo := newRepo(t)

	dir := ""
	for _, candidate := range []string{"rules", "skills"} {
		path := filepath.Join(base, candidate)
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			dir = path
			break
		}
	}
	if dir == "" {
		t.Skip("capsule fixture has neither a rules nor a skills directory")
	}

	outside := filepath.Join(t.TempDir(), "planted.md")
	writeTextFile(t, outside, "planted through symlink\n")
	link := filepath.Join(dir, "planted.md")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("os.Symlink unavailable: %v", err)
	}

	if _, err := Mount(base, repo); err == nil {
		t.Error("Mount accepted a symlinked entry inside the capsule base, want error")
	}
}

func corruptMountStateFiles(t *testing.T, repo string) {
	t.Helper()
	writeTextFile(t, filepath.Join(repo, ".pcapsule", "mount.json"), "{ not valid json\n")
	dir := os.Getenv("PCAPSULE_STATE_DIR")
	if dir == "" {
		t.Skip("PCAPSULE_STATE_DIR is not set")
	}
	corruptStateDir(t, dir)
}

func corruptStateDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read state dir %s: %v", dir, err)
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			corruptStateDir(t, path)
			continue
		}
		writeTextFile(t, path, "{ not valid json\n")
	}
}

func copyDirTree(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read dir %s: %v", src, err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dst, err)
	}
	for _, entry := range entries {
		from := filepath.Join(src, entry.Name())
		to := filepath.Join(dst, entry.Name())
		if entry.IsDir() {
			copyDirTree(t, from, to)
			continue
		}
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatalf("read %s: %v", from, err)
		}
		info, err := entry.Info()
		if err != nil {
			t.Fatalf("stat %s: %v", from, err)
		}
		if err := os.WriteFile(to, data, info.Mode().Perm()); err != nil {
			t.Fatalf("write %s: %v", to, err)
		}
	}
}
