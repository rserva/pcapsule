package mount

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/rserva/pcapsule/internal/capsule"
)

// MountState describes the current mount relationship between a personal
// capsule base directory and a host repository.
type MountState struct {
	CapsuleName string `json:"capsule_name"`
	BasePath    string `json:"base_path"`
	BaseSHA256  string `json:"base_sha256"`
	LicenseID   string `json:"license_id"`
	Owner       string `json:"owner"`
	PluginDir   string `json:"plugin_dir"`
	OverlayDir  string `json:"overlay_dir"`
	Status      string `json:"status"` // "mounted" | "unmounted"
	MountedAt   string `json:"mounted_at"`
	UnmountedAt string `json:"unmounted_at,omitempty"`
}

// MountOptions controls optional mount behaviour.
type MountOptions struct {
	// Replace allows mounting over an already-mounted capsule.
	Replace bool
}

var ErrNotMounted = errors.New("no pcapsule mount recorded")

const (
	StatusMounted   = "mounted"
	StatusUnmounted = "unmounted"

	stateDirName    = ".pcapsule"
	stateFileName   = "mount.json"
	overlayDirName  = "overlay"
	agentsDirName   = ".agents"
	pluginsDirName  = "plugins"
	pluginPrefix    = "pcapsule-"
	excludeBeginTag = "# BEGIN pcapsule"
	excludeEndTag   = "# END pcapsule"

	stateEnvVar = "PCAPSULE_STATE_DIR"
	stateHome   = ".pcapsule"
	stateSubDir = "mounts"

	dirPerm  = 0o755
	filePerm = 0o644
)

// excludeBlockMounted keeps the overlay and the generated plugin surface out
// of the host repository's git status while the capsule is mounted.
var excludeBlockMounted = []string{
	excludeBeginTag,
	".pcapsule/",
	".agents/plugins/pcapsule-*/",
	excludeEndTag,
}

// excludeBlockUnmounted keeps only the preserved overlay excluded after a
// non-purge unmount, so `git status --porcelain` stays clean.
var excludeBlockUnmounted = []string{
	excludeBeginTag,
	".pcapsule/",
	excludeEndTag,
}

type hookHandler struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

type preToolUseGroup struct {
	Matcher string        `json:"matcher"`
	Hooks   []hookHandler `json:"hooks"`
}

type firewallDef struct {
	PreToolUse   []preToolUseGroup `json:"PreToolUse,omitempty"`
	SessionStart []hookHandler     `json:"SessionStart,omitempty"`
}

type hooksFile map[string]firewallDef

type pluginManifest struct {
	Name   string `json:"name"`
	Author string `json:"author"`
}

type mcpServer struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

type mcpConfig struct {
	MCPServers map[string]mcpServer `json:"mcpServers"`
}

// StateDir returns the authoritative out-of-repo state directory.
// PCAPSULE_STATE_DIR wins when set; otherwise the per-user default is used.
func StateDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv(stateEnvVar)); env != "" {
		return filepath.Clean(env), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("user home dir is empty")
	}
	return filepath.Join(home, stateHome, stateSubDir), nil
}

// AuthStatePath returns the authoritative state file path for repoDir.
// The path is derived from a hash of the normalized repository path so the
// state lives outside the repository it describes.
func AuthStatePath(repoDir string) (string, error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return "", fmt.Errorf("resolve repo dir: %w", err)
	}
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(stateKey(absRepo)))
	return filepath.Join(dir, hex.EncodeToString(sum[:])[:16]+".json"), nil
}

// stateKey normalizes a repository path into a stable comparison key.
func stateKey(absRepo string) string {
	s := filepath.ToSlash(absRepo)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		s = strings.ToLower(s)
	}
	return s
}

// Mount attaches the capsule at baseDir into repoDir using default options.
func Mount(baseDir, repoDir string) (*MountState, error) {
	return MountWithOptions(baseDir, repoDir, MountOptions{})
}

// MountWithOptions attaches the capsule at baseDir into repoDir, generating
// the agent plugin surface and recording mount state both inside the
// repository (informational) and in the authoritative out-of-repo store.
func MountWithOptions(baseDir, repoDir string, opts MountOptions) (*MountState, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve base dir: %w", err)
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("resolve repo dir: %w", err)
	}

	m, err := capsule.Load(absBase)
	if err != nil {
		return nil, fmt.Errorf("load capsule manifest: %w", err)
	}
	m.Name = strings.TrimSpace(m.Name)
	if !capsule.ValidName(m.Name) {
		return nil, fmt.Errorf("invalid capsule name %q", m.Name)
	}

	if err := rejectBaseInsideRepo(absBase, absRepo); err != nil {
		return nil, err
	}

	baseSHA, err := verifyOrComputeBase(absBase)
	if err != nil {
		return nil, err
	}

	overlayDir := filepath.Join(absRepo, stateDirName, overlayDirName)
	if err := os.MkdirAll(overlayDir, dirPerm); err != nil {
		return nil, fmt.Errorf("create overlay dir: %w", err)
	}

	pluginsRoot := filepath.Join(absRepo, agentsDirName, pluginsDirName)
	if err := os.MkdirAll(pluginsRoot, dirPerm); err != nil {
		return nil, fmt.Errorf("create plugins dir: %w", err)
	}

	pluginDir := filepath.Join(pluginsRoot, pluginPrefix+m.Name)
	slashRepo := filepath.ToSlash(absRepo)
	exe := executablePath()

	// Stage the replacement plugin surface BEFORE touching any existing
	// mount: a failure while writing rules, skills, or generated config must
	// never destroy a healthy mount.
	tmpPlugin, err := stagePluginDir(absBase, pluginDir, m, slashRepo, exe)
	if err != nil {
		return nil, err
	}
	staged := false
	defer func() {
		if !staged {
			_ = os.RemoveAll(tmpPlugin)
		}
	}()

	existing, statusErr := Status(absRepo)
	if statusErr != nil {
		if !errors.Is(statusErr, ErrNotMounted) {
			if !opts.Replace {
				return nil, fmt.Errorf("mount state corrupt or unreadable (pass --replace to override): %w", statusErr)
			}
			// State is unreadable and --replace was requested: drop orphaned
			// plugin dirs only now that the replacement is validated and staged.
			if err := removeStalePlugins(pluginsRoot, m.Name); err != nil {
				return nil, err
			}
		}
	} else if existing != nil && existing.Status == StatusMounted {
		if !opts.Replace {
			return nil, fmt.Errorf("capsule %q already mounted at %s (pass --replace to replace)", existing.CapsuleName, existing.BasePath)
		}
		if _, err := Unmount(absRepo, false); err != nil {
			return nil, fmt.Errorf("replace existing mount: %w", err)
		}
	}

	if err := installStagedPlugin(tmpPlugin, pluginDir); err != nil {
		return nil, err
	}
	staged = true

	if err := updateGitExclude(absRepo); err != nil {
		return nil, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	state := &MountState{
		CapsuleName: m.Name,
		BasePath:    filepath.ToSlash(absBase),
		BaseSHA256:  baseSHA,
		LicenseID:   m.License.ID,
		Owner:       m.License.Owner,
		PluginDir:   filepath.ToSlash(pluginDir),
		OverlayDir:  filepath.ToSlash(overlayDir),
		Status:      StatusMounted,
		MountedAt:   now,
	}

	if err := writeState(absRepo, state); err != nil {
		return nil, err
	}
	if err := writeAuthState(absRepo, state); err != nil {
		return nil, err
	}

	return state, nil
}

// stagePlugin builds the plugin surface in a temporary directory and only
// swaps it into place once every file has been written successfully.
func stagePlugin(absBase, pluginDir string, m *capsule.Manifest, slashRepo, exe string) error {
	tmpPlugin, err := stagePluginDir(absBase, pluginDir, m, slashRepo, exe)
	if err != nil {
		return err
	}
	if err := installStagedPlugin(tmpPlugin, pluginDir); err != nil {
		_ = os.RemoveAll(tmpPlugin)
		return err
	}
	return nil
}

// stagePluginDir builds the plugin surface in a temporary directory inside
// pluginsRoot and returns its path WITHOUT installing it. The caller owns the
// returned directory and must either install or discard it.
func stagePluginDir(absBase, pluginDir string, m *capsule.Manifest, slashRepo, exe string) (string, error) {
	pluginsRoot := filepath.Dir(pluginDir)
	tmpPlugin, err := os.MkdirTemp(pluginsRoot, ".pcapsule-tmp-*")
	if err != nil {
		return "", fmt.Errorf("stage plugin dir: %w", err)
	}
	staged := false
	defer func() {
		if !staged {
			_ = os.RemoveAll(tmpPlugin)
		}
	}()

	if err := writeJSONFile(filepath.Join(tmpPlugin, "plugin.json"), pluginManifest{
		Name:   pluginPrefix + m.Name,
		Author: m.License.Owner,
	}); err != nil {
		return "", fmt.Errorf("write plugin.json: %w", err)
	}

	if err := writeHooksFile(tmpPlugin, slashRepo, exe); err != nil {
		return "", fmt.Errorf("write hooks.json: %w", err)
	}

	if err := writeMCPConfig(tmpPlugin, m.Name, slashRepo, exe); err != nil {
		return "", fmt.Errorf("write mcp_config.json: %w", err)
	}

	if err := writeRules(absBase, tmpPlugin, m); err != nil {
		return "", fmt.Errorf("write rules/AGENTS.md: %w", err)
	}

	if err := copySkills(absBase, tmpPlugin, m.Skills); err != nil {
		return "", fmt.Errorf("copy skills: %w", err)
	}

	staged = true
	return tmpPlugin, nil
}

// installStagedPlugin atomically swaps a staged plugin directory into pluginDir.
func installStagedPlugin(tmpPlugin, pluginDir string) error {
	if err := os.RemoveAll(pluginDir); err != nil {
		return fmt.Errorf("remove existing plugin dir: %w", err)
	}
	if err := os.Rename(tmpPlugin, pluginDir); err != nil {
		return fmt.Errorf("install plugin dir: %w", err)
	}
	return nil
}

// removeStalePlugins deletes leftover pcapsule plugin directories other than
// the one being (re)mounted. It is only ever called after the replacement
// surface has been validated and staged successfully.
func removeStalePlugins(pluginsRoot, keepName string) error {
	entries, err := os.ReadDir(pluginsRoot)
	if err != nil {
		return nil
	}
	keep := pluginPrefix + keepName
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), pluginPrefix) || entry.Name() == keep {
			continue
		}
		// Never follow a link out of the plugins root: a stale entry that is a
		// symlink (or any other non-regular type) must be left alone instead of
		// having its target removed. os.Lstat keeps the check from resolving the
		// link itself, and entry.Type() reports the link without stat'ing it.
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := os.Lstat(filepath.Join(pluginsRoot, entry.Name()))
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			continue
		}
		if err := os.RemoveAll(filepath.Join(pluginsRoot, entry.Name())); err != nil {
			return fmt.Errorf("remove stale plugin dir %s: %w", entry.Name(), err)
		}
	}
	return nil
}

// executablePath resolves the pcapsule executable used in generated plugin
// configuration. Test binaries are not usable as plugin commands, so the
// plain "pcapsule" name is used instead.
func executablePath() string {
	exe, err := os.Executable()
	if err != nil {
		return "pcapsule"
	}
	slash := filepath.ToSlash(exe)
	if slash == "" {
		return "pcapsule"
	}
	lower := strings.ToLower(slash)
	if strings.HasSuffix(lower, ".test") || strings.HasSuffix(lower, ".test.exe") {
		return "pcapsule"
	}
	return slash
}

// rejectBaseInsideRepo refuses to mount when absBase and absRepo are equal or
// when either directory contains the other. Mounting a repo inside a sealed
// base (or a base inside the repo) would corrupt capsule.lock.json and the
// sealed base tree.
func rejectBaseInsideRepo(absBase, absRepo string) error {
	realBase, err := deepestExistingAncestor(absBase)
	if err != nil {
		return fmt.Errorf("resolve base path: %w", err)
	}
	realRepo, err := deepestExistingAncestor(absRepo)
	if err != nil {
		return fmt.Errorf("resolve repo path: %w", err)
	}
	if pathsEquivalent(realBase, realRepo) {
		return fmt.Errorf("base directory %s is inside or equal to repo directory %s", absBase, absRepo)
	}
	if pathIsWithin(realRepo, realBase) {
		return fmt.Errorf("base directory %s is inside repo directory %s", absBase, absRepo)
	}
	if pathIsWithin(realBase, realRepo) {
		return fmt.Errorf("repo directory %s is inside capsule base %s", absRepo, absBase)
	}
	return nil
}

// pathsEquivalent compares two filesystem paths with normalized separators.
// Comparison is case-insensitive only on the case-insensitive filesystems used
// by windows and darwin; on case-sensitive platforms the original casing is
// significant and must be preserved.
func pathsEquivalent(a, b string) bool {
	return normalizePathForCompare(a) == normalizePathForCompare(b)
}

// pathIsWithin reports whether child is equal to or located inside dir.
func pathIsWithin(dir, child string) bool {
	if pathsEquivalent(dir, child) {
		return true
	}
	normChild := normalizePathForCompare(child)
	normDir := normalizePathForCompare(dir)
	if !strings.HasSuffix(normDir, "/") {
		normDir += "/"
	}
	return strings.HasPrefix(normChild, normDir)
}

// normalizePathForCompare folds separators to "/" and trims trailing
// separators. The result is only lowercased on the case-insensitive
// filesystems used by windows and darwin; on case-sensitive platforms such as
// linux the original casing must survive so that "Base" and "base" are not
// silently treated as the same directory.
func normalizePathForCompare(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimRight(p, "/")
	if caseInsensitivePaths() {
		return strings.ToLower(p)
	}
	return p
}

// caseInsensitivePaths reports whether the host filesystem treats paths case
// insensitively, which is the default on windows and on darwin.
func caseInsensitivePaths() bool {
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	default:
		return false
	}
}

// deepestExistingAncestor resolves symlinks for p, walking up through every
// missing path component until an existing ancestor is found. The missing
// components are collected in a suffix slice and re-attached in reverse order,
// so two or more missing segments never collapse into or drop one another.
func deepestExistingAncestor(p string) (string, error) {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real, nil
	}
	cur := filepath.Clean(p)
	var suffix []string
	for {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				real = filepath.Join(real, suffix[i])
			}
			return real, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
	return "", fmt.Errorf("no existing ancestor for %s", p)
}

// Unmount detaches the capsule from repoDir. When purgeOverlay is true the
// entire .pcapsule directory (including overlay contents) and the
// authoritative state file are removed; otherwise the overlay is preserved
// and the mount is recorded as unmounted.
func Unmount(repoDir string, purgeOverlay bool) (*MountState, error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("resolve repo dir: %w", err)
	}

	state, err := Status(absRepo)
	if err != nil {
		return nil, err
	}

	if err := removePluginDir(absRepo, state); err != nil {
		return nil, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	state.Status = StatusUnmounted
	state.UnmountedAt = now

	if purgeOverlay {
		if err := applyGitExcludeBlock(absRepo, nil); err != nil {
			return nil, err
		}
		if err := os.RemoveAll(filepath.Join(absRepo, stateDirName)); err != nil {
			return nil, fmt.Errorf("purge .pcapsule: %w", err)
		}
		authPath, err := AuthStatePath(absRepo)
		if err != nil {
			return nil, err
		}
		if err := os.Remove(authPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove auth state: %w", err)
		}
		return state, nil
	}

	// Overlay preserved: keep .pcapsule/ excluded so git status stays clean.
	if err := applyGitExcludeBlock(absRepo, excludeBlockUnmounted); err != nil {
		return nil, err
	}

	if err := writeState(absRepo, state); err != nil {
		return nil, err
	}
	if err := writeAuthState(absRepo, state); err != nil {
		return nil, err
	}
	return state, nil
}

// removePluginDir removes the generated plugin directory, recomputing the
// expected location from the capsule name instead of trusting recorded state.
func removePluginDir(absRepo string, state *MountState) error {
	if state == nil || state.CapsuleName == "" {
		return nil
	}
	if !capsule.ValidName(state.CapsuleName) {
		return fmt.Errorf("refusing to remove plugin dir for invalid capsule name %q", state.CapsuleName)
	}
	pluginsRoot := filepath.Join(absRepo, agentsDirName, pluginsDirName)
	expected := filepath.Join(pluginsRoot, pluginPrefix+state.CapsuleName)
	rel, err := filepath.Rel(pluginsRoot, expected)
	if err != nil {
		return fmt.Errorf("resolve plugin dir: %w", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("refusing to remove plugin dir outside %s: %s", filepath.ToSlash(pluginsRoot), state.CapsuleName)
	}
	if err := os.RemoveAll(expected); err != nil {
		return fmt.Errorf("remove plugin dir: %w", err)
	}
	removeIfEmpty(pluginsRoot)
	removeIfEmpty(filepath.Join(absRepo, agentsDirName))
	return nil
}

// Status reads the recorded mount state for repoDir. The authoritative
// out-of-repo state file wins; the in-repo copy is only a fallback.
func Status(repoDir string) (*MountState, error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("resolve repo dir: %w", err)
	}

	authPath, err := AuthStatePath(absRepo)
	if err != nil {
		return nil, err
	}

	raw, err := os.ReadFile(authPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read mount state: %w", err)
		}
		raw, err = os.ReadFile(statePath(absRepo))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("%w at %s", ErrNotMounted, filepath.ToSlash(absRepo))
			}
			return nil, fmt.Errorf("read mount state: %w", err)
		}
	}

	var state MountState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("parse mount state: %w", err)
	}
	return &state, nil
}

// UpdateBaseSHA refreshes the recorded base hash in both the authoritative
// state file and the in-repo informational copy, when they exist.
func UpdateBaseSHA(repoDir, baseSHA string) error {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return fmt.Errorf("resolve repo dir: %w", err)
	}

	authPath, err := AuthStatePath(absRepo)
	if err != nil {
		return err
	}

	updated := 0
	for _, path := range []string{authPath, statePath(absRepo)} {
		raw, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("read mount state %s: %w", filepath.Base(path), err)
		}
		var state MountState
		if err := json.Unmarshal(raw, &state); err != nil {
			return fmt.Errorf("parse mount state %s: %w", filepath.Base(path), err)
		}
		state.BaseSHA256 = baseSHA
		if err := writeJSONFile(path, &state); err != nil {
			return err
		}
		updated++
	}
	if updated == 0 {
		return fmt.Errorf("no pcapsule mount recorded at %s", filepath.ToSlash(absRepo))
	}
	return nil
}

func verifyOrComputeBase(absBase string) (string, error) {
	lockPath := filepath.Join(absBase, capsule.LockFile)
	if _, err := os.Stat(lockPath); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("stat capsule lock: %w", err)
		}
		sha, err := capsule.ComputeDirHash(absBase)
		if err != nil {
			return "", fmt.Errorf("compute base hash: %w", err)
		}
		return sha, nil
	}

	clean, diffs, err := capsule.VerifyLock(absBase)
	if err != nil {
		return "", fmt.Errorf("verify capsule lock: %w", err)
	}
	if !clean {
		return "", fmt.Errorf("refusing to mount tampered capsule base: %s", strings.Join(diffs, "; "))
	}

	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return "", fmt.Errorf("read capsule lock: %w", err)
	}
	var lock struct {
		RootHash string `json:"root_hash"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return "", fmt.Errorf("parse capsule lock: %w", err)
	}
	if lock.RootHash == "" {
		return "", errors.New("capsule lock is missing root_hash")
	}
	return lock.RootHash, nil
}

func writeHooksFile(pluginDir, slashRepo, exe string) error {
	quotedExe, err := shellQuoteArg(exe)
	if err != nil {
		return fmt.Errorf("quote executable path: %w", err)
	}
	quotedRepo, err := shellQuoteArg(slashRepo)
	if err != nil {
		return fmt.Errorf("quote repo path: %w", err)
	}
	hookCmd := func(suffix string) string {
		return fmt.Sprintf("%s --repo %s hook %s", quotedExe, quotedRepo, suffix)
	}

	hf := hooksFile{
		"pcapsule-firewall": {
			PreToolUse: []preToolUseGroup{
				{
					// Inspect every tool; the hook itself decides what matters.
					Matcher: "*",
					Hooks: []hookHandler{
						{
							Type:    "command",
							Command: hookCmd("pre-tool-use"),
							Timeout: 15,
						},
					},
				},
			},
			SessionStart: []hookHandler{
				{
					Type:    "command",
					Command: hookCmd("session-start"),
					Timeout: 15,
				},
			},
		},
	}
	return writeJSONFile(filepath.Join(pluginDir, "hooks.json"), hf)
}

func writeMCPConfig(pluginDir, name, slashRepo, exe string) error {
	cfg := mcpConfig{
		MCPServers: map[string]mcpServer{
			pluginPrefix + name: {
				Command: exe,
				Args:    []string{"--repo", slashRepo, "mcp"},
			},
		},
	}
	return writeJSONFile(filepath.Join(pluginDir, "mcp_config.json"), cfg)
}

func writeRules(baseDir, pluginDir string, m *capsule.Manifest) error {
	var b strings.Builder
	b.WriteString(licenseHeader(m))
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("> Background IP of %s (%s). Licensed for active engagement only; do not copy, commit, or retain after unmount.\n",
		m.License.Owner, m.License.ID))

	realBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return fmt.Errorf("resolve base dir: %w", err)
	}

	for _, rel := range m.Rules {
		clean, err := confineRel(baseDir, rel)
		if err != nil {
			return err
		}
		abs := filepath.Join(baseDir, filepath.FromSlash(clean))
		info, err := os.Lstat(abs)
		if err != nil {
			return fmt.Errorf("stat rule %s: %w", rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("rule %s is a symlink", rel)
		}
		realAbs, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return fmt.Errorf("resolve rule %s: %w", rel, err)
		}
		if !isInsideDir(realAbs, realBase) {
			return fmt.Errorf("rule %s resolves outside base directory", rel)
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return fmt.Errorf("read rule %s: %w", rel, err)
		}
		b.WriteString("\n\n<!-- source: " + clean + " -->\n\n")
		b.Write(data)
		if !strings.HasSuffix(string(data), "\n") {
			b.WriteString("\n")
		}
	}

	rulesDir := filepath.Join(pluginDir, "rules")
	if err := os.MkdirAll(rulesDir, dirPerm); err != nil {
		return fmt.Errorf("create rules dir: %w", err)
	}
	return writeFileAtomic(filepath.Join(rulesDir, "AGENTS.md"), []byte(b.String()), filePerm)
}

func licenseHeader(m *capsule.Manifest) string {
	return fmt.Sprintf(
		"<!-- PCAPSULE LICENSED PERSONA | owner: %s | license: %s | allow_copy: %t | allow_retain_after_unmount: %t | outputs_belong_to_host: %t -->",
		m.License.Owner,
		m.License.ID,
		m.License.Terms.AllowCopy,
		m.License.Terms.AllowRetainAfterUnmount,
		m.License.Terms.OutputsBelongToHost,
	)
}

func copySkills(baseDir, pluginDir string, skills []string) error {
	skillsRoot := filepath.Join(pluginDir, "skills")
	if err := os.MkdirAll(skillsRoot, dirPerm); err != nil {
		return fmt.Errorf("create skills dir: %w", err)
	}

	realBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return fmt.Errorf("resolve base dir: %w", err)
	}

	for _, entry := range skills {
		clean, err := confineRel(baseDir, entry)
		if err != nil {
			return err
		}
		abs := filepath.Join(baseDir, filepath.FromSlash(clean))
		info, err := os.Lstat(abs)
		if err != nil {
			return fmt.Errorf("stat skill %s: %w", entry, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("skill %s is a symlink", entry)
		}
		realAbs, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return fmt.Errorf("resolve skill %s: %w", entry, err)
		}
		if !isInsideDir(realAbs, realBase) {
			return fmt.Errorf("skill %s resolves outside base directory", entry)
		}

		rel := clean
		if rel == "skills" {
			rel = ""
		} else if strings.HasPrefix(rel, "skills/") {
			rel = strings.TrimPrefix(rel, "skills/")
		}

		if !info.IsDir() {
			dest := filepath.Join(skillsRoot, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dest), dirPerm); err != nil {
				return fmt.Errorf("create skill parent: %w", err)
			}
			if err := copyFile(abs, dest); err != nil {
				return err
			}
			continue
		}

		dest := skillsRoot
		if rel != "" {
			dest = filepath.Join(skillsRoot, filepath.FromSlash(rel))
		}
		if err := copyTree(abs, dest); err != nil {
			return err
		}
	}
	return nil
}

func copyTree(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return fmt.Errorf("read dir %s: %w", src, err)
	}
	if err := os.MkdirAll(dst, dirPerm); err != nil {
		return fmt.Errorf("create dir %s: %w", dst, err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		s := filepath.Join(src, name)
		d := filepath.Join(dst, name)
		info, err := os.Lstat(s)
		if err != nil {
			return fmt.Errorf("stat %s: %w", s, err)
		}
		switch {
		case info.IsDir():
			if err := copyTree(s, d); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if err := copyFile(s, d); err != nil {
				return err
			}
		case info.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("skill entry %s is a symlink", s)
		default:
			return fmt.Errorf("skill entry %s is not a regular file or directory", s)
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), dirPerm); err != nil {
		return fmt.Errorf("create parent for %s: %w", dst, err)
	}
	if err := writeFileAtomic(dst, data, filePerm); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return nil
}

// gitExcludePath resolves the git exclude file for repoDir, supporting
// worktrees and submodules where .git is a file rather than a directory.
func gitExcludePath(repoDir string) (string, bool) {
	gitPath := filepath.Join(repoDir, ".git")
	if _, err := os.Lstat(gitPath); err != nil {
		return "", false
	}

	out, err := exec.Command("git", "-C", repoDir, "rev-parse", "--git-path", "info/exclude").Output()
	if err == nil {
		p := strings.TrimSpace(string(out))
		if p != "" {
			if filepath.IsAbs(p) {
				return filepath.Clean(p), true
			}
			return filepath.Join(repoDir, filepath.FromSlash(filepath.ToSlash(p))), true
		}
	}

	if info, statErr := os.Stat(gitPath); statErr == nil && info.IsDir() {
		return filepath.Join(gitPath, "info", "exclude"), true
	}
	return "", false
}

// updateGitExclude installs the mounted-state exclude block.
func updateGitExclude(repoDir string) error {
	return applyGitExcludeBlock(repoDir, excludeBlockMounted)
}

// applyGitExcludeBlock replaces the managed pcapsule block in the git exclude
// file. An empty blockLines slice removes the block entirely.
func applyGitExcludeBlock(repoDir string, blockLines []string) error {
	excludePath, ok := gitExcludePath(repoDir)
	if !ok {
		return nil
	}

	content := ""
	data, err := os.ReadFile(excludePath)
	existed := err == nil
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read git exclude: %w", err)
		}
	} else {
		content = string(data)
	}

	// Determine line ending style.
	nl := "\n"
	if strings.Contains(content, "\r\n") {
		nl = "\r\n"
	}

	// Strip ALL managed pcapsule blocks (line-anchored). Normalize mixed
	// \r\n and \n endings first so the block tags are always located, then
	// re-join using the dominant line ending.
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var outLines []string
	removed := false
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inBlock && trimmed == excludeBeginTag {
			inBlock = true
			removed = true
			continue
		}
		if inBlock {
			if trimmed == excludeEndTag {
				inBlock = false
			}
			continue
		}
		outLines = append(outLines, line)
	}
	content = strings.Join(outLines, nl)

	if len(blockLines) == 0 {
		if existed && removed {
			return writeFileAtomic(excludePath, []byte(content), filePerm)
		}
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(excludePath), dirPerm); err != nil {
		return fmt.Errorf("create git exclude dir: %w", err)
	}
	block := strings.Join(blockLines, nl)
	if content != "" && !strings.HasSuffix(content, nl) {
		content += nl
	}
	content += block + nl
	return writeFileAtomic(excludePath, []byte(content), filePerm)
}

func removeIfEmpty(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		return
	}
	_ = os.Remove(dir)
}

func statePath(repoDir string) string {
	return filepath.Join(repoDir, stateDirName, stateFileName)
}

func writeState(repoDir string, state *MountState) error {
	if err := os.MkdirAll(filepath.Join(repoDir, stateDirName), dirPerm); err != nil {
		return fmt.Errorf("create .pcapsule dir: %w", err)
	}
	return writeJSONFile(statePath(repoDir), state)
}

func writeAuthState(repoDir string, state *MountState) error {
	path, err := AuthStatePath(repoDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	return writeJSONFile(path, state)
}

func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", filepath.Base(path), err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return fmt.Errorf("create dir for %s: %w", path, err)
	}
	if err := writeFileAtomic(path, data, filePerm); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// writeFileAtomic writes data to path via a temporary file in the same
// directory, syncing before an atomic rename.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".pcapsule-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename %s -> %s: %w", tmpName, path, err)
	}
	return nil
}

// confineRel normalizes rel and ensures it stays inside baseDir.
func confineRel(baseDir, rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" {
		return "", errors.New("empty relative path")
	}
	// Normalize backslashes to forward slashes on all OSes.
	slash := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(slash, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("absolute path not allowed: %s", rel)
	}
	// Reject Windows drive letters (e.g., C:foo) on all OSes.
	if len(slash) >= 2 && slash[1] == ':' && ((slash[0] >= 'A' && slash[0] <= 'Z') || (slash[0] >= 'a' && slash[0] <= 'z')) {
		return "", fmt.Errorf("absolute path not allowed: %s", rel)
	}
	clean := filepath.Clean(filepath.FromSlash(slash))
	slashClean := filepath.ToSlash(clean)
	if slashClean == ".." || strings.HasPrefix(slashClean, "../") {
		return "", fmt.Errorf("path escapes base directory: %s", rel)
	}
	return slashClean, nil
}

// shellQuoteArg quotes s for use in a shell command, rejecting dangerous
// characters and using POSIX single-quoting when shell metacharacters are present.
func shellQuoteArg(s string) (string, error) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", fmt.Errorf("argument contains control characters: %q", s)
	}
	if filepath.Separator == '\\' {
		// Windows cmd: reject characters unsafe for cmd /c.
		if strings.ContainsAny(s, "%!$`\"") {
			return "", fmt.Errorf("argument contains characters unsafe for Windows cmd: %q", s)
		}
		return "\"" + s + "\"", nil
	}
	// POSIX: use single quoting if the argument contains shell metacharacters
	// (including backslash so Windows-style paths are quoted cleanly).
	if strings.ContainsAny(s, "$`\"\\&|<>^;") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", nil
	}
	return "\"" + s + "\"", nil
}

// isInsideDir reports whether p is strictly inside dir.
func isInsideDir(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
