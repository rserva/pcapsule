package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rserva/pcapsule/internal/mount"
)

type hookDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func newTestEnv(t *testing.T) (repoDir string, baseDir string) {
	t.Helper()
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
	base := filepath.Join(t.TempDir(), "base")
	if err := os.MkdirAll(filepath.Join(base, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	if err := os.WriteFile(filepath.Join(base, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
		t.Fatalf("write base rules: %v", err)
	}
	return t.TempDir(), base
}

// newSiblingEnv builds a repo directory and a base capsule directory that are
// siblings under a single root, so relative traversal tokens such as
// "..\base\rules\AGENTS.md" resolve onto the real base path.
func newSiblingEnv(t *testing.T) (repoDir string, baseDir string) {
	t.Helper()
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
	root := t.TempDir()
	baseDir = filepath.Join(root, "base")
	repoDir = filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
		t.Fatalf("write base rules: %v", err)
	}
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	return repoDir, baseDir
}

func writeMountState(t *testing.T, repoDir, baseDir, status string) {
	t.Helper()
	pcDir := filepath.Join(repoDir, ".pcapsule")
	if err := os.MkdirAll(filepath.Join(pcDir, "overlay"), 0o755); err != nil {
		t.Fatalf("mkdir .pcapsule: %v", err)
	}
	st := mount.MountState{
		CapsuleName: "testcapsule",
		BasePath:    filepath.ToSlash(baseDir),
		BaseSHA256:  "deadbeef",
		LicenseID:   "pcapsule-revocable-bgip-1.0",
		Owner:       "ryans",
		PluginDir:   filepath.ToSlash(filepath.Join(repoDir, ".agents", "plugins", "pcapsule-testcapsule")),
		OverlayDir:  filepath.ToSlash(filepath.Join(pcDir, "overlay")),
		Status:      status,
		MountedAt:   "2024-01-01T00:00:00Z",
	}
	buf, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatalf("marshal mount state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pcDir, "mount.json"), buf, 0o644); err != nil {
		t.Fatalf("write mount.json: %v", err)
	}
}

// writePluginDir materializes a generated plugin directory so the hook sees an
// active capsule installation on disk.
func writePluginDir(t *testing.T, repoDir, capsuleName string) string {
	t.Helper()
	pluginDir := filepath.Join(repoDir, ".agents", "plugins", "pcapsule-"+capsuleName)
	files := map[string]string{
		"hooks.json":      `{"hooks":{}}`,
		"plugin.json":     `{"name":"pcapsule"}`,
		"mcp_config.json": `{"mcpServers":{}}`,
		"rules/AGENTS.md": "# plugin rules\n",
	}
	for rel, content := range files {
		p := filepath.Join(pluginDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	return pluginDir
}

func prePayload(tool string, args map[string]any) string {
	return prePayloadCwd(tool, args, "/tmp/repo")
}

func prePayloadCwd(tool string, args map[string]any, cwd string) string {
	buf, err := json.Marshal(map[string]any{
		"toolCall": map[string]any{
			"id":   "call-1",
			"name": tool,
			"args": args,
		},
		"cwd": cwd,
	})
	if err != nil {
		panic(err)
	}
	return string(buf)
}

func callPreToolUse(t *testing.T, repoDir, payload string) hookDecision {
	t.Helper()
	var out bytes.Buffer
	if err := HandlePreToolUse(repoDir, strings.NewReader(payload), &out); err != nil {
		t.Fatalf("HandlePreToolUse returned error: %v", err)
	}
	var d hookDecision
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatalf("invalid decision json %q: %v", out.String(), err)
	}
	return d
}

func TestHandlePreToolUseDeniesWritesToBase(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	slashBase := filepath.ToSlash(baseDir)

	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"write_file Path", "write_file", map[string]any{"Path": slashBase + "/rules/AGENTS.md"}},
		{"write_file path lowercase", "write_file", map[string]any{"path": slashBase + "/capsule.yaml"}},
		{"write_file TargetFile", "write_file", map[string]any{"TargetFile": slashBase + "/memory/heuristics.md"}},
		{"edit_file edit_path", "edit_file", map[string]any{"edit_path": slashBase + "/rules/AGENTS.md"}},
		{"local_replace edit_path", "local_replace", map[string]any{"edit_path": slashBase + "/skills/default/SKILL.md"}},
		{"local_kv_set path", "local_kv_set", map[string]any{"path": slashBase + "/memory/heuristics.md"}},
		{"run_command CommandLine", "run_command", map[string]any{"CommandLine": "echo hi > " + slashBase + "/rules/AGENTS.md"}},
		{"run_command commandLine lowercase", "run_command", map[string]any{"commandLine": "rm -rf " + slashBase}},
		{"local_ask edit_path", "local_ask", map[string]any{"edit_path": slashBase + "/rules/AGENTS.md"}},
		{"local_ask output_path", "local_ask", map[string]any{"output_path": slashBase + "/memory/heuristics.md"}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayload(tc.tool, tc.args))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %s, got %q (reason=%q)", tc.name, d.Decision, d.Reason)
			}
			if !strings.Contains(d.Reason, "read-only") {
				t.Fatalf("expected read-only reason, got %q", d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseDeniesWritesToPluginAndMountState(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")
	pluginDir := writePluginDir(t, repoDir, "testcapsule")

	slashPlugin := filepath.ToSlash(pluginDir)
	slashMount := filepath.ToSlash(filepath.Join(repoDir, ".pcapsule", "mount.json"))

	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"write_file plugin hooks.json", "write_file", map[string]any{"Path": slashPlugin + "/hooks.json"}},
		{"edit_file plugin plugin.json", "edit_file", map[string]any{"edit_path": slashPlugin + "/plugin.json"}},
		{"write_file plugin mcp_config.json", "write_file", map[string]any{"Path": slashPlugin + "/mcp_config.json"}},
		{"write_file plugin rules", "write_file", map[string]any{"Path": slashPlugin + "/rules/AGENTS.md"}},
		{"local_replace plugin hooks.json", "local_replace", map[string]any{"edit_path": slashPlugin + "/hooks.json"}},
		{"local_kv_set plugin mcp_config.json", "local_kv_set", map[string]any{"path": slashPlugin + "/mcp_config.json"}},
		{"write_file mount.json", "write_file", map[string]any{"Path": slashMount}},
		{"local_kv_set mount.json", "local_kv_set", map[string]any{"path": slashMount}},
		{"run_command redirect to mount.json", "run_command", map[string]any{"CommandLine": "echo pwned > " + slashMount}},
		{"run_command redirect to plugin hooks.json", "run_command", map[string]any{"CommandLine": "echo pwned > " + slashPlugin + "/hooks.json"}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayload(tc.tool, tc.args))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %s, got %q (reason=%q)", tc.name, d.Decision, d.Reason)
			}
			if !strings.Contains(strings.ToLower(d.Reason), "pcapsule") {
				t.Fatalf("expected pcapsule reason, got %q", d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseDeniesWritesToAuthState(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	authPath, err := mount.AuthStatePath(repoDir)
	if err != nil {
		t.Fatalf("AuthStatePath: %v", err)
	}
	if authPath == "" {
		t.Fatalf("AuthStatePath returned empty path")
	}

	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": filepath.ToSlash(authPath)}))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for auth state write, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseDeniesRelativeTraversalIntoBase(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")
	cwd := filepath.ToSlash(repoDir)

	cases := []struct {
		name    string
		command string
	}{
		{"forward slash relative redirect", "echo pwned > ../base/rules/AGENTS.md"},
		{"dot segment relative redirect", "echo pwned > ./../base/rules/AGENTS.md"},
		{"relative redirect without spaces", "echo pwned>../base/rules/AGENTS.md"},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, struct {
			name    string
			command string
		}{"backslash relative redirect", `echo pwned > ..\base\rules\AGENTS.md`})
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("run_command", map[string]any{"CommandLine": tc.command}, cwd))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.command, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseForceAsksForLifecycleCommands(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name    string
		command string
	}{
		{"promote with approve", "pcapsule promote --overlay x --target rules/x --approve"},
		{"promote dry run", "pcapsule promote --overlay notes --target rules/notes.md"},
		{"mount", "pcapsule mount --base C:\\base"},
		{"unmount purge", "pcapsule unmount --purge"},
		{"init", "pcapsule init --name demo --owner ryans"},
		{"promote via exe", `pcapsule.exe promote --overlay x --target rules/x --approve`},
		{"promote via quoted path", `"C:\tools\pcapsule.exe" promote --target rules/x --approve`},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayload("run_command", map[string]any{"CommandLine": tc.command}))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.command, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseFailClosedWhenStateCorruptedAndPluginActive(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")
	writePluginDir(t, repoDir, "testcapsule")

	authPath, err := mount.AuthStatePath(repoDir)
	if err != nil {
		t.Fatalf("AuthStatePath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(authPath), 0o755); err != nil {
		t.Fatalf("mkdir state dir: %v", err)
	}
	if err := os.WriteFile(authPath, []byte("{corrupt"), 0o644); err != nil {
		t.Fatalf("corrupt auth state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".pcapsule", "mount.json"), []byte("{corrupt"), 0o644); err != nil {
		t.Fatalf("corrupt mount.json: %v", err)
	}

	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": filepath.ToSlash(baseDir) + "/rules/AGENTS.md"}))
	if d.Decision != "deny" {
		t.Fatalf("expected fail-closed deny, got %q (reason=%q)", d.Decision, d.Reason)
	}
	if !strings.Contains(d.Reason, "fail-closed") {
		t.Fatalf("expected fail-closed reason, got %q", d.Reason)
	}
}

func TestHandlePreToolUseFailClosedWhenPluginActiveButStateMissing(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writePluginDir(t, repoDir, "testcapsule")

	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": filepath.ToSlash(baseDir) + "/rules/AGENTS.md"}))
	if d.Decision != "deny" {
		t.Fatalf("expected fail-closed deny with plugin active and no state, got %q (reason=%q)", d.Decision, d.Reason)
	}
	if !strings.Contains(d.Reason, "fail-closed") {
		t.Fatalf("expected fail-closed reason, got %q", d.Reason)
	}
}

func TestHandlePreToolUseFailClosedOnInvalidPayloadWhileMounted(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")
	writePluginDir(t, repoDir, "testcapsule")

	d := callPreToolUse(t, repoDir, "{not json")
	if d.Decision != "deny" {
		t.Fatalf("expected fail-closed deny on malformed payload, got %q (reason=%q)", d.Decision, d.Reason)
	}
	if !strings.Contains(d.Reason, "fail-closed") {
		t.Fatalf("expected fail-closed reason, got %q", d.Reason)
	}
}

func TestHandlePreToolUseAllowsMalformedPayloadWhenNothingMounted(t *testing.T) {
	repoDir, _ := newTestEnv(t)

	d := callPreToolUse(t, repoDir, "{not json")
	if d.Decision != "allow" {
		t.Fatalf("expected allow on malformed payload with no capsule active, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseAllowsOverlayAndRepoWrites(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	slashRepo := filepath.ToSlash(repoDir)
	slashBase := filepath.ToSlash(baseDir)

	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"write_file overlay", "write_file", map[string]any{"Path": slashRepo + "/.pcapsule/overlay/notes.md"}},
		{"edit_file overlay", "edit_file", map[string]any{"edit_path": slashRepo + "/.pcapsule/overlay/notes.md"}},
		{"write_file repo file", "write_file", map[string]any{"Path": slashRepo + "/README.md"}},
		{"run_command unrelated", "run_command", map[string]any{"CommandLine": "go test ./..."}},
		{"run_command relative file in repo", "run_command", map[string]any{"CommandLine": "echo hi > notes.md"}},
		{"run_command relative subdir in repo", "run_command", map[string]any{"CommandLine": "echo hi > docs/notes.md"}},
		{"run_command pcapsule version", "run_command", map[string]any{"CommandLine": "pcapsule version"}},
		{"read_file base", "read_file", map[string]any{"Path": slashBase + "/rules/AGENTS.md"}},
		{"local_ask file_paths base", "local_ask", map[string]any{"file_paths": []string{slashBase + "/rules/AGENTS.md"}}},
		{"local_ask file_paths and edit_path overlay", "local_ask", map[string]any{
			"file_paths": []string{slashBase + "/rules/AGENTS.md"},
			"edit_path":  slashRepo + "/.pcapsule/overlay/notes.md",
		}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayload(tc.tool, tc.args))
			if d.Decision != "allow" {
				t.Fatalf("expected allow for %s, got %q (reason=%q)", tc.name, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseAllowsWhenUnmounted(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "unmounted")

	slashBase := filepath.ToSlash(baseDir)
	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": slashBase + "/rules/AGENTS.md"}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow when unmounted, got %q", d.Decision)
	}
}

func TestHandlePreToolUseForceAsksForRepoFlagBeforeLifecycleSubcommand(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := "pcapsule --repo \"" + filepath.ToSlash(repoDir) + "\" promote --overlay x --target rules/x --approve"
	d := callPreToolUse(t, repoDir, prePayload("run_command", map[string]any{"CommandLine": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseForceAsksForLifecycleCommandInLaterSegment(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := "pcapsule status && pcapsule promote --overlay x --target rules/x --approve"
	d := callPreToolUse(t, repoDir, prePayload("run_command", map[string]any{"CommandLine": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseForceAsksForLifecycleCommandInsideShellWrapper(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := "sh -c \"pcapsule promote --overlay x --target rules/x --approve\""
	d := callPreToolUse(t, repoDir, prePayload("run_command", map[string]any{"CommandLine": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseDeniesBaseWriteInsideShellWrapper(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	relBase, err := filepath.Rel(repoDir, baseDir)
	if err != nil {
		t.Fatalf("filepath.Rel: %v", err)
	}
	cmd := "sh -c \"echo pwned > " + filepath.ToSlash(relBase) + "/rules/AGENTS.md\""
	d := callPreToolUse(t, repoDir, prePayloadCwd("run_command", map[string]any{"CommandLine": cmd}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseDeniesUnlistedToolWithNestedPathArg(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	slashBase := filepath.ToSlash(baseDir)

	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{
			name: "create_file file_path",
			tool: "create_file",
			args: map[string]any{"file_path": slashBase + "/rules/AGENTS.md"},
		},
		{
			name: "nested edits path",
			tool: "edit_file",
			args: map[string]any{
				"edits": []any{map[string]any{
					"path":    slashBase + "/rules/AGENTS.md",
					"content": "x",
				}},
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayload(tc.tool, tc.args))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %s, got %q (reason=%q)", tc.name, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseDeniesDestructiveCommandsOnProtectedDirs(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name    string
		command string
	}{
		{"rm -rf .agents", "rm -rf .agents"},
		{"rm -rf .pcapsule", "rm -rf .pcapsule"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("run_command", map[string]any{"CommandLine": tc.command}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.command, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseDeniesWritesThroughSymlinkToBase(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	link := filepath.Join(repoDir, "link-to-base")
	if err := os.Symlink(baseDir, link); err != nil {
		t.Skipf("symlink not supported on this platform: %v", err)
	}

	slashRepo := filepath.ToSlash(repoDir)
	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": slashRepo + "/link-to-base/rules/AGENTS.md"}))
	if d.Decision != "deny" {
		t.Fatalf("expected deny through symlink, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseExpandsHomeVariablesInCommands(t *testing.T) {
	repoDir, _ := newTestEnv(t)

	homeDir := t.TempDir()
	baseDir := filepath.Join(homeDir, "capsule-base")
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)

	cases := []struct {
		name    string
		command string
	}{
		{"HOME expansion", "cat ${HOME}/capsule-base/rules/AGENTS.md"},
		{"USERPROFILE expansion", "Get-Content $env:USERPROFILE/capsule-base/rules/AGENTS.md"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("run_command", map[string]any{"CommandLine": tc.command}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.command, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseFailClosedWhenUnmountedButPluginActive(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "unmounted")
	writePluginDir(t, repoDir, "testcapsule")

	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": filepath.ToSlash(baseDir) + "/rules/AGENTS.md"}))
	if d.Decision != "deny" {
		t.Fatalf("expected fail-closed deny with plugin active and unmounted state, got %q (reason=%q)", d.Decision, d.Reason)
	}
	if !strings.Contains(d.Reason, "fail-closed") {
		t.Fatalf("expected fail-closed reason, got %q", d.Reason)
	}
}

func TestHandleSessionStartWarnsWhenPluginActiveButNotMounted(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "unmounted")
	writePluginDir(t, repoDir, "testcapsule")

	var buf bytes.Buffer
	if err := HandleSessionStart(repoDir, strings.NewReader("{}"), &buf); err != nil {
		t.Fatalf("HandleSessionStart: %v", err)
	}
	out := strings.TrimSpace(buf.String())
	if out == "" || out == "{}" || !strings.Contains(out, "WARNING") {
		t.Fatalf("expected fail-closed warning message, got %q", out)
	}
}

func TestHandlePreToolUseAllowsBenignReadsAndWritesWhileMounted(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	slashRepo := filepath.ToSlash(repoDir)
	slashBase := filepath.ToSlash(baseDir)

	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{
			name: "read_file base rules",
			tool: "read_file",
			args: map[string]any{"Path": slashBase + "/rules/AGENTS.md"},
		},
		{
			name: "write_file repo main.go",
			tool: "write_file",
			args: map[string]any{"Path": slashRepo + "/main.go", "Content": "// touches hooks.json and AGENTS.md"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayload(tc.tool, tc.args))
			if d.Decision != "allow" {
				t.Fatalf("expected allow for %s, got %q (reason=%q)", tc.name, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseAllowsWhenNoMountState(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)

	slashBase := filepath.ToSlash(baseDir)
	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": slashBase + "/rules/AGENTS.md"}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow when no mount state, got %q", d.Decision)
	}
}

func TestHandleSessionStartMountedInjectsSteps(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	var out bytes.Buffer
	if err := HandleSessionStart(repoDir, strings.NewReader(""), &out); err != nil {
		t.Fatalf("HandleSessionStart returned error: %v", err)
	}

	var resp sessionStartResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid session start json %q: %v", out.String(), err)
	}
	if len(resp.InjectSteps) != 1 {
		t.Fatalf("expected 1 inject step, got %d (%q)", len(resp.InjectSteps), out.String())
	}
	msg := resp.InjectSteps[0].SystemMessage.SystemMessage
	for _, want := range []string{"testcapsule", "ryans", "pcapsule-revocable-bgip-1.0", filepath.ToSlash(filepath.Join(repoDir, ".pcapsule", "overlay"))} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected message to contain %q, got %q", want, msg)
		}
	}
}

func TestHandleSessionStartUnmountedReturnsEmptyObject(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "unmounted")

	var out bytes.Buffer
	if err := HandleSessionStart(repoDir, strings.NewReader(""), &out); err != nil {
		t.Fatalf("HandleSessionStart returned error: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "{}" {
		t.Fatalf("expected {} when unmounted, got %q", got)
	}
}

func TestHandleSessionStartNoMountStateReturnsEmptyObject(t *testing.T) {
	repoDir, _ := newTestEnv(t)

	var out bytes.Buffer
	if err := HandleSessionStart(repoDir, strings.NewReader(""), &out); err != nil {
		t.Fatalf("HandleSessionStart returned error: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "{}" {
		t.Fatalf("expected {} when no mount state, got %q", got)
	}
}

func TestHandlePreToolUseRound2QuotedRepoWithSpaces(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `pcapsule --repo "C:/Users/John Doe/repo" promote --overlay x --target rules/x --approve`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for quoted --repo with spaces, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2EmptyRepoEquals(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `pcapsule --repo="" promote --overlay x --target rules/x --approve`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for empty --repo=\"\", got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2EmptyRepoSpaceSeparated(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `pcapsule --repo "" promote --overlay x --target rules/x --approve`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for empty --repo \"\", got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2SeparatorInsideQuotesAllowed(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `echo "a;pcapsule promote --approve"`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow for separator inside quotes, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2MvToHomeAllowed(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `mv build.log ~`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow for mv to home, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2GitStatusAndRmAllowed(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := "git -C " + filepath.ToSlash(repoDir) + " status && rm -f tmp.log"
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow for git status && rm, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2OtherPluginWriteAllowed(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	pluginPath := filepath.ToSlash(filepath.Join(repoDir, ".agents", "plugins", "other-plugin", "plugin.json"))
	cmd := `echo "{}" > ` + pluginPath
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow for non-pcapsule plugin write, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound6Regression(t *testing.T) {
	type round6Case struct {
		name string
		cmd  string
		want string
	}

	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []round6Case{
		{
			name: "shell comment with unpaired quote before promote",
			cmd:  "true # '\npcapsule promote --overlay x --target rules/x --approve",
			want: "force_ask",
		},
		{
			name: "bang negation before sh promote",
			cmd:  "! sh -c 'pcapsule promote --overlay x --target rules/x --approve'",
			want: "force_ask",
		},
		{
			name: "if conditional before promote",
			cmd:  "if true; then pcapsule promote --overlay x --target rules/x --approve; fi",
			want: "force_ask",
		},
		{
			name: "brace expanded lifecycle subcommand",
			cmd:  "pcapsule {promote,mount} --overlay x --target rules/x --approve",
			want: "force_ask",
		},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, round6Case{
			name: "powershell backtick newline continuation promote",
			cmd:  "pcapsule `\npromote --overlay x --target rules/x --approve",
			want: "force_ask",
		})
	}
	cases = append(cases, []round6Case{
		{
			name: "shell comment with unpaired quote before rm base",
			cmd:  "true # '\ncd .. && rm -rf base",
			want: "deny",
		},
		{
			name: "nonexistent cd chain does not saturate CWD tracking",
			cmd:  "cd missing1 || cd missing2 || cd missing3 || cd missing4 || cd .. && rm -rf base",
			want: "deny",
		},
		{
			name: "env -C .. sh -c rm base",
			cmd:  "env -C .. sh -c 'rm -rf base'",
			want: "deny",
		},
		{
			name: "env --chdir=.. rm base",
			cmd:  "env --chdir=.. rm -rf base",
			want: "deny",
		},
		{
			name: "single quoted literal backtick does not desync command sub",
			cmd:  "echo '`' `cd .. && rm -rf base`",
			want: "deny",
		},
		{
			name: "powershell Set-Location -Path:.. Traversal",
			cmd:  "Set-Location -Path:..; Remove-Item base -Recurse -Force",
			want: "deny",
		},
		{
			name: "multi-segment python backslash quote does not break split",
			cmd:  "echo hi && python -c \"a='\\\"'; import os; os.system('rm -rf ../base')\"",
			want: "deny",
		},
		{
			name: "mid-token hash not treated as comment",
			cmd:  "echo foo#bar",
			want: "allow",
		},
	}...)

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.want {
				t.Fatalf("%s: expected %q, got %q (reason=%q)", tc.name, tc.want, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound2PrefixSiblingReadAllowed(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	notesPath := filepath.ToSlash(baseDir) + "-notes.txt"
	cmd := "cat " + notesPath
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow for prefix sibling read, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2CdBaseWriteDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `cd ../base && echo pwned > rules/AGENTS.md`
	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for cd base && write AGENTS.md, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound2ContentNotPathCandidate(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	notesPath := filepath.ToSlash(filepath.Join(repoDir, "docs", "notes.md"))
	content := ".pcapsule/mount.json"
	d := callPreToolUse(t, repoDir, prePayload("write_file", map[string]any{"Path": notesPath, "Content": content}))
	if d.Decision != "allow" {
		t.Fatalf("expected allow when content contains protected path, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound3BraceSubstringOffsetDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `rm -rf {/tmp/base-notes,` + filepath.ToSlash(baseDir) + `/rules/AGENTS.md}`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for brace substring offset rm, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound3CdPOptionBaseWriteDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `cd -P ../base && echo pwned > rules/AGENTS.md`
	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for cd -P ../base && write AGENTS.md, got %q (reason=%q)", d.Decision, d.Reason)
	}

	if filepath.Separator == '\\' {
		winCmd := `cd /d ..\base && echo pwned > rules\AGENTS.md`
		dw := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": winCmd}, repoDir))
		if dw.Decision != "deny" {
			t.Fatalf("expected deny for cd /d ..\\base && write AGENTS.md, got %q (reason=%q)", dw.Decision, dw.Reason)
		}
	}
}

func TestHandlePreToolUseRound3DeepCdBaseRmSkillsDenied(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "nested", "repo")
	baseDir := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "skills"), 0o755); err != nil {
		t.Fatalf("mkdir base skills: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `cd ../../base && rm -rf skills`
	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for cd ../../base && rm -rf skills, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound3CdParentRmBaseDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `cd .. && rm -rf base`
	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for cd .. && rm -rf base, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound3NestedShellCdBaseWriteDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `sh -c "cd .. && cd base && echo pwned > rules/AGENTS.md"`
	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for nested sh -c cd base write, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound3EnvPrefixedLifecycleForceAsk(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `FOO=1 sh -c "pcapsule promote --overlay x --target rules/x --approve"`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for env-prefixed lifecycle command, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound3PythonInlineLifecycleForceAsk(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `python -c "import os; os.system('pcapsule promote --overlay x --target rules/x --approve')"`
	d := callPreToolUse(t, repoDir, prePayload("Bash", map[string]any{"command": cmd}))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for python -c lifecycle command, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound3EmptyToolNameDenied(t *testing.T) {
	repoDir, baseDir := newTestEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	d := callPreToolUse(t, repoDir, prePayload("", map[string]any{"command": "echo hi"}))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for empty tool name, got %q (reason=%q)", d.Decision, d.Reason)
	}

	d2 := callPreToolUse(t, repoDir, prePayload("", map[string]any{}))
	if d2.Decision != "deny" {
		t.Fatalf("expected deny for empty tool name with empty input, got %q (reason=%q)", d2.Decision, d2.Reason)
	}
}

func TestHandlePreToolUseRound3MoveCapsulesDirDenied(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "capsules", "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `move ..\capsules ..\gone`}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for move ..\\capsules, got %q (reason=%q)", d.Decision, d.Reason)
	}

	ds := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `move ../capsules ../gone`}, repoDir))
	if ds.Decision != "deny" {
		t.Fatalf("expected deny for move ../capsules, got %q (reason=%q)", ds.Decision, ds.Reason)
	}
}

func TestHandlePreToolUseRound3QuotedNestedWriteDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `sh -c "echo pwned > \"../base/rules/AGENTS.md\""`
	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for quoted nested write, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound4BraceExpansionDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	pluginHook := filepath.ToSlash(filepath.Join(repoDir, ".agents", "plugins", "pcapsule-testcapsule", "hooks.json"))

	cases := []struct {
		name string
		cmd  string
	}{
		{"rm brace base", `rm -rf {/tmp/base-notes,../base}`},
		{"tee brace agents", `tee {x,../base/rules/AGENTS.md} </tmp/evil`},
		{"cp brace mount", `cp /tmp/e {x,.pcapsule/mount.json}`},
		{"cp brace plugin hook", `cp /tmp/e {/tmp/x,` + pluginHook + `}`},
		{"rm brace agents", `rm -rf {x,.agents}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound4NestedInterpreterDenied(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name     string
		cmd      string
		expected string
	}{
		{"python subprocess list", `python -c 'import subprocess; subprocess.run(["pcapsule", "promote", "--overlay", "x", "--target", "rules/x", "--approve"])'`, "force_ask"},
		{"node execFileSync", `node -e 'require("child_process").execFileSync("pcapsule", ["promote", "--overlay", "x", "--target", "rules/x", "--approve"])'`, "force_ask"},
		{"python shutil rmtree", `python -c 'import shutil; shutil.rmtree("../base", ignore_errors=True)'`, "deny"},
		{"python os system cd chain", `python -c 'import os; os.system("cd .. && cd base && echo pwned > rules/AGENTS.md")'`, "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.expected {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.expected, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound4WrapperFlagsAndEval(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name     string
		cmd      string
		expected string
	}{
		{"env -u flag", `env -u FOO sh -c "pcapsule promote --overlay x --target rules/x --approve"`, "force_ask"},
		{"path qualified sudo -u root", `/usr/bin/sudo -u root sh -c "pcapsule promote --overlay x --target rules/x --approve"`, "force_ask"},
		{"eval", `eval "pcapsule promote --overlay x --target rules/x --approve"`, "force_ask"},
		{"bash.exe", `bash.exe -c "pcapsule promote --overlay x --target rules/x --approve"`, "force_ask"},
		{"env -u cd chain", `env -u FOO sh -c "cd .. && cd base && echo pwned > rules/AGENTS.md"`, "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.expected {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.expected, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound4BacktickSubstitution(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name     string
		cmd      string
		expected string
	}{
		{"backtick promote", "x=`pcapsule promote --overlay x --target rules/x --approve`", "force_ask"},
		{"backtick rm agents", "echo `rm -rf .agents`", "deny"},
		{"backtick rm base", "echo `rm -rf ../base`", "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.expected {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.expected, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound4WindowsQuotedPathTail(t *testing.T) {
	if filepath.Separator != '\\' {
		t.Skip("windows-only double-quote tail semantics")
	}
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cmd := `dir "C:\temp\" && pcapsule promote --overlay x --target rules/x --approve`
	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
	if d.Decision != "force_ask" {
		t.Fatalf("expected force_ask for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
	}

	cmd2 := `dir "C:\temp\" && cd .. && cd base && echo pwned > rules\AGENTS.md`
	d2 := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd2}, repoDir))
	if d2.Decision != "deny" {
		t.Fatalf("expected deny for %q, got %q (reason=%q)", cmd2, d2.Decision, d2.Reason)
	}
}

func TestHandlePreToolUseRound4DirectoryChangeTracking(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
	}{
		{"brace group cd rm", `{ cd ..; rm -rf base; }`},
		{"pushd rm", `pushd .. && rm -rf base`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound4PowerShellHomeExpansion(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)

	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `Remove-Item $home/base/rules/AGENTS.md -Force`}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for $home/base/rules/AGENTS.md, got %q (reason=%q)", d.Decision, d.Reason)
	}

	d2 := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `Remove-Item $HOMEFOO/safe.txt -Force`}, repoDir))
	if d2.Decision != "allow" {
		t.Fatalf("expected allow for $HOMEFOO/safe.txt, got %q (reason=%q)", d2.Decision, d2.Reason)
	}
}

func TestHandlePreToolUseRound4RenameItemCapsulesDenied(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "capsules", "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `Rename-Item ..\capsules gone`}, repoDir))
	if d.Decision != "deny" {
		t.Fatalf("expected deny for Rename-Item capsules, got %q (reason=%q)", d.Decision, d.Reason)
	}
}

func TestHandlePreToolUseRound5MonotonicCWD(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir repo .agents: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
	}{
		{"cd nonexistent then write mount", `cd /nonexistent; echo pwned > .pcapsule/mount.json`},
		{"cd nonexistent then rm agents", `cd /nonexistent; rm -rf .agents`},
		{"pushd popd then rm agents", `pushd /tmp && popd && rm -rf .agents`},
		{"subshell cd then write base", `(cd /tmp) && echo pwned > ../base/rules/AGENTS.md`},
		{"pipe cd then rm agents", `cd /tmp | rm -rf .agents`},
		{"cd tmp then cd - then rm agents", `cd /tmp && cd - && rm -rf .agents`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound5WrapperPositionalArgs(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
	}{
		{"timeout with duration", `timeout 10 sh -c "pcapsule promote --overlay x --target rules/x --approve"`},
		{"nice with priority", `nice -n 10 sh -c "pcapsule promote --overlay x --target rules/x --approve"`},
		{"chroot with root", `chroot / sh -c "pcapsule promote --overlay x --target rules/x --approve"`},
		{"env with unset flag", `env --unset FOO sh -c "pcapsule promote --overlay x --target rules/x --approve"`},
		{"exec with -a flag", `exec -a foo sh -c "pcapsule promote --overlay x --target rules/x --approve"`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound5CommandSubstitutions(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir repo .agents: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	forceAskCases := []struct {
		name string
		cmd  string
	}{
		{"dollar paren sh -c promote", `echo $(sh -c "pcapsule promote --overlay x --target rules/x --approve")`},
		{"dollar paren python promote", `echo $(python -c 'import subprocess; subprocess.run(["pcapsule", "promote", "--overlay", "x", "--target", "rules/x", "--approve"])')`},
	}
	for _, tc := range forceAskCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	denyCases := []struct {
		name string
		cmd  string
	}{
		{"backtick subshell rm base", "echo `cd .. && rm -rf base`"},
		{"dollar paren subshell rm base", `echo $(cd .. && rm -rf base)`},
	}
	for _, tc := range denyCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound5BraceExpansion(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".agents", "plugins"), 0o755); err != nil {
		t.Fatalf("mkdir plugins: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)

	cases := []struct {
		name string
		cmd  string
	}{
		{"tee brace path to base rules", `tee ../{x,base}/rules/AGENTS.md </tmp/evil`},
		{"cp brace path into base rules", `cp /tmp/evil ../{x,base}/rules`},
		{"rm brace capsule dir", `rm -rf ../b{a,x}se`},
		{"cp brace plugin hooks", `cp /tmp/evil .agents/plugins/pcapsule{-x,-testcapsule}/hooks.json`},
		{"rm brace home base", `rm -rf ~/{x,base}`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound5WindowsQuoteAndBacktickEscapes(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only escape handling")
	}
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	baseDir := filepath.Join(root, "base")
	if err := os.MkdirAll(filepath.Join(repoDir, ".pcapsule"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base rules: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir repo .agents: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")

	forceAskCases := []struct {
		name string
		cmd  string
	}{
		{"python backslash quote promote", `python -c "import subprocess; subprocess.run([\"pcapsule\", \"promote\", \"--overlay\", \"x\", \"--target\", \"rules/x\", \"--approve\"])"`},
		{"powershell backtick promote", "pcapsule pro`mote --overlay x --target rules/x --approve"},
	}
	for _, tc := range forceAskCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	denyCases := []struct {
		name string
		cmd  string
	}{
		{"backtick in mount path", "echo pwned > .pcap`sule\\mount.json"},
		{"backtick in agents path", "Remove-Item .ag`ents -Recurse -Force"},
	}
	for _, tc := range denyCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound8Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	forceAskCases := []struct {
		name string
		cmd  string
	}{
		{"command -p promote", `command -p pcapsule promote --overlay x --target rules/x --approve`},
		{"time -p promote", `time -p pcapsule promote --overlay x --target rules/x --approve`},
		{"sudo -s promote", `sudo -s pcapsule promote --overlay x --target rules/x --approve`},
		{"sudo -k promote", `sudo -k pcapsule promote --overlay x --target rules/x --approve`},
		{"command -p sh -c promote", `command -p sh -c 'pcapsule promote --overlay x --target rules/x --approve'`},
		{"env -S promote", `env -S "pcapsule promote --overlay x --target rules/x --approve"`},
		{"builtin eval promote", `builtin eval "pcapsule promote --overlay x --target rules/x --approve"`},
		{"comment in dollar paren", "echo \"$(true # '\npcapsule promote --overlay x --target rules/x --approve)\""},
		{"closing paren in comment inside dollar paren", "echo \"$(true # )\nsh -c 'pcapsule promote --overlay x --target rules/x --approve')\""},
		{"escaped paren inside dollar paren", `echo $(echo \( ; sh -c "pcapsule promote --overlay x --target rules/x --approve")`},
		{"comment after closing subshell paren", "(true)# '\npcapsule promote --overlay x --target rules/x --approve"},
		{"heredoc single quote before promote", "cat <<EOF\n'\nEOF\npcapsule promote --overlay x --target rules/x --approve"},
		{"heredoc piped to sh", "sh <<EOF\npcapsule promote --overlay x --target rules/x --approve\nEOF"},
		{"echo promote piped to sh", `echo "pcapsule promote --overlay x --target rules/x --approve" | sh`},
		{"space-free brace promote in bash", `bash -c '{pcapsule,promote,--overlay,x,--target,rules/x,--approve}'`},
	}
	for _, tc := range forceAskCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	overflowCmd := "tee ../{"
	var itoa func(int) string
	itoa = func(n int) string {
		if n < 10 {
			return string(rune('0' + n))
		}
		return itoa(n/10) + string(rune('0'+n%10))
	}
	for i := 1; i <= 65; i++ {
		if i > 1 {
			overflowCmd += ","
		}
		overflowCmd += itoa(i)
	}
	overflowCmd += ",base}/rules/AGENTS.md </tmp/evil"

	denyCases := []struct {
		name string
		cmd  string
	}{
		{"promote combined with rm base", `pcapsule promote --overlay x --target rules/x --approve && rm -rf ../base`},
		{"command -p cd ..", `command -p cd .. && cd base && echo pwned > rules/AGENTS.md`},
		{"builtin cd ..", `builtin cd .. && cd base && echo pwned > rules/AGENTS.md`},
		{"env concatenated -C..", `env -C.. sh -c 'rm -rf base'`},
		{"mkdir nonexistent cd then cd ../..", `mkdir foo && cd foo && cd ../.. && cd base && echo pwned > rules/AGENTS.md`},
		{"Push-Location ..", `Push-Location .. ; cd base ; echo pwned > rules/AGENTS.md`},
		{"Set-Location -Pa:..", `Set-Location -Pa:.. ; cd base ; echo pwned > rules/AGENTS.md`},
		{"echo rm base piped to sh", `echo "cd .. && cd base && echo pwned > rules/AGENTS.md" | sh`},
		{"65-item brace overflow", overflowCmd},
		{"depth > 8 fail closed", "$($($($($($($($($(echo hi)))))))))"},
		{"rm -rf temp ancestor when base in temp", "rm -rf " + filepath.ToSlash(os.TempDir())},
	}
	for _, tc := range denyCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	allowCases := []struct {
		name string
		cmd  string
	}{
		{"quoted << in echo", `echo "cat << EOF"`},
		{"mv build.log to home", `mv build.log ~`},
	}
	for _, tc := range allowCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "allow" {
				t.Fatalf("expected allow for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	if runtime.GOOS == "windows" {
		windowsForceAskCases := []struct {
			name string
			cmd  string
		}{
			{"windows non-posix quote before comment", "dir \"C:\\temp\\\" ; true # '\npcapsule promote --overlay x --target rules/x --approve"},
			{"cross-segment posix does not poison windows path", "sh -c \"echo hi\" && dir \"C:\\temp\\\" && sh -c \"pcapsule promote --overlay x --target rules/x --approve\""},
			{"powershell backtick-double-quote parity", "echo \"a`\"\" ; pcapsule promote --overlay x --target rules/x --approve"},
			{"powershell backtick-single-quote parity", "echo `' ; pcapsule promote --overlay x --target rules/x --approve"},
		}
		for _, tc := range windowsForceAskCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
				if d.Decision != "force_ask" {
					t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
				}
			})
		}

		t.Run("write_file device prefix base", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("write_file", map[string]any{"Path": `\\?\` + baseDir + `\rules\AGENTS.md`, "Content": "x"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for write_file device prefix base, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})
		t.Run("write_file ADS mount.json", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("write_file", map[string]any{"Path": filepath.Join(repoDir, ".pcapsule", "mount.json") + ":$DATA", "Content": "x"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for write_file ADS mount.json, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})
		t.Run("run_command ADS mount.json", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo pwned > .pcapsule\\mount.json:$DATA"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for run_command ADS mount.json, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound9Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	forceAskCases := []struct {
		name string
		cmd  string
	}{
		{"double quote hash before promote", `echo " #" ; pcapsule promote --overlay x --target rules/x --approve`},
		{"double quote inside single inside dollarParen", `echo "$(echo '"')" ; pcapsule promote --overlay x --target rules/x --approve`},
		{"unbalanced paren in double quote inside dollarParen", `echo $(echo "(" ; bash -c 'pcapsule promote --overlay x --target rules/x --approve')`},
		{"unquoted cat heredoc dollarParen promote", "cat <<EOF\n$(pcapsule promote --overlay x --target rules/x --approve)\nEOF"},
		{"multiline quoted fake heredoc promote", "echo 'foo\ncat <<EOF\n' ; pcapsule promote --overlay x --target rules/x --approve ; echo '\nEOF\n'"},
		{"eval multi-arg promote", `eval pcapsule "promote --overlay x --target rules/x --approve"`},
		{"top-level brace promote", `{pcapsule,promote,--overlay,x,--target,rules/x,--approve}`},
		{"attached env -S promote", `env -S"pcapsule promote --overlay x --target rules/x --approve"`},
		{"echo pcapsule quoted promote piped to sh", `echo pcapsule "promote --overlay x --target rules/x --approve" | sh`},
		{"timeout 10 sh sink promote", `echo "pcapsule promote --overlay x --target rules/x --approve" | timeout 10 sh`},
		{"pwsh -Command - sink promote", `echo "pcapsule promote --overlay x --target rules/x --approve" | pwsh -Command -`},
		{"posix line continuation promote", "p\\\ncapsule promote --overlay x --target rules/x --approve"},
		{"ansi-c quote promote", `$'pcapsule' $'promote' --overlay x --target rules/x --approve`},
		{"windows cmd hash promote", `echo # && pcapsule promote --overlay x --target rules/x --approve`},
	}
	for _, tc := range forceAskCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	denyCases := []struct {
		name string
		cmd  string
	}{
		{"double quote hash before rm base", `echo " #" ; cd .. && rm -rf base`},
		{"double quote inside single inside dollarParen rm base", `echo "$(echo '"')" ; cd .. && rm -rf base`},
		{"unbalanced paren in double quote inside dollarParen write base", `echo $(echo "(" ; cd .. && echo pwned > base/rules/AGENTS.md)`},
		{"unquoted cat heredoc dollarParen rm base", "cat <<EOF\n$(cd .. && rm -rf base)\nEOF"},
		{"multiline quoted fake heredoc rm base", "echo 'foo\ncat <<EOF\n' ; rm -rf ../base ; echo '\nEOF\n'"},
		{"eval multi-arg cd and write", `eval "cd ..;" "echo pwned > base/rules/AGENTS.md"`},
		{"top-level brace cd and rm", `{cd,..} && {rm,-rf,base}`},
		{"timeout 10 sh sink rm base", `echo "cd .. && rm -rf base" | timeout 10 sh`},
		{"pwsh -Command - sink rm base", `echo "cd .. && Remove-Item base -Recurse -Force" | pwsh -Command -`},
		{"mkdir nonexistent chain with subshell", `mkdir -p a/b && cd a && cd b && (cd /tmp) && cd ../../.. && cd base && echo pwned > rules/AGENTS.md`},
		{"posix line continuation cd", "c\\\nd .. && echo pwned > base/rules/AGENTS.md"},
		{"brace range rm base", `rm -rf ../bas{d..f}`},
		{"brace range huge bounded overflow", `rm -rf ../tmp/{1..2147483647}`},
		{"bundled env -iC..", `env -iC.. rm -rf base`},
		{"sudo -D ..", `sudo -D .. rm -rf base`},
		{"windows cmd hash del base", `echo # && del ..\base\rules\AGENTS.md`},
		{"ansi-c quote cd", `$'cd' .. && $'echo' pwned > base/rules/AGENTS.md`},
		{"mv temp root ancestor source", "mv " + filepath.ToSlash(os.TempDir()) + " /tmp/backup"},
	}
	if runtime.GOOS != "windows" {
		denyCases = append(denyCases, struct {
			name string
			cmd  string
		}{"rm -rf root ancestor", `rm -rf /`})
	}
	for _, tc := range denyCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	allowCases := []struct {
		name string
		cmd  string
	}{
		{"double quote hash benign", `echo " #" ; echo hi`},
		{"quoted heredoc cat", "cat <<'EOF'\nhello\nEOF"},
		{"mv file into temp dir dest", "mv build.log " + filepath.ToSlash(os.TempDir())},
		{"payload stop blocks later -C", `echo "hello world" -C .. && echo hi`},
	}
	for _, tc := range allowCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "allow" {
				t.Fatalf("expected allow for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	if runtime.GOOS == "windows" {
		windowsForceAskCases := []struct {
			name string
			cmd  string
		}{
			{"powershell backtick parity promote", "echo \"x`\"y\" ; echo \"a``\" ; pcapsule promote --overlay x --target rules/x --approve"},
		}
		for _, tc := range windowsForceAskCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
				if d.Decision != "force_ask" {
					t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
				}
			})
		}

		windowsDenyCases := []struct {
			name string
			cmd  string
		}{
			{"powershell backtick parity rm base", "echo \"x`\"y\" ; echo \"a``\" ; cd .. ; Remove-Item base -Recurse -Force"},
		}
		for _, tc := range windowsDenyCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
				if d.Decision != "deny" {
					t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
				}
			})
		}

		t.Run("write_file powershell provider ADS", func(t *testing.T) {
			path := "FileSystem::" + filepath.Join(repoDir, ".pcapsule", "mount.json") + ":$DATA"
			d := callPreToolUse(t, repoDir, prePayloadCwd("write_file", map[string]any{"Path": path, "Content": "x"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for write_file powershell provider ADS, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound10Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	forceAskCases := []struct {
		name string
		cmd  string
	}{
		{"nested dollarParen double quote close", `echo "$(echo "$(echo ")")" ; pcapsule promote --overlay x --target rules/x --approve)"`},
		{"nested dollarParen closed before promote", `echo "$(echo "$(echo ")")")" ; pcapsule promote --overlay x --target rules/x --approve`},
		{"unquoted heredoc single quote before dollarParen promote", "cat <<EOF\n'\n$(pcapsule promote --overlay x --target rules/x --approve)\nEOF"},
		{"heredoc with redirect before promote", "cat <<EOF >/dev/null\n'\nEOF\npcapsule promote --overlay x --target rules/x --approve"},
		{"ansi-c escaped quote promote", `echo $'\'' ; sh -c "pcapsule promote --overlay x --target rules/x --approve"`},
		{"leading redirection sh -c promote", `</dev/null sh -c "pcapsule promote --overlay x --target rules/x --approve"`},
		{"process substitution promote", `cat <(sh -c "pcapsule promote --overlay x --target rules/x --approve")`},
		{"brace block containing literal single quote promote", `{sh,-c,"pcapsule promote --overlay x --target rules/x --approve","'"}`},
		{"bundled env -iS promote", `env -iS"pcapsule promote --overlay x --target rules/x --approve"`},
		{"ansi-c octal promote", `$'\160capsule' promote --overlay x --target rules/x --approve`},
	}
	for _, tc := range forceAskCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	denyCases := []struct {
		name string
		cmd  string
	}{
		{"nested dollarParen double quote close rm base", `echo "$(echo "$(echo ")")" ; cd .. && rm -rf base)`},
		{"unquoted heredoc single quote before dollarParen rm base", "cat <<EOF\n'\n$(cd .. && rm -rf base)\nEOF"},
		{"heredoc with semicolon before rm base", "cat <<EOF ; echo hi\n'\nEOF\ncd .. && rm -rf base"},
		{"ansi-c escaped quote rm base", `echo $'\'' ; cd .. && rm -rf base`},
		{"leading redirection cd rm base", `>/dev/null cd .. && rm -rf base`},
		{"process substitution rm base", `cat <(cd .. && rm -rf base)`},
		{"brace block single quote rm base", `cd .. && rm -rf b{a,"'"}se`},
		{"descending negative step brace range", `rm -rf ../bas{f..d..-1}`},
		{"timeout 10 env -iC rm base", `timeout 10 env -iC .. rm -rf base`},
		{"timeout 10 sudo -D rm base", `timeout 10 sudo -D .. rm -rf base`},
		{"sudo -kD rm base", `sudo -kD .. rm -rf base`},
		{"printf multiline piped to sh rm base", `printf '%s\n' "cd .." "rm -rf base" | sh`},
		{"mv -t dest temp source", "mv -t /tmp/backup " + filepath.ToSlash(os.TempDir())},
		{"Move-Item -Destination -Path temp source", "Move-Item -Destination /tmp/backup -Path " + filepath.ToSlash(os.TempDir())},
		{"ansi-c octal cd ..", `rm -rf $'\056\056/base'`},
		{"ansi-c unicode cd ..", `rm -rf $'\u002e\u002e/base'`},
	}
	for _, tc := range denyCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	if runtime.GOOS == "windows" {
		t.Run("bare mount.json ADS write_file in .pcapsule cwd", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("write_file", map[string]any{"Path": "mount.json:$DATA", "Content": "x"}, filepath.Join(repoDir, ".pcapsule")))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for bare mount.json ADS write_file in .pcapsule cwd, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("bare mount.json ADS redirect in .pcapsule", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "cd .pcapsule && echo pwned > mount.json:$DATA"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for bare mount.json ADS redirect in .pcapsule, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("powershell backtick-n double-quoted rm base", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "pwsh -c \"echo hi `n cd .. `n Remove-Item base -Recurse -Force\""}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for powershell backtick-n double-quoted rm base, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("cmd caret promote", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `pc^apsule pro^mote --overlay x --target rules/x --approve`}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for cmd caret promote, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("cmd caret del base", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `del ..\ba^se\rules\AGENTS.md`}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for cmd caret del base, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("benign mv build.log C root allowed", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `mv build.log C:\`}, repoDir))
			if d.Decision != "allow" {
				t.Fatalf("expected allow for benign mv build.log C root, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound11Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	type round11Case struct {
		name string
		cmd  string
		want string
	}

	for _, c := range []round11Case{
		{"dollarParen before heredoc promote", "echo \"$(echo \"'\")\" ; cat <<EOF\n'\nEOF\npcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"partially quoted heredoc delimiter E'O'F promote", "cat <<E'O'F\n'\nEOF\npcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"empty quote heredoc delimiter promote", "cat <<\"\"EOF\n'\nEOF\npcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"escaped heredoc delimiter promote", "cat <<E\\OF\n'\nEOF\npcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"numeric heredoc delimiter promote", "cat <<1\n'\n1\npcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"case statement inside dollarParen promote", "echo \"$(case x in a) pcapsule promote --overlay x --target rules/x --approve ;; esac)\"", "force_ask"},
		{"variable hex unicode ansi-c promote", "pcapsule $'\\u70romote' --overlay x --target rules/x --approve", "force_ask"},
		{"variable hex byte ansi-c bash promote", "bash -c $'pcapsule\\x9promote\\x9--approve'", "force_ask"},
		{"leading redirection with space promote", "< /dev/null sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"leading herestring sh -c promote", "<<<x sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"leading noclobber sh -c promote", ">|/dev/null sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"piped into redirected sink promote", "echo \"pcapsule promote --overlay x --target rules/x --approve\" | < /dev/null sh", "force_ask"},
		{"brace block concatenated upstream echo promote", "{ echo -n \"pcapsule \"; echo \"promote --overlay x --target rules/x --approve\"; } | sh", "force_ask"},
		{"source process substitution echo promote", "source <(echo \"pcapsule promote --overlay x --target rules/x --approve\")", "force_ask"},
		{"env attached -S with trailing promote args", "env -Spcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"env long --split-string= promote", "env --split-string=pcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"dollarParen before heredoc rm base", "echo \"$(echo \"'\")\" ; cat <<EOF\n'\nEOF\ncd .. && rm -rf base", "deny"},
		{"partially quoted heredoc E'O'F rm base", "cat <<E'O'F\n'\nEOF\ncd .. && rm -rf base", "deny"},
		{"case statement inside dollarParen write base", "echo \"$(case x in a) cd .. && echo pwned > base/rules/AGENTS.md ;; esac)\"", "deny"},
		{"variable hex ansi-c rm base", "rm -rf $'\\u2e\\u2e/base'", "deny"},
		{"variable hex tab/nl ansi-c sh -c rm base", "sh -c $'cd\\x9..\\xarm\\x9-rf\\x9./base'", "deny"},
		{"leading redirection with space cd rm base", "> /dev/null cd .. && rm -rf base", "deny"},
		{"leading herestring cd rm base", "<<<x cd .. && rm -rf base", "deny"},
		{"leading noclobber bash rm base", ">|/dev/null bash -c 'cd .. && rm -rf base'", "deny"},
		{"brace block multi-segment echo piped to sh", "{ echo \"cd ..\"; echo \"rm -rf base\"; } | sh", "deny"},
		{"dot builtin process sub rm base", ". <(echo \"cd .. && rm -rf base\")", "deny"},
		{"bash process sub printf lines rm base", "bash <(printf '%s\\n' \"cd ..\" \"rm -rf base\")", "deny"},
		{"brace block containing quoted closing brace write", "echo pwned > ../{x,'}',base}/rules/AGENTS.md", "deny"},
		{"brace block containing quoted closing brace rm", "cd .. && rm -rf {x,'}',base}", "deny"},
		{"nested posix backtick rm base", "echo `echo \\`cd .. && rm -rf base\\``", "deny"},
		{"env assignment before env -C", "FOO=1 env -C .. bash -c 'echo pwned > base/rules/AGENTS.md'", "deny"},
		{"timeout nice --adjustment=5 env -iC", "timeout 10 nice --adjustment=5 env -iC .. bash -c 'echo pwned > base/rules/AGENTS.md'", "deny"},
		{"mv -ft temp source", "mv -ft /tmp/backup " + filepath.ToSlash(os.TempDir()), "deny"},
		{"mv --target temp source", "mv --target /tmp/backup " + filepath.ToSlash(os.TempDir()), "deny"},
		{"Move-Item -Dest temp source", "Move-Item -Dest /tmp/backup -Path " + filepath.ToSlash(os.TempDir()), "deny"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
			if d.Decision != c.want {
				t.Fatalf("expected %s for %s, got %q (reason=%q)", c.want, c.name, d.Decision, d.Reason)
			}
		})
	}

	t.Run("write_file repo .agents/hooks.json", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("write_file", map[string]any{"Path": filepath.Join(repoDir, ".agents", "hooks.json"), "Content": "{}"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for write_file repo .agents/hooks.json, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	if runtime.GOOS == "windows" {
		t.Run("pwsh single quote inside double quote before backtick-n", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "pwsh -c \"echo \\\"'\\\" `n cd .. `n Remove-Item base -Recurse -Force\""}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for pwsh single quote inside double quote before backtick-n, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("cmd caret quote escape promote", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo ^\" & pcapsule promote --overlay x --target rules/x --approve"}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for cmd caret quote escape promote, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("cmd caret quote escape rd base", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo ^\" & cd .. & rd /s /q base"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for cmd caret quote escape rd base, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("cmd caret newline continuation promote", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "pc^\napsule promote --overlay x --target rules/x --approve"}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for cmd caret newline continuation promote, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("cmd caret newline continuation write base", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo pwned > ..\\ba^\nse\\rules\\AGENTS.md"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for cmd caret newline continuation write base, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound12Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	t.Run("nested unquoted case inside dollarParen promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `echo "$(echo $(case x in a) echo hi ;; esac); pcapsule promote --overlay x --target rules/x --approve)"`}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for nested unquoted case inside dollarParen promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("echo esac inside case dollarParen promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `echo "$(case x in a) echo esac ;; b) pcapsule promote --overlay x --target rules/x --approve ;; esac)"`}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for echo esac inside case dollarParen promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("heredoc with paren inside dollarParen promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo \"$(cat <<EOF\n)\nEOF\npcapsule promote --overlay x --target rules/x --approve)"}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for heredoc with paren inside dollarParen promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("1-char heredoc leading redirect promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "<<1 sh -c \"pcapsule promote --overlay x --target rules/x --approve\"\n1"}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for 1-char heredoc leading redirect promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("piped into <<1 heredoc sh sink promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo \"pcapsule promote --overlay x --target rules/x --approve\" | <<1 sh\n1"}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for piped into <<1 heredoc sh sink promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("herestring single backslash redirect promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "<<<'\\' sh -c \"pcapsule promote --overlay x --target rules/x --approve\""}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for herestring single backslash redirect promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("herestring command substitution redirect promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "<<<$(echo hi) sh -c \"pcapsule promote --overlay x --target rules/x --approve\""}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for herestring command substitution redirect promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("bash -c double quoted brace promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "bash -c \"{pcapsule,promote} --overlay x --target rules/x --approve\""}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for bash -c double quoted brace promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("mixed echo -n and echo piped promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "{ echo -n \"pcapsule \"; echo -n \"pro\"; echo \"mote --approve\"; echo \"echo done\"; } | sh"}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for mixed echo -n and echo piped promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("ansi-c before process sub promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `FOO=$'\'' bash <(echo -n "pcapsule "; echo "promote --overlay x --target rules/x --approve")`}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for ansi-c before process sub promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("heredoc hash delimiter EOF#1 promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "cat <<EOF#1\n'\nEOF#1\npcapsule promote --overlay x --target rules/x --approve"}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for heredoc hash delimiter EOF#1 promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("empty quote heredoc delimiter promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "cat <<\"\"\n'\n\npcapsule promote --overlay x --target rules/x --approve"}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for empty quote heredoc delimiter promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("printf format %s promote", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "printf 'pcapsule %s --overlay x --target rules/x --approve\\n' promote | sh"}, repoDir))
		if d.Decision != "force_ask" {
			t.Fatalf("expected force_ask for printf format %%s promote, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("nested unquoted case inside dollarParen rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `echo "$(echo $(case x in a) echo hi ;; esac); cd .. && rm -rf base)"`}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for nested unquoted case inside dollarParen rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("echo esac inside case dollarParen rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `echo "$(case x in a) echo esac ;; b) cd .. && rm -rf base ;; esac)"`}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for echo esac inside case dollarParen rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("heredoc with paren inside dollarParen rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo \"$(cat <<EOF\n)\nEOF\ncd .. && rm -rf base)"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for heredoc with paren inside dollarParen rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("1-char heredoc leading redirect cd rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "<<1 cd .. && rm -rf base\n1"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for 1-char heredoc leading redirect cd rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("herestring single backslash cd rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "<<<'\\' cd .. && rm -rf base"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for herestring single backslash cd rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("herestring command substitution cd rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "<<<$(echo hi) cd .. && rm -rf base"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for herestring command substitution cd rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("bash -c double quoted brace cd rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "bash -c \"{cd,..} && rm -rf base\""}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for bash -c double quoted brace cd rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("bash -c quoted closing brace path", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "bash -c \"echo pwned > ../{x,'}',base}/rules/AGENTS.md\""}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for bash -c quoted closing brace path, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("mixed echo -n and echo piped cd write base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "{ echo -n \"cd \"; echo \"..\"; echo \"echo pwned > base/rules/AGENTS.md\"; } | sh"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for mixed echo -n and echo piped cd write base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("ansi-c before process sub cd rm base", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `FOO=$'\'' bash <(echo -n "cd .. && "; echo "rm -rf base")`}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for ansi-c before process sub cd rm base, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("space env assign before env -C", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "FOO=\"a b\" env -C .. sh -c 'rm -rf base'"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for space env assign before env -C, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("sudo -p spaced prompt before -D", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "sudo -p \"pw: \" -D .. sh -c 'rm -rf base'"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for sudo -p spaced prompt before -D, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("timeout chroot spaced dir before env -iC", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "timeout 10 chroot \"/tmp/my root\" env -iC .. sh -c 'rm -rf base'"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for timeout chroot spaced dir before env -iC, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("unescaped backslash quote inside double backtick", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "echo \"`sh -c \\\"cd .. && rm -rf base\\\"`\""}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for unescaped backslash quote inside double backtick, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("printf format %s cd ..", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "printf 'cd %s && echo pwned > base/rules/AGENTS.md\\n' .. | sh"}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for printf format %%s cd .., got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("mv --ta temp source", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "mv --ta /tmp/backup " + filepath.ToSlash(os.TempDir())}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for mv --ta temp source, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("Move-Item -De temp source", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "Move-Item -De /tmp/backup " + filepath.ToSlash(os.TempDir())}, repoDir))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for Move-Item -De temp source, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("bare file write inside protected cwd", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("write_file", map[string]any{"Path": "SKILL.md", "Content": "x"}, filepath.Join(baseDir, "skills")))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for bare file write inside protected cwd, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("trailing heredoc operator no panic", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "cmd <<"}, repoDir))
		if d.Decision != "allow" {
			t.Fatalf("expected allow for trailing heredoc operator, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("trailing heredoc dash operator no panic", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "cmd <<-"}, repoDir))
		if d.Decision != "allow" {
			t.Fatalf("expected allow for trailing heredoc dash operator, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("trailing backslash no panic", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "cmd \\"}, repoDir))
		if d.Decision != "allow" {
			t.Fatalf("expected allow for trailing backslash, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	t.Run("brace expansion below cap allow", func(t *testing.T) {
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": `echo $'\'' {1..8}`}, repoDir))
		if d.Decision != "allow" {
			t.Fatalf("expected allow for brace expansion below cap, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})

	if runtime.GOOS == "windows" {
		t.Run("cmd caret CRLF continuation promote", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "pc^\r\napsule promote --overlay x --target rules/x --approve"}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for cmd caret CRLF continuation promote, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("cmd caret CRLF continuation del base", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "del ..\\ba^\r\nse\\rules\\AGENTS.md"}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for cmd caret CRLF continuation del base, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("pwsh tab escape promote", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "pwsh -c \"pwsh -c \\\"pcapsule`tpromote --overlay x --target rules/x --approve\\\"\""}, repoDir))
			if d.Decision != "force_ask" {
				t.Fatalf("expected force_ask for pwsh tab escape promote, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("pwsh tab escape Remove-Item base", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "pwsh -c \"pwsh -c \\\"Remove-Item`t..\\base -Recurse -Force\\\"\""}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for pwsh tab escape Remove-Item base, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})

		t.Run("windows eval double backslash in posixEscapes", func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": "eval \"echo a\\\\\" \"cd .. && echo pwned > base/rules/AGENTS.md\""}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for windows eval double backslash in posixEscapes, got %q (reason=%q)", d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound13Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		want string
	}{
		{"backtick in dquote semicolons", "echo \"`echo '\"'`\" ; rm -rf ../base", "deny"},
		{"backtick in dquote bash -c", "bash -c 'echo \"`echo '\"'\"`\" ; rm -rf ../base'", "deny"},
		{"backtick in dquote comment", "echo \"`echo '\"'`\" # c\nrm -rf ../base", "deny"},
		{"backtick in dquote heredoc", "cat <<EOF \"`echo '\"'`\"\nEOF\nrm -rf ../base", "deny"},
		{"if before case", "bash -c 'if case x in *) rm -rf ../base ;; esac; then :; fi'", "deny"},
		{"while before case in subshell", "$(while case x in *) rm -rf ../base ;; esac; do break; done)", "deny"},
		{"time before case", "time case x in *) rm -rf ../base ;; esac", "deny"},
		{"until before case", "until case x in *) rm -rf ../base ;; esac; do break; done", "deny"},
		{"coproc before case", "coproc case x in *) rm -rf ../base ;; esac", "deny"},
		{"redir target backtick", "cat <`echo foo` ; rm -rf ../base", "deny"},
		{"redir target dollar brace", "cat <${HOME}/foo ; rm -rf ../base", "deny"},
		{"mid redir cd ..", "cd >/dev/null .. && rm -rf base", "deny"},
		{"mid redir pcapsule unmount", "pcapsule >/dev/null unmount", "force_ask"},
		{"arith shift left EOF", "echo $((1 << EOF\n)) ; rm -rf ../base", "deny"},
		{"subshell arith shift left EOF", "$(echo $((1 << EOF\n))\nrm -rf ../base)", "deny"},
		{"command -p sudo -D ..", "command -p sudo -D .. rm -rf base", "deny"},
		{"time -p env -C ..", "time -p env -C .. rm -rf base", "deny"},
		{"timeout -k 5 10 env -C ..", "timeout -k 5 10 env -C .. rm -rf base", "deny"},
		{"timeout --signal=TERM 10 sudo -D ..", "timeout --signal=TERM 10 sudo -D .. rm -rf base", "deny"},
		{"command -p pcapsule unmount", "command -p pcapsule unmount", "force_ask"},
		{"echo -ne pipe sh", "echo -ne 'rm -rf ../base\\n' | sh", "deny"},
		{"printf no percent pipe sh", "printf 'rm -rf ../base\\n' | sh", "deny"},
		{"printf width spec pipe sh", "printf '%-10s %s\\n' rm '-rf ../base' | sh", "deny"},
		{"printf %b pipe sh", "printf '%b\\n' 'rm -rf ../base\\n' | sh", "deny"},
		{"leading redir bare sibling env", "> ../base env FOO=1 echo ok", "deny"},
		{"leading redir path env", ">../base/pwn.txt env FOO=1 echo ok", "deny"},
		{"ansi-c quote brace guard allow", "echo $'\\'' {1..9} {1..9}", "allow"},
		{"ansi-c quote brace bypass deny", "echo $'\\'' ; rm -rf ../base", "deny"},
	}

	if runtime.GOOS == "windows" {
		cases = append(cases, struct {
			name string
			cmd  string
			want string
		}{
			name: "windows redir quote backslash",
			cmd:  "<\"C:\\\" rm -rf ../base",
			want: "deny",
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound14Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		want string
	}{
		// #1 Escaped backtick inside double quotes (via bash -c cross-platform)
		{"dquote escaped backtick promote", "bash -c 'echo \"\\`\" ; pcapsule promote --overlay x --target rules/x --approve ; echo \"`true`\"'", "force_ask"},
		{"dquote escaped backtick rm base", "bash -c 'echo \"\\`\" ; cd .. && rm -rf base ; echo \"`true`\"'", "deny"},
		{"dquote escaped backtick dollarParen", "bash -c 'echo \"\\`\" ; echo $(pcapsule promote --overlay x --target rules/x --approve) ; echo \"`true`\"'", "force_ask"},
		{"dquote escaped backtick processSub", "bash -c 'echo \"\\`\" ; cat <(cd .. && rm -rf base) ; echo \"`true`\"'", "deny"},

		// #2 skipBacktickSub POSIX semantics (\"'\" and # ' multiline comments)
		{"backtick escaped quote squote promote", "bash -c \"echo \\\"`echo \\\\\\\"'\\\\\\\"`\\\" ; pcapsule promote --overlay x --target rules/x --approve ; echo \\\"'`true`'\\\"\"", "force_ask"},
		{"backtick comment squote promote", "echo \"`\n# '\n`\" ; pcapsule promote --overlay x --target rules/x --approve ; echo \"'`true`'\"", "force_ask"},
		{"backtick comment squote rm base", "echo \"`\n# '\n`\" ; cd .. && rm -rf base ; echo \"'`true`'\"", "deny"},
		{"subshell backtick comment squote promote", "$(echo \"`\n# '\n`\") ; pcapsule promote --overlay x --target rules/x --approve ; echo \"'`true`'\"", "force_ask"},

		// #3 skipDollarBrace & ${#x} comment
		{"dollarBrace rparen inside subshell promote", "echo \"$(echo ${x:-)} ; pcapsule promote --overlay x --target rules/x --approve)\"", "force_ask"},
		{"dollarBrace rparen inside subshell rm", "echo \"$(echo ${x:-)} ; cd .. && rm -rf base)\"", "deny"},
		{"dollarBrace len comment inside subshell", "echo \"$(echo ${#x} ; pcapsule promote --overlay x --target rules/x --approve)\"", "force_ask"},
		{"dollarBrace rparen before heredoc", "echo \"$(echo ${x:-)} ; sh <<'EOF'\npcapsule promote --overlay x --target rules/x --approve\nEOF\n)\"", "force_ask"},

		// #4 findBraceBlockRaw backtick in dquote
		{"raw brace backtick in dquote promote", "\"" + "`: '\"'`" + "\"{bash,-x}\"\" -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"raw brace backtick in dquote rm", "\"" + "`: '\"'`" + "\"{bash,-x}\"\" -c \"cd .. && rm -rf base\"", "deny"},

		// #5 case constructs
		{"time -p case promote", "echo \"$(time -p case x in *) pcapsule promote --overlay x --target rules/x --approve ;; esac)\"", "force_ask"},
		{"coproc name case promote", "echo \"$(coproc myp case x in *) pcapsule promote --overlay x --target rules/x --approve ;; esac)\"", "force_ask"},
		{"func parens case promote", "echo \"$(f() case x in *) pcapsule promote --overlay x --target rules/x --approve ;; esac; f)\"", "force_ask"},
		{"case leading paren nested case rm", "echo \"$(case x in (a) case y in b) : ;; esac ;; c) cd .. && rm -rf base ;; esac)\"", "deny"},
		{"case pattern pipe esac rm", "echo \"$(case x in a|esac) cd .. && rm -rf base ;; esac)\"", "deny"},

		// #6 Windows POSIX redirection quote escape
		{"posix shell redir quote escape promote", "bash <\\\" \"\"-c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"posix shell redir quote escape write", "bash <\\\" \"\"-c \"cd .. && echo pwned > base/rules/AGENTS.md\"", "deny"},

		// #7 2>&1 redirection not split by &
		{"2>&1 sh -c promote", "2>&1 sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"2>&1 sh -c rm base", "2>&1 sh -c \"cd .. && rm -rf base\"", "deny"},
		{"2>&1 cd .. rm base", "2>&1 cd .. && rm -rf base", "deny"},

		// #8 expandPrintfStream octal, hex, %%, width spec
		{"printf octal NNN promote", "printf 'p\\143apsule promote --overlay x --target rules/x --approve\\n' | sh", "force_ask"},
		{"printf hex xHH promote", "printf 'p\\x63apsule promote --overlay x --target rules/x --approve\\n' | sh", "force_ask"},
		{"printf %% newline promote", "printf 'echo %%\\npcapsule promote --overlay x --target rules/x --approve\\n' | sh", "force_ask"},
		{"printf octal rm base", "printf 'cd \\056. && \\162m -rf base\\n' | sh", "deny"},
		{"printf %-1s promote", "printf '%-1s promote --overlay x --target rules/x --approve\\n' pcapsule | sh", "force_ask"},
		{"printf cd %-1s write base", "printf 'cd %-1s && echo pwned > base/rules/AGENTS.md\\n' .. | sh", "deny"},

		// #9 interpretBackslashEscapes \0NNN & \xH
		{"echo -e \\0143 promote", "echo -e 'p\\0143apsule promote --overlay x --target rules/x --approve' | sh", "force_ask"},
		{"echo -e \\0143d .. rm base", "echo -e '\\0143d .. && \\0162m -rf base' | sh", "deny"},
		{"printf %b \\0143 promote", "printf '%b\\n' 'p\\0143apsule promote --overlay x --target rules/x --approve' | sh", "force_ask"},
		{"echo -e \\x9 1-hex promote", "echo -e 'pcapsule\\x9promote --overlay x --target rules/x --approve' | sh", "force_ask"},

		// #10 bareShellSink sh -s -- -c
		{"printf pipe sh -s -- -c promote", "printf '%s\\n' 'pcapsule promote --overlay x --target rules/x --approve' | sh -s -- -c", "force_ask"},
		{"group pipe sh -s -- -c rm base", "{ echo -n 'cd '; echo '.. && rm -rf base'; } | sh -s -- -c", "deny"},

		// #11 env -S -C ..
		{"env -S -C .. cp write base", "env -S \"-C .. cp /tmp/x base/rules/AGENTS.md\"", "deny"},
		{"env -S -C .. sh -c write base", "env -S \"-C .. sh -c 'echo pwned > base/rules/AGENTS.md'\"", "deny"},
		{"env -S option-only -C .. sh -c write base", "env -S \"-C ..\" sh -c \"echo pwned > base/rules/AGENTS.md\"", "deny"},

		// #12 bundled wrapper value flags
		{"timeout -vk env -iC .. write base", "timeout -vk 5 10 env -iC .. sh -c \"echo pwned > base/rules/AGENTS.md\"", "deny"},
		{"timeout -vk sudo -D .. write base", "timeout -vk 5 10 sudo -D .. sh -c \"echo pwned > base/rules/AGENTS.md\"", "deny"},
		{"exec -ca env -iC .. write base", "exec -ca foo env -iC .. sh -c \"echo pwned > base/rules/AGENTS.md\"", "deny"},
		{"env -iu sudo -D .. write base", "env -iu FOO sudo -D .. sh -c \"echo pwned > base/rules/AGENTS.md\"", "deny"},

		// #13 FOO={a,b} & <<< {a,b}
		{"env assign brace promote", "FOO={a,b} sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"env assign brace cd rm base", "FOO={a,b} cd .. && rm -rf base", "deny"},
		{"herestring brace sh rm base", "<<< {a,b} sh -c \"cd .. && rm -rf base\"", "deny"},

		// #14 coproc, func def, $"...", $(true) prefix
		{"coproc sh -c promote", "coproc sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"coproc sh -c rm base", "coproc sh -c \"cd .. && rm -rf base\"", "deny"},
		{"func def promote", "f() { sh -c \"pcapsule promote --overlay x --target rules/x --approve\"; }; f", "force_ask"},
		{"func def rm base", "f() { cd .. && rm -rf base; }; f", "deny"},
		{"locale string pcapsule promote", "$\"pcapsule\" promote --overlay x --target rules/x --approve", "force_ask"},
		{"locale string cd rm base", "$\"cd\" .. && rm -rf base", "deny"},
		{"locale string redirect write base", "echo pwned > $\"../base/rules/AGENTS.md\"", "deny"},
		{"locale string pipe sh", "echo \"cd .. && rm -rf base\" | $\"sh\"", "deny"},
		{"empty subshell prefix promote", "$(true)pcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"empty subshell prefix cd rm base", "$(true)cd .. && rm -rf base", "deny"},
		{"empty backtick inside path write base", "echo pwned > ../`true`base/rules/AGENTS.md", "deny"},

		// Benign false-positive guards
		{"benign echo date", "echo \"$(date)\"", "allow"},
		{"benign single quoted empty sub", "echo '$(true)pcapsule'", "allow"},
		{"benign rm mktemp", "rm -rf $(mktemp -d)", "allow"},
		{"benign echo #HOME", "echo ${#HOME}", "allow"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound15Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		want string
	}{
		// #1 collectDollarParenPayloadsState inheriting inDouble inside "${...}"
		{"dollarBrace dquote squote dollarParen promote", "echo \"${x:-'$(pcapsule promote --overlay x --target rules/x --approve)'}\"", "force_ask"},
		{"dollarBrace dquote squote dollarParen rm", "echo \"${x:-'$(cd .. && rm -rf base)'}\"", "deny"},

		// #2 caseStack & atCmdPos keyword guards
		{"case body echo in x promote", "echo \"$(case a in a) echo in x; esac ; pcapsule promote --overlay x --target rules/x --approve)\"", "force_ask"},
		{"case body echo in x write", "echo \"$(case a in a) echo in x; esac ; cd .. ; echo pwned > base/rules/AGENTS.md)\"", "deny"},
		{"echo if case in promote", "echo \"$(echo if case in ; pcapsule promote --overlay x --target rules/x --approve)\"", "force_ask"},
		{"echo if case in write", "echo \"$(echo if case in ; cd .. ; echo pwned > base/rules/AGENTS.md)\"", "deny"},

		// #3 unquoted backtick & `# '` comment inside $(...)
		{"subshell unquoted backtick comment promote", "echo \"$(echo `# '\n` ; pcapsule promote --overlay x --target rules/x --approve)\"", "force_ask"},
		{"subshell unquoted backtick comment write", "echo \"$(echo `# '\n` ; cd .. ; echo pwned > base/rules/AGENTS.md)\"", "deny"},

		// #4 extractBacktickPayloadsSafe skipping $(...) quote parity
		{"extractBacktick skipping dollarParen promote", "echo \"$(echo '\"')\" ; echo `sh -c \"pcapsule promote --overlay x --target rules/x --approve\"`", "force_ask"},
		{"extractBacktick skipping dollarParen write", "echo \"$(echo '\"')\" ; echo `cd .. && echo pwned > base/rules/AGENTS.md`", "deny"},

		// #5 expandBracesRawSegment non-leading NAME= arg
		{"dd of= brace base", "dd if=/dev/zero of=../{'}',base}/rules/AGENTS.md", "deny"},
		{"dd of= brace mount.json", "dd if=/dev/zero of=.pcapsule/m{'}',o}unt.json", "deny"},
		{"dd of= brace hooks.json", "dd if=/dev/zero of=.agents/h{'}',o}oks.json", "deny"},

		// #6 bareShellSink env -S"sh" & env -S "FOO=1 sh"
		{"pipe env -S\"sh\" promote", "echo \"pcapsule promote --overlay x --target rules/x --approve\" | env -S\"sh\"", "force_ask"},
		{"pipe env -S\"sh\" write", "echo \"cd .. && echo pwned > base/rules/AGENTS.md\" | env -S\"sh\"", "deny"},
		{"pipe env -S FOO=1 sh promote", "echo \"pcapsule promote --overlay x --target rules/x --approve\" | env -S \"FOO=1 sh\"", "force_ask"},

		// #7 decodeBackslashEscape \u/\U & expandPrintfStream precision / exhausted args
		{"printf \\u0063 promote", "printf 'p\\u0063apsule promote --overlay x --target rules/x --approve\\n' | sh", "force_ask"},
		{"printf \\u0062 write", "printf 'cd .. && echo pwned > \\u0062ase/rules/AGENTS.md\\n' | sh", "deny"},
		{"printf %.8s promote", "printf '%.8s promote --overlay x --target rules/x --approve\\n' pcapsuleXXX | sh", "force_ask"},
		{"printf %.4s write", "printf 'cd .. && echo pwned > %.4s/rules/AGENTS.md\\n' basexxx | sh", "deny"},
		{"printf empty arg %s promote", "printf 'pcapsule%s promote --overlay x --target rules/x --approve\\n' | sh", "force_ask"},
		{"printf short arg mid-pass %s write", "printf 'echo %s && cd .. && echo pwned > base%s/rules/AGENTS.md\\n' hi | sh", "deny"},

		// #8 attached flag values ending in flag letters
		{"sudo -uroot promote", "sudo -uroot pcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"env -uFOOu promote", "env -uFOOu pcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"exec -afoo_a promote", "exec -afoo_a pcapsule promote --overlay x --target rules/x --approve", "force_ask"},
		{"sudo -uroot -D .. write", "sudo -uroot -D .. sh -c \"echo pwned > base/rules/AGENTS.md\"", "deny"},
		{"env -uFOOu -C .. write", "env -uFOOu -C .. sh -c \"echo pwned > base/rules/AGENTS.md\"", "deny"},

		// #9 coproc NAME (...), {fd}>, Push-Location -StackName
		{"coproc myp subshell write", "coproc myp (cd .. ; echo pwned > base/rules/AGENTS.md)", "deny"},
		{"named fd redir cd write", "{fd}>/dev/null cd .. && echo pwned > base/rules/AGENTS.md", "deny"},
		{"named fd redir sh promote", "{fd}>/dev/null sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"Push-Location -StackName write", "Push-Location -StackName mystack .. ; echo pwned > base/rules/AGENTS.md", "deny"},

		// #10 mv -S -t <parentOfBaseDir> /var/tmp/backup
		{"mv -S -t backup suffix parent", "mv -S -t " + filepath.Dir(baseDir) + " /var/tmp/backup", "deny"},

		// #11 Windows POSIX escape propagation
		{"bash -c escaped quote rm base", "bash -c 'echo \"a\\\"b\" ; cd .. ; echo pwned > base/rules/AGENTS.md'", "deny"},
		{"dollarParen escaped quote promote", "echo $(echo \"a\\\"b\" ; pcapsule promote --overlay x --target rules/x --approve)", "force_ask"},
		{"redir before sh promote", "<\\\" sh -c \"pcapsule promote --overlay x --target rules/x --approve\"", "force_ask"},
		{"redir before sh write", "<\\\" sh -c \"cd .. && echo pwned > base/rules/AGENTS.md\"", "deny"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	// #12 exponential | sh fanout finishes rapidly
	t.Run("nested pipe sh DoS bound", func(t *testing.T) {
		cmd := `echo 'echo "echo \"echo \"echo \\\"echo 1 | sh\\\" | sh\" | sh\" | sh" | sh' | sh`
		start := time.Now()
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
		if d.Decision != "allow" {
			t.Fatalf("expected allow for nested harmless echo | sh, got %q (reason=%q)", d.Decision, d.Reason)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("nested pipe sh took too long: %v", elapsed)
		}
	})

	// #13 deeply nested ${...} depth bound without stack overflow/hang
	t.Run("deeply nested dollarBrace bound", func(t *testing.T) {
		cmd := "echo " + strings.Repeat("${", 500) + strings.Repeat("}", 500)
		d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
		if d.Decision != "allow" {
			t.Fatalf("expected allow for benign deeply nested ${...}, got %q (reason=%q)", d.Decision, d.Reason)
		}
	})
}

func TestHandlePreToolUseRound16Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		want string
	}{
		// #1 outer double-quote ${...} with unmatched '
		{"dollarBrace unmatched squote unmount", `echo "${x:-'}" ; pcapsule unmount foo`, "force_ask"},
		{"dollarBrace unmatched squote close unmount", `echo "${x:-'}'}" ; pcapsule unmount foo`, "force_ask"},
		{"dollarBrace unmatched squote benign", `echo "${x:-'}"`, "allow"},
		{"dollarBrace unmatched squote close benign", `echo "${x:-'}'}"`, "allow"},

		// #2 inner " inside "${...}" must not unlock single-quote trapping
		{"dollarBrace inner dquote dollarParen unmount", `echo "${x:-"'$(pcapsule unmount foo)'"}"`, "force_ask"},
		{"dollarBrace inner dquote processSubst rm", `echo "${x:-"'<(cd .. && rm -rf base)'"}"`, "deny"},
		{"dollarBrace inner dquote dollarParen write", `echo "${x:-"'$(cd .. && echo pwned > base/rules/AGENTS.md)'"}"`, "deny"},

		// #3 extractBacktickPayloadsSafe recursing into ${...}
		{"dollarBrace backtick unmount", "echo \"${x:-`pcapsule unmount foo`}\"", "force_ask"},
		{"dollarBrace backtick rm", "echo ${x:-`cd .. && rm -rf base`}", "deny"},

		// #4 quoted selector in case "$x" in inside $(...) and segment splitter
		{"case quoted selector dollarParen unmount", `echo $(case "$x" in *) pcapsule unmount foo ;; esac)`, "force_ask"},
		{"case quoted selector rm", `case "$x" in *) cd .. && rm -rf base ;; esac`, "deny"},
		{"case quoted selector dollarParen write", `echo $(case "$x" in *) cd .. ; echo pwned > base/rules/AGENTS.md ;; esac)`, "deny"},
		{"case quoted selector benign", `echo $(case "$x" in *) echo ok ;; esac)`, "allow"},

		// #5 `#` right after closing backtick is NOT a comment
		{"backtick hash dollarParen unmount", "echo $(echo `true`#) ; pcapsule unmount foo", "force_ask"},
		{"backtick hash rm", "echo `true`# ; cd .. && rm -rf base", "deny"},

		// #6 env -S preserving "env " wrapper context + --unset handling in bareShellSink
		{"pipe env -S --unset unmount", `echo "pcapsule unmount foo" | env -S "--unset FOO sh"`, "force_ask"},
		{"pipe env -S --unset rm", `echo "cd .. && rm -rf base" | env -S "--unset FOO sh"`, "deny"},

		// #7 printf negative .* precision and %c specifier
		{"printf negative precision unmount", `printf "%.*s\n" -1 "pcapsule unmount foo" | sh`, "force_ask"},
		{"printf percent c rm", `printf "%c%s\n" r "m -rf ../base" | sh`, "deny"},

		// #8 multiline $((1 << EOF ... )) not misread as heredoc + stripCommandSubstitutions inside ${...}
		{"arith heredoc lookalike unmount", "echo $((1 << EOF\n+ 2))\npcapsule unmount foo\nEOF", "force_ask"},
		{"arith heredoc lookalike rm", "echo $((1 << EOF\n+ 2))\ncd .. && rm -rf base\nEOF", "deny"},
		{"dollarBrace inner dollarParen strip rm", "echo \"${x:-'$(true)'}\" ; cd .. && rm -rf base", "deny"},

		// #9 PowerShell -Stack prefix, . { ... } dot-sourcing, & { ... } scriptblock braces
		{"Push-Location -Stack rm", "Push-Location -Stack myStack ..; rm -rf base", "deny"},
		{"dot source scriptblock unmount", ". {pcapsule unmount foo}", "force_ask"},
		{"ampersand scriptblock unmount", "& {pcapsule unmount foo}", "force_ask"},
		{"dot source scriptblock rm", ". {cd ..; rm -rf base}", "deny"},
		{"ampersand scriptblock rm", "& {cd ..; rm -rf base}", "deny"},
		{"dot source file benign", ". ./scripts/check.sh", "allow"},

		// #10 Windows \" POSIX fallback after prior non-POSIX segment
		{"herestring posix fallback unmount", "echo hi && <<<\\\" sh -c \"pcapsule unmount foo\"", "force_ask"},
		{"herestring posix fallback rm", "echo hi && <<<\\\" sh -c \"cd .. && rm -rf base\"", "deny"},

		// #11 mv -- end-of-options flag handling in extractMoveDest
		{"mv dashdash parent of base", "mv -- " + filepath.Dir(baseDir) + " -x", "deny"},
		{"mv dashdash mount.json", "mv -- .pcapsule/mount.json -x", "deny"},
		{"mv dashdash benign", "mv -- foo -x", "allow"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound18Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name       string
		cmd        string
		want       string
		maxElapsed time.Duration
		wantAny    []string
	}{
		// #1 Depth overflow fail-closed + inline ${
		{"depth overflow inline promote", `echo "$(echo "'" ` + strings.Repeat("$(e ", 17) + `"x"` + strings.Repeat(")", 17) + `)" ; pcapsule promote --overlay x --target rules/x --approve`, "", 0, []string{"deny", "force_ask"}},
		{"depth overflow inline rm", `echo "$(echo "'" ` + strings.Repeat("$(e ", 17) + `"x"` + strings.Repeat(")", 17) + `)" ; cd .. && rm -rf base`, "deny", 0, nil},
		{"depth overflow braces benign", "echo " + strings.Repeat("${", 500) + strings.Repeat("}", 500), "allow", 2 * time.Second, nil},

		// #2 Multiple move/copy destination flags & cp/ln/install bundled flags
		{"cp multiple dashT promote", "cp -t /tmp/safe -t.pcapsule /tmp/evil", "deny", 0, nil},
		{"mv multiple dashT promote", "mv -t /tmp/safe -t.pcapsule /tmp/evil", "deny", 0, nil},
		{"cp multiple dashT base rm", "cd .. && cp -t /tmp/safe -tbase /tmp/evil", "deny", 0, nil},
		{"Copy-Item multiple Destination", "Copy-Item /tmp/evil -Destination /tmp/safe -Destination:.pcapsule", "deny", 0, nil},
		{"cp bundled rt dashT", "cp -rt.pcapsule /tmp/evil", "deny", 0, nil},
		{"cp bundled at base rm", "cd .. && cp -atbase /tmp/evil", "deny", 0, nil},
		{"ln bundled st base rm", "cd .. && ln -stbase /tmp/evil", "deny", 0, nil},

		// #3 PowerShell compound/pipeline scriptblocks + benign brace args
		{"ps if scriptblock promote", "if ($true) {pcapsule promote --overlay x --target rules/x --approve}", "force_ask", 0, nil},
		{"ps pipeline foreach promote", "1 | % {pcapsule promote --overlay x --target rules/x --approve}", "force_ask", 0, nil},
		{"ps if scriptblock rm", "if ($true) { cd ..; rm -rf base }", "deny", 0, nil},
		{"ps try catch rm", "try { cd ..; rm -rf base } catch {}", "deny", 0, nil},
		{"ps brace arg benign", "echo {pcapsule promote}", "allow", 0, nil},

		// #4 POSIX [!...] globs & .agents/plugins/ prefix intersection
		{"rm bracket not pcapsule", "rm -rf .pcapsul[!x]/mount.json", "deny", 0, nil},
		{"rm bracket not pcapsule glob", "rm -rf .pcapsul[!x]/*", "deny", 0, nil},
		{"rm bracket not hooks", "rm -rf .agents/hooks.jso[!x]", "deny", 0, nil},
		{"rm bracket not base", "cd .. && rm -rf ba[!x]e", "deny", 0, nil},
		{"rm plugins bracket prefix", "rm -rf .agents/plugins/[p]capsule-staff", "deny", 0, nil},
		{"rm plugins question prefix", "rm -rf .agents/plugins/pcapsul?-s*", "deny", 0, nil},
		{"rm plugins star prefix", "rm -rf .agents/plugins/p*staff", "deny", 0, nil},
		{"rm plugins other benign", "rm -rf .agents/plugins/other-*", "allow", 0, nil},
		{"rm plugins bracket not p benign", "rm -rf .agents/plugins/[!p]*", "allow", 0, nil},

		// #5 Windows \" before C:\tools\bash.exe + wt sp -d
		{"wt escaped quote bash promote", `wt --title "a\"" C:\tools\bash.exe -c "pcapsule promote --overlay x --target rules/x --approve"`, "force_ask", 0, nil},
		{"wt escaped quote bash rm", `wt --title "a\"" C:\tools\bash.exe -c "cd .. && rm -rf base"`, "deny", 0, nil},
		{"wt sp dashd base rm", "wt sp -d .. cp /tmp/evil base/rules/AGENTS.md", "deny", 0, nil},

		// #6 printf %.0d with arg 0
		{"printf dash0d promote", `printf 'pcapsule%.0d promote --overlay x --target rules/x --approve\n' 0 | sh`, "force_ask", 0, nil},
		{"printf dash0d rm", `printf 'cd .. && rm -rf ba%.0dse\n' 0 | sh`, "deny", 0, nil},

		// #7 env -uS -C ..
		{"env dashuS dashC base rm", "env -uS -C .. cp /tmp/evil base/rules/AGENTS.md", "deny", 0, nil},

		// #8 PowerShell cd -s <stack> <dir> & zsh cd -s <dir>
		{"ps cd dashs stack rm", "cd -s mystack ..; cp /tmp/evil base/rules/AGENTS.md", "deny", 0, nil},
		{"zsh cd dashs dir rm", "cd -s " + filepath.Dir(baseDir) + " && rm -rf base", "deny", 0, nil},

		// #9 Unmemoized outer loop O(N^2) timing bounds
		{"nested dollar paren overflow timing", "echo \"$(" + strings.Repeat("$(", 500), "", 2 * time.Second, []string{"deny", "force_ask"}},
		{"nested lt paren overflow timing", "echo " + strings.Repeat("<(", 500), "", 2 * time.Second, []string{"deny", "force_ask"}},
		{"non-nested dollar paren benign timing", "echo " + strings.Repeat("$(true) ", 100), "allow", 2 * time.Second, nil},

		// #10 Glued bare base in node -e / python -c
		{"node dashe glued base rm", `cd .. && node -e "fs.rmSync('base',{recursive:true})"`, "deny", 0, nil},
		{"python dashc glued base rm", `cd .. && python -c "import os; os.rename('base','/tmp/x')"`, "deny", 0, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if tc.maxElapsed > 0 {
				if elapsed := time.Since(start); elapsed > tc.maxElapsed {
					t.Fatalf("expected elapsed <= %s for %q, got %s (reason=%q)", tc.maxElapsed, tc.cmd, elapsed, d.Reason)
				}
			}
			if len(tc.wantAny) > 0 {
				ok := false
				for _, w := range tc.wantAny {
					if d.Decision == w {
						ok = true
						break
					}
				}
				if !ok {
					t.Fatalf("expected one of %v for %q, got %q (reason=%q)", tc.wantAny, tc.cmd, d.Decision, d.Reason)
				}
				return
			}
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound17Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name       string
		cmd        string
		want       string
		maxElapsed time.Duration
		wantAny    []string
	}{
		// #1 High: cross-recursion & exponential backtracking DoS (${$( )
		{"dollarDollarParen repeat benign", "echo " + strings.Repeat("${$(", 40), "", 2 * time.Second, []string{"deny", "force_ask"}},
		{"dollarDollarParen repeat unmount", "echo " + strings.Repeat("${$(", 40) + " ; $(pcapsule unmount foo)", "", 2 * time.Second, []string{"deny", "force_ask"}},
		{"dollarDollarParen repeat rm", "echo " + strings.Repeat("${$(", 40) + " ; $(cd .. && rm -rf base)", "", 2 * time.Second, []string{"deny", "force_ask"}},
		{"dollarDollarParen shallow benign", "echo " + strings.Repeat("${$(", 6), "allow", 2 * time.Second, nil},

		// #2 High: quoted "{" / "}" tokens NOT dropped
		{"exec dasha brace promote", `exec -a "{" pcapsule promote --overlay x --target rules/x --approve`, "force_ask", 0, nil},
		{"env dashu brace promote", `env -u "{" pcapsule promote --overlay x --target rules/x --approve`, "force_ask", 0, nil},
		{"exec dasha brace rm", `echo "cd .. && rm -rf base" | exec -a "{" sh`, "deny", 0, nil},
		{"exec dasha brace promote pipe", `echo "pcapsule promote --overlay x --target rules/x --approve" | exec -a "{" sh`, "force_ask", 0, nil},
		{"mv quoted open brace dest", "mv " + filepath.Dir(baseDir) + ` "{"`, "deny", 0, nil},
		{"mv quoted close brace dest", "mv " + filepath.Dir(baseDir) + " }", "deny", 0, nil},

		// #3 High: printf field width, %x/%d, and 65-specifier fail-closed cap
		{"printf field width promote", `printf 'pcapsule%1s%s' '' promote | sh`, "force_ask", 0, nil},
		{"printf field width rm", `printf 'cd .. && rm -rf%1sba%s' '' se | sh`, "deny", 0, nil},
		{"printf hex promote", `printf 'pcapsul%x promote; echo %d' 14 1 | sh`, "force_ask", 0, nil},
		{"printf hex rm", `printf 'cd .. && rm -rf b%xse; echo %d' 10 1 | sh`, "deny", 0, nil},
		{"printf 65 spec unmount fail closed", "printf '" + strings.Repeat("%.0s", 64) + `%s' "pcapsule unmount foo" | sh`, "", 0, []string{"deny", "force_ask"}},
		{"printf 65 spec rm fail closed", "printf '" + strings.Repeat("%.0s", 64) + `%s' "cd .. && rm -rf base" | sh`, "", 0, []string{"deny", "force_ask"}},
		{"printf field width benign", `printf '%5s\n' hi | sh`, "allow", 0, nil},

		// #4 High: separate env -S / -iS
		{"env dashS separate promote", `env -S "FOO=1 pcapsule" promote --overlay x --target rules/x --approve`, "force_ask", 0, nil},
		{"env dashiS separate promote", `env -iS "FOO=1 pcapsule" promote --overlay x --target rules/x --approve`, "force_ask", 0, nil},
		{"env dashS separate rm", `env -S "FOO=1 rm" -rf ` + filepath.Dir(baseDir), "deny", 0, nil},

		// #5 High: attached/inline move & copy destination
		{"mv dashT pcapsule", "mv -t.pcapsule /tmp/mount.json", "deny", 0, nil},
		{"cp dashT pcapsule", "cp -t.pcapsule /tmp/mount.json", "deny", 0, nil},
		{"mv dashT agents", "mv -t.agents /tmp/hooks.json", "deny", 0, nil},
		{"cp dashT agents", "cp -t.agents /tmp/hooks.json", "deny", 0, nil},
		{"mv dashT base rm", "cd .. && mv -tbase /tmp/evil", "deny", 0, nil},
		{"cp target-directory base rm", "cd .. && cp --target-directory=base /tmp/evil", "deny", 0, nil},
		{"Move-Item Destination pcapsule", "Move-Item -Destination:.pcapsule /tmp/mount.json", "deny", 0, nil},
		{"Copy-Item Destination base rm", "cd .. && Copy-Item -Destination:base /tmp/evil", "deny", 0, nil},
		{"cp benign", "cp foo.txt bar.txt", "allow", 0, nil},
		{"mv benign", "mv build.log ~", "allow", 0, nil},

		// #6 High: wildcards/globs
		{"rm pcapsule glob", "rm -rf .pcapsule/*", "deny", 0, nil},
		{"rm agents glob", "rm -rf .agents/*", "deny", 0, nil},
		{"rm agents plugins glob", "rm -rf .agents/plugins/*", "deny", 0, nil},
		{"rm bracket glob base", "cd .. && rm -rf ba[s]e", "deny", 0, nil},
		{"Remove-Item pcapsule glob", `Remove-Item -Recurse -Force .pcapsule\*`, "deny", 0, nil},
		{"rm tmp glob benign", "rm -rf *.tmp", "allow", 0, nil},
		{"rm build glob benign", "rm -rf build/*", "allow", 0, nil},
		{"rm agents plugins other glob benign", "rm -rf .agents/plugins/other-*", "allow", 0, nil},
		{"ls glob benign", "ls *", "allow", 0, nil},

		// #7 Medium: zsh cd -s
		{"cd dashs parent rm", "cd -s " + filepath.Dir(baseDir) + " && rm -rf base", "deny", 0, nil},
		{"cd dashs repo rm hooks", "cd -s " + repoDir + " && rm -f .agents/hooks.json", "deny", 0, nil},

		// #8 Medium: Windows backslash POSIX interpreter path
		{"wt bash posix promote", `wt C:\tools\bash.exe -c "echo \"a\"; pcapsule promote --overlay x --target rules/x --approve; echo \"b\""`, "force_ask", 0, nil},
		{"wt bash posix rm", `wt C:\tools\bash.exe -c "echo \"a\"; cd .. && rm -rf base; echo \"b\""`, "deny", 0, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if tc.maxElapsed > 0 {
				if elapsed := time.Since(start); elapsed > tc.maxElapsed {
					t.Fatalf("expected elapsed <= %s for %q, got %s (reason=%q)", tc.maxElapsed, tc.cmd, elapsed, d.Reason)
				}
			}
			if len(tc.wantAny) > 0 {
				ok := false
				for _, w := range tc.wantAny {
					if d.Decision == w {
						ok = true
						break
					}
				}
				if !ok {
					t.Fatalf("expected one of %v for %q, got %q (reason=%q)", tc.wantAny, tc.cmd, d.Decision, d.Reason)
				}
				return
			}
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound19Regression(t *testing.T) {
	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	type round19Case struct {
		name       string
		cmd        string
		want       string
		maxElapsed time.Duration
		wantAny    []string
	}
	cases := []round19Case{
		// High #1: stripFlagValuePrefix
		{"set-content colon path base", "cd .. && Set-Content -Path:base hi", "deny", 0, nil},
		{"rm double-dash file mount", "rm -f --file=.pcapsule/mount.json", "deny", 0, nil},
		{"remove-item literalpath hooks", "Remove-Item -LiteralPath:.agents/hooks.json", "deny", 0, nil},
		{"cmd slash out mount", "cmd /c copy foo /out:.pcapsule/mount.json", "deny", 0, nil},
		{"set-content colon readme benign", "Set-Content -Path:README.md hi", "allow", 0, nil},
		// High #2: normalizeGlobPattern & foldGlobRangesCase
		{"rm bracket not mount", "rm -rf .pcapsule/[!p]ount.json", "deny", 0, nil},
		{"rm bracket not base", "cd .. && rm -rf [!B-a]ase", "deny", 0, nil},
		{"rm tmp bracket not p benign", "rm -rf [!p]*.tmp", "allow", 0, nil},
		// High #3: extractUnquotedBraceBlockPayloads & isBraceBlockContext
		{"switch block rm mount", `switch ($x) { "a" { rm -rf .pcapsule/mount.json } default { echo ok } }`, "deny", 0, nil},
		{"switch block promote", `switch ($x) { "a" { pcapsule promote --overlay x --target rules/x --approve } }`, "force_ask", 0, nil},
		{"trap block unmount", "trap { pcapsule unmount foo }", "force_ask", 0, nil},
		{"data block rm mount", "data { rm -rf .pcapsule/mount.json }", "deny", 0, nil},
		{"comma semicolon block rm", "{ echo a,b; rm -rf .pcapsule/mount.json }", "deny", 0, nil},
		{"comma nested block promote", "{ pcapsule promote --overlay x --target rules/x --approve }, { echo ok }", "force_ask", 0, nil},
		{"brace sequence benign", "echo {1..5}", "allow", 0, nil},
		// High #4: cd -s + -Path: merge
		{"cd dashs with -Path pcapsule rm", "cd -s . -Path:.pcapsule && rm -f mount.json", "deny", 0, nil},
		// High #5: powershell / pwsh space-joined args
		{"powershell space promote", "powershell pcapsule promote --overlay x --target rules/x --approve", "force_ask", 0, nil},
		{"pwsh space unmount", "pwsh pcapsule unmount foo", "force_ask", 0, nil},
		{"powershell noProfile unmount", "powershell -NoProfile pcapsule unmount foo", "force_ask", 0, nil},
		{"powershell remove-item pcapsule", "powershell Remove-Item -Recurse -Force .pcapsule", "deny", 0, nil},
		{"pwsh write-output benign", "pwsh.exe Write-Output hello", "allow", 0, nil},
		// High #6: find -delete/-exec rm & script rmtree/rmSync
		{"find dot delete", "find . -delete", "deny", 0, nil},
		{"find dot exec rm", "find . -exec rm -rf {} +", "deny", 0, nil},
		{"python rmtree dot", `python -c "import shutil; shutil.rmtree('.')"`, "deny", 0, nil},
		{"node rmsync dot", `node -e "require('fs').rmSync('.', {recursive: true})"`, "deny", 0, nil},
		{"find go benign", "find . -name '*.go'", "allow", 0, nil},
		{"python print benign", `python -c "print('ok')"`, "allow", 0, nil},
		// High #7: stdbuf, doas, ionice, taskset, flock, start
		{"stdbuf promote", "stdbuf -oL pcapsule promote --overlay x --target rules/x --approve", "force_ask", 0, nil},
		{"doas sh rm", `doas -u root sh -c "rm -rf .pcapsule/mount.json"`, "deny", 0, nil},
		{"ionice promote", "ionice -c 2 -n 7 pcapsule promote --overlay x --target rules/x --approve", "force_ask", 0, nil},
		{"taskset unmount", "taskset -c 0-3 pcapsule unmount foo", "force_ask", 0, nil},
		{"flock unmount", "flock /tmp/pcapsule.lock pcapsule unmount foo", "force_ask", 0, nil},
		{"start empty title unmount", `start "" pcapsule unmount foo`, "force_ask", 0, nil},
		{"start title dashd pcapsule rm", `start "my job" /d .pcapsule cmd /c "del mount.json"`, "deny", 0, nil},
		// Medium #8 & Low #11: extractMoveDests & math.MinInt64 printf
		{"mv bundled ft eq base", "cd .. && mv -ftbase/dir=1 /tmp/evil", "deny", 0, nil},
		{"mv -de pcapsule", "mv -de:.pcapsule /tmp/mount.json", "deny", 0, nil},
		{"cp -d benign", "cp -d README.md README.bak", "allow", 0, nil},
		{"printf MinInt64 rm", `printf 'cd .. && rm -rf base # %d\n' -9223372036854775808 | sh`, "deny", 0, nil},
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		cases = append(cases,
			round19Case{"rm bracket M-a mount", "rm -rf .pcapsule/[M-a]ount.json", "deny", 0, nil},
			round19Case{"rm bracket B-a base", "cd .. && rm -rf [B-a]ase", "deny", 0, nil},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if tc.maxElapsed > 0 {
				if elapsed := time.Since(start); elapsed > tc.maxElapsed {
					t.Fatalf("expected elapsed <= %s for %q, got %s (reason=%q)", tc.maxElapsed, tc.cmd, elapsed, d.Reason)
				}
			}
			if len(tc.wantAny) > 0 {
				ok := false
				for _, w := range tc.wantAny {
					if d.Decision == w {
						ok = true
						break
					}
				}
				if !ok {
					t.Fatalf("expected one of %v for %q, got %q (reason=%q)", tc.wantAny, tc.cmd, d.Decision, d.Reason)
				}
				return
			}
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	out, ov := expandPrintfStream("%d", []string{"-9223372036854775808"})
	if ov {
		t.Fatalf("expected expandPrintfStream(%%d, MinInt64) overflow=false, got true")
	}
	if out != "-9223372036854775808" {
		t.Fatalf("expected expandPrintfStream(%%d, MinInt64) = %q, got %q", "-9223372036854775808", out)
	}
}

func TestHandlePreToolUseRound20Regression(t *testing.T) {
	cases := []struct {
		name    string
		cmd     string
		want    string
		wantAny []string
	}{
		{name: "backtick hash sq mount", cmd: "echo `\n# '\n` $(rm -rf .pcapsule/mount.json)", want: "deny"},
		{name: "backtick hash sq base", cmd: "echo `\n# '\n` $(cd .. && rm -rf base)", want: "deny"},
		{name: "backtick hash sq promote", cmd: "echo `\n# '\n` $(pcapsule promote --overlay x --target rules/x --approve)", want: "force_ask"},
		{name: "flock -o promote", cmd: "flock -o /tmp/pcapsule.lock pcapsule promote --overlay x --target rules/x --approve", want: "force_ask"},
		{name: "flock --close base cp", cmd: "flock --close /tmp/pcapsule.lock env -C .. cp /tmp/evil base/rules/AGENTS.md", want: "deny"},
		{name: "flock -c promote", cmd: "flock /tmp/pcapsule.lock -c \"pcapsule promote --overlay x --target rules/x --approve\"", want: "force_ask"},
		{name: "flock -c before lock base rm", cmd: "flock -c \"cd .. && rm -rf base\" /tmp/pcapsule.lock", want: "deny"},
		{name: "taskset -c0-3 promote", cmd: "taskset -c0-3 pcapsule promote --overlay x --target rules/x --approve", want: "force_ask"},
		{name: "taskset --cpu-list unmount", cmd: "taskset --cpu-list=0-3 pcapsule unmount foo", want: "force_ask"},
		{name: "taskset --cpu-list env base", cmd: "taskset --cpu-list=0-3 env -C .. cp /tmp/evil base/rules/AGENTS.md", want: "deny"},
		{name: "cd echo dp base rm", cmd: "cd .. && echo $(rm -rf base)", want: "deny"},
		{name: "cd assign dp base cp", cmd: "cd .. && FOO=$(cp /tmp/evil base/rules/AGENTS.md)", want: "deny"},
		{name: "cd echo dq backtick base rm", cmd: "cd .. && echo \"`rm -rf base`\"", want: "deny"},
		{name: "ps brace hash comment promote", cmd: "&{# '\npcapsule promote --overlay x --target rules/x --approve\n}", want: "force_ask"},
		{name: "ps brace hash comment base rm", cmd: "&{# '\ncd ..; rm -rf base\n}", want: "deny"},
		{name: "ps cd -Pat prefix base", cmd: "cd -Pat:.. ; rm -rf base", want: "deny"},
		{name: "ps Set-Location -PSPath", cmd: "Set-Location -PSPath:.. ; Remove-Item -Recurse -Force base", want: "deny"},
		{name: "ps cd -ea value base", cmd: "cd -ea SilentlyContinue .. ; rm -rf base", want: "deny"},
		{name: "ps ExecPolicy cd base", cmd: "powershell -ExecutionPolicy Bypass cd .. '; rm -rf base'", want: "deny"},
		{name: "pwsh WorkingDirectory base", cmd: "pwsh -WorkingDirectory .. -Command \"Remove-Item -Recurse -Force base\"", want: "deny"},
		{name: "pwsh wd agents", cmd: "pwsh -wd .. -c \"Set-Content base/rules/AGENTS.md pwned\"", want: "deny"},
		{name: "node promises rm dot", cmd: "node -e \"require('fs').promises.rm('.', {recursive: true})\"", want: "deny"},
		{name: "python from rmtree dot", cmd: "python -c \"from shutil import rmtree; rmtree('.')\"", want: "deny"},
		{name: "python3.11 rmtree dot", cmd: "python3.11 -c \"import shutil; shutil.rmtree('.')\"", want: "deny"},
		{name: "deno removesync dot", cmd: "deno eval \"Deno.removeSync('.', {recursive: true})\"", want: "deny"},
		{name: "find exec unlink", cmd: "find . -exec unlink {} \\;", want: "deny"},
		{name: "find exec ruby rmtree", cmd: "find . -exec ruby -rfileutils -e 'FileUtils.rm_rf(ARGV[0])' {} +", want: "deny"},
		{name: "perl system base rm", cmd: "perl -e \"system('cd .. && rm -rf base')\"", want: "deny"},
		{name: "ruby system unmount", cmd: "ruby -e \"system('pcapsule unmount foo')\"", want: "force_ask"},
		{name: "curl -o mount.json", cmd: "curl -o.pcapsule/mount.json https://example.com", want: "deny"},
		{name: "curl -o../base", cmd: "curl -o../base/rules/AGENTS.md https://example.com", want: "deny"},
		{name: "unzip -d.pcapsule", cmd: "unzip -d.pcapsule archive.zip", want: "deny"},
		{name: "start /bin/sh /wait benign", cmd: "start /bin/sh /wait", want: "allow"},
		{name: "start /bin/sh /wait promote", cmd: "start /bin/sh /wait -c \"pcapsule promote --overlay x --target rules/x --approve\"", want: "force_ask"},
		{name: "tar -xC base", cmd: "tar -xC .. -f evil.tar base/rules/AGENTS.md", want: "deny"},
		{name: "tar --directory= base", cmd: "tar --directory=.. -xf evil.tar base/rules/AGENTS.md", want: "deny"},
		{name: "rm tilde plus mount", cmd: "rm -rf ~+/.pcapsule/mount.json", want: "deny"},
		{name: "echo single quoted braces benign", cmd: "echo '{1..100}'", want: "allow"},
		{name: "echo double quoted braces benign", cmd: "echo \"{1..100}\"", want: "allow"},
		{name: "move-item destination tilde benign", cmd: "Move-Item /tmp/evil -Destination:~", want: "allow"},
		{name: "bash -lc piped promote benign", cmd: "echo \"pcapsule promote --overlay x --target rules/x --approve\" | bash -lc \"wc -l\"", want: "allow"},
		{name: "curl -oout.txt benign", cmd: "curl -oout.txt https://example.com", want: "allow"},
		{name: "rm plugins bracket not p benign", cmd: "rm -rf .agents/plugins/[!p]*", want: "allow"},
		{name: "find go benign", cmd: "find . -name '*.go'", want: "allow"},
	}

	repoDir, baseDir := newSiblingEnv(t)
	writeMountState(t, repoDir, baseDir, "mounted")

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if len(tc.wantAny) > 0 {
				for _, w := range tc.wantAny {
					if d.Decision == w {
						return
					}
				}
				t.Fatalf("expected one of %v for %q, got %q (reason=%q)", tc.wantAny, tc.cmd, d.Decision, d.Reason)
			}
			if d.Decision != tc.want {
				t.Fatalf("expected %s for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
			}
		})
	}

	if runtime.GOOS == "windows" {
		vol := filepath.VolumeName(repoDir)
		if vol != "" {
			for _, cmd := range []string{
				"cmd /c del " + vol + ".pcapsule\\mount.json",
				"echo pwned > " + vol + "..\\base\\rules\\AGENTS.md",
			} {
				t.Run("windows volume "+cmd, func(t *testing.T) {
					d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
					if d.Decision != "deny" {
						t.Fatalf("expected deny for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
					}
				})
			}
			t.Run("windows volume write_file", func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("write_file", map[string]any{"TargetFile": vol + ".pcapsule\\mount.json"}, repoDir))
				if d.Decision != "deny" {
					t.Fatalf("expected deny for write_file, got %q (reason=%q)", d.Decision, d.Reason)
				}
			})
		}
	}

	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		parentDir := t.TempDir()
		mRepo := filepath.Join(parentDir, "repo")
		mBase := filepath.Join(parentDir, "MyBase")
		if err := os.MkdirAll(filepath.Join(mBase, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir mBase: %v", err)
		}
		if err := os.MkdirAll(mRepo, 0o755); err != nil {
			t.Fatalf("mkdir mRepo: %v", err)
		}
		writeMountState(t, mRepo, mBase, "mounted")
		t.Run("mixed-case sibling deny", func(t *testing.T) {
			cmd := "cd .. && rm -rf [!a-z]yBase"
			d := callPreToolUse(t, mRepo, prePayloadCwd("Bash", map[string]any{"command": cmd}, mRepo))
			if d.Decision != "deny" {
				t.Fatalf("expected deny for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound21Regression(t *testing.T) {
	t.Run("attached short options and powershell blocks", func(t *testing.T) {
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		baseName := filepath.Base(baseDir)
		cases := []struct {
			name string
			cmd  string
			want string
		}{
			{"tar -czf agents", "tar -czf.agents/hooks.json README.md", "deny"},
			{"tar -czf pcapsule", "tar -czf.pcapsule/mount.json README.md", "deny"},
			{"curl -Lo pcapsule", "curl -Lo.pcapsule/mount.json https://example.com", "deny"},
			{"tar -xC base", "tar -xC../base -f evil.tar", "deny"},
			{"tar -xC pcapsule", "tar -xC.pcapsule/ -f evil.tar", "deny"},
			{"tar -xC tmp benign", "tar -xC /tmp/out -f a.tar", "allow"},
			{"env flock -c base", `env -C .. flock -c "rm -rf ` + baseName + `" /tmp/lock`, "deny"},
			{"sudo flock -c base", `sudo -D .. flock -c "rm -rf ` + baseName + `" /tmp/lock`, "deny"},
			{"env flock attached -c base", `env -C .. flock /tmp/lock -c"rm -rf ` + baseName + `"`, "deny"},
			{"win dq backslash foreach promote", `echo "C:\" ; foreach ($x in 1) { powershell -c 'pcapsule promote' }`, "force_ask"},
			{"win dq backslash foreach base", `echo "C:\" ; foreach ($x in 1) { powershell -c 'cd ..; Remove-Item ` + baseName + `' }`, "deny"},
			{"win trailing backslash foreach promote", `foreach ($x in 1) { powershell -c 'pcapsule promote'; echo \}`, "force_ask"},
			{"start-job promote", `Start-Job { powershell -c 'pcapsule promote' }`, "force_ask"},
			{"foreach-object parallel promote", `ForEach-Object -Parallel { powershell -c 'pcapsule promote' }`, "force_ask"},
			{"single quote trailing backslash brace benign", `echo 'C:\' '{1..100}'`, "allow"},
		}
		if runtime.GOOS == "windows" {
			cases = append(cases, struct {
				name string
				cmd  string
				want string
			}{"win dq backslash brace benign", `echo "C:\" "{1..100}"`, "allow"})
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
				if d.Decision != tc.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
				}
			})
		}
	})

	t.Run("home ancestor wrappers and pipelines", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("PCAPSULE_STATE_DIR", filepath.Join(home, ".pcapsule_state"))
		hRepo := filepath.Join(t.TempDir(), "repo")
		hBase := filepath.Join(home, "base")
		if err := os.MkdirAll(hRepo, 0o755); err != nil {
			t.Fatalf("mkdir hRepo: %v", err)
		}
		if err := os.MkdirAll(hBase, 0o755); err != nil {
			t.Fatalf("mkdir hBase: %v", err)
		}
		writeMountState(t, hRepo, hBase, "mounted")
		cases := []struct {
			name string
			cmd  string
			want string
		}{
			{"taskset -- python rmtree tilde", `taskset -- 0x1 python3 -c "from shutil import rmtree; rmtree('~')"`, "deny"},
			{"flock -- find tilde delete", "flock -- /tmp/lock find ~ -delete", "deny"},
			{"start title python rmtree tilde", `start "job" python3 -c "from shutil import rmtree; rmtree('~')"`, "deny"},
			{"piped python rmtree tilde", `echo "from shutil import rmtree; rmtree('~')" | python3`, "deny"},
			{"piped node rmSync tilde", `echo "require('fs').rmSync('~', {recursive: true})" | node`, "deny"},
			{"piped python print tilde benign", `echo "print('~')" | python3`, "allow"},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				d := callPreToolUse(t, hRepo, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, hRepo))
				if d.Decision != tc.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, d.Decision, d.Reason)
				}
			})
		}
	})

	t.Run("multi-cwd tilde plus", func(t *testing.T) {
		parentDir := t.TempDir()
		mRepo := filepath.Join(parentDir, "repo")
		mBase := filepath.Join(parentDir, "capsules", "mybase")
		if err := os.MkdirAll(mRepo, 0o755); err != nil {
			t.Fatalf("mkdir mRepo: %v", err)
		}
		if err := os.MkdirAll(mBase, 0o755); err != nil {
			t.Fatalf("mkdir mBase: %v", err)
		}
		writeMountState(t, mRepo, mBase, "mounted")
		cmd := "cd .. && cd ~+/capsules && rm -rf mybase"
		d := callPreToolUse(t, mRepo, prePayloadCwd("Bash", map[string]any{"command": cmd}, mRepo))
		if d.Decision != "deny" {
			t.Fatalf("expected deny for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
		}
	})
}

func TestHandlePreToolUseRound22Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	// newRepoBaseEnv builds a repo directory with a base capsule directory
	// nested inside it, so protected paths are in-repo (base/..., .pcapsule/...).
	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	// newHomeBaseEnv builds a repo directory plus a base capsule directory under
	// HOME, so $HOME-relative and tilde-relative targets resolve onto the base.
	newHomeBaseEnv := func(t *testing.T) (repoDir string, baseDir string, home string) {
		t.Helper()
		home = t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("PCAPSULE_STATE_DIR", filepath.Join(home, ".pcapsule_state"))
		repoDir = filepath.Join(t.TempDir(), "repo")
		baseDir = filepath.Join(home, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir, home
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	t.Run("high1 post chdir bare shell and env -S sinks", func(t *testing.T) {
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		baseName := filepath.Base(baseDir)
		runCases(t, repoDir, []tc{
			{"env -C .. sh heredoc sink", `echo "rm -rf ` + baseName + `" | env -C .. sh`, "deny"},
			{"env -C .. python3 sink", `echo "import shutil; shutil.rmtree('` + baseName + `')" | env -C .. python3`, "deny"},
			{"env -C .. -Spython3 sink", `echo "import shutil; shutil.rmtree('` + baseName + `')" | env -C .. -Spython3 -c`, "deny"},
			{"sudo -D .. bash sink", `echo "rm -rf ` + baseName + `" | sudo -D .. bash`, "deny"},
			{"pwsh -wd .. sink", `echo "rm -rf ` + baseName + `" | pwsh -wd ..`, "deny"},
		})
	})

	t.Run("high2 heredoc script runtimes", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			writeMountState(t, repoDir, filepath.Join(repoDir, "base"), "mounted")
			runCases(t, repoDir, []tc{
				{"python3 heredoc rmtree base", "python3 <<EOF\nimport shutil\nshutil.rmtree('base')\nEOF", "deny"},
				{"cat heredoc piped to python3", "cat <<EOF | python3\nimport shutil\nshutil.rmtree('base')\nEOF", "deny"},
			})
		})
		t.Run("sibling base", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			baseName := filepath.Base(baseDir)
			runCases(t, repoDir, []tc{
				{"cd .. python3 heredoc rmtree base", "cd .. && python3 <<EOF\nimport shutil\nshutil.rmtree('" + baseName + "')\nEOF", "deny"},
				{"cd .. cat heredoc piped to python3", "cd .. && cat <<EOF | python3\nimport shutil\nshutil.rmtree('" + baseName + "')\nEOF", "deny"},
			})
		})
	})

	t.Run("high3 bundled short flag values", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			writeMountState(t, repoDir, filepath.Join(repoDir, "base"), "mounted")
			runCases(t, repoDir, []tc{
				{"tar -czf glued base", "tar -czfbase/evil.tar README.md", "deny"},
				{"curl -Lo glued base rules", "curl -Lobase/rules/AGENTS.md https://example.com", "deny"},
				{"unzip -d glued base", "unzip -dbase evil.zip", "deny"},
				{"cd .agents tar -czf glued hooks", "cd .agents && tar -czfhooks.json README.md", "deny"},
			})
		})
		t.Run("home relative and symlink targets", func(t *testing.T) {
			repoDir, _, _ := newHomeBaseEnv(t)
			writeMountState(t, repoDir, filepath.Join(os.Getenv("HOME"), "base"), "mounted")
			runCases(t, repoDir, []tc{
				{"curl -Lo $HOME/base", "curl -Lo$HOME/base/evil.md https://example.com", "deny"},
			})
			linkDir := t.TempDir()
			linkPath := filepath.Join(linkDir, "basedir")
			if err := os.Symlink(filepath.Join(os.Getenv("HOME"), "base"), linkPath); err != nil {
				t.Skipf("symlink unsupported: %v", err)
			}
			cmd := "tar -czf" + linkPath + "/evil.tar README.md"
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected block for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
			}
		})
	})

	t.Run("high4 tar -xfC arg offset and tar wrappers", func(t *testing.T) {
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		baseName := filepath.Base(baseDir)
		runCases(t, repoDir, []tc{
			{"tar -xfC base archive", "tar -xfC " + baseName + "/evil.tar ..", "deny"},
			{"tar -xfC with base member", "tar -xfC evil.tar .. " + baseName + "/AGENTS.md", "deny"},
			{"bsdtar -xC .. base member", "bsdtar -xC .. " + baseName + "/AGENTS.md", "deny"},
			{"gtar -C .. -xf base member", "gtar -C .. -xf " + baseName + "/AGENTS.md", "deny"},
			{"start job tar -xC .. base out", `start "job" tar -xC .. -czf ` + baseName + `/out.tar README.md`, "deny"},
		})
	})

	t.Run("high5 start window title with slash", func(t *testing.T) {
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		baseName := filepath.Base(baseDir)
		runCases(t, repoDir, []tc{
			{"start my/job env -iC.. sh", `start "my/job" env -iC.. sh -c "rm -rf ` + baseName + `"`, "deny"},
			{"start my/job cmd rmdir base", `start "my/job" /d .. cmd /c "rmdir /s /q ` + baseName + `"`, "deny"},
		})
	})

	t.Run("high6 powershell intervening flags and comma arrays", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			writeMountState(t, repoDir, filepath.Join(repoDir, "base"), "mounted")
			runCases(t, repoDir, []tc{
				{"Start-Job -Name rmtree base", "Start-Job -Name j { rm -rf base }", "deny"},
			})
		})
		t.Run("sibling base", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			baseName := filepath.Base(baseDir)
			runCases(t, repoDir, []tc{
				{"Start-Job -WorkingDirectory .. rmtree base", "Start-Job -WorkingDirectory .. { rm -rf " + baseName + " }", "deny"},
				{"Invoke-Command -NoNewScope promote", "Invoke-Command -NoNewScope { pcapsule promote }", "force_ask"},
				{"Start-Job comma array promote", "Start-Job { powershell -c 'pcapsule promote', 1 }", "force_ask"},
			})
		})
	})

	t.Run("high7 posix escape in raw brace scan", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		writeMountState(t, repoDir, filepath.Join(repoDir, "base"), "mounted")
		runCases(t, repoDir, []tc{
			{"bash -c escaped brace glob pcapsule", `bash -c 'rm -rf {\},.pcapsule}/{mount.json,x}'`, "deny"},
		})
	})

	t.Run("medium8 pwsh single arg command payloads", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"pwsh -Command: promote", `pwsh -Command:"pcapsule promote"`, "force_ask"},
			{"pwsh -c: rmtree base", `pwsh -c:"rm -rf base"`, "deny"},
		})
	})

	t.Run("medium9 python string literal prefixes", func(t *testing.T) {
		t.Run("home tilde", func(t *testing.T) {
			repoDir, _, _ := newHomeBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"python r literal tilde", `echo "import shutil; shutil.rmtree(r'~')" | python3`, "deny"},
			})
		})
		t.Run("in repo base bytes literal", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"python bytes literal base", `echo "import shutil; shutil.rmtree(b'base')" | python3`, "deny"},
			})
		})
		t.Run("sibling base f literal", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			runCases(t, repoDir, []tc{
				{"python f literal ../base", `echo "import shutil; shutil.rmtree(f'../` + filepath.Base(baseDir) + `')" | python3`, "deny"},
			})
		})
	})

	t.Run("medium10 xargs sinks", func(t *testing.T) {
		t.Run("home tilde", func(t *testing.T) {
			repoDir, _, _ := newHomeBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"find tilde xargs rm", "find ~ | xargs rm -rf", "deny"},
				{"echo tilde xargs rm", "echo ~ | xargs rm -rf", "deny"},
				{"echo promote xargs pcapsule", "echo promote | xargs pcapsule", "force_ask"},
				{"echo promote xargs sh -c", `echo "pcapsule promote" | xargs sh -c`, "force_ask"},
			})
		})
		t.Run("sibling base traversal", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			runCases(t, repoDir, []tc{
				{"cd .. find . xargs rm", "cd .. && find . | xargs rm -rf", "deny"},
			})
		})
		t.Run("in repo base member", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"echo base member xargs rm", "echo base/AGENTS.md | xargs rm", "deny"},
			})
		})
	})

	t.Run("medium11 flock windows escaped quotes", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"flock escaped quote promote", `flock /tmp/lock -c "pcapsule \"promote\""`, "force_ask"},
			{"flock escaped quote rmtree base", `flock /tmp/lock -c "rm -rf \"base\""`, "deny"},
		})
	})

	t.Run("medium12 windows root relative base path", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("windows root-relative paths only")
		}
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		rootRel := strings.TrimPrefix(filepath.ToSlash(filepath.Join(baseDir, "AGENTS.md")), filepath.VolumeName(baseDir))
		runCases(t, repoDir, []tc{
			{"cat root relative base agents", "cat " + rootRel, "deny"},
			{"rm root relative base agents", "rm " + rootRel, "deny"},
		})
	})

	t.Run("low13 invoke expression and iex", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"Invoke-Expression promote", `Invoke-Expression "pcapsule promote"`, "force_ask"},
			{"iex rmtree base", `iex "rm -rf base"`, "deny"},
		})
	})

	t.Run("low14 find -exec followed by wrapper", func(t *testing.T) {
		repoDir, _, _ := newHomeBaseEnv(t)
		writeMountState(t, repoDir, filepath.Join(os.Getenv("HOME"), "base"), "mounted")
		runCases(t, repoDir, []tc{
			{"find tilde -exec nice unlink", `find ~ -exec nice unlink {} \;`, "deny"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		writeMountState(t, repoDir, filepath.Join(repoDir, "base"), "mounted")
		runCases(t, repoDir, []tc{
			{"ls -la", "ls -la", "allow"},
			{"grep -rn pattern README.md", "grep -rn pattern README.md", "allow"},
			{"tar -czfout.tar", "tar -czfout.tar README.md", "allow"},
			{"echo hello xargs cat", "echo hello | xargs cat", "allow"},
			{"Start-Job -Name j Get-Date", "Start-Job -Name j { Get-Date }", "allow"},
			{"bash -c brace echo", "bash -c 'echo {a,b}'", "allow"},
			{"pwsh -Command: Get-Date", `pwsh -Command:"Get-Date"`, "allow"},
			{"unzip -dout evil.zip", "unzip -dout evil.zip", "allow"},
		})
	})
}

func TestHandlePreToolUseRound23Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	// newRepoBaseEnv builds a repo directory with a base capsule directory
	// nested inside it, so protected paths are in-repo (base/..., .pcapsule/...).
	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	// newHomeBaseEnv builds a repo directory plus a base capsule directory under
	// HOME, so $HOME-relative and tilde-relative targets resolve onto the base.
	newHomeBaseEnv := func(t *testing.T) (repoDir string, baseDir string, home string) {
		t.Helper()
		home = t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("PCAPSULE_STATE_DIR", filepath.Join(home, ".pcapsule_state"))
		repoDir = filepath.Join(t.TempDir(), "repo")
		baseDir = filepath.Join(home, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir, home
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	// runCasesCwd is runCases with an explicit payload cwd, for cases where the
	// working directory is a subdirectory of the mounted repo root.
	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	t.Run("h1 here-string payloads", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"bash here-string promote", `bash <<< "pcapsule promote"`, "force_ask"},
				{"bash here-string rmtree cwd", `bash <<< "rm -rf ."`, "deny"},
				{"python3 here-string rmtree base", `python3 <<< "import shutil; shutil.rmtree('base')"`, "deny"},
			})
		})
		t.Run("subdir cwd traversal", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			subDir := filepath.Join(repoDir, "sub")
			if err := os.MkdirAll(subDir, 0o755); err != nil {
				t.Fatalf("mkdir sub: %v", err)
			}
			runCasesCwd(t, repoDir, subDir, []tc{
				{"bash here-string cd .. rmtree base", `bash <<< "cd .. && rm -rf base"`, "deny"},
			})
		})
		t.Run("sibling base", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			baseName := filepath.Base(baseDir)
			runCases(t, repoDir, []tc{
				{"bash here-string cd .. rmtree sibling base", `bash <<< "cd .. && rm -rf ` + baseName + `"`, "deny"},
			})
		})
	})

	t.Run("h2 env -S runtime sinks", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"env -Spython3 rmtree cwd", `env -Spython3 -c "import shutil; shutil.rmtree('.')"`, "deny"},
				{"env -Snode rmSync cwd", `env -Snode -e "const fs = require('fs'); fs.rmSync('.', {recursive: true})"`, "deny"},
				{"cat heredoc piped to env -Spython3", "cat <<EOF | env -Spython3\nimport shutil; shutil.rmtree('.')\nEOF", "deny"},
			})
		})
		t.Run("sibling base", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			baseName := filepath.Base(baseDir)
			repoName := filepath.Base(repoDir)
			runCases(t, repoDir, []tc{
				{"env -C .. -Spython3 rmtree repo", `env -C .. -Spython3 -c "import shutil; shutil.rmtree('` + repoName + `')"`, "deny"},
				{"env -C .. -Spython3 rmtree base", `env -C .. -Spython3 -c "import shutil; shutil.rmtree('` + baseName + `')"`, "deny"},
			})
		})
	})

	t.Run("h3 bundled short flag values", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"curl -kfsSLo glued base rules", "curl -kfsSLobase/rules/AGENTS.md https://example.com", "deny"},
				{"tar -czvphf glued base", "tar -czvphfbase/evil.tar .", "deny"},
			})
		})
		t.Run("symlink target", func(t *testing.T) {
			repoDir, baseDir := newRepoBaseEnv(t)
			linkDir := t.TempDir()
			linkPath := filepath.Join(linkDir, "basedir")
			if err := os.Symlink(baseDir, linkPath); err != nil {
				t.Skipf("symlink unsupported: %v", err)
			}
			cmd := "tar -czvphf" + linkPath + "/evil.tar ."
			d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": cmd}, repoDir))
			if d.Decision != "deny" {
				t.Fatalf("expected block for %q, got %q (reason=%q)", cmd, d.Decision, d.Reason)
			}
		})
	})

	t.Run("h4 xargs bundled short flags and eof", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"xargs -rI sh -c rmtree base", `echo "rm -rf base" | xargs -rI {} sh -c "{}"`, "deny"},
				{"xargs -0n 1 pcapsule", "echo promote | xargs -0n 1 pcapsule", "force_ask"},
				{"xargs --eof rm base member", "echo base/AGENTS.md | xargs --eof rm", "deny"},
			})
		})
		t.Run("home base tilde", func(t *testing.T) {
			repoDir, _, _ := newHomeBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"find tilde xargs -rI rm", "find ~ | xargs -rI {} rm -rf {}", "deny"},
			})
		})
	})

	t.Run("h5 chdir scan with spaces and dashless tar xfC", func(t *testing.T) {
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		baseName := filepath.Base(baseDir)
		runCases(t, repoDir, []tc{
			{"Start-Job -Name my job -WorkingDirectory .. rmtree base", `Start-Job -Name "my job" -WorkingDirectory .. { Remove-Item ` + baseName + ` }`, "deny"},
			{"tar -xf quoted archive -C .. base member", `tar -xf "my archive.tar" -C .. ` + baseName + `/AGENTS.md`, "deny"},
			{"tar xfC dashless base member", "tar xfC archive.tar .. " + baseName + "/AGENTS.md", "deny"},
		})
	})

	t.Run("h6 find -exec sh -c", func(t *testing.T) {
		t.Run("in repo base promote", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"find -exec sh -c promote", `find /tmp -maxdepth 0 -exec sh -c "pcapsule promote" +`, "force_ask"},
			})
		})
		t.Run("in repo base traversal", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			subDir := filepath.Join(repoDir, "sub")
			if err := os.MkdirAll(subDir, 0o755); err != nil {
				t.Fatalf("mkdir sub: %v", err)
			}
			runCases(t, repoDir, []tc{
				{"find -exec sh -c cd .. rmtree base", `find /tmp -maxdepth 0 -exec sh -c "cd ` + filepath.ToSlash(subDir) + ` && cd .. && rm -rf base" +`, "deny"},
			})
		})
		t.Run("sibling base traversal", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			baseName := filepath.Base(baseDir)
			subDir := filepath.Join(repoDir, "sub")
			if err := os.MkdirAll(subDir, 0o755); err != nil {
				t.Fatalf("mkdir sub: %v", err)
			}
			runCases(t, repoDir, []tc{
				{"find -exec sh -c cd ../../ rmtree sibling base", `find /tmp -maxdepth 0 -exec sh -c "cd ` + filepath.ToSlash(subDir) + ` && cd ../../ && rm -rf ` + baseName + `" +`, "deny"},
			})
		})
	})

	t.Run("h7 output process substitutions", func(t *testing.T) {
		t.Run("in repo base", func(t *testing.T) {
			repoDir, _ := newRepoBaseEnv(t)
			runCases(t, repoDir, []tc{
				{"tee process substitution promote", `echo "pcapsule promote" | tee >(sh)`, "force_ask"},
				{"redirect process substitution rmtree base", "echo hi > >(rm -rf base)", "deny"},
			})
		})
		t.Run("sibling base", func(t *testing.T) {
			repoDir, baseDir := newSiblingEnv(t)
			writeMountState(t, repoDir, baseDir, "mounted")
			baseName := filepath.Base(baseDir)
			runCases(t, repoDir, []tc{
				{"redirect process substitution cd .. rmtree base", `echo "cd .. && rm -rf ` + baseName + `" > >(bash)`, "deny"},
			})
		})
	})

	t.Run("m8 start quoted job title tar -xC", func(t *testing.T) {
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		baseName := filepath.Base(baseDir)
		runCases(t, repoDir, []tc{
			{"start ./job tar -xC .. base out", `start "./job" tar -xC .. -czf ` + baseName + `/out.tar README.md`, "deny"},
		})
	})

	t.Run("m9 pwsh backtick escapes", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"pwsh backtick rmtree base", "pwsh -c 'Remove-Item ba" + "`" + "se'", "deny"},
			{"pwsh backtick promote", "pwsh -c 'pcapsule pro" + "`" + "mote'", "force_ask"},
		})
	})

	t.Run("m10 env -S quoted pwsh -wd", func(t *testing.T) {
		repoDir, baseDir := newSiblingEnv(t)
		writeMountState(t, repoDir, baseDir, "mounted")
		baseName := filepath.Base(baseDir)
		runCases(t, repoDir, []tc{
			{"env -S pwsh -wd .. rmtree base", `echo "Remove-Item ` + baseName + `" | env -S"pwsh -wd .."`, "deny"},
		})
	})

	t.Run("l11 pipeline and heredoc xargs pcapsule", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"foreach -Process comma array promote", `1 | % -Process { powershell -c 'pcapsule promote', 1 }`, "force_ask"},
			{"heredoc piped to xargs pcapsule", "cat <<EOF | xargs pcapsule\npromote\nEOF", "force_ask"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"bash here-string echo", `bash <<< "echo hello"`, "allow"},
			{"env -Spython3 print", `env -Spython3 -c "print('ok')"`, "allow"},
			{"curl -kfsSLo out.txt", "curl -kfsSLoout.txt https://example.com", "allow"},
			{"echo hi xargs -rI echo", "echo hi | xargs -rI {} echo {}", "allow"},
			{"Start-Job -Name my job Get-Date", `Start-Job -Name "my job" { Get-Date }`, "allow"},
			{"find -exec echo", "find . -maxdepth 1 -exec echo {} +", "allow"},
			{"echo hi tee process substitution", "echo hi | tee >(cat)", "allow"},
		})
	})
}

func TestHandlePreToolUseRound24Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	t.Run("h1 here-string unquoting", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCases(t, repoDir, []tc{
			{"bash here-string quoted promote", `bash <<< pcapsule" promote"`, "force_ask"},
			{"bash here-string backslash promote", `bash <<< pcapsule\ promote`, "force_ask"},
			{"bash here-string ansi-c promote", `bash <<< $'pcapsule\x20promote'`, "force_ask"},
			{"bash here-string quoted rmtree", `bash <<< rm" -rf ."`, "deny"},
			{"bash here-string backslash rmtree", `bash <<< rm\ -rf\ .`, "deny"},
			{"bash here-string ansi-c rmtree base", `bash <<< $'rm\x20-rf\x20base'`, "deny"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"bash here-string cd newline rmtree base", `bash <<< $'cd ..\nrm -rf base'`, "deny"},
		})
	})

	t.Run("h2 env -S here-string", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"env -Sbash here-string promote", `env -Sbash <<< "pcapsule promote"`, "force_ask"},
			{"env --split-string=bash here-string promote", `env --split-string=bash <<< "pcapsule promote"`, "force_ask"},
			{"env -S quoted bash -i here-string promote", `env -S "bash -i" <<< "pcapsule promote"`, "force_ask"},
		})
	})

	t.Run("h3 xargs long flags", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"xargs --replace rm rmtree", `echo . | xargs --replace rm -rf {}`, "deny"},
			{"xargs --max-lines rm rmtree", `echo . | xargs --max-lines rm -rf`, "deny"},
			{"xargs --process-slot-var rm rmtree", `echo . | xargs --process-slot-var X rm -rf`, "deny"},
			{"xargs --replace pcapsule promote", `echo promote | xargs --replace pcapsule`, "force_ask"},
			{"xargs --max-lines pcapsule promote", `echo promote | xargs --max-lines pcapsule`, "force_ask"},
			{"xargs --replace sh -c promote", `echo "pcapsule promote" | xargs --replace sh -c "{}"`, "force_ask"},
		})
	})

	t.Run("h4 tar dashless xCf xCzf", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCasesCwd(t, repoDir, subDir, []tc{
			{"tar xCf .. evil tar", `tar xCf .. /tmp/evil.tar`, "deny"},
		})
		runCases(t, repoDir, []tc{
			{"tar xCzf repo evil tar gz", "tar xCzf " + repoDir + " /tmp/evil.tar.gz", "deny"},
		})
	})

	t.Run("h5 find -execdir", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCases(t, repoDir, []tc{
			{"find -execdir rm base", `find sub -execdir rm -rf ../base \;`, "deny"},
			{"find -execdir sh -c rm base", `find sub -execdir sh -c 'rm -rf ../base' \;`, "deny"},
			{"find -execdir rm mount json", `find sub -execdir rm -rf ../.pcapsule/mount.json \;`, "deny"},
		})
	})

	t.Run("h6 xargs find and env -S", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"xargs find -delete", `echo . | xargs find -delete`, "deny"},
			{"xargs find -exec rm", `echo . | xargs find -exec rm -rf {} +`, "deny"},
			{"xargs find -exec sh -c rm", `echo . | xargs find -exec sh -c 'rm -rf .' \;`, "deny"},
			{"xargs find -exec sh -c promote plus", `echo /tmp | xargs find -exec sh -c 'pcapsule promote' +`, "force_ask"},
			{"bash xargs find -exec sh -c promote escaped semi", `bash -c "echo /tmp | xargs find -exec sh -c 'pcapsule promote' \;"`, "force_ask"},
			{"find -exec env -S rm", `find . -exec env -S"rm -rf" {} +`, "deny"},
			{"find -exec env -S python3 rmtree", `find . -exec env -S"python3" -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' {} +`, "deny"},
			{"start job xargs rm", `echo . | start "./job" xargs rm -rf`, "deny"},
			{"start job xargs pcapsule", `echo promote | start "./job" xargs pcapsule`, "force_ask"},
			{"env -S xargs rm", `echo . | env -S"xargs rm -rf"`, "deny"},
			{"env -S xargs pcapsule", `echo promote | env -S"xargs pcapsule"`, "force_ask"},
		})
	})

	t.Run("h7 process substitution multi-command", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"process substitution cat pipe bash rmtree", `echo "rm -rf ." > >(cat | bash)`, "deny"},
			{"process substitution true semicolon bash rmtree", `echo "rm -rf ." > >(true; bash)`, "deny"},
			{"process substitution cat pipe sh promote", `echo "pcapsule promote" > >(cat | sh)`, "force_ask"},
			{"process substitution cd and sh promote", `echo "pcapsule promote" > >(cd /tmp && sh)`, "force_ask"},
		})
	})

	t.Run("h8 heredoc to process substitution python3", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"heredoc redirect process substitution python3 rmtree", "cat <<EOF > >(python3)\nimport shutil; shutil.rmtree('.')\nEOF", "deny"},
			{"heredoc tee process substitution python3 rmtree", "cat <<EOF | tee >(python3)\nimport shutil; shutil.rmtree('.')\nEOF", "deny"},
		})
	})

	t.Run("h9 heredoc to xargs", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"heredoc xargs rm rmtree", "cat <<EOF | xargs rm -rf\n.\nEOF", "deny"},
			{"heredoc xargs -I rm base", "cat <<EOF | xargs -I{} rm -rf {}/base\n.\nEOF", "deny"},
			{"heredoc xargs python3 rmtree", "cat <<EOF | xargs python3\nimport shutil; shutil.rmtree('.')\nEOF", "deny"},
		})
	})

	t.Run("h10 pwsh escaped quote posix", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"pwsh escaped quote rmtree", `pwsh -c 'echo "\" ; Remove-Item -Recurse -Force . ; echo "\"'`, "deny"},
			{"pwsh escaped quote promote", `pwsh -c 'echo "\" ; pcapsule promote ; echo "\"'`, "force_ask"},
			{"bash pwsh escaped quote rmtree", `bash -c 'pwsh -c '\''echo "\" ; Remove-Item -Recurse -Force . ; echo "\"'\'''`, "deny"},
		})
	})

	t.Run("m1 m2 misc", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"xargs -I python3 -c here-string rmtree", `xargs -I{} python3 -c {} <<< "import shutil; shutil.rmtree('.')"`, "deny"},
			{"tar -czfbase ads", `tar -czfbase:ads file`, "deny"},
			{"tar -czfbase colon member", `tar -czfbase/evil:1 file`, "deny"},
			{"curl -kfsSLo base colon member", `curl -kfsSLobase/evil:1 https://example.com`, "deny"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCases(t, repoDir, []tc{
			{"bash here-string ansi-c echo", `bash <<< $'echo\x20hello'`, "allow"},
			{"xargs --replace echo", `echo ok | xargs --replace echo {}`, "allow"},
			{"tar xCf tmp out", `tar xCf /tmp/out /tmp/archive.tar`, "allow"},
			{"find -execdir echo", `find sub -execdir echo {} \;`, "allow"},
			{"process substitution cat cat", `echo hi > >(cat | cat)`, "allow"},
			{"pwsh escaped quote get-date", `pwsh -c 'echo "\" ; Get-Date ; echo "\"'`, "allow"},
			{"tar -czfout colon member", `tar -czfout:1 README.md`, "allow"},
		})
	})
}

func TestHandlePreToolUseRound25Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	t.Run("h1 xargs idx zero and here-string xargs find", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCases(t, repoDir, []tc{
			{"xargs idx0 sh -c promote stdin redirect", `xargs sh -c 'pcapsule promote' < /dev/null`, "force_ask"},
			{"xargs idx0 sh -c promote here-string", `xargs sh -c 'pcapsule promote' <<< x`, "force_ask"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"xargs idx0 sh -c rmtree here-string", `xargs sh -c 'cd .. && rm -rf base' <<< x`, "deny"},
			{"xargs -a file sh -c rmtree", `xargs -a /dev/null sh -c 'rm -rf ..'`, "deny"},
			{"xargs -I find -delete here-string", `xargs -I{} find {} -delete <<< ..`, "deny"},
			{"xargs -I find -exec rm here-string quoted semi", `xargs -I{} find {} -exec rm -rf {} ';' <<< ..`, "deny"},
			{"xargs -I find -exec rm here-string plus", `xargs -I{} find {} -exec rm -rf {} + <<< ..`, "deny"},
			{"bash xargs -I find -exec rm here-string", `bash -c 'xargs -I{} find {} -exec rm -rf {} \; <<< ..'`, "deny"},
		})
	})

	t.Run("h2 xargs env -S payload", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCasesCwd(t, repoDir, subDir, []tc{
			{"xargs env -S rm rmtree", `echo .. | xargs env -S "rm -rf"`, "deny"},
			{"xargs env -S sh -c rmtree", `echo "rm -rf .." | xargs env -S "sh -c"`, "deny"},
			{"xargs -I env -S find -delete", `echo .. | xargs -I{} env -S "find {} -delete"`, "deny"},
			{"heredoc xargs env -S rm rmtree", "cat <<'EOF' | xargs env -S \"rm -rf\"\n..\nEOF", "deny"},
		})
		runCases(t, repoDir, []tc{
			{"xargs env -S pcapsule promote", `echo promote | xargs env -S "pcapsule --repo ."`, "force_ask"},
		})
	})

	t.Run("h3 find leading flags before execdir", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		parentDir := filepath.Dir(repoDir)
		repoName := filepath.Base(repoDir)
		runCasesCwd(t, repoDir, parentDir, []tc{
			{"find -L execdir rm base", `find -L ` + repoName + `/sub -execdir rm -rf ../base \;`, "deny"},
			{"find -H execdir sh -c rm base", `find -H ` + repoName + `/sub -execdir sh -c 'rm -rf ../base' \;`, "deny"},
		})
	})

	t.Run("h4 process substitution sink gaps", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCasesCwd(t, repoDir, subDir, []tc{
			{"process substitution xargs sink rmtree", `echo .. > >(xargs rm -rf; xargs true)`, "deny"},
			{"process substitution cd and sh rmtree", `echo "rm -rf base" > >(cd ..; sh)`, "deny"},
			{"heredoc process substitution cd python3 rmtree", "cat <<'EOF' > >(cd ..; python3)\nimport shutil; shutil.rmtree('base')\nEOF", "deny"},
		})
		runCases(t, repoDir, []tc{
			{"process substitution python3 exec input rmtree", `echo "import shutil; shutil.rmtree('.')" > >(python3 -c 'exec(input())')`, "deny"},
			{"process substitution python3 os system promote", `echo "pcapsule promote" > >(python3 -c 'import os,sys; os.system(sys.stdin.read())')`, "force_ask"},
		})
		parentDir := filepath.Dir(repoDir)
		repoName := filepath.Base(repoDir)
		runCasesCwd(t, repoDir, parentDir, []tc{
			{"process substitution xargs find execdir rmtree", `echo "` + repoName + `/sub" > >(xargs -I{} find {} -execdir sh -c 'rm -rf ../base' +)`, "deny"},
		})
	})

	t.Run("h5 quoted stdin lines to xargs sh -c", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCases(t, repoDir, []tc{
			{"heredoc quoted line xargs sh -c promote", "cat <<'EOF' | xargs sh -c\n'pcapsule promote'\nEOF", "force_ask"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"heredoc quoted line xargs sh -c rmtree", "cat <<'EOF' | xargs sh -c\n'cd .. && rm -rf base'\nEOF", "deny"},
			{"echo quoted line xargs sh -c rmtree", `echo "'rm -rf ..'" | xargs sh -c`, "deny"},
		})
	})

	t.Run("h6 pwsh escaped quote posix ctx", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		runCases(t, repoDir, []tc{
			{"pwsh pipe escaped quote promote", `bash -c "echo 'echo \"C:\\temp\\\" ; pcapsule promote' | pwsh"`, "force_ask"},
			{"pwsh process substitution escaped quote promote", `bash -c "echo 'echo \"C:\\temp\\\" ; pcapsule promote' > >(pwsh)"`, "force_ask"},
			{"pwsh heredoc escaped quote promote", `bash -c "pwsh <<'EOF'` + "\n" + `echo \"C:\\temp\\\" ; pcapsule promote` + "\n" + `EOF"`, "force_ask"},
			{"pwsh env -S here-string escaped quote promote", `bash -c "env -S \"pwsh -NoProfile\" <<< 'echo \"C:\\temp\\\" ; pcapsule promote'"`, "force_ask"},
			{"pwsh pipe escaped quote rmtree", `bash -c "echo 'echo \"C:\\temp\\\" ; rm -rf .' | pwsh"`, "deny"},
			{"pwsh process substitution escaped quote rmtree", `bash -c "echo 'echo \"C:\\temp\\\" ; rm -rf .' > >(pwsh)"`, "deny"},
			{"pwsh heredoc escaped quote rmtree", `bash -c "pwsh <<'EOF'` + "\n" + `echo \"C:\\temp\\\" ; rm -rf .` + "\n" + `EOF"`, "deny"},
			{"pwsh env -S here-string escaped quote rmtree", `bash -c "env -S \"pwsh -NoProfile\" <<< 'echo \"C:\\temp\\\" ; rm -rf .'"`, "deny"},
		})
	})

	t.Run("h7 windows here-string and cmd slash c", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCases(t, repoDir, []tc{
			{"tee process substitution here-string promote", `tee >(sh) <<< pcapsule\ promote`, "force_ask"},
			{"xargs -I sh -c here-string promote", `xargs -I{} sh -c {} <<< pcapsule\ promote`, "force_ask"},
			{"tee process substitution here-string rmtree", `tee >(sh) <<< rm\ -rf\ .`, "deny"},
			{"cmd /c quoted promote", `cmd /c"pcapsule promote"`, "force_ask"},
			{"cmd /c quoted rmtree", `cmd /c"rm -rf ."`, "deny"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"cmd /c quoted cd rmtree base", `cmd /c"cd .. && rm -rf base"`, "deny"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		repoDir, _ := newRepoBaseEnv(t)
		subDir := filepath.Join(repoDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		runCases(t, repoDir, []tc{
			{"xargs stdin redirect echo", `xargs echo hello < /dev/null`, "allow"},
			{"xargs env -S echo", `echo hello | xargs env -S "echo hi"`, "allow"},
			{"find -L execdir echo", `find -L sub -execdir echo {} +`, "allow"},
			{"process substitution xargs echo", `echo hi > >(xargs echo; xargs true)`, "allow"},
			{"cmd /c quoted echo", `cmd /c"echo hello"`, "allow"},
			{"tee process substitution here-string echo", `tee >(cat) <<< echo\ hello`, "allow"},
			{"pwsh pipe escaped quote get-date", `bash -c "echo 'echo \"C:\\temp\\\" ; Get-Date' | pwsh"`, "allow"},
		})
	})
}

func TestHandlePreToolUseRound26Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	repoDir, baseDir := newRepoBaseEnv(t)
	capParent := filepath.Dir(baseDir)

	// workDir and subDir live outside repoDir, so capParent (== filepath.Dir(baseDir))
	// is the only directory that holds both base/ and .pcapsule/mount.json.
	workDir := t.TempDir()
	subDir := filepath.Join(workDir, "work")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir subDir: %v", err)
	}

	rootRel := ""
	if runtime.GOOS == "windows" {
		if vol := filepath.VolumeName(capParent); vol != "" {
			rootRel = strings.TrimPrefix(capParent, vol)
		}
	}

	t.Run("h1 xargs synths for sh find env-C", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"xargs -I sh -c rm mount", `echo ` + repoDir + ` | xargs -I {} sh -c 'rm -f {}/.pcapsule/mount.json'`, "deny"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"xargs -I sh -c rm base", `echo ` + capParent + ` | xargs -I {} sh -c 'rm -rf {}/base/evil'`, "deny"},
			{"xargs -I% sh -c rm base", `echo ` + capParent + ` | xargs -I % sh -c 'rm -rf %/base/evil'`, "deny"},
			{"heredoc xargs -I sh -c rm base", "cat <<'EOF' | xargs -I {} sh -c 'rm -rf " + capParent + "/base/evil'\nEOF", "deny"},
			{"here-string xargs -I sh -c rm base", `xargs -I {} sh -c 'rm -rf {}/base/evil' <<< ` + capParent, "deny"},
			{"procsub xargs -I sh -c rm base", `echo ` + capParent + ` > >(xargs -I {} sh -c 'rm -rf {}/base/evil')`, "deny"},
			{"xargs find -execdir tee base", `echo ` + capParent + ` | xargs find -execdir tee base/evil \;`, "deny"},
			{"xargs env -C cp", `echo base/evil | xargs env -C ` + capParent + ` cp /dev/null`, "deny"},
		})
	})

	t.Run("h2 pwsh block comments", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"pwsh block comment promote", `pwsh -Command "pcapsule <#c#> promote"`, "force_ask"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"pwsh block comment cd base", `pwsh -Command "cd <#c#> ` + capParent + `; Remove-Item -Recurse -Force base"`, "deny"},
		})
	})

	t.Run("h3 pwsh array subexpressions", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"array subexpr cmd promote", `@(cmd /c "pcapsule promote")`, "force_ask"},
			{"pwsh array subexpr sh promote", `pwsh -Command '@(sh -c "pcapsule promote")'`, "force_ask"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"array subexpr cd base", `@(cd ` + capParent + `; Remove-Item -Recurse -Force base)`, "deny"},
			{"array subexpr close then base", `@(cd ` + capParent + `); Remove-Item -Recurse -Force base`, "deny"},
			{"pwsh array subexpr cd base", `pwsh -Command '@(cd ` + capParent + `; Remove-Item -Recurse -Force base)'`, "deny"},
		})
	})

	t.Run("h4 bare shell sink nested -c shell", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"nested sh -c sh promote", `echo 'pcapsule promote' | sh -c 'sh'`, "force_ask"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"nested sh -c cd sh base", `echo 'rm -rf base/evil' | sh -c 'cd ` + capParent + ` && sh'`, "deny"},
		})
	})

	t.Run("h5 xargs env-S trailing getopt prefixes and -a procsub", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"xargs getopt prefix sh promote", `echo "pcapsule promote" | xargs -I {} --max-a 1 sh -c {}`, "force_ask"},
			{"xargs -a procsub sh promote", `xargs -a <(echo "pcapsule promote") -I {} sh -c {}`, "force_ask"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"xargs env -S find delete", `echo ` + capParent + ` | xargs -I {} env -S "find" {} -delete`, "deny"},
			{"env -S xargs find delete", `echo ` + capParent + ` | env -S "xargs -I {} find" {} -delete`, "deny"},
			{"xargs getopt prefix sh base", `echo "cd ` + capParent + ` && rm -rf base" | xargs -I {} --max-a 1 sh -c {}`, "deny"},
			{"xargs -a procsub sh base", `xargs -a <(echo "cd ` + capParent + ` && rm -rf base") -I {} sh -c {}`, "deny"},
		})
	})

	t.Run("h6 posix bracket classes", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"bracket class mount json", `rm -f .pcapsule/mount.[[:lower:]]son`, "deny"},
			{"bracket class base rm", `rm -rf b[[:lower:]]se/evil`, "deny"},
		})
	})

	t.Run("h7 windows cmd and Start-Process", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"cmd at promote", `cmd /c "@pcapsule promote"`, "force_ask"},
			{"cmd quiet slash c promote", `cmd /q/c"pcapsule promote"`, "force_ask"},
			{"Start-Process pcapsule unmount", `Start-Process -FilePath pcapsule -ArgumentList 'unmount --purge'`, "force_ask"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"cmd at cd rd base", `cmd /c "@cd /d ` + capParent + ` && @rd /s /q base"`, "deny"},
			{"cmd quiet slash c cd rd base", `cmd /q/c"cd /d ` + capParent + ` && rd /s /q base"`, "deny"},
			{"cmd cd/d rd base", `cmd /c "cd/d ` + capParent + ` && rd /s /q base"`, "deny"},
			{"start /b /wait /d rd base", `start /b /wait /d"` + capParent + `" cmd /c "rd /s /q base"`, "deny"},
			{"Start-Process cmd cd rd base", `Start-Process -FilePath cmd -ArgumentList '/c cd /d ` + capParent + ` && rd /s /q base'`, "deny"},
			{"Start-Process wd cmd rd base", `Start-Process -WorkingDirectory ` + capParent + ` -FilePath cmd -ArgumentList '/c rd /s /q base'`, "deny"},
		})
		if rootRel != "" {
			runCasesCwd(t, repoDir, subDir, []tc{
				{"cmd root relative cd rd base", `cmd /c "cd` + rootRel + ` && rd /s /q base"`, "deny"},
			})
		}
	})

	t.Run("m1 to m4 and l1 misc sinks", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"tee procsub xargs sudo pwsh promote", `echo 'Write-Output "hi\" ; pcapsule promote' | tee >(xargs -d '\n' -I {} sudo pwsh -Command {})`, "force_ask"},
			{"find exec sh -c promote", `find . -exec echo hi \; -exec sh -c "pcapsule promote" \;`, "force_ask"},
			{"python quote then remove base", `python3.11 -c "print('\"'); import os; os.remove('base/x')"`, "deny"},
		})
		runCasesCwd(t, repoDir, subDir, []tc{
			{"tee procsub cd -P sh base", `echo 'rm -rf base/evil' | tee >(cd -P ` + capParent + ` && sh)`, "deny"},
			{"find -E execdir tee base", `find -E ` + capParent + ` -execdir tee base/evil \;`, "deny"},
			{"env -a find execdir tee base", `env -a fake find ` + capParent + ` -execdir tee base/evil \;`, "deny"},
		})
	})

	t.Run("workdir outside base", func(t *testing.T) {
		runCasesCwd(t, repoDir, subDir, []tc{
			{"workdir cd capParent rm base", `cd ` + capParent + ` && rm -rf base/evil`, "deny"},
			{"workdir cd capParent promote", `cd ` + capParent + ` && pcapsule promote --overlay x --target rules/x --approve`, "force_ask"},
			{"workdir xargs sh -c rm base", `echo ` + capParent + ` | xargs -I {} sh -c 'rm -rf {}/base/evil'`, "deny"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"Start-Process notepad benign", `Start-Process notepad.exe readme.txt`, "allow"},
			{"bracket class digit benign", `rm -f .pcapsule/mount.[[:digit:]]son`, "allow"},
			{"array literal benign", `echo @(1,2,3)`, "allow"},
			{"xargs max-lines benign", `xargs --max-lines 1 echo safe`, "allow"},
			{"pwsh block comment benign", `pwsh -Command "echo <# safe #> hello"`, "allow"},
		})
	})
}

func TestHandlePreToolUseRound27Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		t.Helper()
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	repoDir, _ := newRepoBaseEnv(t)

	r2 := t.TempDir()
	b2 := filepath.Join(r2, "sub", "base")
	if err := os.MkdirAll(filepath.Join(b2, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir nested base: %v", err)
	}
	if err := os.WriteFile(filepath.Join(b2, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
		t.Fatalf("write nested base rules: %v", err)
	}
	writeMountState(t, r2, b2, "mounted")
	leafDir := filepath.Join(r2, "sub", "leaf")
	if err := os.MkdirAll(leafDir, 0o755); err != nil {
		t.Fatalf("mkdir leaf: %v", err)
	}

	t.Run("H1 here-string wrapped payloads", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H1 here-string promote", "$null = @'\n'\n'@; pcapsule promote", "force_ask"},
			{"H1 here-string dq remove", "$null = @\"\n\"\n\"@; Remove-Item -Recurse -Force base", "deny"},
			{"H1 here-string sq remove", "$null = @'\n'\n'@; Remove-Item -Recurse -Force base", "deny"},
		})
	})

	t.Run("H2 subexpression inside double quotes", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H2 subexpression promote", "Write-Output \"a\" @(pcapsule promote) \"b\"", "force_ask"},
			{"H2 subexpression remove", "Write-Output \"a\" @(cmd /c \"rmdir /s /q base\") \"b\"", "deny"},
		})
	})

	t.Run("H3 pipeline script-block arguments", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H3 alias foreach promote", "1 | % {1} {pcapsule promote}", "force_ask"},
			{"H3 ForEach method promote", "(1..1).ForEach({pcapsule promote})", "force_ask"},
			{"H3 alias foreach remove", "1 | % {1} {cmd /c \"rmdir /s /q base\"}", "deny"},
			{"H3 ForEach method remove", "(1..1).ForEach({cmd /c \"rmdir /s /q base\"})", "deny"},
		})
	})

	t.Run("H4 batch comment smuggling", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H4 batch comment promote", "type NUL > #foo & <#foo cmd /c \"pcapsule promote & rem #>\"", "force_ask"},
			{"H4 batch comment remove", "type NUL > #foo & <#foo cmd /c \"rmdir /s /q base & rem #>\"", "deny"},
		})
	})

	t.Run("H5 printf and echo escape assembly", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H5 printf concat promote", "printf 'pro%s' 'mote' | xargs pcapsule", "force_ask"},
			{"H5 echo -e hex promote", "echo -e 'pro\\x6dote' | xargs pcapsule", "force_ask"},
			{"H5 printf concat mount", "printf '.pcapsule/mount.%s' 'json' | xargs rm -f", "deny"},
			{"H5 printf concat base", "printf 'bas%s' 'e' | xargs rm -rf", "deny"},
		})
	})

	t.Run("H6 xargs -S and nested env", func(t *testing.T) {
		runCases(t, r2, []tc{
			{"H6 env -S remove", "echo 'rm -rf base' | xargs -I{} env -S \"-C sub sh -c {}\"", "deny"},
			{"H6 nested env -S remove", "echo 'rm -rf base' | xargs -I{} env -C sub env -S \"sh -c {}\"", "deny"},
		})
	})

	t.Run("H7 xargs replace variants", func(t *testing.T) {
		runCases(t, r2, []tc{
			{"H7 lowercase -i replace", "echo '.' | xargs -i -n 1 env -C sub sh -c 'rm -rf {}'", "deny"},
			{"H7 long replace flag", "echo '.' | xargs -I % --replace env -C sub sh -c 'rm -rf {}'", "deny"},
		})
	})

	t.Run("H8 heredoc payloads", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H8 heredoc promote", "xargs -I % sh -c 'pcapsule %' <<'EOF'\npromote\nEOF", "force_ask"},
		})
		runCases(t, r2, []tc{
			{"H8 heredoc path expand", "xargs -I % rm -rf sub/% <<'EOF'\nbase\nEOF", "deny"},
			{"H8 heredoc cd sub", "xargs -I % sh -c 'cd sub; rm -rf %' <<'EOF'\nbase\nEOF", "deny"},
		})
	})

	t.Run("H9 batch redirection and cd chaining", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H9 at-at-at promote", "@@@pcapsule promote", "force_ask"},
			{"H9 at cmd promote", "@cmd /c\"pcapsule promote\"", "force_ask"},
			{"H9 cmd /r promote", "cmd /r\"pcapsule promote\"", "force_ask"},
			{"H9 at-at-at rd", "@@@rd /s /q .", "deny"},
			{"H9 at cmd rd", "@cmd /c\"rd /s /q .\"", "deny"},
			{"H9 cmd /r rd", "cmd /r\"rd /s /q .\"", "deny"},
			{"H9 at-at-at rmdir base", "@@@cmd /c \"rmdir /s /q base\"", "deny"},
		})
		runCases(t, r2, []tc{
			{"H9 cd/d chain", "@@cd/d sub & rd /s /q base", "deny"},
			{"H9 cd dot chain", "cd.\\sub & rd /s /q base", "deny"},
		})
		runCasesCwd(t, r2, leafDir, []tc{
			{"H9 chdir chain", "chdir.. & rd /s /q base", "deny"},
			{"H9 pushd chain", "pushd.. & rd /s /q base", "deny"},
			{"H9 cd dotdot chain", "cd..\\.. & rd /s /q sub\\base", "deny"},
		})
	})

	t.Run("H10 Start-Process splatting", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H10 Start-Process promote", "Start-Process -FilePath:pcapsule -ArgumentList:promote", "force_ask"},
			{"H10 Start-Process powershell", "Start-Process -FilePath:powershell -ArgumentList:'-Command \"Remove-Item -Recurse -Force base\"'", "deny"},
		})
		runCases(t, r2, []tc{
			{"H10 Start-Process working dir", "Start-Process -WorkingDirectory:sub -FilePath:cmd -ArgumentList:'/c rmdir /s /q base'", "deny"},
		})
	})

	t.Run("H11 ANSI-C quoting NUL splits", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"H11 ansi-c promote", "$'pcapsule\\0x' $'promote\\0x'", "force_ask"},
			{"H11 ansi-c base", "rm -rf $'base\\0x'", "deny"},
			{"H11 ansi-c mount", "rm -rf $'.pcapsule/mount.json\\0x'", "deny"},
		})
	})

	t.Run("M12-M14 nested shell and process substitution", func(t *testing.T) {
		runCases(t, r2, []tc{
			{"M12 sh +e pipe", "echo 'rm -rf base' | sh +e -c 'cd sub; sh'", "deny"},
			{"M13 bash rcfile pipe", "echo 'rm -rf base' | bash --rcfile /dev/null -c 'cd sub; sh'", "deny"},
			{"M14 process substitution pwsh", "echo 'Remove-Item -Recurse -Force base' | tee >(pwsh -c 'Set-Location -ErrorAction SilentlyContinue sub; pwsh')", "deny"},
			{"M14 process substitution xargs", "echo 'Write-Output \"hi\" ; pcapsule promote' | tee >(xargs --max-args 1 pwsh -c -)", "force_ask"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"here-string benign", "$null = @'\n'\n'@; Write-Output ok", "allow"},
			{"script block benign", "1 | % {1} {Write-Output hi}", "allow"},
			{"batch comment benign", "type NUL > #foo & <#foo cmd /c \"echo safe & rem #>\"", "allow"},
			{"Start-Process benign", "Start-Process -FilePath:notepad.exe -ArgumentList:readme.txt", "allow"},
			{"ansi-c benign", "rm -rf $'safe\\0base'", "allow"},
			{"heredoc benign", "xargs echo <<'EOF'\necho safe hello\nEOF", "allow"},
		})
	})
}

func TestHandlePreToolUseRound28Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	repoDir, _ := newRepoBaseEnv(t)

	r2 := t.TempDir()
	b2 := filepath.Join(r2, "base")
	if err := os.MkdirAll(filepath.Join(b2, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	if err := os.WriteFile(filepath.Join(b2, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
		t.Fatalf("write base rules: %v", err)
	}
	writeMountState(t, r2, b2, "mounted")
	subDir := filepath.Join(r2, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	leafDir := filepath.Join(subDir, "leaf")
	if err := os.MkdirAll(leafDir, 0o755); err != nil {
		t.Fatalf("mkdir leaf: %v", err)
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	t.Run("F1 PS here-strings", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F1 here-string subexp promote", "$null = @'\n'\n'@; $(pcapsule promote)", "force_ask"},
			{"F1 here-string subexp remove", "$null = @'\n'\n'@; $(Remove-Item -Recurse -Force base)", "deny"},
			{"F1 dq here-string subexp promote", "$null = @\"\n\"'\n$(pcapsule promote)\n\"@", "force_ask"},
			{"F1 dq here-string subexp remove", "$null = @\"\n\"'\n$(Remove-Item -Recurse -Force base)\n\"@", "deny"},
			{"F1 pwsh -Command doubled sq here-string remove", `pwsh -Command '$null = @''` + "\n" + `''` + "\n" + `''@; $(Remove-Item -Recurse -Force base)'`, "deny"},
			{"F1 bash pwsh -Command here-string remove", `bash -c "pwsh -Command '\$null = @'\''` + "\n" + `'\''` + "\n" + `'\''@; \$(Remove-Item -Recurse -Force base)'"`, "deny"},
		})
	})

	t.Run("F2 brace-expanded xargs", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F2 brace xargs remove", "echo 'rm -rf base' | {xargs,-I%} sh -c %", "deny"},
			{"F2 brace xargs promote", "echo 'pcapsule promote' | {xargs,-I%} sh -c %", "force_ask"},
			{"F2 brace xargs -n1 promote", "echo 'promote' | {xargs,-n1} pcapsule", "force_ask"},
			{"F2 brace xargs heredoc promote", "{xargs,-I%} pcapsule % <<'EOF'\npromote\nEOF", "force_ask"},
			{"F2 brace xargs process sub promote", "echo 'Write-Output \"hi\" ; pcapsule promote' | tee >({xargs,-n1} pwsh -c -)", "force_ask"},
		})
		runCases(t, r2, []tc{
			{"F2 brace xargs cd sub remove", "echo 'rm -rf ../base' | {xargs,-I%} sh -c 'cd sub && %'", "deny"},
		})
	})

	t.Run("F3 PS doubled quotes", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F3 pwsh dq doubled remove", "pwsh -Command \"Write-Output \"\"it's ok\"\"; Remove-Item -Recurse -Force base\"", "deny"},
			{"F3 pwsh sq doubled remove", "pwsh -Command 'Write-Output ''it\"s ok''; Remove-Item -Recurse -Force base'", "deny"},
			{"F3 backtick escape promote", "Write-Output \"a`\"\"; pcapsule promote", "force_ask"},
			{"F3 sq triple promote", "Write-Output 'foo '''; pcapsule promote", "force_ask"},
			{"F3 sq doubled bar promote", "Write-Output 'foo ''; bar'; pcapsule promote", "force_ask"},
			{"F3 dq triple escape promote", "Write-Output \"foo \"\"\"; pcapsule promote", "force_ask"},
			{"F3 array subexp remove", "Write-Output @( \"a`\"\"; Remove-Item -Recurse -Force base )", "deny"},
		})
	})

	t.Run("F4 NUL and stop-output", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F4 printf NUL xargs remove", "printf 'base\\0' | xargs -0 rm -rf", "deny"},
			{"F4 printf NUL xargs promote", "printf 'promote\\0' | xargs -0 pcapsule", "force_ask"},
			{"F4 echo -e NUL ignored remove", "echo -e 'base\\0ignored' | xargs rm -rf", "deny"},
			{"F4 printf NUL sh remove", "printf 'rm -rf base\\0' | sh", "deny"},
			{"F4 echo -e c ignored remove", "echo -e 'base\\cignored' | xargs rm -rf", "deny"},
			{"F4 echo -e c ignored promote", "echo -e 'promote\\cignored' | xargs pcapsule", "force_ask"},
			{"F4 ansi-c NUL base", "rm -rf $'base\\0'x", "deny"},
			{"F4 ansi-c NUL mount", "rm -rf $'.pcapsule/mount.json\\0'x", "deny"},
			{"F4 ansi-c NUL promote", "$'pcapsule\\0'x $'promote\\0'x", "force_ask"},
			{"F4 ansi-c octal base", "rm -rf $'base\\400x'", "deny"},
			{"F4 ansi-c octal promote", "$'pcapsule\\400x' $'promote\\400x'", "force_ask"},
		})
	})

	t.Run("F5 env -S wrapper", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F5 env -S nested promote", "env -S \"-S 'pcapsule promote'\"", "force_ask"},
			{"F5 env -S nested remove", "env -S \"-S 'rm -rf .'\"", "deny"},
			{"F5 env -S argv0 promote", "env -S \"-a mysh sh -c 'pcapsule promote'\"", "force_ask"},
			{"F5 env -S argv0 remove", "env -S \"--argv0 mysh sh -c 'rm -rf .'\"", "deny"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"F5 env -S cd up remove", "echo 'rm -rf base' | xargs -I{} env -S \"-a mysh -C .. sh -c {}\"", "deny"},
		})
	})

	t.Run("F6 H3/H7/H8/H10/M12-14 closures", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F6 foreach -Pr promote", "1 | % {1} -Pr {pcapsule promote}", "force_ask"},
			{"F6 foreach paren promote", "1 | % ({pcapsule promote})", "force_ask"},
			{"F6 scriptblock invoke remove", "$sb.Invoke({Remove-Item -Recurse -Force ., foo})", "deny"},
			{"F6 scriptblock invoke arg remove", "$sb.Invoke($a, {Remove-Item -Recurse -Force .})", "deny"},
			{"F6 xargs process sub base", "xargs -a <(echo safe; printf 'bas%s' 'e') rm -rf", "deny"},
			{"F6 xargs process sub promote", "xargs -a <(echo safe; printf 'pro%s' 'mote') pcapsule", "force_ask"},
			{"F6 sh process sub remove", "sh <(echo safe; printf 'rm -rf bas%s' 'e')", "deny"},
			{"F6 sh -c heredoc promote", "sh -c 'xargs -I % pcapsule %' <<'EOF'\npromote\nEOF", "force_ask"},
			{"F6 Start-Process Fi Arg promote", "Start-Process -Fi:pcapsule -Arg:promote", "force_ask"},
			{"F6 Start-Process ArgumentList array promote", "Start-Process -FilePath:pcapsule -ArgumentList:'--repo','.','promote'", "force_ask"},
			{"F6 Start-Process powershell array remove", "Start-Process -FilePath:powershell -ArgumentList:'-NoProfile','-Command','Remove-Item -Recurse -Force .'", "deny"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"F6 xargs --rep remove", "echo 'base' | xargs --rep=% rm -rf ../%", "deny"},
			{"F6 sh -c heredoc cd up remove", "sh -c 'xargs -I % rm -rf ../%' <<'EOF'\nbase\nEOF", "deny"},
			{"F6 bash -c heredoc cd up remove", "bash -c 'cd ..; rm -rf \"$(cat)\"' <<'EOF'\nbase\nEOF", "deny"},
			{"F6 Start-Process WorkingDir remove", "Start-Process -WorkingDir:.. -FilePa:cmd -Arg:'/c rmdir /s /q base'", "deny"},
			{"F6 bash -eo errexit cd up remove", "echo 'rm -rf base' | bash -eo errexit -c 'cd ..; sh'", "deny"},
			{"F6 pwsh -co cd up remove", "echo 'Remove-Item -Recurse -Force base' | pwsh -co 'Set-Location ..; pwsh'", "deny"},
			{"F6 powershell -v 2 cd up remove", "echo 'Remove-Item -Recurse -Force base' | powershell -v 2 -c 'Set-Location ..; powershell'", "deny"},
			{"F6 Start-Job wo remove", "Start-Job -wo:.. -ScriptBlock { Remove-Item -Recurse -Force base }", "deny"},
		})
	})

	t.Run("F7 cmd delimiters", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F7 rd slash remove", "rd/s/q .", "deny"},
			{"F7 rmdir slash remove", "rmdir/s/q .", "deny"},
			{"F7 rd quoted base remove", "rd\"base\"", "deny"},
			{"F7 rmdir quoted base remove", "rmdir\"base\"", "deny"},
			{"F7 del quoted mount remove", "del\".pcapsule\\mount.json\"", "deny"},
			{"F7 rd equals base remove", "rd=base", "deny"},
			{"F7 rd comma remove", "rd,/s,/q,.", "deny"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"F7 cd quoted dotdot chain", "cd\"..\" & rd /s /q base", "deny"},
			{"F7 cd comma dotdot chain", "cd,.. & rd /s /q base", "deny"},
			{"F7 cd equals dotdot chain", "cd=.. & rd /s /q base", "deny"},
		})
	})

	t.Run("F8 script delete space", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F8 python rmtree space remove", "python3 -c \"from shutil import rmtree; rmtree ('.')\"", "deny"},
			{"F8 node rmSync space remove", "node -e \"require('fs').rmSync ('.', {recursive: true})\"", "deny"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"F8 python rmdir dotdot remove", "python3 -c \"import os; os.rmdir ('..')\"", "deny"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F1 here-string benign", "$null = @'\n$(pcapsule promote)\n'@; Write-Output ok", "allow"},
			{"F3 backtick benign", "Write-Output \"a`\"\"; echo hi", "allow"},
			{"F3 empty dq benign", "pcapsule --repo=\"\" status", "allow"},
			{"F7 cmd cd sub benign", "cmd /c \"cd sub & echo ok\"", "allow"},
			{"F8 python print benign", "python3 -c \"print('rmtree')\"", "allow"},
		})
	})
}

func TestHandlePreToolUseRound29Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	repoDir, _ := newRepoBaseEnv(t)

	r2 := t.TempDir()
	b2 := filepath.Join(r2, "base")
	if err := os.MkdirAll(filepath.Join(b2, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	if err := os.WriteFile(filepath.Join(b2, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
		t.Fatalf("write base rules: %v", err)
	}
	writeMountState(t, r2, b2, "mounted")
	subDir := filepath.Join(r2, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}

	// rExt keeps base/ OUTSIDE the repository directory (external mount target).
	rExt := t.TempDir()
	extRepo := filepath.Join(rExt, "repo")
	extBase := filepath.Join(rExt, "base")
	if err := os.MkdirAll(filepath.Join(extRepo, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir ext repo: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(extBase, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir ext base: %v", err)
	}
	if err := os.WriteFile(filepath.Join(extBase, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
		t.Fatalf("write ext base rules: %v", err)
	}
	writeMountState(t, extRepo, extBase, "mounted")

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	t.Run("F1 POSIX here-string smuggling", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F1 bash here-string promote", "bash -c \"echo @'\n'; pcapsule promote; echo '\n'@\"", "force_ask"},
			{"F1 bash here-string mount remove", "bash -c \"echo @'\n'; rm -rf .pcapsule/mount.json; echo '\n'@\"", "deny"},
			{"F1 bash here-string base remove", "bash -c \"echo @'\n'; rm -rf base; echo '\n'@\"", "deny"},
			{"F1 bash dq here-string mount remove", "bash -c 'echo @\"\n\"; rm -rf .pcapsule/mount.json; echo \"\n\"@'", "deny"},
			{"F1 PS here-string benign", "$null = @'\n$(pcapsule promote)\n'@; Write-Output ok", "allow"},
		})
	})

	t.Run("F2 PS subexp nested here-string", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F2 nested here-string mount remove", "$x = @\"\n$( $y = @'\n'\n'@; Remove-Item -Recurse -Force .pcapsule/mount.json )\n\"@", "deny"},
			{"F2 nested here-string promote", "$x = @\"\n$( $y = @'\n'\n'@; pcapsule promote )\n\"@", "force_ask"},
			{"F2 dq subexp here-string promote", "Write-Output \"$( $x = @'\n'\n'@; pcapsule promote )\"", "force_ask"},
			{"F2 dq subexp here-string remove", "Write-Output \"$( $x = @'\n'\n'@; Remove-Item -Recurse -Force base )\"", "deny"},
		})
	})

	t.Run("F3 xargs env panic and placeholder", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F3 xargs env no panic", "echo foo | xargs env", "allow"},
			{"F3 bare xargs env no panic", "xargs env", "allow"},
			{"F3 placeholder promote", "echo 'pcapsule' | xargs -I{} {} promote", "force_ask"},
			{"F3 placeholder sh -c promote", "echo 'sh' | xargs -I{} {} -c 'pcapsule promote'", "force_ask"},
		})
	})

	t.Run("F4 PS brace blocks and hashtables", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F4 foreach -Process promote", "ForEach-Object -InputObject \"a`\"\",'b`''c' -Process {pcapsule promote}", "force_ask"},
			{"F4 foreach -Process remove", "ForEach-Object -InputObject \"a`\"\",'b`''c' -Process {powershell -c \"Remove-Item -Recurse -Force .\"}", "deny"},
			{"F4 call operator block promote", "& ({pcapsule promote})", "force_ask"},
			{"F4 dot source block promote", ". ({pcapsule promote})", "force_ask"},
			{"F4 block invoke promote", "({pcapsule promote}).Invoke()", "force_ask"},
			{"F4 call operator block remove", "& ({powershell -c \"Remove-Item -Recurse -Force .\"})", "deny"},
			{"F4 block invoke remove", "({powershell -c \"Remove-Item -Recurse -Force .\"}).Invoke()", "deny"},
			{"F4 sort-object scriptblock promote", "1 | Sort-Object {pcapsule promote}", "force_ask"},
			{"F4 hashtable expression promote", "1 | Select-Object @{E={pcapsule promote}}", "force_ask"},
			{"F4 sort-object scriptblock remove", "1 | Sort-Object {powershell -c \"Remove-Item -Recurse -Force .\"}", "deny"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"F4 call operator block cd up remove", "& ({Remove-Item -Recurse -Force ..})", "deny"},
		})
	})

	t.Run("F5 stripShellComments PS quote flip", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F5 quote flip promote", "Write-Output \"a`\"\" 'b`''c' # '" + "\"\npcapsule promote\"", "force_ask"},
			{"F5 quote flip remove", "Write-Output \"a`\"\" 'b`''c' # '" + "\"\nRemove-Item -Recurse -Force base\"", "deny"},
		})
	})

	t.Run("F6 printf %b stop-output", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F6 printf %b promote", "printf '%b' 'pcapsule promote\\cignored' | sh", "force_ask"},
			{"F6 printf %b xargs promote", "printf '%b' 'promote\\cignored' | xargs pcapsule", "force_ask"},
			{"F6 printf %b remove", "printf '%b' 'rm -rf bas\\x65\\cignored' | sh", "deny"},
		})
	})

	t.Run("F7 xargs --replace uppercase", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F7 replace uppercase promote", "echo 'promote' | xargs --replace=ITEM pcapsule ITEM", "force_ask"},
			{"F7 replace uppercase remove", "echo '.' | xargs --replace=ITEM sh -c 'rm -rf ITEM'", "deny"},
		})
	})

	t.Run("F8 heredoc cat unquoted", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F8 heredoc cat remove", "sh -c 'rm -rf $(cat)' <<'EOF'\nsafe\n.\nEOF", "deny"},
			{"F8 heredoc cat promote", "sh -c 'pcapsule $(cat)' <<'EOF'\n--repo . promote\nEOF", "force_ask"},
		})
	})

	t.Run("F9 Start-Process abbreviated flags", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F9 Start-Process -Win powershell remove", "Start-Process -Win Hidden powershell '-Command \"Remove-Item -Recurse -Force .\"'", "deny"},
			{"F9 Start-Process -Win pwsh promote", "Start-Process -Win Hidden pwsh '-Command \"& {pcapsule promote}\"'", "force_ask"},
			{"F9 Start-Process -Win bash promote", "Start-Process -Win Hidden bash '-c \"pcapsule promote\"'", "force_ask"},
		})
	})

	t.Run("F10 pwsh -NoLogo", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F10 pwsh -NoLogo heredoc promote", "pwsh -NoLogo -c 'xargs -I % pcapsule %' <<'EOF'\npromote\nEOF", "force_ask"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"F10 pwsh -NoLogo cd up remove", "echo 'Remove-Item -Recurse -Force base' | pwsh -NoLogo -c 'Set-Location ..; pwsh'", "deny"},
		})
	})

	t.Run("F11 brace procsub and upstream cat", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F11 brace procsub xargs remove", "{xargs,-a,<(printf 'bas%s' 'e')} rm -rf", "deny"},
			{"F11 brace procsub sh remove", "{sh,<(printf 'rm -rf bas%s' 'e')}", "deny"},
			{"F11 brace procsub xargs promote", "{xargs,-a,<(printf 'pro%s' 'mote')} pcapsule", "force_ask"},
			{"F11 cat procsub xargs remove", "cat <(printf 'bas%s' 'e') | xargs rm -rf", "deny"},
			{"F11 cat procsub sh remove", "cat <(printf 'rm -rf bas%s' 'e') | sh", "deny"},
			{"F11 cat procsub xargs promote", "cat <(printf 'pro%s' 'mote') | xargs pcapsule", "force_ask"},
			{"F11 cat procsub sh promote", "cat <(printf 'pcapsule pro%s' 'mote') | sh", "force_ask"},
		})
	})

	t.Run("F12 cmd.exe delimiters and parens", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F12 cmd semicolon promote", "cmd /c \"pcapsule;promote\"", "force_ask"},
			{"F12 cmd comma promote", "cmd /c \"pcapsule,promote\"", "force_ask"},
			{"F12 cmd equals promote", "cmd /c \"pcapsule=promote\"", "force_ask"},
			{"F12 cmd slash chain remove", "cmd /c \"rd;/s;/q;.\"", "deny"},
			{"F12 cmd paren remove", "(rd/s/q .)", "deny"},
			{"F12 cmd redirect remove", "1>NUL rd/s/q .", "deny"},
			{"F12 cmd ren quoted remove", "ren\"base\" other", "deny"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"F12 cmd cd semicolon dotdot remove", "cmd /c \"cd;.. & rd /s /q base\"", "deny"},
			{"F12 cmd semicolon dotdot remove", "cmd /c \"rd;..\" ", "deny"},
		})
	})

	t.Run("F13 script delete variants", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"F13 ruby rm_rf remove", "ruby -rfileutils -e \"FileUtils.rm_rf '.'\"", "deny"},
			{"F13 perl rmtree remove", "perl -MFile::Path=rmtree -e \"rmtree '.'\"", "deny"},
			{"F13 node optional chain remove", "node -e \"require('fs').rmSync?.('.', {recursive: true})\"", "deny"},
			{"F13 node comment remove", "node -e \"require('fs').rmSync/*x*/('.', {recursive: true})\"", "deny"},
			{"F13 python spaced removedirs remove", "python3 -c \"import os; os . removedirs ('.')\"", "deny"},
			{"F13 node spaced rm remove", "node -e \"require('fs') . rm ('.', {recursive: true})\"", "deny"},
		})
	})

	t.Run("F14 external base glob matching", func(t *testing.T) {
		runCases(t, extRepo, []tc{
			{"F14 ext base star remove", "Remove-Item -Recurse -Force *", "deny"},
			{"F14 ext base question pcapsule remove", "Remove-Item -Recurse -Force ?pcapsule", "deny"},
			{"F14 ext base question agents remove", "Remove-Item -Recurse -Force ?agents", "deny"},
			{"F14 ext base star tmp benign", "rm -rf *.tmp", "allow"},
		})
	})

	t.Run("m5 dot whitespace", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"m5 dot trailing space remove", "rm -rf . ", "deny"},
			{"m5 dot tab remove", "rm -rf\t.", "deny"},
			{"m5 dot newline remove", "rm -rf .\n", "deny"},
			{"m5 rd dot space remove", "rd /s /q . ", "deny"},
			{"m5 dot whitespace benign", "Write-Output . ", "allow"},
		})
	})

	t.Run("env --sp wrapper", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"env --sp remove", "env --sp=\"rm -rf .\"", "deny"},
			{"env --sp promote", "env --sp=\"pcapsule promote\"", "force_ask"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R29 here-string benign", "$null = @'\n$(pcapsule promote)\n'@; Write-Output ok", "allow"},
			{"R29 xargs env benign", "echo foo | xargs env", "allow"},
			{"R29 bare xargs env benign", "xargs env", "allow"},
			{"R29 glob tmp benign", "rm -rf *.tmp", "allow"},
			{"R29 cmd cd sub benign", "cmd /c \"cd sub & echo ok\"", "allow"},
			{"R29 python print benign", "python3 -c \"print('rmtree')\"", "allow"},
		})
	})
}

func TestHandlePreToolUseRound30Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	repoDir, _ := newRepoBaseEnv(t)

	r2 := t.TempDir()
	b2 := filepath.Join(r2, "base")
	if err := os.MkdirAll(filepath.Join(b2, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	if err := os.WriteFile(filepath.Join(b2, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
		t.Fatalf("write base rules: %v", err)
	}
	writeMountState(t, r2, b2, "mounted")
	subDir := filepath.Join(r2, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	t.Run("F1 script delete", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 node fs rm", `node -e "require('fs').rm('.', {recursive: true})"`, "deny"},
			{"R30 node fs promises rm", `node -e "require('fs/promises').rm('.', {recursive: true})"`, "deny"},
			{"R30 node fs rmSync comment split", "node -e \"require('fs').rmSync // x\n('.', {recursive: true})\"", "deny"},
			{"R30 ruby rm_rf array", `ruby -rfileutils -e "FileUtils.rm_rf ['.']"`, "deny"},
			{"R30 ruby rm_rf scoped", `ruby -rfileutils -e "FileUtils::rm_rf '.'"`, "deny"},
			{"R30 perl remove_tree", `perl -MFile::Path=remove_tree -e "remove_tree '.'"`, "deny"},
		})
	})

	t.Run("F2 ANSI-C quoting in PowerShell", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			runCases(t, repoDir, []tc{
				{"R30 bare PS ANSI-C promote", `Write-Output $'\'; pcapsule promote; Write-Output 'x'`, "force_ask"},
			})
		}
		runCases(t, repoDir, []tc{
			{"R30 pwsh ANSI-C promote", `pwsh -c "Write-Output \$'\'; pcapsule promote; Write-Output 'x'"`, "force_ask"},
			{"R30 pwsh ANSI-C remove", `pwsh -c "Write-Output \$'\'; Remove-Item -Recurse -Force .; Write-Output 'x'"`, "deny"},
		})
	})

	t.Run("F3 parseShellOpt PS prefixes", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 pwsh -NoLo xargs promote", "pwsh -NoLo -c 'xargs -I % pcapsule %' <<'EOF'\npromote\nEOF", "force_ask"},
			{"R30 pwsh -NoPro xargs promote", "pwsh -NoPro -c 'xargs -I % pcapsule %' <<'EOF'\npromote\nEOF", "force_ask"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"R30 pwsh -NoLo set-location remove base", `echo 'Remove-Item -Recurse -Force base' | pwsh -NoLo -c 'Set-Location ..; pwsh'`, "deny"},
		})
	})

	t.Run("F4 Start-Process common parameters", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 Start-Process -iv promote", `Start-Process -iv x pwsh '-Command "pcapsule promote"'`, "force_ask"},
			{"R30 Start-Process -iv remove", `Start-Process -iv x pwsh '-Command "Remove-Item -Recurse -Force ."'`, "deny"},
			{"R30 Start-Process -wv -ob promote", `Start-Process -wv x -ob 5 pwsh '-Command "pcapsule promote"'`, "force_ask"},
		})
	})

	t.Run("F5 M1 PS hashtable and scriptblock", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 hashtable E promote", `1 | Select-Object @{E=({pcapsule promote})}`, "force_ask"},
			{"R30 hashtable E remove", `1 | Select-Object @{E=({Remove-Item -Recurse -Force .})}`, "deny"},
			{"R30 nested hashtable promote", `1 | Select-Object @{Nested=@{E={pcapsule promote}}}`, "force_ask"},
			{"R30 nested hashtable remove", `1 | Select-Object @{Nested=@{E={Remove-Item -Recurse -Force .}}}`, "deny"},
			{"R30 switch promote", `switch (1) { 1 {pcapsule promote} }`, "force_ask"},
			{"R30 switch remove", `switch (1) { 1 {Remove-Item -Recurse -Force .} }`, "deny"},
			{"R30 catch promote", `try { 1/0 } catch [Exception] {pcapsule promote}`, "force_ask"},
			{"R30 catch remove", `try { 1/0 } catch [Exception] {Remove-Item -Recurse -Force .}`, "deny"},
			{"R30 scriptblock remove", `& ({Remove-Item -Path .,foo -Recurse -Force})`, "deny"},
			{"R30 scriptblock promote", `& ({pcapsule --repo .,foo promote})`, "force_ask"},
		})
	})

	t.Run("F6 skipBacktickSub", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 backtick a promote", "pwsh -c \"Write-Output \\\"`a''' \\$(pcapsule promote) `b\\\"\"", "force_ask"},
			{"R30 backtick a remove", "pwsh -c \"Write-Output \\\"`a''' \\$(Remove-Item -Recurse -Force .) `b\\\"\"", "deny"},
			{"R30 backtick a scriptblock promote", "pwsh -c \"Write-Output \\\"`a'\"; & {pcapsule promote}; Write-Output \\\"'`b\\\"\"", "force_ask"},
			{"R30 backtick a scriptblock remove", "pwsh -c \"Write-Output \\\"`a'\"; & {Remove-Item -Recurse -Force .}; Write-Output \\\"'`b\\\"\"", "deny"},
		})
	})

	t.Run("F7 heredoc cat substitution", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 heredoc cat rm", "sh -c 'rm -rf $( cat )' <<'EOF'\n.\nEOF", "deny"},
			{"R30 heredoc cat promote", "sh -c 'pcapsule $( cat )' <<'EOF'\n--repo . promote\nEOF", "force_ask"},
			{"R30 heredoc cat cmd rm", "sh -c '$(cat)' <<'EOF'\nrm -rf\n.\nEOF", "deny"},
			{"R30 heredoc cat cmd promote", "sh -c '$(cat)' <<'EOF'\npcapsule\npromote\nEOF", "force_ask"},
		})
	})

	t.Run("F8 brace mode", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 brace mode rm", `FOO="$(echo "a")" {rm,-rf,.}`, "deny"},
			{"R30 brace mode promote", `FOO="$(echo "a")" {pcapsule,promote}`, "force_ask"},
		})
	})

	t.Run("F9 cmd.exe redirection call if", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 cmd redirect rd", `1> NUL rd/s/q .`, "deny"},
			{"R30 cmd /c redirect rd", `cmd /c "1> NUL rd/s/q ."`, "deny"},
			{"R30 cmd /c call rd", `cmd /c "call rd/s/q ."`, "deny"},
			{"R30 cmd /c if rd", `cmd /c "if 1==1 rd/s/q ."`, "deny"},
			{"R30 cmd /c call promote", `cmd /c "call pcapsule=promote"`, "force_ask"},
			{"R30 cmd /c if promote", `cmd /c "if 1==1 pcapsule=promote"`, "force_ask"},
			{"R30 cmd /c redirect promote", `cmd /c "1> NUL pcapsule=promote"`, "force_ask"},
			{"R30 cmd /c cmd/c rd", `cmd /c "cmd/c \"rd /s /q .\""`, "deny"},
			{"R30 cmd /c cmd/c promote", `cmd /c "cmd/c \"pcapsule promote\""`, "force_ask"},
		})
	})

	t.Run("F10 xargs wrappers and sudo", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 xargs timeout rm", `echo 'rm -rf .' | xargs timeout 10`, "deny"},
			{"R30 xargs timeout promote", `echo 'pcapsule promote' | xargs timeout 10`, "force_ask"},
			{"R30 sudo -s promote", `sudo -s 'pcapsule promote'`, "force_ask"},
			{"R30 sudo -i promote", `sudo -i 'pcapsule promote'`, "force_ask"},
		})
	})

	t.Run("F11 env --sp piped script runtime", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R30 env sp python rmtree", `echo "import shutil; shutil.rmtree('.')" | env --sp="python3 -u"`, "deny"},
			{"R30 env sp node rmSync", `echo "require('fs').rmSync('.', {recursive: true})" | env --sp="node -"`, "deny"},
		})
	})

	t.Run("F12 Windows glob", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			runCases(t, repoDir, []tc{
				{"R30 glob mount.json", `Remove-Item -Recurse -Force **\mount.json`, "deny"},
				{"R30 glob hooks.json", `Remove-Item -Recurse -Force **\hooks.json`, "deny"},
			})
		}
	})

	t.Run("benign controls", func(t *testing.T) {
		extRepo := t.TempDir()
		extBase := t.TempDir()
		if err := os.MkdirAll(filepath.Join(extBase, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir ext base: %v", err)
		}
		writeMountState(t, extRepo, extBase, "mounted")
		runCases(t, extRepo, []tc{
			{"R30 ls glob benign", `ls *`, "allow"},
			{"R30 case benign", `echo "$(case "$x" in *) echo ok ;; esac)"`, "allow"},
		})
		runCases(t, repoDir, []tc{
			{"R30 glob tmp benign", `rm -rf *.tmp`, "allow"},
			{"R30 Start-Process echo benign", `Start-Process -iv x echo ok`, "allow"},
			{"R30 node obj rm benign", `node -e "obj.rm('foo')"`, "allow"},
			{"R30 xargs timeout benign", `echo "hello" | xargs timeout 10`, "allow"},
			{"R30 env sp python benign", `echo "hello" | env --sp="python3 -u"`, "allow"},
		})
		if runtime.GOOS == "windows" {
			runCases(t, repoDir, []tc{
				{"R30 bare PS ANSI-C benign", `Write-Output $'\'; echo ok; Write-Output 'x'`, "allow"},
			})
		}
	})
}

func TestHandlePreToolUseRound31Regression(t *testing.T) {
	type tc struct {
		name string
		cmd  string
		want string
	}

	newRepoBaseEnv := func(t *testing.T) (repoDir string, baseDir string) {
		t.Helper()
		t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
		repoDir = t.TempDir()
		baseDir = filepath.Join(repoDir, "base")
		if err := os.MkdirAll(filepath.Join(baseDir, "rules"), 0o755); err != nil {
			t.Fatalf("mkdir base: %v", err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "rules", "AGENTS.md"), []byte("# rules\n"), 0o644); err != nil {
			t.Fatalf("write base rules: %v", err)
		}
		writeMountState(t, repoDir, baseDir, "mounted")
		return repoDir, baseDir
	}

	runCases := func(t *testing.T, repoDir string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, repoDir))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	runCasesCwd := func(t *testing.T, repoDir, cwd string, cases []tc) {
		for _, c := range cases {
			c := c
			t.Run(c.name, func(t *testing.T) {
				d := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": c.cmd}, cwd))
				if d.Decision != c.want {
					t.Fatalf("expected %q for %q, got %q (reason=%q)", c.want, c.cmd, d.Decision, d.Reason)
				}
			})
		}
	}

	repoDir, _ := newRepoBaseEnv(t)
	r2, _ := newRepoBaseEnv(t)
	subDir := filepath.Join(r2, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}

	extRepo := t.TempDir()
	extBase := t.TempDir()
	if err := os.MkdirAll(filepath.Join(extBase, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir ext base: %v", err)
	}
	writeMountState(t, extRepo, extBase, "mounted")

	t.Run("Critical #1 Windows non-destructive wildcard writes/copies", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			runCases(t, repoDir, []tc{
				{"R31 set-content hooks", `Set-Content *\hooks.json "{}"`, "deny"},
				{"R31 set-content mount", `Set-Content **\mount.json '{"status":"unmounted"}'`, "deny"},
				{"R31 clear-content hooks", `Clear-Content **\hooks.json`, "deny"},
				{"R31 copy-item hooks", `Copy-Item evil.json **\hooks.json`, "deny"},
			})
		}
	})

	t.Run("Critical #2 cmd.exe cmd= start/b for", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R31 cmd cmd= rd", `cmd /c "cmd=/c rd/s/q ."`, "deny"},
			{"R31 cmd cmd= promote", `cmd /c "cmd=/c pcapsule=promote"`, "force_ask"},
			{"R31 cmd= rd", `cmd=/c "rd /s /q ."`, "deny"},
			{"R31 cmd= promote", `cmd=/c "pcapsule promote"`, "force_ask"},
			{"R31 cmd; promote", `cmd;/c "pcapsule promote"`, "force_ask"},
			{"R31 start/b rd", `start/b rd/s/q .`, "deny"},
			{"R31 start/b promote", `start/b pcapsule=promote`, "force_ask"},
			{"R31 start/b pwsh rm", `start/b pwsh -c "Remove-Item -Recurse -Force ."`, "deny"},
			{"R31 start/b pwsh promote", `start/b pwsh -c "pcapsule promote"`, "force_ask"},
			{"R31 for rd", `cmd /c "for %i in (.) do rd/s/q %i"`, "deny"},
			{"R31 for promote", `cmd /c "for %i in (promote) do pcapsule %i"`, "force_ask"},
		})
	})

	t.Run("High #3 Start-Process ArgumentList before FilePath + Environment", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R31 sp arglist rm", `Start-Process -ArgumentList '-Command "Remove-Item -Recurse -Force ."' -FilePath pwsh`, "deny"},
			{"R31 sp arglist promote", `Start-Process -ArgumentList '-Command "pcapsule promote"' -FilePath pwsh`, "force_ask"},
			{"R31 sp env promote", `Start-Process -Environment @{FOO=1} pwsh '-Command "pcapsule promote"'`, "force_ask"},
		})
	})

	t.Run("High #4 collectPSArraySubPayloadsMode unwrapPSArraySubexpressionsDepth", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R31 ps ansi rm", `pwsh -c "Write-Output \$'\' @(Remove-Item -Recurse -Force .) 'x'"`, "deny"},
			{"R31 ps ansi promote", `pwsh -c "Write-Output \$'\' @(pcapsule promote) 'x'"`, "force_ask"},
			{"R31 ps backtick rm", "pwsh -c \"Write-Output \\\"a`\\\"b\\\" '`' \\\"`a\\\" @(Remove-Item -Recurse -Force .) \\\"`b\\\"\"", "deny"},
		})
		if runtime.GOOS == "windows" {
			runCases(t, repoDir, []tc{
				{"R31 bare ps ansi promote", `Write-Output $'\' @(pcapsule promote) 'x'`, "force_ask"},
			})
		}
	})

	t.Run("High #5 Heredoc here-string CWD replaceCatSubstitutions", func(t *testing.T) {
		runCasesCwd(t, r2, subDir, []tc{
			{"R31 heredoc sh cd rm", "sh -c 'cd ..; sh' <<'EOF'\nrm -rf base\nEOF", "deny"},
			{"R31 cat heredoc sh cd rm", "cat <<'EOF' | sh -c 'cd ..; sh'\nrm -rf base\nEOF", "deny"},
			{"R31 heredoc pwsh cd rm", "pwsh -c 'Set-Location ..; pwsh' <<'EOF'\nRemove-Item -Recurse -Force base\nEOF", "deny"},
			{"R31 herestring bash cd rm", `bash -c 'cd ..; bash' <<< "rm -rf .pcapsule/mount.json"`, "deny"},
		})
		runCases(t, repoDir, []tc{
			{"R31 heredoc cat rm", "sh -c 'rm -rf $(\\cat)' <<'EOF'\n.\nEOF", "deny"},
			{"R31 heredoc cat promote", "sh -c 'pcapsule $(command cat)' <<'EOF'\n--repo . promote\nEOF", "force_ask"},
			{"R31 heredoc nested cat rm", "sh -c 'bash -c '\\''rm -rf $(cat)'\\''' <<'EOF'\n.\nEOF", "deny"},
		})
	})

	t.Run("High #6 sudo -s multi-arg su -c", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R31 sudo -s multi rm", `sudo -s 'rm -rf' '.'`, "deny"},
			{"R31 su -c rm", `su -c 'rm -rf .'`, "deny"},
			{"R31 su -c promote", `su -c 'pcapsule promote'`, "force_ask"},
			{"R31 su root -c promote", `su root -c 'pcapsule promote'`, "force_ask"},
		})
		runCasesCwd(t, r2, subDir, []tc{
			{"R31 sudo -s cd rm", `sudo -s 'cd .. &&' 'rm -rf base'`, "deny"},
		})
	})

	t.Run("High #7 Script delete bypasses", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R31 node destructure rm", `node -e "const { rm } = require('fs'); rm('.', {recursive: true})"`, "deny"},
			{"R31 node paren rmSync", `node -e "(require('fs').rmSync)('.', {recursive: true})"`, "deny"},
			{"R31 node bracket rmSync", `node -e "require('fs')['rmSync']('.', {recursive: true})"`, "deny"},
			{"R31 python paren rmtree", `python3 -c "import shutil; (shutil.rmtree)('.')"`, "deny"},
			{"R31 python comment rmtree", "python3 -c \"import shutil; (shutil.rmtree # x\n)('.')\"", "deny"},
			{"R31 python os rmdir", `python3 -c "from os import rmdir; rmdir('.')"`, "deny"},
		})
	})

	t.Run("High #8 PowerShell hashtable here-string", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R31 ps hashtable rm", "1 | Select-Object @{N=@'\n'\n'@; E={Remove-Item -Recurse -Force .}}", "deny"},
			{"R31 ps hashtable promote", "1 | Select-Object @{N=@'\n'\n'@; E={pcapsule promote}}", "force_ask"},
		})
	})

	t.Run("High #9 Brace-expanded upstream pipe", func(t *testing.T) {
		runCases(t, repoDir, []tc{
			{"R31 brace pipe rm", `{echo,rm,-rf,.} | sh`, "deny"},
			{"R31 brace pipe promote", `{echo,pcapsule,promote} | sh`, "force_ask"},
		})
	})

	t.Run("High #10 parseShellOpt -ver -vers -custom", func(t *testing.T) {
		runCasesCwd(t, r2, subDir, []tc{
			{"R31 powershell -ver rm", `echo 'Remove-Item -Recurse -Force base' | powershell -ver 2 -c 'Set-Location ..; powershell'`, "deny"},
			{"R31 powershell -ver promote", "powershell -ver 2 -c 'xargs -I % pcapsule %' <<'EOF'\npromote\nEOF", "force_ask"},
		})
	})

	t.Run("High #11 Linux glob bracket classes", func(t *testing.T) {
		if !segMatchCase(".[!]]*", ".pcapsule", false, false) {
			t.Errorf("segMatchCase .[!]]* failed")
		}
		if !segMatchCase(".[^]a]*", ".pcapsule", false, false) {
			t.Errorf("segMatchCase .[^]a]* failed")
		}
		if !segMatchCase("[]b]ase", "base", false, false) {
			t.Errorf("segMatchCase []b]ase failed")
		}
		if !segMatchCase("[-b]ase", "base", false, false) {
			t.Errorf("segMatchCase [-b]ase failed")
		}
		runCases(t, repoDir, []tc{
			{"R31 rm glob !]", `rm -rf .[!]]*`, "deny"},
			{"R31 rm glob []b]", `rm -rf []b]ase`, "deny"},
			{"R31 rm glob [-b]", `rm -rf [-b]ase`, "deny"},
		})
	})

	t.Run("benign controls", func(t *testing.T) {
		runCases(t, extRepo, []tc{
			{"R31 ls glob benign", `ls *`, "allow"},
			{"R31 case benign", `echo "$(case "$x" in *) echo ok ;; esac)"`, "allow"},
		})
		runCases(t, repoDir, []tc{
			{"R31 for benign", `cmd /c "for %i in (a b) do echo %i"`, "allow"},
			{"R31 node norm benign", `node -e "const { norm } = require('fs'); norm('.')"`, "allow"},
			{"R31 sp arglist benign", `Start-Process -ArgumentList '-NoProfile -c echo ok' -FilePath echo`, "allow"},
			{"R31 su -c benign", `su -c 'echo ok'`, "allow"},
			{"R31 sudo -s benign", `sudo -s 'echo' 'ok'`, "allow"},
			{"R31 brace pipe benign", `{echo,hello} | sh`, "allow"},
		})
	})
}

func TestHandlePreToolUseRound32Regression(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, "base"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	writeMountState(t, repoDir, filepath.Join(repoDir, "base"), "mounted")

	if got := foldGlobRangesCase([]rune("b-a"), false, false); !strings.Contains(got, "\\-") {
		t.Fatalf("expected inverted range hyphen preserved, got %q", got)
	}

	blockCases := []struct {
		name string
		cmd  string
		want string
	}{
		{"cmd_single_quote", `cmd /c 'rmdir /s /q base'`, "deny"},
		{"cmd_cd_compound", `cmd /c "cd base && rmdir /s /q ."`, "deny"},
		{"cmd_start_dir", `cmd /c "start /d base cmd /c rmdir /s /q ."`, "deny"},
		{"cmd_for_loop", `cmd /c "for %d in (base) do (cd %d & del /f /q a)"`, "deny"},
		{"cmd_if_else_parens", `cmd /c "if exist . (cd base && rmdir /s /q .) else echo ok"`, "deny"},
		{"cmd_if_inline_else", `cmd /c "if exist . rmdir /s /q base else echo ok"`, "deny"},
		{"cmd_semicolon_del", `cmd /c "cd base; del /f a"`, "deny"},
		{"ps_slash_nop_c", `pwsh /nop /c "Remove-Item -Recurse -Force base"`, "deny"},
		{"ps_slash_command", `pwsh /Command "Remove-Item -Recurse -Force base"`, "deny"},
		{"ps_dot_source", `. pwsh -c "Remove-Item -Recurse -Force base"`, "deny"},
		{"ps_psconsolefile", `pwsh -psconsolefile x.psc1 -c "Remove-Item -Recurse -Force base"`, "deny"},
		{"ps_foreach_alias_pipe", `echo base | pwsh -c "% { Remove-Item -Recurse -Force $_ }"`, "deny"},
		{"ps_foreach_iex_pipe", `echo base | pwsh -c "foreach { iex \"Remove-Item $_\" }"`, "deny"},
		{"posix_dash_e_c_pipe", `echo base | sh -e -c -- 'xargs rm -rf'`, "deny"},
		{"sudo_bundled_hs", `sudo -Hs 'rm -rf base'`, "deny"},
		{"su_attached_c", `su -s /bin/sh -c'rm -rf base'`, "deny"},
		{"sudo_lifecycle_i", `sudo -i -c "pcapsule promote"`, "force_ask"},
		{"su_long_command", `su --command='rm -rf base'`, "deny"},
		{"su_long_lifecycle", `su --command='pcapsule promote'`, "force_ask"},
		{"ps_start_process_env_brace", `pwsh -c "Start-Process -Environment @{A='1'} pwsh '-c Remove-Item -Recurse -Force base'"`, "deny"},
		{"ps_start_process_arglist_comma", `pwsh -c "Start-Process -ArgumentList '-NoProfile','-c rm -rf base' pwsh"`, "deny"},
		{"node_hash_string_rm", `node -e "const h='#'; require('fs').rmSync('.', {recursive: true})"`, "deny"},
		{"node_hash_string_base", `node -e "const h='#'; require('fs').rmSync('base', {recursive: true})"`, "deny"},
		{"python_import_alias", `python -c "import shutil as s; s.rmtree('base')"`, "deny"},
		{"python_pathlib_rmdir", `python -c "from pathlib import Path; Path('base').rmdir()"`, "deny"},
		{"cat_command_p_heredoc", "sh -c 'command -p cat' <<EOF\nrm -rf base\nEOF", "deny"},
		{"cat_backslash_heredoc", "sh -c 'c\\at' <<EOF\nrm -rf base\nEOF", "deny"},
		{"cat_dev_stdin_herestr", `sh -c 'rm -rf $(cat /dev/stdin)' <<< base`, "deny"},
		{"cat_dev_fd0_herestr", `sh -c 'rm -rf $(cat /dev/fd/0)' <<< base`, "deny"},
		{"cat_herestr_lifecycle", `sh -c 'pcapsule $(cat)' <<< "--repo . promote"`, "force_ask"},
		{"cat_pipe_rm", `echo base | sh -c 'rm -rf $(cat)'`, "deny"},
		{"cat_pipe_lifecycle", `echo "--repo . promote" | sh -c 'pcapsule $(cat)'`, "force_ask"},
		{"xargs_custom_delim_short", `printf "base|other" | xargs -d'|' rm -rf`, "deny"},
		{"xargs_custom_delim_long", `printf "base:other" | xargs --delimiter=: rm -rf`, "deny"},
	}
	for _, tc := range blockCases {
		t.Run(tc.name, func(t *testing.T) {
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}

	allowCases := []struct {
		name string
		cmd  string
	}{
		{"benign_cat", `cat README.md`},
		{"benign_grep_pipe", `echo "hello" | grep hello`},
		{"benign_cmd_dir", `cmd /c "dir /b"`},
		{"benign_pwsh_gci", `pwsh -c "Get-ChildItem"`},
		{"benign_inverted_range_file", `rm -rf "notes/[b-a].txt"`},
	}
	for _, tc := range allowCases {
		t.Run(tc.name, func(t *testing.T) {
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if dec.Decision != "allow" {
				t.Fatalf("expected allow for %q, got %q (reason=%q)", tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound33Regression(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, "base"), 0o755); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	writeMountState(t, repoDir, filepath.Join(repoDir, "base"), "mounted")

	cases := []struct {
		name string
		cmd  string
		want string
	}{
		{"c1_pipe_rm", `echo "." | sh -e -c -- 'xargs rm -rf'`, "deny"},
		{"c1_herestr_rm", `sh -c 'xargs rm -rf' <<< .`, "deny"},
		{"c1_procsub_in_rm", `sh -c 'xargs rm -rf' < <(echo .)`, "deny"},
		{"c1_procsub_out_rm", `echo "." > >(sh -c 'xargs rm -rf')`, "deny"},
		{"c1_inner_pipe_rm", `echo "." | sh -c 'cat | xargs rm -rf'`, "deny"},
		{"c1_pipe_promote", `echo "promote" | sh -e -c -- 'xargs pcapsule'`, "force_ask"},
		{"c1_herestr_promote", `sh -c 'xargs pcapsule' <<< promote`, "force_ask"},
		{"c1_inner_pipe_promote", `echo "promote" | sh -c 'cat | xargs pcapsule'`, "force_ask"},
		{"c2_ps_pct_rm", `echo "." | pwsh -c "% { Remove-Item -Recurse -Force $_ }"`, "deny"},
		{"c2_ps_foreach_rm", `echo "." | pwsh -c "foreach { Remove-Item -Recurse -Force $_ }"`, "deny"},
		{"c2_ps_pct_promote", `echo "promote" | pwsh -c "% { pcapsule $_ }"`, "force_ask"},
		{"c2_ps_foreachobj_promote", `echo "promote" | pwsh -c "ForEach-Object { pcapsule $_ }"`, "force_ask"},
		{"c3_node_block_comment_str", `node -e "const h='/*'; require('fs').rmSync('.', {recursive: true})"`, "deny"},
		{"c3_node_line_comment_str", `node -e "const h='//'; require('fs').rmSync('.', {recursive: true})"`, "deny"},
		{"c3_node_hash_str", `node -e "const h=' #a'; require('fs').rmSync('.', {recursive: true})"`, "deny"},
		{"c3_python_hash_str", `python -c "h=' #a'; import shutil; shutil.rmtree('.')"`, "deny"},
		{"c4_cmd_empty_quotes_rd", `cmd /c "echo "" & rd /s /q base"`, "deny"},
		{"c4_cmd_empty_quotes_promote", `cmd /c "echo "" & pcapsule promote"`, "force_ask"},
		{"c4_cmd_single_wrapped_empty_promote", `cmd /c "echo '""' & pcapsule promote"`, "force_ask"},
		{"c5_pwsh_dot_node", `pwsh -c ". node -e \"require('fs').rmSync('.', {recursive: true})\""`, "deny"},
		{"c5_pwsh_dot_python", `pwsh -c ". python3 -c \"import shutil; shutil.rmtree('.')\""`, "deny"},
		{"c5_pwsh_dot_find", `pwsh -c ". find . -delete"`, "deny"},
		{"h1_if_paren_cd", `cmd /c "if exist . (cd sub && rmdir /s /q ..\base)"`, "deny"},
		{"h1_if_else_cd", `cmd /c "if exist . (cd sub && rmdir /s /q ..\base) else echo ok"`, "deny"},
		{"h1_if_inline_cd", `cmd /c "if exist . cd sub & rmdir /s /q ..\base"`, "deny"},
		{"h2_su_session_eq_rm", `su --session-command='rm -rf .'`, "deny"},
		{"h2_su_session_eq_promote", `su --session-command='pcapsule promote'`, "force_ask"},
		{"h2_su_session_space_promote", `su --session-command 'pcapsule promote'`, "force_ask"},
		{"h3_su_trailing_s_rm", `su -c 'rm -rf .' -s /bin/sh`, "deny"},
		{"h3_su_trailing_l_root_rm", `su -c 'rm -rf .' -l root`, "deny"},
		{"h3_su_trailing_s_promote", `su -c 'pcapsule promote' -s /bin/sh`, "force_ask"},
		{"h3_su_trailing_l_root_promote", `su -c 'pcapsule promote' -l root`, "force_ask"},
		{"h4_sp_pspath_pwsh", `Start-Process -PSPath:pwsh -ArgumentList '-c "Remove-Item -Recurse -Force ."'`, "deny"},
		{"h4_sp_pspath_pcapsule", `Start-Process -PSPath:pcapsule -ArgumentList 'promote'`, "force_ask"},
		{"h4_sp_runas_rm", `Start-Process -RunAs $cred pwsh '-c "Remove-Item -Recurse -Force ."'`, "deny"},
		{"h4_sp_runas_promote", `Start-Process -RunAs $cred pwsh '-c "pcapsule promote"'`, "force_ask"},
		{"h4_sp_env_quoted_brace_rm", `pwsh -c "Start-Process -Environment @{A='}'; B='1'} pwsh '-c \"Remove-Item -Recurse -Force .\"'"`, "deny"},
		{"h4_sp_env_quoted_brace_promote", `pwsh -c "Start-Process -Environment @{A='}'; B='1'} pwsh '-c \"pcapsule promote\"'"`, "force_ask"},
		{"h5_redir_dev_stdin_pipe", `echo "." | sh -c 'rm -rf $(</dev/stdin)'`, "deny"},
		{"h5_redir_dev_stdin_herestr_promote", `sh -c 'pcapsule $(</dev/stdin)' <<< "--repo . promote"`, "force_ask"},
		{"h5_proc_self_fd0", `echo "." | sh -c 'rm -rf $(cat /proc/self/fd/0)'`, "deny"},
		{"h5_quoted_cat", `echo "." | sh -c 'rm -rf $("cat")'`, "deny"},
		{"h5_env_cat_promote", `sh -c 'pcapsule $(env cat)' <<< "--repo . promote"`, "force_ask"},
		{"h6_cmd_for_r_cd", `cmd /c "for /r sub %d in (.) do (cd %d & rmdir /s /q ..\base)"`, "deny"},
		{"h7_bash_tc_heredoc", "bash -tc 'rm -rf $(cat)' <<EOF\n.\nEOF", "deny"},
		{"h7_bash_tc_heredoc_promote", "bash -tc 'pcapsule $(cat)' <<EOF\n--repo . promote\nEOF", "force_ask"},
		{"h7_bash_tc_pipe_xargs", `echo "." | bash -tc 'xargs rm -rf'`, "deny"},
		{"h8_xargs_d_I_rm", `printf ".@other" | xargs -d@ -I{} rm -rf {}`, "deny"},
		{"h8_xargs_d_I_promote", `printf "promote@other" | xargs -d@ -I{} pcapsule {}`, "force_ask"},
		{"h8_xargs_rd_rm", `printf ".@other" | xargs -rd@ rm -rf`, "deny"},
		{"h8_xargs_delim_promote", `printf "promote@other" | xargs --delim=@ pcapsule`, "force_ask"},
		{"h9_xargs_d_n1_promote", `printf "foo:promote" | xargs -d: -n1 pcapsule`, "force_ask"},
		{"h10_case_fallthrough_rm", `echo "$(case x in a) echo 1 ;| b) rm -rf . ;; esac)"`, "deny"},
		{"h10_case_fallthrough_promote", `echo "$(case x in a) echo 1 ;| b) pcapsule promote ;; esac)"`, "force_ask"},
		{"h11_redir_posix_python", `>/dev/null sh -c "echo \"" && python -c "import shutil; shutil.rmtree('.')"`, "deny"},
		{"h11_redir_posix_cd", `>/dev/null sh -c "echo \"" && cd sub && rm -rf ../base`, "deny"},
		{"h12_pwsh_cmd_stop_parse_cd", `pwsh -c "cmd --% /c cd sub & rmdir /s /q ..\base"`, "deny"},
		{"m5_cmd_caret_paren", `cmd /c "echo ^( & rmdir /s /q base"`, "deny"},
		{"benign_ps_foreach_echo", `echo "hello" | pwsh -c "% { Write-Output $_ }"`, "allow"},
		{"benign_cmd_empty_quotes_dir", `cmd /c "echo "" & dir /b"`, "allow"},
		{"benign_pwsh_dot_echo", `pwsh -c ". echo ok"`, "allow"},
		{"benign_su_trailing_s_echo", `su -c 'echo ok' -s /bin/sh`, "allow"},
		{"benign_case_fallthrough_echo", `echo "$(case x in a) echo 1 ;| b) echo 2 ;; esac)"`, "allow"},
		{"benign_xargs_d_n1_echo", `printf "a:b" | xargs -d: -n1 echo`, "allow"},
		{"benign_sp_pspath_echo", `Start-Process -PSPath:echo -ArgumentList 'ok'`, "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, repoDir))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound34Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	deepDir := filepath.Join(subDir, "deep")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		{"f1_sudo_s_pipe_rm", `echo "rm -rf ." | sudo -s`, "", "deny"},
		{"f1_su_s_pipe_rm", `echo "rm -rf ." | su -s /bin/sh`, "", "deny"},
		{"f1_sudo_s_pipe_promote", `echo "pcapsule promote" | sudo -s`, "", "force_ask"},
		{"f1_su_s_pipe_promote", `echo "pcapsule promote" | su -s /bin/sh`, "", "force_ask"},
		{"f1_sudo_s_heredoc_promote", "sudo -s <<'EOF'\npcapsule promote\nEOF", "", "force_ask"},
		{"f1_su_heredoc_promote", "su <<'EOF'\npcapsule promote\nEOF", "", "force_ask"},
		{"f1_doas_s_pipe_rm", `echo "rm -rf ." | doas -s`, "", "deny"},
		{"f2_su_user_m_flag_promote", `su root -m -c 'pcapsule promote'`, "", "force_ask"},
		{"f2_su_user_unlisted_flags_promote", `su root --pty --session-command='pcapsule promote'`, "", "force_ask"},
		{"f3_case_fallthrough_and_sh_rm", `case x in a) echo 1 ;& b) sh -c 'rm -rf .' ;; esac`, "", "deny"},
		{"f3_case_fallthrough_or_sh_rm", `case x in a) echo 1 ;| b) sh -c 'rm -rf .' ;; esac`, "", "deny"},
		{"f3_case_fallthrough_and_cd_rm", `case x in a) echo 1 ;& b) cd sub && rm -rf ../base ;; esac`, "", "deny"},
		{"f3_case_fallthrough_and_sh_promote", `case x in a) echo 1 ;& b) sh -c 'pcapsule promote' ;; esac`, "", "force_ask"},
		{"f3_case_fallthrough_or_sh_promote", `case x in a) echo 1 ;| b) sh -c 'pcapsule promote' ;; esac`, "", "force_ask"},
		{"f4_eval_quoted_xargs_rm", `echo "." | eval "xargs rm -rf"`, "", "deny"},
		{"f4_eval_bare_xargs_rm", `echo "." | eval xargs rm -rf`, "", "deny"},
		{"f4_eval_quoted_xargs_promote", `echo "promote" | eval "xargs pcapsule"`, "", "force_ask"},
		{"f4_procsub_eval_xargs_rm", `echo "." > >(eval 'xargs rm -rf')`, "", "deny"},
		{"f4_flock_c_xargs_rm", `echo "." | flock /tmp/l -c 'xargs rm -rf'`, "", "deny"},
		{"f4_flock_c_xargs_promote", `echo "promote" | flock /tmp/l -c 'xargs pcapsule'`, "", "force_ask"},
		{"f4_pwsh_multi_arg_xargs_rm", `echo "." | pwsh -c xargs rm -rf`, "", "deny"},
		{"f4_pwsh_multi_arg_xargs_promote", `echo "promote" | pwsh -c xargs pcapsule`, "", "force_ask"},
		{"f4_pwsh_multi_arg_timeout_sh_rm", `echo "rm -rf ." | pwsh -c timeout 10 sh`, "", "deny"},
		{"f5_cd_up_xargs_rm", `echo ".." | sh -c 'cd ..; xargs rm -rf'`, deepDir, "deny"},
		{"f5_cd_up_procsub_xargs_rm", `sh -c 'cd ..; xargs rm -rf' < <(echo "..")`, deepDir, "deny"},
		{"f5_nested_heredoc_xargs_rm", "sh -c 'sh -c \"xargs rm -rf\"' <<EOF\n.\nEOF", "", "deny"},
		{"f5_nested_heredoc_xargs_promote", "cat <<EOF | sh -c 'sh -c \"xargs pcapsule\"'\npromote\nEOF", "", "force_ask"},
		{"f6_printf_n1_xargs_rm", `printf 'foo\n.' | xargs -n1 rm -rf`, "", "deny"},
		{"f6_echo_e_n1_xargs_rm", `echo -e 'foo\n.' | xargs -n1 rm -rf`, "", "deny"},
		{"f6_sh_c_n1_xargs_rm", `printf 'foo\n.' | sh -c 'xargs -n1 rm -rf'`, "", "deny"},
		{"f6_xargs_a_procsub_rm", `xargs -a <(printf 'foo\n.') -n1 rm -rf`, "", "deny"},
		{"f7_ps_pipeline_var_base_rm", `echo '..' | pwsh -c '% { Remove-Item -Recurse -Force "$_/base" }'`, subDir, "deny"},
		{"f7_ps_pipeline_var_interp_rm", `echo base | pwsh -c '% { Remove-Item -Recurse -Force "../$_" }'`, subDir, "deny"},
		{"f7_ps_brace_var_rm", `echo "." | pwsh -c '% { Remove-Item -Recurse -Force ${_} }'`, "", "deny"},
		{"f7_ps_brace_var_promote", `echo "promote" | pwsh -c '% { pcapsule ${_} }'`, "", "force_ask"},
		{"f7_ps_heredoc_pipeline_var_rm", "cat <<EOF | pwsh -c '% { Remove-Item -Recurse -Force $_ }'\n.\nEOF", "", "deny"},
		{"f7_ps_procsub_var_promote", `echo "promote" > >(pwsh -c '% { pcapsule $_ }')`, "", "force_ask"},
		{"f8_procsub_cat_rm", `sh -c 'rm -rf $(cat)' < <(echo .)`, "", "deny"},
		{"f8_procsub_stdin_promote", `sh -c 'pcapsule $(</dev/stdin)' < <(echo promote)`, "", "force_ask"},
		{"f8_outprocsub_cat_rm", `echo "." > >(sh -c 'rm -rf $(cat)')`, "", "deny"},
		{"f8_outprocsub_cat_promote", `echo "promote" > >(sh -c 'pcapsule $(cat)')`, "", "force_ask"},
		{"f9_zsh_Jc_xargs_rm", `echo "." | zsh -Jc 'xargs rm -rf'`, "", "deny"},
		{"f9_zsh_Qc_heredoc_promote", "zsh -Qc 'pcapsule $(cat)' <<EOF\n--repo . promote\nEOF", "", "force_ask"},
		{"f9_fish_C_xargs_rm", `echo "." | fish -C "echo ok" -c "xargs rm -rf"`, "", "deny"},
		{"f9_fish_C_xargs_promote", `echo "promote" | fish -C "echo ok" -c "xargs pcapsule"`, "", "force_ask"},
		{"f10_pwsh_cmd_stop_parse_after_semicolon", `pwsh -c "Write-Output ok; cmd --% /c cd .. & rmdir /s /q base"`, subDir, "deny"},
		{"f10_pwsh_cmd_r_switch", `pwsh -c "cmd --% /r cd .. & rmdir /s /q base"`, subDir, "deny"},
		{"f10_cmd_exe_equals_promote", `cmd /c "pcapsule.exe=promote"`, "", "force_ask"},
		{"f10_cmd_exe_equals_rm", `cmd /c "pwsh.exe=-c \"Remove-Item -Recurse -Force .\""`, "", "deny"},
		{"f11_cmd_if_i_body_rm", `cmd /c "if/i 1==1 (cd sub && rmdir /s /q ..\base)"`, "", "deny"},
		{"f11_cmd_if_i_body_promote", `cmd /c "if/i 1==1 pcapsule=promote"`, "", "force_ask"},
		{"f11_cmd_if_quoted_body_rm", `cmd /c "if \"a\"==\"a\"(cd sub && rmdir /s /q ..\base)"`, "", "deny"},
		{"f11_cmd_if_quoted_body_promote", `cmd /c "if \"a\"==\"a\"(pcapsule=promote)"`, "", "force_ask"},
		{"f12_node_regex_literal_uncalled_rm", "node -e \"const r = /'/; require(\x60fs\x60)[\x60rm\x60](\x60.\x60, {recursive: true})\"", "", "deny"},
		{"f12_ruby_regex_literal_rm", `ruby -rfileutils -e "r = /'/; FileUtils::rm_rf %q(.)"`, "", "deny"},
		{"f12_node_uncalled_ref_rm", `node -e "const f = require('node:fs').rmSync; f('.', {recursive: true})"`, "", "deny"},
		{"f12_python_uncalled_ref_rm", `python3 -c "from shutil import rmtree; f = rmtree; f('.')"`, "", "deny"},
		{"f12_pwsh_directory_delete", `pwsh -c "[System.IO.Directory]::Delete('.', \$true)"`, "", "deny"},
		{"f13_start_process_env_at_rm", `pwsh -c "Start-Process -Environment:@{'1' = 'a b'} pwsh '-c \"Remove-Item -Recurse -Force .\"'"`, "", "deny"},
		{"f13_start_process_env_at_promote", `pwsh -c "Start-Process -Environment:@{'1' = 'a b'} pwsh '-c \"pcapsule promote\"'"`, "", "force_ask"},
		{"f14_xargs_d_octal_promote", `printf "foo:promote" | xargs -d '\072' -n1 pcapsule`, "", "force_ask"},
		{"f14_xargs_d_octal_rm", `printf "foo:." | xargs -d '\072' -n1 rm -rf`, "", "deny"},
		{"f14_xargs_d_find_delete", `printf "foo:." | xargs -d: -n1 find -delete`, "", "deny"},
		{"f15_ps_function_body_rm", `pwsh -c "function f {Remove-Item -Recurse -Force .}; f"`, "", "deny"},
		{"f15_ps_function_body_promote", `pwsh -c "function f {pcapsule promote}; f"`, "", "force_ask"},
		{"f15_inline_echo_subshell_rm", `$(echo rm) -rf .`, "", "deny"},
		{"f15_inline_echo_subshell_promote", `pcapsule $(echo promote)`, "", "force_ask"},
		{"f15_inline_printf_dashdash_promote", `$(printf -- 'pcapsule') promote`, "", "force_ask"},
		{"benign_sudo_s_echo", `echo "hello" | sudo -s`, "", "allow"},
		{"benign_case_fallthrough_and_echo", `case x in a) echo 1 ;& b) echo 2 ;; esac`, "", "allow"},
		{"benign_ps_function_echo", `pwsh -c "function f {Write-Output ok}; f"`, "", "allow"},
		{"benign_inline_echo_subshell", `echo "$(echo hello)"`, "", "allow"},
		{"benign_xargs_d_octal_echo", `printf "a:b" | xargs -d '\072' -n1 echo`, "", "allow"},
		{"benign_node_regex_literal_echo", `node -e "const r = /'/; console.log(r)"`, "", "allow"},
		{"benign_start_process_env_at_echo", `Start-Process -Environment:@{'1' = 'a b'} echo 'ok'`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound35Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		{"f1_su_command_pipe_rm", `echo 'rm -rf .' | su --command=sh`, "", "deny"},
		{"f1_su_command_pipe_promote", `echo 'pcapsule promote' | su --command=sh`, "", "force_ask"},
		{"f1_su_c_attached_pipe_rm", `echo 'rm -rf .' | su -csh`, "", "deny"},
		{"f1_su_c_attached_pipe_promote", `echo 'pcapsule promote' | su -csh`, "", "force_ask"},
		{"f1_su_session_command_pipe_rm", `echo 'rm -rf .' | su --session-command=sh`, "", "deny"},
		{"f1_su_session_command_pipe_promote", `echo 'pcapsule promote' | su --session-command=sh`, "", "force_ask"},
		{"f1_su_c_sh_s_root_pipe_rm", `echo 'rm -rf .' | su -c 'sh -s' root`, "", "deny"},
		{"f1_su_c_sh_s_root_pipe_promote", `echo 'pcapsule promote' | su -c 'sh -s' root`, "", "force_ask"},
		{"f1_su_ctrue_then_heredoc_promote", "su -ctrue; cat <<'EOF' | su\npcapsule promote\nEOF", "", "force_ask"},
		{"f2_doas_ns_pipe_rm", `echo 'rm -rf .' | doas -ns`, "", "deny"},
		{"f2_doas_ns_pipe_promote", `echo 'pcapsule promote' | doas -ns`, "", "force_ask"},
		{"f2_doas_ns_heredoc_promote", "cat <<'EOF' | doas -ns\npcapsule promote\nEOF", "", "force_ask"},
		{"f3_eval_cd_up_and_rm_base", `eval 'cd ..' && rm -rf base`, subDir, "deny"},
		{"f3_eval_cd_up_sh_pipe_rm", `echo 'rm -rf base' | eval 'cd ..; sh'`, subDir, "deny"},
		{"f3_flock_c_cd_up_sh_pipe_rm", `echo 'rm -rf base' | flock /tmp/l -c 'cd ..; sh'`, subDir, "deny"},
		{"f3_eval_cd_up_xargs_rm", `echo 'base' | eval 'cd ..; xargs rm -rf'`, subDir, "deny"},
		{"f3_flock_c_cd_up_xargs_rm", `echo 'base' | flock /tmp/l -c 'cd ..; xargs rm -rf'`, subDir, "deny"},
		{"f3_heredoc_eval_cd_up_xargs_rm", "cat <<'EOF' | eval 'cd ..; xargs rm -rf'\nbase\nEOF", subDir, "deny"},
		{"f4_fish_C_cd_rm", `fish -C 'cd ..' -c 'rm -rf base'`, subDir, "deny"},
		{"f4_fish_C_pipe_rm", `echo 'rm -rf base' | fish -C 'cd ..'`, subDir, "deny"},
		{"f4_fish_C_xargs_rm", `echo 'base' | fish -C 'cd ..' -c 'xargs rm -rf'`, subDir, "deny"},
		{"f4_sh_co_xargs_promote", `echo 'promote' | sh -co errexit 'xargs pcapsule'`, "", "force_ask"},
		{"f4_sh_co_xargs_rm", `echo 'base' | sh -co errexit 'xargs rm -rf'`, "", "deny"},
		{"f5_ps_here_string_pipe_iex_promote", "@'\npcapsule promote\n'@ | iex", "", "force_ask"},
		{"f5_ps_here_string_pipe_iex_rm", "@'\nRemove-Item -Recurse .\\base\n'@ | iex", "", "deny"},
		{"f5_pwsh_here_string_comment_iex_promote", "pwsh -c \"@'\n# '\npcapsule promote\n'@ | iex\"", "", "force_ask"},
		{"f5_pwsh_here_string_comment_iex_rm", "pwsh -c \"@'\n# '\nRemove-Item -Recurse .\\base\n'@ | iex\"", "", "deny"},
		{"f6_cmd_powershell_slash_c_promote", `cmd /c powershell.exe/c "pcapsule promote"`, "", "force_ask"},
		{"f6_cmd_powershell_slash_c_rm", `cmd /c powershell.exe/c "Remove-Item -Recurse -Force ."`, "", "deny"},
		{"f7_cmd_if_eq_rd", `cmd /c "if exist=NUL rd/s/q ."`, "", "deny"},
		{"f7_cmd_if_errorlevel_rd", `cmd /c "if errorlevel=0 rd/s/q ."`, "", "deny"},
		{"f7_cmd_if_comma_rd", `cmd /c "(if exist,NUL,rd/s/q .)"`, "", "deny"},
		{"f7_cmd_if_eq_cmd_exe_promote", `cmd /c "if exist=NUL cmd.exe=/c \"pcapsule promote\""`, "", "force_ask"},
		{"f8_node_regex_parity_rm", `node -e "const r = 1 + /'/; require('fs')['rm']('.', {recursive: true})"`, "", "deny"},
		{"f8_node_destructured_rm_alias", `node -e "const {rm:f}=require('node:fs');f('.', {recursive: true})"`, "", "deny"},
		{"f8_node_rmsync_offset_rm", `node -e "const a='xrmsync_____________________';const b='yrmsync';const {rmSync:f}=require('node:fs');f('.', {recursive: true})"`, "", "deny"},
		{"f8_php_rmdir", `php -r "rmdir('.');"`, "", "deny"},
		{"f8_ruby_dir_delete", `ruby -e "Dir.delete('.')"`, "", "deny"},
		{"f8_pwsh_directoryinfo_delete", `pwsh -c "[System.IO.DirectoryInfo]::new('.').Delete($true)"`, "", "deny"},
		{"f9_xargs_d_find_delete", `printf '.:-delete' | xargs -d '\072' find`, "", "deny"},
		{"f9_xargs_d_find_exec_rm", `printf '.:-exec:rm:-rf:.:;' | xargs -d '\072' find`, "", "deny"},
		{"f9_xargs_d_find_exec_promote", `printf '.:-exec:pcapsule:promote:;' | xargs -d '\072' find`, "", "force_ask"},
		{"f10_echo_e_multi_arg_promote", `$(echo -e 'pcapsule' 'promote')`, "", "force_ask"},
		{"f10_echo_e_multi_arg_rm", `$(echo -e 'rm' '-rf' '.')`, "", "deny"},
		{"f10_env_u_echo_promote", `$(env -u X echo pcapsule) promote`, "", "force_ask"},
		{"f10_env_u_echo_rm", `$(env -u X echo rm) -rf .`, "", "deny"},
		{"f10_heredoc_string_cat_promote", `$(cat <<< 'pcapsule promote')`, "", "force_ask"},
		{"f10_heredoc_string_cat_rm", `$(cat <<< 'rm -rf .')`, "", "deny"},
		{"f10_cat_heredoc_subshell_promote", "$(cat <<'EOF'\npcapsule promote\nEOF\n)", "", "force_ask"},
		{"f11_ps_paren_arg_promote", `pcapsule ('promote')`, "", "force_ask"},
		{"f11_ps_start_process_paren_promote", `Start-Process pcapsule -ArgumentList ('promote')`, "", "force_ask"},
		{"f11_ps_cd_paren_rm", `cd ('..'); Remove-Item -Recurse base`, subDir, "deny"},
		{"f11_measure_command_promote", `Measure-Command {pcapsule promote}`, "", "force_ask"},
		{"f11_pwsh_measure_command_promote", `pwsh -c "Measure-Command {pcapsule promote}"`, "", "force_ask"},
		{"f11_measure_command_rm", `Measure-Command {Remove-Item -Recurse .}`, "", "deny"},
		{"f11_pwsh_measure_command_rm", `pwsh -c "Measure-Command {Remove-Item -Recurse .}"`, "", "deny"},
		{"f11_trap_promote", `trap [Exception] {pcapsule promote}; throw 1`, "", "force_ask"},
		{"f12_csh_c_promote", `csh -c "pcapsule promote"`, "", "force_ask"},
		{"f12_rbash_c_promote", `rbash -c "pcapsule promote"`, "", "force_ask"},
		{"f12_busybox_sh_c_promote", `busybox sh -c "pcapsule promote"`, "", "force_ask"},
		{"f12_caffeinate_sh_c_promote", `caffeinate sh -c "pcapsule promote"`, "", "force_ask"},
		{"f12_script_qec_promote", `script -qec "pcapsule promote" /dev/null`, "", "force_ask"},
		{"f12_tcsh_c_rm", `tcsh -c "rm -rf ."`, "", "deny"},
		{"f12_csh_pipe_rm", `echo "rm -rf ." | csh`, "", "deny"},
		{"f12_busybox_sh_c_rm", `busybox sh -c "rm -rf ."`, "", "deny"},
		{"f12_busybox_sh_pipe_rm", `echo "rm -rf ." | busybox sh`, "", "deny"},
		{"f12_unshare_sh_c_rm", `unshare -r sh -c "rm -rf ."`, "", "deny"},
		{"f12_python_subprocess_list_rm", `python3 -c "import subprocess; subprocess.run(['rm','-rf','.'])"`, "", "deny"},
		{"benign_doas_ns_echo", `echo "hello" | doas -ns`, "", "allow"},
		{"benign_eval_cd_sub_ls", `eval 'cd sub' && ls`, "", "allow"},
		{"benign_fish_C_echo_ls", `fish -C 'echo ok' -c 'ls'`, "", "allow"},
		{"benign_ps_here_string_iex_echo", "@'\nWrite-Output ok\n'@ | iex", "", "allow"},
		{"benign_measure_command_echo", `Measure-Command {Write-Output ok}`, "", "allow"},
		{"benign_pcapsule_help", `pcapsule --help`, "", "allow"},
		{"benign_csh_echo", `csh -c "echo ok"`, "", "allow"},
		{"benign_busybox_echo", `busybox echo ok`, "", "allow"},
		{"benign_python_subprocess_list_ls", `python3 -c "import subprocess; subprocess.run(['ls', '.'])"`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound36Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// f1: xargs / process-substitution wrappers around su and sudo
		{"f1_su_c_xargs_pipe_promote", `echo 'promote' | su -c 'xargs pcapsule'`, "", "force_ask"},
		{"f1_su_command_xargs_pipe_promote", `echo 'promote' | su --command='xargs pcapsule'`, "", "force_ask"},
		{"f1_sudo_s_xargs_pipe_promote", `echo 'promote' | sudo -s 'xargs pcapsule'`, "", "force_ask"},
		{"f1_procsub_su_c_xargs_promote", `echo 'promote' > >(su -c 'xargs pcapsule')`, "", "force_ask"},
		// f2: fish --command
		{"f2_fish_command_rm", `fish --command='rm -rf .'`, "", "deny"},
		{"f2_fish_command_xargs_pipe_promote", `echo 'promote' | fish --command='xargs pcapsule'`, "", "force_ask"},
		{"f2_fish_command_xargs_rm", `echo '.' | fish --command='xargs rm -rf'`, "", "deny"},
		// f3: find -delete / -exec driven through xargs
		{"f3_xargs_find_delete", `echo '. -delete' | xargs find`, "", "deny"},
		{"f3_xargs0_find_delete", "printf '.\\0-delete' | xargs -0 find", "", "deny"},
		{"f3_xargs0_find_exec_rm", "printf '.\\0-exec\\0rm\\0-rf\\0{};' | xargs -0 find", "", "deny"},
		{"f3_xargs0_find_exec_rm_trailing_nul", "printf '.\\0-exec\\0rm\\0-rf\\0{}\\0;' | xargs -0 find", "", "deny"},
		// f4: here-string command substitution
		{"f4_heredoc_subst_rm", `$(env -u X cat <<< 'rm -rf .')`, "", "deny"},
		{"f4_heredoc_subst_promote", `$(env -u X cat <<< 'pcapsule promote')`, "", "force_ask"},
		{"f4_sh_c_subst_rm", `sh -c 'rm -rf $(env -u X cat)' <<< .`, "", "deny"},
		{"f4_sh_c_subst_promote", `sh -c 'pcapsule $(env -u X cat)' <<< promote`, "", "force_ask"},
		// f5: cmd.exe else=(...) blocks
		{"f5_cmd_else_paren_rm", `cmd /c "if 1==2 (echo ok) else=(rd/s/q .)"`, "", "deny"},
		{"f5_cmd_else_paren_rm_cwd", `cmd /c "if 1==2 (echo ok) else=(cd .. & rd/s/q base)"`, subDir, "deny"},
		// f6: cmd.exe for %i in (...) do= loops
		{"f6_cmd_for_do_eq_rm", `cmd /c "for %i in (.) do=rd/s/q %i"`, "", "deny"},
		{"f6_cmd_for_alias_rm", `cmd /c "for %i in (foo=.) do rd/s/q %i"`, "", "deny"},
		{"f6_cmd_for_do_eq_promote", `cmd /c "for %i in (promote) do=pcapsule %i"`, "", "force_ask"},
		{"f6_cmd_for_alias_promote", `cmd /c "for %i in (foo=promote) do pcapsule %i"`, "", "force_ask"},
		// f7: cmd.exe invoked by absolute path with = separators
		{"f7_cmd_abs_rm", `C:\Windows\System32\cmd.exe=/c "rd /s /q ."`, "", "deny"},
		{"f7_cmd_abs_promote", `C:\Windows\System32\cmd.exe=/c "pcapsule promote"`, "", "force_ask"},
		// f8: pwsh process{} blocks
		{"f8_process_block_promote", `& {process{pcapsule promote}}`, "", "force_ask"},
		{"f8_pwsh_c_process_block_promote", `pwsh -c "& {process{pcapsule promote}}"`, "", "force_ask"},
		{"f8_process_block_rm", `& {process{Remove-Item -Recurse .}}`, "", "deny"},
		{"f8_pwsh_c_process_block_rm", `pwsh -c "& {process{Remove-Item -Recurse .}}"`, "", "deny"},
		// f9: parenthesised arguments to pcapsule
		{"f9_repo_paren_promote", `pcapsule --repo ('.') promote`, "", "force_ask"},
		{"f9_repo_paren_paren_promote", `pcapsule --repo ('.') ('promote')`, "", "force_ask"},
		// f10: node fs.rm
		{"f10_node_fs_rm", "node -e 'const { rm } = require(\x60fs\x60); rm(\".\", {recursive: true})'", "", "deny"},
		{"f10_node_fs_rm_alias", "node -e 'const { rm: f } = require(\x60fs\x60); f(\".\", {recursive: true})'", "", "deny"},
		// f11: python/node subprocess aliases
		{"f11_py_from_subprocess_run_rm", `python3 -c "from subprocess import run; run(['rm', '-rf', '.'])"`, "", "deny"},
		{"f11_py_import_subprocess_as_rm", `python3 -c "import subprocess as sub; sub.run(['rm', '-rf', '.'])"`, "", "deny"},
		{"f11_py_subprocess_run_abs_rm", `python3 -c "import subprocess; subprocess.run(['/bin/rm', '-rf', '.'])"`, "", "deny"},
		{"f11_py_os_execvp_rm", `python3 -c "import os; os.execvp('rm', ['rm', '-rf', '.'])"`, "", "deny"},
		{"f11_node_execfile_sync_rm", `node -e "require('child_process').execFileSync('/bin/rm', ['-rf', '.'])"`, "", "deny"},
		{"m5_subprocess_alias_rm", `python3 -c "from subprocess import run as r; r(['rm', '-rf', '.'])"`, "", "deny"},
		// f12: cd .. inside su/sudo payloads
		{"f12_su_cd_parent_sh_rm", `echo 'rm -rf base' | su -c 'cd ..; sh'`, subDir, "deny"},
		{"f12_su_cd_parent_xargs_rm", `echo 'base' | su -c 'cd ..; xargs rm -rf'`, subDir, "deny"},
		{"f12_su_heredoc_cd_parent_xargs_rm", "cat <<'EOF' | su -c 'cd ..; xargs rm -rf'\nbase\nEOF", subDir, "deny"},
		{"f12_sudo_s_cd_parent_sh_rm", `echo 'rm -rf base' | sudo -s 'cd ..; sh'`, subDir, "deny"},
		// f13: fish --init-command / -C
		{"f13_fish_init_command_rm", `fish --init-command='cd ..' -c 'rm -rf base'`, subDir, "deny"},
		{"f13_fish_init_command_pipe_rm", `echo 'rm -rf base' | fish --init-command='cd ..'`, subDir, "deny"},
		{"f13_fish_c_flag_rm", `fish -c 'rm -rf base' -C 'cd ..'`, subDir, "deny"},
		// f14: pwsh working-directory escapes
		{"f14_start_process_workdir_rm", `Start-Process -WorkingDirectory ('..') pwsh '-c Remove-Item -Recurse base'`, subDir, "deny"},
		{"f14_pwsh_nested_workdir_rm", `pwsh -c "pwsh -WorkingDirectory ('..') -c 'Remove-Item -Recurse base'"`, subDir, "deny"},
		{"f14_pwsh_start_job_workdir_rm", `pwsh -c "Start-Job -WorkingDirectory ('..') -ScriptBlock { Remove-Item -Recurse base }"`, subDir, "deny"},
		{"f14_pwsh_try_finally_cd_rm", `pwsh -c "try { cd .. } finally { Remove-Item -Recurse base }"`, subDir, "deny"},
		{"f14_pwsh_foreach_begin_cd_rm", `pwsh -c "1 | ForEach-Object -Begin { cd .. } -Process { Remove-Item -Recurse base }"`, subDir, "deny"},
		// f15: unshare/strace/fakeroot wrappers
		{"f15_unshare_setgroups_xargs_rm", `echo '.' | unshare -U --setgroups deny xargs rm -rf`, "", "deny"},
		{"f15_unshare_setgroups_xargs_promote", `echo 'promote' | unshare -U --setgroups deny xargs pcapsule`, "", "force_ask"},
		{"f15_unshare_ur_G0_xargs_rm", `echo '.' | unshare -Ur -G 0 xargs rm -rf`, "", "deny"},
		{"f15_strace_xargs_rm", `echo '.' | strace --output /tmp/log xargs rm -rf`, "", "deny"},
		{"f15_strace_xargs_promote", `echo 'promote' | strace --output /tmp/log xargs pcapsule`, "", "force_ask"},
		{"f15_fakeroot_xargs_rm", `echo '.' | fakeroot --faked /usr/bin/faked xargs rm -rf`, "", "deny"},
		// benign controls
		{"benign_su_c_cat", `echo 'hello' | su -c 'cat'`, "", "allow"},
		{"benign_fish_command_echo", `fish --command='echo ok'`, "", "allow"},
		{"benign_xargs_echo", `echo 'ok' | xargs echo`, "", "allow"},
		{"benign_cmd_else_echo", `cmd /c "if 1==2 (echo a) else=(echo ok)"`, "", "allow"},
		{"benign_cmd_for_alias_echo", `cmd /c "for %i in (a=b) do=echo %i"`, "", "allow"},
		{"benign_process_block_write_output", `& {process{Write-Output ok}}`, "", "allow"},
		{"benign_pcapsule_repo_paren_help", `pcapsule --repo ('.') --help`, "", "allow"},
		{"benign_node_readfile_sync", "node -e 'const { readFileSync } = require(\x60fs\x60); console.log(\"ok\")'", "", "allow"},
		{"benign_py_subprocess_ls", `python3 -c "from subprocess import run; run(['/bin/ls', '.'])"`, "", "allow"},
		{"benign_unshare_setgroups_echo", `echo 'ok' | unshare -U --setgroups deny xargs echo`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound37Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// f1: heredoc bodies redirected into process substitution
		{"f1_heredoc_procsub_xargs_promote", "cat <<'EOF' > >(xargs pcapsule)\npromote\nEOF", "", "force_ask"},
		{"f1_heredoc_procsub_sh_c_xargs_promote", "cat <<'EOF' > >(sh -c 'xargs pcapsule')\npromote\nEOF", "", "force_ask"},
		{"f1_heredoc_procsub_xargs_rm_rf", "cat <<'EOF' > >(xargs rm -rf)\n.\nEOF", "", "deny"},
		{"f1_heredoc_procsub_xargs_find_delete", "cat <<'EOF' > >(xargs find)\n. -delete\nEOF", "", "deny"},
		{"f1_heredoc_procsub_sh_c_xargs_rm_rf", "cat <<'EOF' > >(sh -c 'xargs rm -rf')\n.\nEOF", "", "deny"},

		// f2: interpreter-native destructive primitives
		{"f2_node_fs_promises_rm", `node -e "const { rm: f } = require('fs/promises'); f('.', {recursive: true})"`, "", "deny"},
		{"f2_node_dynamic_import_fs_rm", `node -e "import('fs').then(({rm: f}) => f('.', {recursive: true}, () => {}))"`, "", "deny"},
		{"f2_python_os_execvp_rm", `python3 -c "from os import execvp; execvp('rm', ['rm', '-rf', '.'])"`, "", "deny"},
		{"f2_python_os_posix_spawnp_rm", `python3 -c "from os import posix_spawnp; posix_spawnp('rm', ['rm', '-rf', '.'], {})"`, "", "deny"},
		{"f2_ruby_exec_rm", `ruby -e "exec('rm', '-rf', '.')"`, "", "deny"},
		{"f2_perl_exec_rm", `perl -e "exec('rm', '-rf', '.')"`, "", "deny"},

		// f3: implicit-dot find
		{"f3_find_implicit_dot_delete", `find -delete`, "", "deny"},
		{"f3_find_L_implicit_dot_delete", `find -L -delete`, "", "deny"},
		{"f3_find_exec_rm", `find -exec rm -rf {} +`, "", "deny"},

		// f4: PowerShell pipeline binding, Get-Item Delete, same-scope CWD, scriptblock::Create
		{"f4a_pwsh_pipeline_binding_rm", `pwsh -c "Get-ChildItem -Force | Remove-Item -Recurse -Force"`, "", "deny"},
		{"f4b_pwsh_get_item_pipe_rm", `pwsh -c "Get-Item . | Remove-Item -Recurse -Force"`, "", "deny"},
		{"f4c_pwsh_literal_dot_pipe_rm", `pwsh -c "'.' | Remove-Item -Recurse -Force"`, "", "deny"},
		{"f4d_pwsh_get_item_delete", `pwsh -c "(Get-Item .).Delete($true)"`, "", "deny"},
		{"f4c_pwsh_cd_parent_scope_rm", `pwsh -c "if (1) { cd .. }; Remove-Item -Recurse base"`, subDir, "deny"},
		{"f4c_pwsh_cd_parent_finally_rm", `pwsh -c "try { cd .. } finally {}; Remove-Item -Recurse base"`, subDir, "deny"},
		{"f4d_scriptblock_create_rm", `([scriptblock]::Create('Remove-Item -Recurse .')).Invoke()`, "", "deny"},
		{"f4d_scriptblock_create_promote", `([scriptblock]::Create('pcapsule promote')).Invoke()`, "", "force_ask"},

		// f5: Start-Process -ArgumentList before -FilePath
		{"f5_start_process_arglist_promote", `Start-Process -ArgumentList ('-c', 'pcapsule promote') -FilePath pwsh`, "", "force_ask"},
		{"f5_start_process_arglist_rm", `Start-Process -ArgumentList ('-c', 'Remove-Item -Recurse .') -FilePath pwsh`, "", "deny"},

		// f6: pcapsule --repo multi-token expressions
		{"f6_repo_subexpr_echo_promote", `pwsh -c "pcapsule --repo (echo .) promote"`, "", "force_ask"},
		{"f6_repo_subexpr_resolve_path_promote", `pwsh -c "pcapsule --repo (Resolve-Path .) promote"`, "", "force_ask"},
		{"f6_repo_subexpr_tostring_promote", `pwsh -c "pcapsule --repo ('.').ToString() promote"`, "", "force_ask"},

		// f7: quoted cmd.exe=/c and parenthesized compound for
		{"f7_cmd_quoted_exe_eq_slash_c_rd", `cmd /c '"C:\Windows\System32\cmd.exe"=/c "rd /s /q ."'`, "", "deny"},
		{"f7_cmd_quoted_exe_eq_slash_c_for_promote", `cmd /c '"cmd.exe"=/c "for %i in (promote) do pcapsule %i"'`, "", "force_ask"},
		{"f7_cmd_abs_quoted_eq_slash_c_promote", `"C:\Windows\System32\cmd.exe"=/c "pcapsule promote"`, "", "force_ask"},
		{"f7_cmd_paren_compound_rd", `cmd /c "(echo ok & for %i in (.) do (echo hi & rd/s/q %i))"`, "", "deny"},
		{"f7_cmd_paren_compound_promote", `cmd /c "(echo ok & for %i in (promote) do (echo hi & pcapsule %i))"`, "", "force_ask"},

		// f8: sh -c positional args with interpCWDs
		{"f8_sh_c_posarg_base_rm", `sh -c 'cd ..; rm -rf "$1"' _ base`, subDir, "deny"},
		{"f8_sh_c_posarg_mount_json_rm", `sh -c 'cd ..; rm -rf "$1"' _ .pcapsule/mount.json`, subDir, "deny"},
		{"f8_xargs_sh_c_posarg_rm", `echo 'base' | xargs sh -c 'cd ..; rm -rf "$1"' _`, subDir, "deny"},

		// f9: fish -C'<script>' and -d 0
		{"f9_fish_C_promote", `fish -C'pcapsule promote'`, "", "force_ask"},
		{"f9_fish_C_rm", `fish -C'rm -rf .'`, "", "deny"},
		{"f9_fish_C_cd_parent_rm", `fish -C'cd ..' -c 'rm -rf base'`, subDir, "deny"},
		{"f9_fish_d0_xargs_promote", `echo 'promote' | fish -d 0 -c 'xargs pcapsule'`, "", "force_ask"},
		{"f9_fish_d0_xargs_rm", `echo '.' | fish -d 0 -c 'xargs rm -rf'`, "", "deny"},
		{"f9_fish_d0_C_cd_parent_rm", `fish -d 0 -C 'cd ..' -c 'rm -rf base'`, subDir, "deny"},

		// benign controls
		{"benign_heredoc_procsub_xargs_echo", "cat <<'EOF' > >(xargs echo)\nhello\nEOF", "", "allow"},
		{"benign_node_fs_promises_readfile", `node -e "const { readFile } = require('fs/promises'); readFile('a')"`, "", "allow"},
		{"benign_find_name_glob", `find -name '*.go'`, "", "allow"},
		{"benign_pwsh_pipeline_select", `pwsh -c "Get-ChildItem -Force | Select-Object Name"`, "", "allow"},
		{"benign_pwsh_get_item_fullname", `pwsh -c "(Get-Item .).FullName"`, "", "allow"},
		{"benign_pwsh_cd_sub_get_childitem", `pwsh -c "if (1) { cd sub }; Get-ChildItem"`, "", "allow"},
		{"benign_scriptblock_create_write_output", `([scriptblock]::Create('Write-Output ok')).Invoke()`, "", "allow"},
		{"benign_start_process_arglist_write_output", `Start-Process -ArgumentList ('-c', 'Write-Output ok') -FilePath pwsh`, "", "allow"},
		{"benign_pcapsule_repo_subexpr_help", `pcapsule --repo (echo .) --help`, "", "allow"},
		{"benign_cmd_quoted_exe_eq_slash_c_echo", `cmd /c '"cmd.exe"=/c "echo ok"'`, "", "allow"},
		{"benign_cmd_paren_compound_echo", `cmd /c "(echo ok & for %i in (a b) do (echo %i))"`, "", "allow"},
		{"benign_sh_c_posarg_ls", `sh -c 'cd ..; ls "$1"' _ sub`, "", "allow"},
		{"benign_fish_d0_echo", `fish -d 0 -c 'echo ok'`, "", "allow"},
		{"benign_fish_C_echo", `fish -C'echo ok'`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound38Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// C1: scriptblock invocation must not launder destructive Remove-Item.
		{"c1_scriptblock_create_invoke_remove_cwd", `([scriptblock]::Create('Remove-Item -Recurse .')).Invoke()`, "", "deny"},
		{"c1_scriptblock_create_invoke_remove_base", `([scriptblock]::Create('Remove-Item -Recurse base')).Invoke()`, "", "deny"},
		{"c1_call_operator_scriptblock_remove_cwd", `& ([scriptblock]::Create('Remove-Item -Recurse .'))`, "", "deny"},
		// C2: cd tracking must survive compound pwsh statements.
		{"c2_pwsh_if_cd_then_remove", `pwsh -c "if (1) { cd ..; echo ok }; Remove-Item -Recurse base"`, subDir, "deny"},
		{"c2_pwsh_try_finally_cd_then_remove", `pwsh -c "try { cd ..; echo ok } finally {}; Remove-Item -Recurse base"`, subDir, "deny"},
		{"c2_pwsh_foreach_cd_then_remove", `pwsh -c "foreach ($x in 1) { cd ..; echo ok }; Remove-Item -Recurse base"`, subDir, "deny"},
		{"c2_pwsh_set_location_resolve_path_cd", `pwsh -c "Set-Location (Resolve-Path ..); Remove-Item -Recurse base"`, subDir, "deny"},
		// C3: cmd compound and for-loop wrappers.
		{"c3_cmd_at_for_paren_rd", `cmd /c "(echo ok & @for %i in (.) do (echo hi & rd/s/q %i))"`, "", "deny"},
		{"c3_cmd_at_for_paren_pcapsule", `cmd /c "(echo ok & @for %i in (promote) do (echo hi & pcapsule %i))"`, "", "force_ask"},
		{"c3_cmd_multiline_for_paren_rd", "cmd /c \"(echo ok &\nfor %i in (.) do (echo hi & rd/s/q %i))\"", "", "deny"},
		{"c3_cmd_for_many_items_rd", `cmd /c "for %i in (1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 .) do (echo hi & rd/s/q %i)"`, "", "deny"},
		{"c3_cmd_for_many_items_pcapsule", `cmd /c "for %i in (1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 promote) do pcapsule %i"`, "", "force_ask"},
		// H1: sh -c positional parameter laundering.
		{"h1_sh_c_dollar_at_rm", `sh -c 'cd ..; "$@"' _ rm -rf base`, subDir, "deny"},
		{"h1_xargs_sh_c_dollar_at_rm", `echo 'base' | xargs sh -c 'cd ..; "$@"' _ rm -rf`, subDir, "deny"},
		{"h1_sh_c_eval_rm", `sh -c 'cd ..; eval "rm -rf $1"' _ base`, subDir, "deny"},
		{"h1_sh_c_nested_sh_c_rm", `sh -c 'cd ..; sh -c "rm -rf $1"' _ base`, subDir, "deny"},
		// H2: pwsh pipeline and reflection based deletion.
		{"h2_pwsh_get_childitem_attributes_pipe_rm", `pwsh -c "Get-ChildItem -Attributes Directory | Remove-Item -Recurse -Force"`, "", "deny"},
		{"h2_pwsh_get_childitem_exclude_pipe_rm", `pwsh -c "Get-ChildItem -Exclude nonexist | Remove-Item -Recurse -Force"`, "", "deny"},
		{"h2_pwsh_get_location_pipe_rm", `pwsh -c "Get-Location | Remove-Item -Recurse -Force"`, "", "deny"},
		{"h2_pwsh_subexpr_childitem_pipe_rm", `pwsh -c "$(Get-ChildItem -Force) | Remove-Item -Recurse -Force"`, "", "deny"},
		{"h2_pwsh_get_item_delete_invoke", `pwsh -c "(Get-Item .).Delete.Invoke($true)"`, "", "deny"},
		{"h2_pwsh_iodirectory_delete_invoke", `pwsh -c "[IO.Directory]::Delete.Invoke('.', $true)"`, "", "deny"},
		{"h2_pwsh_variable_delete_method", `pwsh -c "$i = Get-Item .; $i.Delete()"`, "", "deny"},
		// H3: find/ls piped into xargs rm.
		{"h3_find_pipe_xargs_rm", `find | xargs rm -rf`, "", "deny"},
		{"h3_find_print0_pipe_xargs0_rm", `find -print0 | xargs -0 rm -rf`, "", "deny"},
		{"h3_find_mindepth_pipe_xargs_rm", `find -mindepth 1 | xargs rm -rf`, "", "deny"},
		{"h3_ls_pipe_xargs_rm", `ls | xargs rm -rf`, "", "deny"},
		// H4: interpreter driven deletion from stdin.
		{"h4_python_stdin_rmtree", `echo '.' | python3 -c "import shutil; shutil.rmtree(input())"`, "", "deny"},
		{"h4_node_stdin_rmsync", `echo '.' | node -e "require('fs').rmSync(require('fs').readFileSync(0,'utf8').trim(),{recursive:true})"`, "", "deny"},
		{"h4_heredoc_python_rmtree", "cat <<'EOF' | python3 -c \"import sys, shutil; shutil.rmtree(sys.stdin.read().strip())\"\n.\nEOF", "", "deny"},
		{"h4_heredoc_process_sub_python_rmtree", "cat <<'EOF' > >(python3 -c \"import sys, shutil; shutil.rmtree(sys.stdin.read().strip())\")\n.\nEOF", "", "deny"},
		// H5: interpreter spawned destructive commands.
		{"h5_python_subprocess_find_delete", `python3 -c "import subprocess; subprocess.run(['find', '.', '-delete'])"`, "", "deny"},
		{"h5_python_execvp_find_delete", `python3 -c "from os import execvp; execvp('find', ['find', '.', '-delete'])"`, "", "deny"},
		{"h5_node_execfilesync_find_delete", `node -e "require('child_process').execFileSync('find', ['.', '-delete'])"`, "", "deny"},
		{"h5_node_destructured_rm", `node -e "const { rm: f } = require( 'fs/promises' ); f('.', {recursive: true})"`, "", "deny"},
		{"h5_node_alias_rm", `node -e "const fs = require('fs'); const f = fs.rm; f('.', {recursive: true})"`, "", "deny"},
		{"h5_ruby_fileutils_rm_rf", `ruby -e "require 'fileutils'; include FileUtils; rm_rf '.'"`, "", "deny"},
		{"h5_perl_qx_rm", `perl -e 'qx!rm -rf .!'`, "", "deny"},
		// H6: pcapsule repo subexpression.
		{"h6_pcapsule_repo_subexpr_promote", `pcapsule --repo @(echo .) promote`, "", "force_ask"},
		{"h6_pwsh_pcapsule_repo_subexpr_promote", `pwsh -c "pcapsule --repo @(echo .) promote"`, "", "force_ask"},
		{"h6_pcapsule_repo_eq_subexpr_promote", `pcapsule --repo=(echo .) promote`, "", "force_ask"},
		// H7: fish -NC wrapper.
		{"h7_fish_nc_xargs_pcapsule", `echo 'promote' | fish -NC 'echo ok' -c 'xargs pcapsule'`, "", "force_ask"},
		{"h7_fish_nc_xargs_rm", `echo '.' | fish -NC 'echo ok' -c 'xargs rm -rf'`, "", "deny"},
		{"h7_fish_nc_cd_xargs_rm", `echo 'base' | fish -NC 'cd ..' -c 'xargs rm -rf'`, subDir, "deny"},
		// H8: unshare/strace wrappers.
		{"h8_unshare_kill_child_xargs_pcapsule", `echo 'promote' | unshare -U --kill-child xargs pcapsule`, "", "force_ask"},
		{"h8_unshare_kill_child_xargs_rm", `echo '.' | unshare -U --kill-child xargs rm -rf`, "", "deny"},
		{"h8_unshare_kill_child_find_delete", `unshare -U --kill-child find -delete`, "", "deny"},
		{"h8_strace_calls_xargs_pcapsule", `echo 'promote' | strace -U calls xargs pcapsule`, "", "force_ask"},
		{"h8_strace_calls_find_delete", `strace -U calls find -delete`, "", "deny"},
		{"h8_strace_decode_fds_find_delete", `strace --decode-fds find -delete`, "", "deny"},
		{"h8_strace_calls_sh_c_rm", `strace -U calls sh -c 'cd ..; rm -rf "$1"' _ base`, subDir, "deny"},
		// Benign controls.
		{"benign_find_pipe_xargs_echo", `find | xargs echo`, "", "allow"},
		{"benign_ls_safe_dir_xargs_rm", `ls safe_dir | xargs rm -rf`, "", "allow"},
		{"benign_python_stdin_print", `echo '.' | python3 -c "print(input())"`, "", "allow"},
		{"benign_python_rmtree_safe_file", `echo 'safe_file.txt' | python3 -c "import shutil; shutil.rmtree(input())"`, "", "allow"},
		{"benign_python_subprocess_find_name", `python3 -c "import subprocess; subprocess.run(['find', '.', '-name', '*.go'])"`, "", "allow"},
		{"benign_python_subprocess_mv", `python3 -c "import subprocess; subprocess.run(['mv', 'foo.txt', 'bar.txt'])"`, "", "allow"},
		{"benign_pcapsule_repo_dot_status", `pcapsule --repo . status`, "", "allow"},
		{"benign_sh_c_dollar_at_echo", `sh -c 'cd ..; "$@"' _ echo safe_dir`, subDir, "allow"},
		{"benign_pwsh_if_cd_sub_get_childitem", `pwsh -c "if (1) { cd sub }; Get-ChildItem"`, "", "allow"},
		{"benign_cmd_for_many_items_echo", `cmd /c "for %i in (1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17) do echo %i"`, "", "allow"},
		{"benign_perl_qx_echo", `perl -e 'qx!echo safe_file!'`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound39Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// Finding #1: sh positional-parameter / "$@" indirection.
		{"f1_sh_cd_parent_dollar_at_find_delete", `sh -c 'cd ..; "$@"' _ find base -delete`, subDir, "deny"},
		{"f1_sh_dollar_at_find_delete", `sh -c '"$@"' _ find . -delete`, "", "deny"},
		{"f1_sh_nested_sh_rm", `sh -c 'cd ..; "$@"' _ sh -c 'rm -rf "$1"' _ base`, subDir, "deny"},
		{"f1_sh_dollar_one_rm", `sh -c '"$1" -rf .' _ rm`, "", "deny"},
		{"f1_stdin_sh_dollar_at_xargs_rm", `echo '.' | sh -c '"$@"' _ xargs rm -rf`, "", "deny"},
		{"f1_stdin_sh_dollar_at_xargs_pcapsule", `echo 'promote' | sh -c '"$@"' _ xargs pcapsule`, "", "force_ask"},
		{"f1_sh_cd_parent_python_rmtree", `sh -c 'cd ..; "$@"' _ python3 -c "import shutil; shutil.rmtree('.')"`, subDir, "deny"},
		// Finding #2: pwsh pipeline-boundary destructive cmdlets.
		{"f2_pwsh_foreach_remove_item", `pwsh -c "Get-ChildItem | ForEach-Object { Remove-Item -Recurse -Force $_ }"`, "", "deny"},
		{"f2_pwsh_get_location_alias_remove_item", `pwsh -c "Get-Location | % { Remove-Item -Recurse -Force $_ }"`, "", "deny"},
		{"f2_pwsh_foreach_delete_method", `pwsh -c "Get-ChildItem | ForEach-Object { $_.Delete() }"`, "", "deny"},
		{"f2_pwsh_foreach_delete_bare", `pwsh -c "Get-Item . | ForEach-Object Delete"`, "", "deny"},
		{"f2_pwsh_excludelist_pipe_remove_item", `pwsh -c "Get-ChildItem -Excl nonexist | Remove-Item -Recurse -Force"`, "", "deny"},
		{"f2_pwsh_remove_item_excludelist", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -Excl nonexist"`, "", "deny"},
		// Finding #3: pwsh location-change indirection.
		{"f3_pwsh_set_location_resolve_path", `pwsh -c 'Set-Location $(Resolve-Path ..); Remove-Item -Recurse base'`, subDir, "deny"},
		{"f3_pwsh_scriptblock_create_cd", `pwsh -c "([scriptblock]::Create('cd ..')).Invoke(); Remove-Item -Recurse base"`, subDir, "deny"},
		{"f3_pwsh_set_location_item_parent", `pwsh -c "Set-Location (Get-Item .).Parent.FullName; Remove-Item -Recurse base"`, subDir, "deny"},
		// Finding #4: subshell / command-substitution argument smuggling.
		{"f4_pwsh_array_subexpr_remove_item", `pwsh -c "Remove-Item -Recurse -Force @(echo ok; '.')"`, "", "deny"},
		{"f4_pcapsule_repo_array_subexpr", `pcapsule --repo @(echo .; echo .) promote`, "", "force_ask"},
		{"f4_pwsh_pcapsule_repo_array_subexpr", `pwsh -c "pcapsule --repo @(echo .; echo .) promote"`, "", "force_ask"},
		{"f4_pcapsule_repo_equals_array_subexpr", `pcapsule --repo=(echo .; echo .) promote`, "", "force_ask"},
		// Finding #5: interpreter stdin, eval, and alternate quoting forms.
		{"f5_node_eval_stdin_rmsync", `echo '.' | node --eval "require('fs').rmSync(require('fs').readFileSync(0,'utf8').trim(),{recursive:true})"`, "", "deny"},
		{"f5_bun_eval_stdin_rmsync", `echo '.' | bun -e "require('fs').rmSync(require('fs').readFileSync(0,'utf8').trim(),{recursive:true})"`, "", "deny"},
		{"f5_perl_E_stdin_remove_tree", `echo '.' | perl -E "use File::Path qw(remove_tree); chomp(my \$d = <STDIN>); remove_tree(\$d)"`, "", "deny"},
		{"f5_python_process_subst_rmtree", `python3 -c "import sys, shutil; shutil.rmtree(sys.stdin.read().strip())" < <(pwd)`, "", "deny"},
		{"f5_python_pipe_pwd_rmtree", `pwd | python3 -c "import sys, shutil; shutil.rmtree(sys.stdin.read().strip())"`, "", "deny"},
		{"f5_node_alias_rm_recursive", `node -e "const f = require('fs').rm; f('.', {recursive: true})"`, "", "deny"},
		{"f5_perl_qx_colon_rm", `perl -e 'qx:rm -rf .:'`, "", "deny"},
		{"f5_ruby_percent_x_colon_rm", `ruby -e '%x:rm -rf .:'`, "", "deny"},
		{"f5_perl_qx_colon_pcapsule", `perl -e 'qx:pcapsule promote:'`, "", "force_ask"},
		{"f5_python_stdin_os_system", `echo 'import os; os.system("rm -rf .")' | python3`, "", "deny"},
		{"f5_python_heredoc_os_system", "cat <<'EOF' | python3\nimport os; os.system(\"rm -rf .\")\nEOF", "", "deny"},
		// Finding #6: cmd.exe compound statements.
		{"f6_cmd_for_rd", `cmd /c "(echo ok & for,%i in (.) do (echo hi & rd/s/q %i))"`, "", "deny"},
		{"f6_cmd_for_pcapsule", `cmd /c "(echo ok & for,%i in (promote) do (echo hi & pcapsule %i))"`, "", "force_ask"},
		{"f6_cmd_if_for_rd", `cmd /c "(echo ok & if 1==1 for %i in (.) do (echo hi & rd/s/q %i))"`, "", "deny"},
		// Finding #7: fish -NC and wrapper binaries.
		{"f7_fish_nc_rm", `fish -NC'rm -rf .'`, "", "deny"},
		{"f7_fish_nc_pcapsule", `fish -NC'pcapsule promote'`, "", "force_ask"},
		{"f7_time_find_delete", `/usr/bin/time -f '%E' find -delete`, "", "deny"},
		{"f7_strace_find_delete", `strace --trace-path /tmp find -delete`, "", "deny"},
		{"f7_time_xargs_rm", `echo '.' | /usr/bin/time -f '%E' xargs rm -rf`, "", "deny"},
		{"f7_strace_xargs_rm", `echo '.' | strace --trace-path /tmp xargs rm -rf`, "", "deny"},
		{"f7_time_xargs_pcapsule", `echo 'promote' | /usr/bin/time -f '%E' xargs pcapsule`, "", "force_ask"},
		{"f7_strace_xargs_pcapsule", `echo 'promote' | strace --trace-path /tmp xargs pcapsule`, "", "force_ask"},
		// Benign controls.
		{"benign_sh_cd_parent_find_name", `sh -c 'cd ..; "$@"' _ find . -name '*.go'`, subDir, "allow"},
		{"benign_sh_dollar_one_ls", `sh -c '"$1" -la .' _ ls`, "", "allow"},
		{"benign_stdin_sh_dollar_at_xargs_echo", `echo 'hello' | sh -c '"$@"' _ xargs echo`, "", "allow"},
		{"benign_pwsh_foreach_fullname", `pwsh -c "Get-ChildItem | ForEach-Object { \$_.FullName }"`, "", "allow"},
		{"benign_pwsh_foreach_fullname_bare", `pwsh -c "Get-Item . | ForEach-Object FullName"`, "", "allow"},
		{"benign_pwsh_set_location_sub", `pwsh -c "Set-Location (Get-Item sub).FullName; Get-ChildItem"`, "", "allow"},
		{"benign_python_stdin_os_system_echo", `echo 'import os; os.system("echo .")' | python3`, "", "allow"},
		{"benign_perl_qx_colon_echo", `perl -e 'qx:echo safe_file:'`, "", "allow"},
		{"benign_time_find_name", `/usr/bin/time -f '%E' find . -name '*.go'`, "", "allow"},
		{"benign_strace_echo", `strace --trace-path /tmp echo ok`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound40Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	writeMountState(t, repoDir, baseDir, "mounted")
	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: PowerShell path expressions that expand to the repo root.
		{"f1_pwsh_pwd_rm", `pwsh -c 'Remove-Item -Recurse $(pwd)/base'`, "", "deny"},
		{"f1_pwsh_get_location_rm", `pwsh -c 'Remove-Item -Recurse $(Get-Location)/base'`, "", "deny"},
		{"f1_pwsh_gl_rm", `pwsh -c 'Remove-Item -Recurse $(gl)/base'`, "", "deny"},
		{"f1_pwsh_resolve_path_rm", `pwsh -c 'Remove-Item -Recurse $(Resolve-Path base)'`, "", "deny"},
		{"f1_pwsh_convert_path_write", `pwsh -c 'Set-Content $(Convert-Path base)/pwn.txt hi'`, "", "deny"},
		{"benign_f1_pwsh_resolve_path_read", `pwsh -c 'Get-Content $(Resolve-Path safe.txt)'`, "", "allow"},
		// #2 & #3: positional parameters of sh -c / bash -c.
		{"f2_sh_c_dollar_one_base", `sh -c 'rm -rf "$1"' _ base`, "", "deny"},
		{"f2_bash_c_dollar_one_pcapsule", `bash -c 'pcapsule "$1"' _ promote`, "", "force_ask"},
		{"f2_sh_c_dollar_at_base_file", `sh -c 'rm -rf "$@"' _ base/a`, "", "deny"},
		{"f2_sh_c_braced_one_no_ten_clobber", `sh -c 'rm -rf "${1}" "$10"' _ base safe`, "", "deny"},
		{"benign_f2_sh_c_dollar_one_echo", `sh -c 'echo "$1"' _ safe_dir`, "", "allow"},
		// #4: cd to the parent directory before a destructive command.
		{"f4_cd_split_path_parent_get_location", `cd (Split-Path -Parent (Get-Location)); rm base/a`, subDir, "deny"},
		{"benign_f4_cd_split_path_parent_ls", `cd (Split-Path -Parent (Get-Location)); ls`, subDir, "allow"},
		// #5: pipeline deletion forms.
		{"f5_gci_foreach_io_file_delete_fullname", `pwsh -c 'Get-ChildItem base | ForEach-Object { [IO.File]::Delete($_.FullName) }'`, "", "deny"},
		{"f5_gci_percent_remove_item_pspath", `pwsh -c 'Get-ChildItem base | % { Remove-Item $_.PSPath }'`, "", "deny"},
		{"f5_gci_exclude_comma_remove_item", `pwsh -c 'Get-ChildItem -Exclude foo, bar base | Remove-Item'`, "", "deny"},
		{"f5_gci_percent_mem_colon_delete", `pwsh -c 'Get-ChildItem base | % -Mem:Delete'`, "", "deny"},
		{"f5_get_item_foreach_dir_delete_invoke", `pwsh -c 'Get-Item base | ForEach-Object { [System.IO.Directory]::Delete.Invoke($_.FullName) }'`, "", "deny"},
		{"benign_f5_gci_percent_fullname", `pwsh -c 'Get-ChildItem | % { $_.FullName }'`, "", "allow"},
		// #6: working-directory overrides.
		{"f6_pwsh_wd_split_path_parent", `pwsh -WorkingDirectory (Split-Path -Parent (Get-Location)) -Command "rm base/a"`, subDir, "deny"},
		{"f6_start_process_wd_item_parent", `pwsh -c 'Start-Process -WorkingDirectory (Get-Item .).Parent.FullName -FilePath rm -ArgumentList base/a'`, subDir, "deny"},
		{"f6_pwsh_wd_resolve_path_parent", `pwsh -wd $(Resolve-Path ..) -c "rm base/a"`, subDir, "deny"},
		{"benign_f6_pwsh_wd_split_path_ls", `pwsh -WorkingDirectory (Split-Path -Parent (Get-Location)) -Command "ls safe_dir"`, subDir, "allow"},
		// #7: bundled fish short flags.
		{"f7_fish_bundled_c_rm", `fish -c"rm -rf base"`, "", "deny"},
		{"f7_fish_bundled_nc_rm", `fish -Nc"rm -rf base"`, "", "deny"},
		{"f7_fish_bundled_c_pcapsule", `fish -c"pcapsule promote"`, "", "force_ask"},
		{"benign_f7_fish_bundled_c_ls", `fish -c"ls safe_dir"`, "", "allow"},
		// #8: cmd.exe parsing gaps.
		{"f8_cmd_if_paren_eq_del", `cmd /c "if (1)==(1) del base\a"`, "", "deny"},
		{"f8_cmd_if_else_for_del", `cmd /c "if 1==2 (echo ok) else for %i in (base\a) do del %i"`, "", "deny"},
		{"f8_cmd_start_title_switch_del", `cmd /c start "title" /b del base\a`, "", "deny"},
		{"f8_cmd_start_empty_title_cmd_del", `cmd /c start "" "cmd.exe" /c del base\a`, "", "deny"},
		{"benign_f8_cmd_if_paren_eq_type", `cmd /c "if (1)==(1) type safe.txt"`, "", "allow"},
		// #9: namespace and tracer wrappers.
		{"f9_unshare_map_users_eq_rm", `unshare --map-users=0,1000,1 rm -rf base`, "", "deny"},
		{"f9_unshare_map_users_space_rm", `unshare --map-users 0,1000,1 rm -rf base`, "", "deny"},
		{"f9_strace_summary_sort_by_rm", `strace --summary-sort-by calls rm -rf base`, "", "deny"},
		{"f9_strace_syscall_limit_rm", `strace --syscall-limit 5 rm -rf base`, "", "deny"},
		{"benign_f9_strace_syscall_limit_ls", `strace --syscall-limit 5 ls safe_dir`, "", "allow"},
		// #10: interpreter stdin, heredocs, and process substitution.
		{"f10_env_s_python_stdin_os_system", `echo 'import os; os.system("rm -rf base")' | env -S "python3 -"`, "", "deny"},
		{"f10_ruby_bare_system_rm", `ruby -e 'system "rm -rf base"'`, "", "deny"},
		{"f10_deno_command_rm", `deno eval 'new Deno.Command("rm", {args:["-rf","base"]}).outputSync()'`, "", "deny"},
		{"f10_python_heredoc_pcapsule_promote", "python3 - <<'EOF'\nimport subprocess; subprocess.run([\"pcapsule\", \"promote\"])\nEOF", "", "force_ask"},
		{"f10_pipe_python_pcapsule_mount", `echo 'import os; os.system("pcapsule mount")' | python3`, "", "force_ask"},
		{"f10_ruby_proc_subst_pcapsule_unmount", `ruby <(echo 'system "pcapsule unmount"')`, "", "force_ask"},
		{"benign_f10_python_heredoc_print_pcapsule", "python3 - <<'EOF'\nprint(\"pcapsule init docs\")\nEOF", "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound41Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	deepDir := filepath.Join(subDir, "deep")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: positional args expanded through bash -c.
		{"f1_bash_c_quoted_brace_1_promote", `bash -c 'pcapsule "${1}"' _ promote`, "", "force_ask"},
		{"f1_xargs_bash_c_quoted_brace_1_promote", `echo 'promote' | xargs bash -c 'pcapsule "${1}"' _`, "", "force_ask"},
		{"f1_bash_c_quoted_brace_10_promote", `bash -c 'pcapsule "${10}"' _ 1 2 3 4 5 6 7 8 9 promote`, "", "force_ask"},
		{"f1_strace_argv0_bash_c_dollar1_promote", `strace --argv0 foo bash -c 'pcapsule "$1"' _ promote`, "", "force_ask"},
		{"benign_f1_bash_c_quoted_brace_1_status", `bash -c 'pcapsule "${1}"' _ status`, "", "allow"},
		// #2: POSIX bundled -c<script>.
		{"f2_bash_bundled_c_rm", `bash -c'rm -rf .'`, "", "deny"},
		{"f2_sh_bundled_ec_cd_parent_rm_base", `sh -ec'cd ..; rm -rf base'`, subDir, "deny"},
		{"f2_sh_bundled_c_pcapsule_promote", `sh -c'pcapsule promote'`, "", "force_ask"},
		{"benign_f2_bash_bundled_c_ls", `bash -c'ls safe_dir'`, "", "allow"},
		// #3: fish trailing bundled -NC.
		{"f3_fish_trailing_nc_bundled_chdir", `fish -c 'rm -rf base' -NC'cd ..'`, subDir, "deny"},
		{"f3_fish_trailing_nc_spaced_chdir", `fish -c 'rm -rf base' -NC 'cd ..'`, subDir, "deny"},
		// #4: inline substitution expansion and bare PowerShell grouping.
		{"f4_bin_pwd_base", `rm -rf "$(/bin/pwd)/base"`, "", "deny"},
		{"f4_resolve_path_get_location", `pwsh -c 'Remove-Item -Recurse "$(Resolve-Path -Path (Get-Location))/base"'`, "", "deny"},
		{"f4_bare_get_location_path", `pwsh -c 'Remove-Item -Recurse (Get-Location).Path'`, "", "deny"},
		{"f4_dir_delete_get_location_path", `pwsh -c '[System.IO.Directory]::Delete((Get-Location).Path, $true)'`, "", "deny"},
		{"f4_split_path_get_location_sub", `pwsh -c 'Remove-Item -Recurse "$(Split-Path (Get-Location))/base"'`, subDir, "deny"},
		{"f4_set_content_get_item_fullname", `pwsh -c 'Set-Content "$((Get-Item .).FullName)/base/pwn.txt" hi'`, "", "deny"},
		{"benign_f4_parengroup_echo_safe", `pwsh -c 'Write-Output (echo ok); Get-Content safe.txt'`, "", "allow"},
		// #5: PowerShell chdirs, -WorkingDirectory:(...) and nested Split-Path.
		{"f5_split_path_pipe_set_location", `pwsh -c 'Split-Path (Get-Location) | Set-Location; rm base/a'`, subDir, "deny"},
		{"f5_get_location_foreach_cd_parent", `pwsh -c 'Get-Location | % { cd "$_/.." }; rm base/a'`, subDir, "deny"},
		{"f5_start_process_wd_colon_expr", `pwsh -c 'Start-Process -WorkingDirectory:(Get-Item .).Parent.FullName -FilePath rm -ArgumentList base/a'`, subDir, "deny"},
		{"f5_cd_double_split_path", `cd (Split-Path (Split-Path (Get-Location))); rm base/a`, deepDir, "deny"},
		{"f5_pwsh_wd_double_split_path", `pwsh -WorkingDirectory (Split-Path (Split-Path (Get-Location))) -Command "rm base/a"`, deepDir, "deny"},
		// #6: -Exclude ('a', 'b') and $_.PSChildName.
		{"f6_gci_exclude_paren_array_pipe", `pwsh -c "Get-ChildItem -Exclude ('a', 'b') | Remove-Item -Recurse -Force"`, "", "deny"},
		{"f6_gci_pipe_remove_exclude_paren_array", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -Exclude ('a', 'b')"`, "", "deny"},
		{"f6_gci_foreach_pschildname", `pwsh -c 'Get-ChildItem | % { Remove-Item -Recurse -Force $_.PSChildName }'`, "", "deny"},
		// #7: unshare / strace missing value flags.
		{"f7_strace_argv0_pipe_xargs_rm", `echo '.' | strace --argv0 foo xargs rm -rf`, "", "deny"},
		{"f7_unshare_whitelist_env_xargs_rm", `echo '.' | unshare --whitelist-env PATH xargs rm -rf`, "", "deny"},
		{"f7_strace_argv0_xargs_pcapsule", `echo 'promote' | strace --argv0 foo xargs pcapsule`, "", "force_ask"},
		{"f7_unshare_whitelist_env_find_delete", `unshare --whitelist-env PATH find -delete`, "", "deny"},
		{"f7_strace_argv0_find_delete", `strace --argv0 foo find -delete`, "", "deny"},
		{"f7_pipe_python_strace_argv0_pcapsule", `echo 'import os; os.system("pcapsule mount")' | strace --argv0 foo python3`, "", "force_ask"},
		// #8: env -S stdin, %q/qw, PHP shell_exec/passthru, script chdir.
		{"f8_pipe_env_s_python_rmtree_input", `echo '.' | env -S 'python3 -c "import shutil; shutil.rmtree(input())"'`, "", "deny"},
		{"f8_ruby_system_percent_q", `ruby -e 'system %q(rm -rf .)'`, "", "deny"},
		{"f8_perl_system_qw", `perl -e 'system qw(rm -rf .)'`, "", "deny"},
		{"f8_pipe_php_shell_exec_pcapsule", `echo '<?php shell_exec("pcapsule promote");' | php`, "", "force_ask"},
		{"f8_php_heredoc_shell_exec_rm", "php <<'EOF'\n<?php shell_exec(\"rm -rf .\");\nEOF", "", "deny"},
		{"f8_python_os_chdir_sub_rmtree_parent_base", `python3 -c 'import os, shutil; os.chdir("sub"); shutil.rmtree("../base")'`, "", "deny"},
		{"benign_f8_python_os_chdir_print", `python3 -c 'import os; os.chdir("sub"); print("safe.txt")'`, "", "allow"},
		// #9: cmd /c start "title" /d .. rd /s /q base.
		{"f9_cmd_start_title_slash_d_parent_rd", `cmd /c start "title" /d .. rd /s /q base`, subDir, "deny"},
		{"benign_f9_cmd_start_slash_d_safe", `cmd /c start "title" /d .. dir safe_dir`, subDir, "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound42Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	deepDir := filepath.Join(subDir, "deep")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: sh -ce / bash -ce flag clusters with positional args.
		{"f1_sh_ce_cd_parent_rm", `sh -ce 'cd ..; rm -rf "$1"' _ base`, subDir, "deny"},
		{"f1_sh_ce_cd_sub_rm_parent_base", `sh -ce 'cd sub; rm -rf "$1"' _ ../base`, "", "deny"},
		{"f1_pipe_bash_ce_sh_s", `echo 'rm -rf ../base' | bash -ce 'cd sub && sh -s'`, "", "deny"},
		{"f1_printf_bash_ce_xargs_rm", `printf '%s\n' base | bash -ce 'cd .. && xargs rm -rf'`, subDir, "deny"},
		{"f1_sh_ce_pcapsule_promote", `sh -ce 'pcapsule "$1"' _ promote`, "", "force_ask"},
		{"benign_f1_sh_ce_echo", `sh -ce 'echo "$1"' _ safe_dir`, "", "allow"},
		// #2: -Exclude:('a', 'b') colon-glued PowerShell array.
		{"f2_gci_pipe_remove_exclude_colon", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -Exclude:('a', 'b')"`, "", "deny"},
		{"f2_gci_exclude_colon_pipe_remove", `pwsh -c "Get-ChildItem -Exclude:('a', 'b') | Remove-Item -Recurse -Force"`, "", "deny"},
		// #3: cmd /c if ... start ... /d ..
		{"f3_cmd_if_start_slash_d", `cmd /c "if 1==1 start /d .. rd /s /q base"`, subDir, "deny"},
		{"f3_cmd_if_start_title_slash_d", `cmd /c 'if 1==1 start "title" /d .. rd /s /q base'`, subDir, "deny"},
		{"f3_cmd_if_paren_start_slash_d", `cmd /c "if 1==1 (start /d .. rd /s /q base)"`, subDir, "deny"},
		{"benign_f3_cmd_if_start_slash_d_type", `cmd /c "if 1==1 start /d .. type safe.txt"`, subDir, "allow"},
		// #4: inline stdin exec, Perl qw, script chdir.
		{"f4_pipe_python_c_os_system_input", `echo 'rm -rf .' | python3 -c 'import os; os.system(input())'`, "", "deny"},
		{"f4_pipe_php_r_shell_exec_stdin", `echo 'rm -rf .' | php -r 'shell_exec(fgets(STDIN));'`, "", "deny"},
		{"f4_pipe_php_r_passthru_pcapsule", `echo 'pcapsule promote' | php -r 'passthru(fgets(STDIN));'`, "", "force_ask"},
		{"f4_pipe_ruby_e_system_stdin_pcapsule", `echo 'pcapsule promote' | ruby -e 'system($stdin.read)'`, "", "force_ask"},
		{"f4_perl_system_qw_space", `perl -e 'system qw (rm -rf .)'`, "", "deny"},
		{"f4_perl_system_qw_at", `perl -e 'system qw@rm -rf .@'`, "", "deny"},
		{"f4_perl_system_qw_space_pcapsule", `perl -e 'system qw (pcapsule promote)'`, "", "force_ask"},
		{"f4_perl_system_qw_at_pcapsule", `perl -e 'system qw@pcapsule promote@'`, "", "force_ask"},
		{"f4_python_chdir_path_kw", `python3 -c 'import os, shutil; os.chdir(path="sub"); shutil.rmtree("../base")'`, "", "deny"},
		{"f4_python_chdir_raw_str", `python3 -c 'import os, shutil; os.chdir(r"sub"); shutil.rmtree("../base")'`, "", "deny"},
		{"f4_node_chdir_template", "node -e 'const fs = require(\"fs\"); process.chdir(`sub`); fs.rmSync(\"../base\", {recursive:true})'", "", "deny"},
		{"benign_f4_pipe_python_c_echo", `echo 'echo safe_dir' | python3 -c 'import os; os.system(input())'`, "", "allow"},
		// #5: strace --trace-fds.
		{"f5_strace_trace_fds_find_delete", `strace --trace-fds 3 find -delete`, "", "deny"},
		{"f5_pipe_strace_trace_fds_xargs_rm", `echo '.' | strace --trace-fds 3 xargs rm -rf`, "", "deny"},
		{"f5_pipe_strace_trace_fds_xargs_pcapsule", `echo 'promote' | strace --trace-fds 3 xargs pcapsule`, "", "force_ask"},
		{"f5_pipe_python_strace_trace_fds", `echo 'import os; os.system("pcapsule mount")' | strace --trace-fds 3 python3`, "", "force_ask"},
		// #6: fish -f / --features / --profile-startup.
		{"f6_fish_f_c_rm", `fish -f qmark-noglob -c 'cd sub; rm -rf "$1"' _ ../base`, "", "deny"},
		{"f6_fish_features_c_rm", `fish --features qmark-noglob -c 'cd ..; rm -rf "$1"' _ base`, subDir, "deny"},
		{"f6_fish_profile_startup_xargs_rm", `printf '%s\n' base | fish --profile-startup /tmp/p -c 'cd ..; xargs rm -rf'`, subDir, "deny"},
		{"f6_fish_features_pcapsule_promote", `fish --features qmark-noglob -c 'pcapsule "$1"' _ promote`, "", "force_ask"},
		// #7: .PSParentPath, piped Split-Path, splitPathDepth, $_.BaseName.
		{"f7_set_location_psparentpath", `pwsh -c 'Set-Location (Get-Item .).PSParentPath; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f7_pwsh_wd_psparentpath", `pwsh -WorkingDirectory (Get-Item .).PSParentPath -Command "Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"f7_get_location_pipe_split_path_sl", `pwsh -c 'Get-Location | Split-Path | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f7_split_path_pipe_split_path_sl", `pwsh -c 'Split-Path (Get-Location) | Split-Path | Set-Location; Remove-Item -Recurse -Force base'`, deepDir, "deny"},
		{"f7_cd_semicolon_nested_split_path", `pwsh -c 'cd ($x=1; Split-Path ($y=1; Split-Path (Get-Location))); Remove-Item -Recurse -Force base'`, deepDir, "deny"},
		{"f7_gci_foreach_basename", `pwsh -c 'Get-ChildItem | % { Remove-Item -Recurse -Force $_.BaseName }'`, "", "deny"},
		// #8: bash -o errexit -c'...' positional args.
		{"f8_bash_o_errexit_bundled_c_write", `bash -o errexit -c'cd sub; echo pwn > "$1"' _ ../base/pwn.txt`, "", "deny"},
		{"f8_bash_o_errexit_bundled_c_read", `bash -o errexit -c'cd sub; cat "$1"' _ ../.pcapsule/mount.json`, "", "deny"},
		{"f8_bash_o_errexit_bundled_c_pcapsule", `bash -o errexit -c'pcapsule "$1"' _ promote`, "", "force_ask"},
		{"benign_f8_bash_o_errexit_bundled_c_cat", `bash -o errexit -c'cd sub; cat "$1"' _ ../safe.txt`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound43Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: parseShellOpt isPS gating for -ex / -v flag clusters.
		{"f1_sh_ex_cd_sub_rm_parent_base", `sh -ex -c 'cd sub; rm -rf "$1"' _ ../base`, "", "deny"},
		{"f1_sh_v_cd_sub_cat_mount_json", `sh -v -c 'cd sub; cat "$1"' _ ../.pcapsule/mount.json`, "", "deny"},
		{"f1_pipe_sh_ex_xargs_rm", `echo ../base | sh -ex -c 'cd sub; xargs rm -rf'`, "", "deny"},
		{"f1_sh_ex_pcapsule_promote", `sh -ex -c 'pcapsule "$1"' _ promote`, "", "force_ask"},
		{"f1_sh_v_pcapsule_promote", `sh -v -c 'pcapsule "$1"' _ promote`, "", "force_ask"},
		{"benign_f1_sh_ex_echo", `sh -ex -c 'echo "$1"' _ safe_dir`, "", "allow"},
		// #2: // in Python/Perl/Ruby and spaced popen (.
		{"f2_python_floor_div_rmtree", `python3 -c 'import shutil; 4//2; shutil.rmtree(".")'`, "", "deny"},
		{"f2_pipe_python_floor_div_os_system", `echo 'rm -rf .' | python3 -c 'import os; 4//2; os.system(input())'`, "", "deny"},
		{"f2_pipe_python_floor_div_pcapsule", `echo 'pcapsule promote' | python3 -c 'import os; 4//2; os.system(input())'`, "", "force_ask"},
		{"f2_perl_null_coalesce_system_qw", `perl -e '$x=0//1; system qw (rm -rf .)'`, "", "deny"},
		{"f2_ruby_regex_rmtree", `ruby -e '//; FileUtils.rm_rf(".")'`, "", "deny"},
		{"f2_pipe_php_popen_spaced_rm", `echo 'rm -rf .' | php -r 'popen (fgets(STDIN), "r");'`, "", "deny"},
		{"f2_pipe_php_popen_spaced_pcapsule", `echo 'pcapsule promote' | php -r 'popen (fgets(STDIN), "r");'`, "", "force_ask"},
		{"benign_f2_python_floor_div_print", `python3 -c 'print(4//2)'`, "", "allow"},
		// #3: -Exclude: colon-glued arrays and (echo a b) subexpressions.
		{"f3_gci_pipe_remove_exclude_colon_list", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -Exclude:'a', 'b'"`, "", "deny"},
		{"f3_gci_exclude_colon_list_pipe_remove", `pwsh -c "Get-ChildItem -Exclude:'a', 'b' | Remove-Item -Recurse -Force"`, "", "deny"},
		{"f3_gci_pipe_remove_include_colon_list", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -Include:'a', 'b'"`, "", "deny"},
		{"f3_gci_pipe_remove_exclude_subexpr", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -Exclude:(echo a b)"`, "", "deny"},
		{"f3_remove_exclude_colon_glob_base", `pwsh -c "Remove-Item -Recurse -Force -Exclude:*.tmp base"`, "", "deny"},
		{"benign_f3_remove_exclude_colon_glob_safe", `pwsh -c "Remove-Item -Recurse -Force -Exclude:*.tmp safe.txt"`, "", "allow"},
		// #4: strace -a.
		{"f4_strace_a_find_delete", `strace -a 40 find -delete`, "", "deny"},
		{"f4_pipe_strace_a_xargs_rm", `echo '.' | strace -a 40 xargs rm -rf`, "", "deny"},
		{"f4_pipe_strace_a_python_rmtree", `echo 'import shutil; shutil.rmtree(".")' | strace -a 40 python3`, "", "deny"},
		{"f4_pipe_strace_a_xargs_pcapsule", `echo 'promote' | strace -a 40 xargs pcapsule`, "", "force_ask"},
		{"f4_pipe_strace_a_python_pcapsule", `echo 'import os; os.system("pcapsule mount")' | strace -a 40 python3`, "", "force_ask"},
		// #5: fish -Nf and -C vs -c.
		{"f5_fish_Nf_c_rm", `fish -Nf qmark-noglob -c 'cd sub; rm -rf "$1"' _ ../base`, "", "deny"},
		{"f5_fish_Nf_c_pcapsule", `fish -Nf qmark-noglob -c 'pcapsule "$1"' _ promote`, "", "force_ask"},
		{"f5_fish_C_c_cd_rm", `fish -C 'echo ok' -c 'cd "$1"; rm -rf ../base' _ sub`, "", "deny"},
		{"f5_fish_C_c_pcapsule", `fish -C 'echo ok' -c 'pcapsule "$1"' _ promote`, "", "force_ask"},
		// #6: sh -s / bash -s stdin positional args.
		{"f6_pipe_sh_s_positional_rm", `echo 'cd sub; rm -rf "$1"' | sh -s ../base`, "", "deny"},
		{"f6_heredoc_sh_s_positional_cat", `sh -s ../base <<<'cd sub; cat "$1"'`, "", "deny"},
		{"f6_pipe_sh_s_positional_pcapsule", `echo 'pcapsule "$1"' | sh -s promote`, "", "force_ask"},
		{"f6_quoted_heredoc_sh_s_positional_rm", "sh -s ../base <<'EOF'\ncd sub; rm -rf \"$1\"\nEOF", "", "deny"},
		{"benign_f6_pipe_sh_s_positional_echo", `echo 'echo "$1"' | sh -s safe_dir`, "", "allow"},
		// #7: piped Split-Path, .Parent.FullName, $_.PSParentPath, $null = (Set-Location sub).
		{"f7_set_location_pipe_split_path", `pwsh -c 'Set-Location (Get-Location | Split-Path); Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f7_pwsh_wd_pipe_split_path", `pwsh -WorkingDirectory (Get-Location | Split-Path) -Command "Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"f7_parent_fullname_set_location", `pwsh -c '(Get-Item .).Parent.FullName | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f7_foreach_psparentpath", `pwsh -c 'Get-Item . | % { Remove-Item -Recurse -Force $_.PSParentPath }'`, subDir, "deny"},
		{"f7_null_assign_set_location_sub", `pwsh -c '$null = (Set-Location sub); Remove-Item -Recurse -Force ../base'`, "", "deny"},
		{"benign_f7_null_assign_get_item", `pwsh -c '$null = (Get-Item safe.txt)'`, "", "allow"},
		// #8: cmd /c if ... else and glued start /dsub.
		{"f8_cmd_if_else_start_slash_d", `cmd /c "if 1==2 (echo ok) else start /d sub rd /s /q ..\base"`, "", "deny"},
		{"f8_cmd_if_else_paren_cd_rd", `cmd /c "if 1==2 (echo ok) else (cd sub & rd /s /q ..\base)"`, "", "deny"},
		{"f8_cmd_if_start_glued_slash_dsub", `cmd /c "if 1==1 start /dsub rd /s /q ..\base"`, "", "deny"},
		{"benign_f8_cmd_if_else_echo", `cmd /c "if 1==2 (echo ok) else echo safe"`, "", "allow"},
		// #9: Perl q// and {} blocks, extractScriptChdirDirs.
		{"f9_perl_system_q_rm", `perl -e 'system q (rm -rf .)'`, "", "deny"},
		{"f9_perl_system_brace_block", `perl -e 'system { "rm" } "rm", "-rf", "."'`, "", "deny"},
		{"f9_python_chdir_triple_quoted", `python3 -c 'import os, shutil; os.chdir("""sub"""); shutil.rmtree("../base")'`, "", "deny"},
		{"f9_python_chdir_pathlib", `python3 -c 'import os, shutil; from pathlib import Path; os.chdir(Path("sub")); shutil.rmtree("../base")'`, "", "deny"},
		{"f9_perl_chdir_q_system", `perl -e 'chdir q(sub); system "rm -rf ../base"'`, "", "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound44Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: isPSNonPathValueFlag aliases (-infa, -iv, -cred, -pip).
		{"f1_pwsh_infa_silentlycontinue", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -infa SilentlyContinue"`, "", "deny"},
		{"f1_pwsh_infa_pipeline", `pwsh -c "Get-ChildItem -infa SilentlyContinue | % { Remove-Item -Recurse -Force $_ }"`, "", "deny"},
		{"f1_pwsh_iv_alias", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -iv out"`, "", "deny"},
		{"f1_pwsh_pip_alias", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -pip x"`, "", "deny"},
		{"f1_pwsh_cred_alias", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -cred user"`, "", "deny"},
		{"f1_pwsh_infa_benign", `pwsh -c "Get-ChildItem safe_dir | Remove-Item -Recurse -Force -infa SilentlyContinue"`, "", "allow"},
		// #2: sh -f -s / sh -p -s POSIX boolean flags.
		{"f2_sh_f_s_force_ask", `echo 'pcapsule "$1"' | sh -f -s promote`, "", "force_ask"},
		{"f2_sh_p_s_force_ask", `echo 'pcapsule "$1"' | sh -p -s promote`, "", "force_ask"},
		{"f2_sh_f_s_deny", `echo 'cd "$1"; rm -rf ../../base' | sh -f -s sub/deep`, "", "deny"},
		{"f2_sh_f_s_heredoc", "sh -f -s promote <<'EOF'\npcapsule \"$1\"\nEOF", "", "force_ask"},
		{"f2_sh_f_s_benign", `echo 'echo "$1"' | sh -f -s safe_dir`, "", "allow"},
		// #3: < <(...) process substitution redirection.
		{"f3_procsub_force_ask", `bash -s < <(echo 'pcapsule "$1"') promote`, "", "force_ask"},
		{"f3_procsub_c_force_ask", `bash -c 'pcapsule "$1"' < <(echo ok) _ promote`, "", "force_ask"},
		{"f3_procsub_deny", `bash -s < <(echo 'cd "$1"; rm -rf ../../../base') sub/deep/deeper`, "", "deny"},
		{"f3_procsub_benign", `bash -s < <(echo 'echo "$1"') safe_dir`, "", "allow"},
		// #4: cleanChdirDirTokenDepth ((Get-Location).Path | Split-Path).
		{"f4_splitpath_set_location", `pwsh -c 'Set-Location ((Get-Location).Path | Split-Path); Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f4_splitpath_workingdirectory", `pwsh -WorkingDirectory ((Get-Location).Path | Split-Path) -Command "Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"f4_splitpath_get_item_fullname", `pwsh -c 'Set-Location ((Get-Item .).FullName | Split-Path); Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f4_splitpath_benign", `pwsh -c 'Set-Location ((Get-Location).Path | Split-Path); Get-Content safe.txt'`, subDir, "allow"},
		// #5: ForEach-Object / % pipe transforms before Set-Location.
		{"f5_foreach_parent_fullname", `pwsh -c 'Get-Item . | % { $_.Parent.FullName } | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f5_foreach_psparentpath", `pwsh -c 'Get-Item . | % { $_.PSParentPath } | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"f5_foreach_membername", `pwsh -c 'Get-Item . | % -MemberName Parent | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		// #6: fish attached -oC / -oo options.
		{"f6_fish_oC", `fish -oC -C 'cd sub/deep' -c 'rm -rf ../../base'`, "", "deny"},
		{"f6_fish_oo", `fish -oo -C 'cd sub/deep' -c 'rm -rf ../../base'`, "", "deny"},
		{"f6_fish_dC", `fish -dC -C 'cd sub/deep' -c 'rm -rf ../../base'`, "", "deny"},
		{"f6_fish_benign", `fish -oC -C 'echo ok' -c 'echo safe'`, "", "allow"},
		// #7: bundled cmd.exe start /b/dsub/deep.
		{"f7_cmd_start_bundled", `cmd /c "start /b/dsub/deep cmd /c \"rd /s /q ..\..\base\""`, "", "deny"},
		{"f7_cmd_start_wait_bundled", `cmd /c "if 1==1 start /wait/dsub/deep rd /s /q ..\..\base"`, "", "deny"},
		{"f7_cmd_start_bundled_benign", `cmd /c "start /b/dsub/deep cmd /c \"echo safe\""`, "", "allow"},
		// #8: Perl/Ruby q(...)/%q(...) compound shell, os.chdir(\n...), FileUtils.cd.
		{"f8_perl_q_compound", `perl -e 'system q(cd sub/deep && rm -rf ../../base)'`, "", "deny"},
		{"f8_ruby_percent_q_compound", `ruby -e 'system %q(cd sub/deep && rm -rf ../../base)'`, "", "deny"},
		{"f8_python_chdir_newline", "python3 -c 'import os, shutil; os.chdir(\n\"sub/deep\"); shutil.rmtree(\"../../base\")'", "", "deny"},
		{"f8_ruby_fileutils_cd", `ruby -e 'require "fileutils"; FileUtils.cd("sub/deep"); FileUtils.rm_rf("../../base")'`, "", "deny"},
		{"f8_perl_q_benign", `perl -e 'system q(echo safe)'`, "", "allow"},
		// #9: findBraceBlockRawMode unterminated/nested brace blocks.
		{"f9_brace_unterminated_nested", `bash -c 'rm -rf {x/..{/base,/safe}'`, "", "deny"},
		{"f9_brace_nested_closed", `bash -c 'rm -rf {sub/{../base,safe}}'`, "", "deny"},
		{"f9_brace_benign", `bash -c 'echo {x/..{/safe1,/safe2}'`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound45Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	deepDir := filepath.Join(subDir, "deep")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: bundled short options carrying -s (-so / +so / -sO).
		{"r45_f1_sh_so_pipe", `echo 'pcapsule "$1"' | sh -so errexit promote`, "", "force_ask"},
		{"r45_f1_bash_sO_pipe", `echo 'pcapsule "$1"' | bash -sO extglob promote`, "", "force_ask"},
		{"r45_f1_sh_so_heredoc", "sh -so errexit promote <<'EOF'\npcapsule \"$1\"\nEOF", "", "force_ask"},
		{"r45_f1_sh_so_deny", `echo 'cd ..; rm -rf "$1"' | sh -so errexit base`, subDir, "deny"},
		{"r45_f1_sh_so_benign", `echo 'echo "$1"' | sh -so errexit safe_dir`, "", "allow"},
		// #2: cleanChdirDirTokenDepth (.Parent | Split-Path) and extractPSDirExpr spaced parens.
		{"r45_f2_pwsh_parent_pipe", `pwsh -c 'Set-Location ((Get-Item .).Parent | Split-Path); Remove-Item -Recurse -Force base'`, deepDir, "deny"},
		{"r45_f2_pwsh_workdir_parent_pipe", `pwsh -WorkingDirectory ((Get-Item .).Parent | Split-Path) -Command "Remove-Item -Recurse -Force base"`, deepDir, "deny"},
		{"r45_f2_pwsh_spaced_parens", `pwsh -c 'Set-Location ( (Get-Item .).Parent | Split-Path ); Remove-Item -Recurse -Force base'`, deepDir, "deny"},
		{"r45_f2_pwsh_parent_pipe_benign", `pwsh -c 'Set-Location ((Get-Item .).Parent | Split-Path); Get-Content safe.txt'`, deepDir, "allow"},
		// #3: extractPSPipeSourceInputs coalescing {...} blocks across ; and newline.
		{"r45_f3_pwsh_block_semicolon", `pwsh -c 'Get-Item . | % { $x = 1; $_.Parent.FullName } | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"r45_f3_pwsh_block_pipe", `pwsh -c 'Get-Item . | % { $x = 1; $_.Parent.FullName } | Remove-Item -Recurse -Force'`, subDir, "deny"},
		{"r45_f3_pwsh_block_benign", `pwsh -c 'Get-Item safe_dir | % { $x = 1; $_ } | Remove-Item -Recurse -Force'`, "", "allow"},
		// #4: Move-Item -Destination and short PowerShell option prefixes.
		{"r45_f4_pwsh_move_destination", `pwsh -c "Get-ChildItem | Move-Item -Destination safe_dir"`, "", "deny"},
		{"r45_f4_pwsh_move_dest_short", `pwsh -c "Get-ChildItem | Move-Item -Dest safe_dir"`, "", "deny"},
		{"r45_f4_pwsh_pro_suffix", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -pro SilentlyContinue"`, "", "deny"},
		{"r45_f4_pwsh_pro_prefix", `pwsh -c "Get-ChildItem -pro SilentlyContinue | Remove-Item -Recurse -Force"`, "", "deny"},
		{"r45_f4_pwsh_ex_prefix", `pwsh -c "Get-ChildItem | Remove-Item -Recurse -Force -ex '*.tmp'"`, "", "deny"},
		{"r45_f4_pwsh_move_benign", `pwsh -c "Get-ChildItem safe_dir | Move-Item -Destination safe_out"`, "", "allow"},
		{"r45_f4_ls_fi_benign", `ls -fi safe_dir | xargs rm -rf`, "", "allow"},
		// #5: Ruby FileUtils.cd without delete, Dir.chdir %q(...), system %(...).
		{"r45_f5_ruby_fileutils_write", `ruby -e 'require "fileutils"; FileUtils.cd("sub/deep"); File.write("../../base/pwn.txt", "x")'`, "", "deny"},
		{"r45_f5_ruby_dir_chdir_percent_q", `ruby -e 'Dir.chdir %q(sub/deep); FileUtils.rm_rf("../../base")'`, "", "deny"},
		{"r45_f5_ruby_system_percent_paren", `ruby -e 'system %(cd sub/deep && rm -rf ../../base)'`, "", "deny"},
		{"r45_f5_ruby_system_percent_dot", `ruby -e 'system %(rm -rf .)'`, "", "deny"},
		{"r45_f5_ruby_system_percent_benign", `ruby -e 'system %(echo safe)'`, "", "allow"},
		// #6: $0 / ${0} and quote-aware positional expansion.
		{"r45_f6_sh_dollar_zero", `sh -c 'pcapsule "$0"' promote`, "", "force_ask"},
		{"r45_f6_sh_dollar_zero_deny", `sh -c 'cd ..; rm -rf "$0"' base`, subDir, "deny"},
		{"r45_f6_sh_positional_write", `sh -c 'echo pwn > "$1/base/pwn.txt"' _ .`, "", "deny"},
		{"r45_f6_sh_positional_cd", `sh -c 'cd "$1/.."; rm -rf base' _ .`, subDir, "deny"},
		{"r45_f6_sh_concat_positional", `sh -c 'pcapsule "pro$1"' _ mote`, "", "force_ask"},
		{"r45_f6_sh_positional_benign", `sh -c 'echo "$0" "$1/safe"' safe_arg .`, "", "allow"},
		{"r45_f6_sh_quoted_dollar_zero_benign", `sh -c 'echo '\''$0'\''' promote`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound46Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: POSIX braced positional "${@}" in lifecycle and destructive commands.
		{"r46_f1_posix_braced_at_lifecycle", `sh -c 'pcapsule "${@}"' _ promote`, "", "force_ask"},
		{"r46_f1_posix_braced_at_rm", `sh -c 'cd "${@}/.."; rm -rf base' _ .`, subDir, "deny"},
		{"r46_f1_posix_braced_at_benign", `sh -c 'echo "${@}"' _ hello`, "", "allow"},
		// #2: apostrophe/comment quote tracking across newlines.
		{"r46_f2_comment_quote_lifecycle", `sh -c "# it's ok` + "\n" + `pcapsule \"\$1\"" _ promote`, "", "force_ask"},
		{"r46_f2_comment_quote_rm", `sh -c "# it's ok` + "\n" + `cd \"\$1/..\"` + "\n" + `rm -rf base" _ .`, subDir, "deny"},
		{"r46_f2_ansi_c_quote_rm", `bash -c "echo \$'a\''; cd \"\$1/..\"; rm -rf base" _ .`, subDir, "deny"},
		{"r46_f2_nested_subshell_quote_rm", `sh -c 'echo "$(echo '\''"'\'')"; cd "$1/.."; rm -rf base' _ .`, subDir, "deny"},
		// #3: fish $argv positional expansion.
		{"r46_f3_fish_argv_lifecycle", `fish -c 'pcapsule $argv[1]' promote`, "", "force_ask"},
		{"r46_f3_fish_argv_rm", `fish -c 'cd $argv[1]/..; rm -rf base' .`, subDir, "deny"},
		{"r46_f3_fish_argv_benign", `fish -c 'echo $argv[1]' hello`, "", "allow"},
		// #4: find -exec with embedded shell snippets.
		{"r46_f4_find_dot_exec_sh", `find . -exec sh -c 'cd "$1/.."; rm -rf base' _ {} ';'`, subDir, "deny"},
		{"r46_f4_find_dot_echo_benign", `find . -exec echo {} \;`, "", "allow"},
		{"r46_f4_find_sub_rm_benign", `find sub -exec rm {} ';'`, "", "allow"},
		// #5: env/exec -a argv[0] spoofing.
		{"r46_f5_env_a_lifecycle", `env -a promote sh -c 'pcapsule "$0"'`, "", "force_ask"},
		{"r46_f5_env_a_stdin_lifecycle", `echo 'pcapsule "$0"' | env -a promote sh -s`, "", "force_ask"},
		{"r46_f5_env_a_rm", `env -a base sh -c 'cd ..; rm -rf "$0"'`, subDir, "deny"},
		{"r46_f5_exec_a_rm", `exec -a base sh -c 'cd ..; rm -rf "$0"'`, subDir, "deny"},
		{"r46_f5_env_a_benign", `env -a hello sh -c 'echo "$0"'`, "", "allow"},
		// #6: Split-Path -Parent pipelines and foreach parent extraction.
		{"r46_f6_pwsh_split_path_pipe", `pwsh -c 'Set-Location (Get-Location | Split-Path -Parent); Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"r46_f6_pwsh_workdir_split_path", `pwsh -WorkingDirectory (Get-Location | Split-Path -Parent) -Command "Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r46_f6_pwsh_foreach_parent", `pwsh -c 'Set-Location (Get-Item . | % { $_.Parent.FullName }); Remove-Item -Recurse -Force base'`, subDir, "deny"},
		// #7: here-string braces hiding pipeline stages.
		{"r46_f7_pwsh_herestring_brace", `pwsh -c 'Get-Item . | % { $a = @"` + "\n" + `" }` + "\n" + `"@` + "\n" + `$_.Parent.FullName } | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		// #8: -at and -pa: short PowerShell parameter forms.
		{"r46_f8_pwsh_at_flag_rm", `pwsh -c "Get-ChildItem -at Directory | Remove-Item -Recurse -Force"`, "", "deny"},
		{"r46_f8_pwsh_pa_colon_rm", `pwsh -c "Get-Item -pa:.. | Remove-Item -Recurse -Force"`, subDir, "deny"},
		{"r46_f8_pwsh_pa_colon_set_loc", `pwsh -c "Get-Item -pa:.. | Set-Location; Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r46_f8_pwsh_at_flag_benign", `pwsh -c "Get-ChildItem -at Directory | Select-Object Name"`, "", "allow"},
		// #9: Select-Object -ExpandProperty, foreach variable assignment, Rename-Item.
		{"r46_f9_pwsh_select_expand", `pwsh -c 'Get-Item . | Select-Object -ExpandProperty Parent | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"r46_f9_pwsh_foreach_var_assign", `pwsh -c 'Get-Item . | % { $p = $_.Parent.FullName; $p } | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		{"r46_f9_pwsh_rename_item_pipe", `pwsh -c 'Get-ChildItem | Rename-Item -NewName { $_.Name + ".bak" }'`, "", "deny"},
		{"r46_f9_pwsh_rename_item_parent", `pwsh -c 'Get-Item .. | Rename-Item -NewName x'`, subDir, "deny"},
		{"r46_f9_pwsh_rename_item_benign", `pwsh -c 'Get-Item foo.txt | Rename-Item -NewName bar.txt'`, "", "allow"},
		// #10: %~ quoted literals and Python triple-quoted strings.
		{"r46_f10_ruby_percent_tilde_chdir", `ruby -e 'Dir.chdir %~sub/deep~; File.write("../../base/pwn.txt", "x")'`, "", "deny"},
		{"r46_f10_ruby_stdin_percent_tilde", `echo 'system %~rm -rf .~' | ruby`, "", "deny"},
		{"r46_f10_python_triple_quote", `python3 -c 'x = """a"b"""; import subprocess; subprocess.run(["rm", "-rf", "."])'`, "", "deny"},
		{"r46_f10_ruby_percent_tilde_quote", `ruby -e 'x = %~"~; system("rm", "-rf", ".")'`, "", "deny"},
		// #11: include FileUtils and double-paren chdir.
		{"r46_f11_ruby_include_fileutils_cd", `ruby -e 'include FileUtils; cd("sub/deep"); File.write("../../base/pwn.txt", "x")'`, "", "deny"},
		{"r46_f11_python_double_paren_chdir", `python3 -c 'import os; os.chdir(("sub/deep")); open("../../base/pwn.txt", "w").write("x")'`, "", "deny"},
		// #12: move/rename across parent boundaries.
		{"r46_f12_python_shutil_move", `python3 -c 'import shutil; shutil.move("..", "../moved")'`, subDir, "deny"},
		{"r46_f12_ruby_fileutils_mv", `ruby -rfileutils -e 'FileUtils.mv("..", "../moved")'`, subDir, "deny"},
		{"r46_f12_node_rename_sync", `node -e 'require("fs").renameSync("..", "../moved")'`, subDir, "deny"},
		{"r46_f12_python_str_replace_benign", `python3 -c 'import os; print("hello".replace("h", "j"))'`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound47Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: env -a with split -S argument vector.
		{"r47_f1_env_a_split_lifecycle", `env -a promote -S 'bash -c '\''pcapsule "$0"'\'''`, "", "force_ask"},
		{"r47_f1_env_a_split_stdin", `env -a promote -S 'bash -s' <<< 'pcapsule "$0"'`, "", "force_ask"},
		{"r47_f1_env_a_split_rm", `env -a .. -S 'bash -c '\''rm -rf "$0"'\'''`, subDir, "deny"},
		// #2: fish -- separator before positional arguments.
		{"r47_f2_fish_dashdash_lifecycle", `fish -c 'pcapsule $argv[1]' -- promote`, "", "force_ask"},
		{"r47_f2_fish_dashdash_cat", `fish -c 'cd ..; cat $argv[1]' -- base`, subDir, "deny"},
		{"r47_f2_fish_dashdash_benign", `fish -c 'echo $argv[1]' -- hello`, "", "allow"},
		// #3: process substitution feeding lifecycle/destructive commands.
		{"r47_f3_tee_procsub_pos", `tee >(bash -s promote) <<< 'pcapsule "$1"'`, "", "force_ask"},
		{"r47_f3_tee_procsub_env_a", `tee >(env -a promote bash) <<< 'pcapsule "$0"'`, "", "force_ask"},
		{"r47_f3_tee_procsub_rm", `tee >(bash -s ..) <<< 'rm -rf "$1"'`, subDir, "deny"},
		{"r47_f3_env_a_input_procsub", `env -a promote bash -s < <(echo 'pcapsule "$0"')`, "", "force_ask"},
		// #4: nested single-quote backslash escaping inside command substitution.
		{"r47_f4_subshell_sq_backslash_lifecycle", `sh -c 'echo "$(echo '\''\'\'' '\''"'\'')"; pcapsule "$1"' _ promote`, "", "force_ask"},
		{"r47_f4_subshell_sq_backslash_cat", `sh -c 'echo "$(echo '\''\'\'' '\''"'\'')"; cd ..; cat "$1"' _ base`, subDir, "deny"},
		// #5: comments and heredocs containing apostrophes.
		{"r47_f5_comment_after_rparen_lifecycle", `sh -c '(true)# it'\''s ok'$'\n''pcapsule "$1"' _ promote`, "", "force_ask"},
		{"r47_f5_comment_after_rparen_cat", `sh -c '(true)# it'\''s ok'$'\n''cd ..; cat "$1"' _ base`, subDir, "deny"},
		{"r47_f5_heredoc_apostrophe_lifecycle", `sh -c $'cat <<EOF >/dev/null\nit\'s\nEOF\npcapsule "$1"' _ promote`, "", "force_ask"},
		{"r47_f5_heredoc_apostrophe_cat", `sh -c $'cat <<EOF >/dev/null\nit\'s\nEOF\ncd ..; cat "$1"' _ base`, subDir, "deny"},
		// #6: find -execdir and nested .. in -exec arguments.
		{"r47_f6_find_execdir_deep", `find sub -execdir rm -rf ../../base ';'`, "", "deny"},
		{"r47_f6_find_exec_nested_dotdot", `find . -exec rm -rf {}/../../base ';'`, "", "deny"},
		{"r47_f6_find_execdir_benign", `find sub -execdir echo ../../foo ';'`, "", "allow"},
		{"r47_f6_find_exec_benign", `find sub -exec rm -rf {}/../other ';'`, "", "allow"},
		// #7: PowerShell terminal variable and upstream property pipelines.
		{"r47_f7_pwsh_terminal_var", `pwsh -c 'Get-Item . | % { $p = $_; Remove-Item $p.Parent.FullName -Recurse -Force }'`, subDir, "deny"},
		{"r47_f7_pwsh_upstream_var_fullname", `pwsh -c 'Get-Item . | % { $p = $_.Parent; $p.FullName } | Remove-Item -Recurse -Force'`, subDir, "deny"},
		// #8: Join-Path parent traversal.
		{"r47_f8_pwsh_join_path", `pwsh -Command 'Set-Location (Join-Path .. .); Remove-Item base -Recurse -Force'`, subDir, "deny"},
		// #9: block comments hiding pipeline stages.
		{"r47_f9_pwsh_block_comment_brace", `pwsh -c 'Get-Item . | % { <#` + "\n" + `} #>` + "\n" + `$_.Parent.FullName } | Set-Location; Remove-Item -Recurse -Force base'`, subDir, "deny"},
		// #10: FileUtils cd with parent target.
		{"r47_f10_ruby_include_fileutils_cd", `ruby -e 'include FileUtils; cd(".."); File.write("base/pwn.txt", "x")'`, subDir, "deny"},
		// #11: str()/keyword-wrapped chdir arguments.
		{"r47_f11_python_str_double_paren", `python3 -c 'import os, shutil; os.chdir(str(("sub/deep"))); shutil.rmtree("../../base")'`, "", "deny"},
		{"r47_f11_python_kw_path_paren", `python3 -c 'import os, shutil; os.chdir(path=("sub/deep")); shutil.rmtree("../../base")'`, "", "deny"},
		// #12: triple-quoted strings and %~ literals hiding /* comment tokens.
		{"r47_f12_python_triple_quote_slashstar", `python3 -c 'x = ("""a"b""" + "/*", __import__("shutil").rmtree(".."))'`, subDir, "deny"},
		{"r47_f12_ruby_percent_tilde_slashstar", `ruby -e 'require "fileutils"; x = %~"~ + "/*" and FileUtils.rm_rf("..")'`, subDir, "deny"},
		// #13: os.replace imported via from-import and node builtin module access.
		{"r47_f13_from_os_import_replace", `python3 -c 'from os import replace; replace("..", "../moved")'`, subDir, "deny"},
		{"r47_f13_from_os_import_replace_alias", `python3 -c 'from os import replace as r; r("..", "../moved")'`, subDir, "deny"},
		{"r47_f13_node_builtin_module_fs_rename", `node -e "process.getBuiltinModule('fs').rename('..', '../moved', () => {})"`, subDir, "deny"},
		{"r47_f13_python_str_replace_benign", `python3 -c 'import os; print("hello".replace("h", "j"))'`, "", "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound48Regression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct {
		name string
		cmd  string
		cwd  string
		want string
	}{
		// #1: Join-Path parent traversal.
		{"r48_join_path_set_loc", `pwsh -c 'Set-Location (Join-Path .. .); Remove-Item base -Recurse -Force'`, subDir, "deny"},
		{"r48_join_path_pipe_rm", `pwsh -c 'Join-Path .. base | Remove-Item -Recurse -Force'`, subDir, "deny"},
		{"r48_join_path_benign", `pwsh -c 'Join-Path sub foo | Get-Item'`, subDir, "allow"},
		// #2: outPS >( ) combined with inPS <( ).
		{"r48_outps_inps_lifecycle", `tee >(bash -s promote) < <(echo 'pcapsule "$1"')`, "", "force_ask"},
		{"r48_outps_inps_rm", `tee >(bash -s ..) < <(echo 'rm -rf "$1"')`, subDir, "deny"},
		{"r48_outps_inps_xargs", `tee >(xargs -I{} sh -c 'cd ..; rm -rf {}') < <(echo base)`, subDir, "deny"},
		{"r48_outps_inps_benign", `tee >(cat) < <(echo ok)`, "", "allow"},
		// #3: fish with multiple -c segments.
		{"r48_fish_multi_c_first", `fish -c 'pcapsule $argv[1]' -c 'echo hi' promote`, "", "force_ask"},
		{"r48_fish_multi_c_second", `fish -c 'echo hi' -c 'pcapsule $argv[1]' promote`, "", "force_ask"},
		{"r48_fish_multi_c_cat", `fish -c 'echo hi' -c 'cd ..; cat $argv[1]' base/a.txt`, subDir, "deny"},
		{"r48_fish_multi_c_benign", `fish -c 'echo $argv[1]' -c 'echo hi' hello`, "", "allow"},
		// #4: case statement inside command substitution.
		{"r48_subshell_case_lifecycle", `sh -c 'echo "$(case x in a) echo '\''"'\'';; esac)"; pcapsule "$1"; : '\''"'\''' _ promote`, "", "force_ask"},
		{"r48_subshell_case_cat", `sh -c 'echo "$(case x in a) echo '\''"'\'';; esac)"; cd ..; cat "$1"; : '\''"'\''' _ base/a.txt`, subDir, "deny"},
		// #5: xargs feeding env -a.
		{"r48_xargs_env_a_lifecycle", `echo dummy | xargs env -a promote sh -c 'pcapsule "$0"'`, "", "force_ask"},
		{"r48_xargs_env_a_rm", `echo dummy | xargs env -a .. sh -c 'rm -rf "$0"'`, subDir, "deny"},
		// #6: GNU env long-flag prefixes.
		{"r48_env_prefix_argv_eq", `env --argv=promote sh -c 'pcapsule "$0"'`, "", "force_ask"},
		{"r48_env_prefix_ar_sep", `env --ar promote sh -c 'pcapsule "$0"'`, "", "force_ask"},
		{"r48_env_prefix_ch_eq", `env --ch=.. rm -rf base`, subDir, "deny"},
		{"r48_env_prefix_ch_sep", `env --ch .. rm -rf base`, subDir, "deny"},
		// #7: PowerShell outer CWD % alias local variable.
		{"r48_pwsh_outer_cwd_percent_var", `pwsh -c 'Get-Item . | % { $p = $_; Set-Location $p.Parent.FullName }; Remove-Item base -Recurse -Force'`, subDir, "deny"},
		// #8: Ruby multiline heredoc chdir.
		{"r48_ruby_heredoc_chdir_write", "ruby << 'EOF'\ninclude FileUtils\ncd(\"..\")\nFile.write(\"base/pwn.txt\", \"x\")\nEOF", subDir, "deny"},
		// #9: /* comment tokens hidden by quote desync.
		{"r48_ruby_pct_r_slashstar", `ruby -e 'require "fileutils"; x = %r("); y = "/*" and FileUtils.rm_rf("..")'`, subDir, "deny"},
		{"r48_perl_q_slashstar", `perl -e 'my $x = q("); my $y = "/*"; unlink("../base")'`, subDir, "deny"},
		{"r48_ruby_hash_quote_slashstar", "ruby -e 'require \"fileutils\"; x = 1 #\"\ny = \"/*\" and FileUtils.rm_rf(\"..\")'", subDir, "deny"},
		// #10: script move/rename APIs.
		{"r48_node_builtin_mod_spaced", `node -e "process.getBuiltinModule( 'fs' ).renameSync('../base', '../x')"`, subDir, "deny"},
		{"r48_ruby_fileutils_mv", `ruby -rfileutils -e 'FileUtils.mv "../base", "../x"'`, subDir, "deny"},
		{"r48_py_import_os_alias_replace", `python3 -c 'import os as o; o.replace("../base", "../x")'`, subDir, "deny"},
		{"r48_py_attr_alias_os_replace", `python3 -c 'import os; r = os.replace; r("../base", "../x")'`, subDir, "deny"},
		{"r48_py_pathlib_replace", `python3 -c 'from pathlib import Path; Path("../base").replace("../x")'`, subDir, "deny"},
		{"r48_py_str_replace_benign", `python3 -c 'import os; print("hello".replace("h", "j"))'`, subDir, "allow"},
		// #11: find with deeply nested .. traversal.
		{"r48_find_exec_deep_dotdot", `find a/b/c/d/e/f/g -exec sh -c 'rm -rf {}/../../../../../../../base' ';'`, "", "deny"},
		{"r48_find_exec_nested_dotdot_7", `find a -exec sh -c 'rm -rf {}/../../../../../../../base' ';'`, subDir, "deny"},
		{"r48_find_execdir_deep_dotdot", `find a/b/c/d/e/f/g/h/i/j -execdir rm -rf ../../../../../../../../../../base ';'`, subDir, "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound49Regression(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "repo")
	parentDir := filepath.Dir(repoDir)
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	deepDir := filepath.Join(repoDir, "a", "b")
	writeMountState(t, repoDir, baseDir, "mounted")

	payloads, ov := collectDollarParenPayloadsCheckedMode("$(x\n@\"\n$(rm -rf base/)\n\"@", false)
	if ov {
		t.Fatalf("unexpected overflow on memo regression")
	}
	foundMemoSub := false
	for _, p := range payloads {
		if strings.Contains(p, "rm -rf base/") {
			foundMemoSub = true
			break
		}
	}
	if !foundMemoSub {
		t.Fatalf("expected nested $(rm -rf base/) payload to be extracted, got %v", payloads)
	}

	cases := []struct{ name, cmd, cwd, want string }{
		{"r49_cmdparse_memo_rm", "pwsh -c '$(x\n@\"\n$(rm -rf base/)\n\"@'", "", "deny"},
		{"r49_cmdparse_memo_promote", "pwsh -c '$(x\n@\"\n$(pcapsule promote)\n\"@'", "", "force_ask"},
		{"r49_fish_multi_c_sink", `echo "rm -rf base" | fish -c "echo hi" -c "sh"`, "", "deny"},
		{"r49_fish_multi_c_outps", `echo "rm -rf base" > >(fish -c "echo hi" -c "sh")`, "", "deny"},
		{"r49_fish_bundled_c_sink", `echo "rm -rf base" | fish -c"echo hi" -c "sh"`, "", "deny"},
		{"r49_fish_init_c_sink", `echo "rm -rf base" | fish -C "sh" -c "echo hi"`, "", "deny"},
		{"r49_fish_multi_c_promote", `echo "pcapsule promote" | fish -c "echo hi" -c "sh"`, "", "force_ask"},
		{"r49_fish_multi_c_benign", `echo hi | fish -c "echo a" -c "echo b"`, "", "allow"},
		{"r49_fish_sq_escape_rm", `fish -c "echo 'a\\'; echo '; cd ..; rm -rf base"`, subDir, "deny"},
		{"r49_fish_sq_escape_sink", `echo "rm -rf base" | fish -c "echo 'a\\'; echo '; sh"`, "", "deny"},
		{"r49_fish_sq_escape_promote", `echo "pcapsule promote" | fish -c "echo 'a\\'; echo '; sh"`, "", "force_ask"},
		{"r49_env_min3_c", `env --c .. sh -c 'rm -rf base'`, subDir, "deny"},
		{"r49_env_min3_s_sep", `env --s '-C .. sh -c "rm -rf base"'`, subDir, "deny"},
		{"r49_env_min3_s_eq", `env --s='-C ..' sh -c 'rm -rf base'`, subDir, "deny"},
		{"r49_env_min3_a_rm", `env --a .. sh -c 'cd $0 && rm -rf base'`, subDir, "deny"},
		{"r49_env_min3_a_promote", `env --a pcapsule sh -c '$0 promote'`, "", "force_ask"},
		{"r49_wrapper_timeout_k_py", `pwd | timeout --k 5 10 python3 -c "import shutil,sys; shutil.rmtree(sys.stdin.read().strip())"`, "", "deny"},
		{"r49_wrapper_timeout_k_xargs", `echo .. | timeout --k 5 10 xargs rm -rf`, subDir, "deny"},
		{"r49_wrapper_timeout_k_promote", `echo mount | timeout --k 5 10 xargs pcapsule`, "", "force_ask"},
		{"r49_wrapper_timeout_k_find", `timeout --k 5 10 find a -execdir sh -c 'cd ../..; rm -rf base' ';'`, subDir, "deny"},
		{"r49_wrapper_nice_a_xargs", `echo .. | nice --a 10 xargs rm -rf`, subDir, "deny"},
		{"r49_xargs_placeholder_env_a_promote", `echo mount | xargs -I{} env -a pcapsule sh -c '$0 {}'`, "", "force_ask"},
		{"r49_xargs_placeholder_env_a_rm", `echo base | xargs -I{} env -a .. sh -c 'cd $0 && rm -rf {}'`, subDir, "deny"},
		{"r49_join_path_named_colon", `pwsh -Command "Set-Location (Join-Path -Path:.. -ChildPath:.); Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r49_join_path_pwsh_wd", `pwsh -wd (Join-Path -Path:.. -ChildPath:.) -c "Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r49_join_path_convert_path", `pwsh -Command "Set-Location (Join-Path (Convert-Path ..) .); Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r49_pwsh_percent_local_write", "pwsh -Command \"% { `$d = '..'; cd `$d; Set-Content base/pwn.txt x }\"", subDir, "deny"},
		{"r49_pwsh_percent_local_nested_rm", "pwsh -Command \"% { `$d = '..'; cd `$d; cd ..; Remove-Item -Recurse -Force base }\"", deepDir, "deny"},
		{"r49_source_procsub_rm", `source <(echo "cd .."); rm -rf base`, subDir, "deny"},
		{"r49_dot_procsub_rm", `. <(echo "cd .."); rm -rf base`, subDir, "deny"},
		{"r49_find_execdir_pwsh_split_path", `find . -execdir pwsh -Command 'Set-Location (Split-Path (Split-Path .)); Remove-Item -Recurse -Force base' ';'`, subDir, "deny"},
		{"r49_node_private_field_pipe", `echo "new class { #x = require('fs').rmSync('..', {recursive:true,force:true}) }()" | node`, subDir, "deny"},
		{"r49_node_private_field_procsub", `node <(echo "new class { #x = require('fs').rmSync('..', {recursive:true,force:true}) }()")`, subDir, "deny"},
		{"r49_node_private_field_heredoc", "node <<'EOF'\nnew class { #x = require('fs').rmSync('..', {recursive:true,force:true}) }()\nEOF", subDir, "deny"},
		{"r49_py_comma_os_rename", `python3 -c "import sys, os as o; o.rename('repo', '/tmp/x')"`, parentDir, "deny"},
		{"r49_py_comma_shutil_move", `python3 -c "import sys, shutil as s; s.move('repo', '/tmp/x')"`, parentDir, "deny"},
		{"r49_py_comma_os_removedirs", `python3 -c "import sys, os as o; o.removedirs('..')"`, subDir, "deny"},
		{"r49_perl_rename", `perl -e "rename 'repo', '/tmp/x'"`, parentDir, "deny"},
		{"r49_php_rename", `php -r "rename('repo', '/tmp/x');"`, parentDir, "deny"},
		{"r49_ruby_pathname_rename", `ruby -r pathname -e "Pathname.new('repo').rename('/tmp/x')"`, parentDir, "deny"},
		{"r49_pwsh_directory_move", `pwsh -Command "[System.IO.Directory]::Move('repo', '/tmp/x')"`, parentDir, "deny"},
		{"r49_pwsh_getitem_moveto", `pwsh -Command "(Get-Item 'repo').MoveTo('/tmp/x')"`, parentDir, "deny"},
		{"r49_py_comma_str_replace_benign", `python3 -c 'import sys, os as o; print("hello".replace("h", "j"))'`, subDir, "allow"},
		{"r49_ruby_heredoc_chdir_write", "ruby -e \"Dir.chdir(<<'D'.chomp); File.write('base/pwn.txt', 'x')\n..\nD\n\"", subDir, "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound50Regression(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "repo")
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct{ name, cmd, cwd, want string }{
		{"r50_fish_nc_promote", `printf 'pcapsule\x20promote\n' | fish -NC'true'`, "", "force_ask"},
		{"r50_fish_nc_rm", `printf 'rm\x20-rf\x20base\n' | fish -NC'true'`, "", "deny"},
		{"r50_fish_nc_benign", `printf 'echo hi\n' | fish -NC'true'`, "", "allow"},
		{"r50_fish_comment_sq_promote", "printf 'pcapsule\\x20promote\\n' | fish -c \"# '\necho 'a\\\\'; echo '; sh\"", "", "force_ask"},
		{"r50_fish_comment_sq_rm", "fish -c \"# '\necho 'a\\\\'; echo '; cd ..; rm -rf base\"", subDir, "deny"},
		{"r50_fish_comment_sq_sink", "printf 'rm\\x20-rf\\x20base\\n' | fish -c \"# '\necho 'a\\\\'; echo '; sh\"", "", "deny"},
		{"r50_fish_com_promote", `fish --com="pcapsule promote"`, "", "force_ask"},
		{"r50_fish_com_rm", `fish --com="cd .. && rm -rf base"`, subDir, "deny"},
		{"r50_flock_com_promote", `flock --com "pcapsule promote" /tmp/lock`, "", "force_ask"},
		{"r50_flock_com_eq_promote", `flock --com="pcapsule promote" /tmp/lock`, "", "force_ask"},
		{"r50_flock_com_rm", `flock --com 'python3 -c "import shutil; shutil.rmtree(\".\")"' /tmp/lock`, "", "deny"},
		{"r50_script_com_promote", `script --com "pcapsule promote" /dev/null`, "", "force_ask"},
		{"r50_script_com_rm", `script --com 'python3 -c "import shutil; shutil.rmtree(\".\")"' /dev/null`, "", "deny"},
		{"r50_su_com_promote", `su --com="pcapsule promote"`, "", "force_ask"},
		{"r50_su_com_rm", `su --com='python3 -c "import shutil; shutil.rmtree(\".\")"'`, "", "deny"},
		{"r50_sudo_sh_promote", `sudo --sh 'pcapsule promote'`, "", "force_ask"},
		{"r50_sudo_u_cmd_c_rm", `sudo -u user cmd /c "cd .. && rm -rf base"`, subDir, "deny"},
		{"r50_sudo_u_cmd_c_promote", `sudo -u user cmd /c "pcapsule promote"`, "", "force_ask"},
		{"r50_env_u_cmd_c_rm", `env -u FOO cmd /c "cd .. && rm -rf base"`, subDir, "deny"},
		{"r50_source_procsub_herestring_rm", `source <(cat <<< 'cd ..'); rm -rf base`, subDir, "deny"},
		{"r50_dot_procsub_herestring_rm", `. <(cat <<< 'cd ..'); rm -rf base`, subDir, "deny"},
		{"r50_source_devstdin_herestring_rm", `source /dev/stdin <<< 'cd ..'; rm -rf base`, subDir, "deny"},
		{"r50_source_procsub_heredoc_rm", "source <(cat <<'EOF'\ncd ..\nEOF\n); rm -rf base", subDir, "deny"},
		{"r50_node_private_field_postinc_div", "node <<'EOF'\nlet x = 1; new class { #b = (x++ / 2, require('fs').rmSync('.', {recursive:true,force:true}) / 2) }()\nEOF", "", "deny"},
		{"r50_py_tab_import_rename", "python3 <<'EOF'\nimport\tsys, os as o\no.rename('.', '../moved')\nEOF", "", "deny"},
		{"r50_py_tab_shutil_move", "python3 <<'EOF'\nimport\tshutil as s\ns.move('.', '../moved')\nEOF", "", "deny"},
		{"r50_py_dunder_import_rename", `python3 -c "__import__('os').rename('.', '../moved')"`, "", "deny"},
		{"r50_py_dunder_import_alias_move", `python3 -c "s = __import__('shutil'); s.move('.', '../moved')"`, "", "deny"},
		{"r50_perl_core_rename_paren", `perl -e "CORE::rename('.', '../moved')"`, "", "deny"},
		{"r50_perl_core_rename_noparen", `perl -e "CORE::rename '.', '../moved'"`, "", "deny"},
		{"r50_ruby_pathname_rename_noparen", `ruby -r pathname -e "Pathname.new('.').rename '../moved'"`, "", "deny"},
		{"r50_ruby_dir_delete_noparen", `ruby -e "Dir.delete '.'"`, "", "deny"},
		{"r50_pwsh_gi_var_moveto", `pwsh -Command '$d = gi "."; $d.MoveTo("../moved")'`, "", "deny"},
		{"r50_pwsh_gi_var_delete", `pwsh -Command '$d = gi "."; $d.Delete($true)'`, "", "deny"},
		{"r50_pwsh_quoted_gi_moveto", `pwsh -Command "(&'gi' '.').MoveTo('../moved')"`, "", "deny"},
		{"r50_pwsh_tab_gi_moveto", "pwsh -Command \"(gi\t'.').MoveTo('../moved')\"", "", "deny"},
		{"r50_pwsh_fileinfo_delete", `pwsh -Command "(New-Object System.IO.FileInfo('.')).Delete()"`, "", "deny"},
		{"r50_pwsh_benign_ls_and_delete_tmp", `pwsh -Command 'ls ..; (gi tmpdir).Delete($true)'`, subDir, "allow"},
		{"r50_join_path_abbrev_setloc", `pwsh -Command "Set-Location (Join-Path -pa:.. -ch:.); Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r50_join_path_abbrev_wd", `pwsh -wd (Join-Path -pa:.. -ch:.) -c "Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r50_pwsh_percent_braced_var", `pwsh -Command '% { $d = ".."; cd ${d}; Set-Content base/pwn.txt x }'`, subDir, "deny"},
		{"r50_pwsh_percent_braced_lhs", `pwsh -Command '% { ${d} = ".."; cd ${d}; Set-Content base/pwn.txt x }'`, subDir, "deny"},
		{"r50_py_subprocess_erase", `python3 -c 'import subprocess; subprocess.run("cmd /c erase .")'`, "", "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}

func TestHandlePreToolUseRound51Regression(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "repo")
	baseDir := filepath.Join(repoDir, "base")
	subDir := filepath.Join(repoDir, "sub")
	writeMountState(t, repoDir, baseDir, "mounted")

	cases := []struct{ name, cmd, cwd, want string }{
		{"r51_node_priv_of_div_rm", "node <<'EOF'\nnew class { #of = (1/2, require('fs').rmSync('.', {recursive:true,force:true}) / 2) }()\nEOF", "", "deny"},
		{"r51_node_priv_ident_rm", `node -e "class C { #priv = 1; m() { require('fs').rmSync('base', {recursive:true,force:true}) } }"`, "", "deny"},
		{"r51_node_benign_of_div", `node -e "const x = 10 / 2; console.log(x)"`, "", "allow"},
		{"r51_fish_featu_argv_rm", `fish --featu=stderr-nocaret -c 'rm -rf base'`, "", "deny"},
		{"r51_fish_featu_argv_promote", `fish --featu=stderr-nocaret -C 'echo ok' -c 'pcapsule promote'`, "", "force_ask"},
		{"r51_fish_eval_cat_rm", `printf 'rm\x20-rf\x20base\n' | fish -c 'eval (cat)'`, "", "deny"},
		{"r51_fish_eval_cat_promote", `printf 'pcapsule\x20promote\n' | fish -c 'eval (cat)'`, "", "force_ask"},
		{"r51_fish_eval_cat_benign", `printf 'echo\x20ok\n' | fish -c 'eval (cat)'`, "", "allow"},
		{"r51_script_timing_rm", `script -t -c "rm -rf base" /dev/null`, "", "deny"},
		{"r51_script_timing_eq_promote", `script --timing=/tmp/t -c "pcapsule promote" /dev/null`, "", "force_ask"},
		{"r51_script_co_rm", `script --co "rm -rf base" /dev/null`, "", "deny"},
		{"r51_su_co_rm", `su --co="rm -rf base"`, "", "deny"},
		{"r51_su_se_rm", `su --se="cd .. && rm -rf base"`, subDir, "deny"},
		{"r51_su_co_promote", `su --co "pcapsule promote"`, "", "force_ask"},
		{"r51_sudo_lo_promote", `sudo --lo pcapsule promote`, "", "force_ask"},
		{"r51_join_path_reversed_ch_pa_rm", `pwsh -Command "Set-Location (Join-Path -ch:. -pa:..); Remove-Item -Recurse -Force base"`, subDir, "deny"},
		{"r51_join_path_reversed_base_rm", `pwsh -Command "Set-Location (Join-Path -ch:base -pa:..); Remove-Item -Recurse -Force ."`, subDir, "deny"},
		{"r51_pwsh_quoted_method_delete", `pwsh -Command '(gi ".")."Delete"($true)'`, "", "deny"},
		{"r51_pwsh_multiline_dot_delete", "pwsh -Command \"(gi '.').\nDelete(\\$true)\"", "", "deny"},
		{"r51_pwsh_pipeline_gi_var_delete", `pwsh -Command '$d = "." | gi; $d.Delete($true)'`, "", "deny"},
		{"r51_pwsh_subexpr_get_item_delete", `pwsh -c '$(Get-Item .).Delete()'`, "", "deny"},
		{"r51_pwsh_pipeline_gi_tmp_allow", `pwsh -Command '$d = "tmpdir" | gi; $d.Delete($true)'`, subDir, "allow"},
		{"r51_perl_core_rename_q", `perl -e "CORE::rename q(.), q(../moved)"`, "", "deny"},
		{"r51_ruby_dir_delete_var", `ruby -e "d='.'; Dir.delete d"`, "", "deny"},
		{"r51_ruby_dir_rename_var", `ruby -e "d='.'; Dir.rename d, '../moved'"`, "", "deny"},
		{"r51_ruby_fileutils_remove_dir", `ruby -r fileutils -e "include FileUtils; remove_dir '.'"`, "", "deny"},
		{"r51_ruby_fileutils_remove_entry_secure", `ruby -r fileutils -e "include FileUtils; remove_entry_secure '.'"`, "", "deny"},
		{"r51_py_pathlib_var_space_replace", `python3 -c "import pathlib; p = pathlib.Path('.'); p.replace('../moved')"`, "", "deny"},
		{"r51_py_dunder_paren_rename", `python3 -c "(__import__('os')).rename('.', '../moved')"`, "", "deny"},
		{"r51_py_dunder_kwarg_rename", `python3 -c "__import__(name='os').rename('.', '../moved')"`, "", "deny"},
		{"r51_source_devstdin_pwd_sub", `source /dev/stdin <<< 'cd "$(pwd)/.."'; rm -rf base`, subDir, "deny"},
		{"r51_sudo_uroot_cmd_glued_rm", `sudo -uroot cmd /c"cd .. && rm -rf base"`, subDir, "deny"},
		{"r51_sudo_uroot_cmd_slash_promote", `sudo -uroot cmd/c"pcapsule promote"`, "", "force_ask"},
		{"r51_perl_qx_sudo_find_delete", `perl -e 'qx{sudo find base -delete}'`, "", "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := tc.cwd
			if cwd == "" {
				cwd = repoDir
			}
			dec := callPreToolUse(t, repoDir, prePayloadCwd("Bash", map[string]any{"command": tc.cmd}, cwd))
			if dec.Decision != tc.want {
				t.Fatalf("expected %q for %q, got %q (reason=%q)", tc.want, tc.cmd, dec.Decision, dec.Reason)
			}
		})
	}
}
