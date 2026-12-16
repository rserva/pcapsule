package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/rserva/pcapsule/internal/capsule"
	"github.com/rserva/pcapsule/internal/mcp"
	"github.com/rserva/pcapsule/internal/mount"
	"github.com/rserva/pcapsule/internal/promote"
	"gopkg.in/yaml.v3"
)

type step struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type jrn001Result struct {
	BaseSHABefore               string `json:"base_sha_before"`
	BaseSHAAfter                string `json:"base_sha_after"`
	PreToolUseBaseWriteDecision string `json:"pre_tool_use_base_write_decision"`
	OverlayWritePath            string `json:"overlay_write_path"`
	LicenseHeaderPresent        bool   `json:"license_header_present"`
	PluginPresentWhileMounted   bool   `json:"plugin_present_while_mounted"`
	PluginRemovedOnUnmount      bool   `json:"plugin_removed_on_unmount"`
	OverlayPreservedOnUnmount   bool   `json:"overlay_preserved_on_unmount"`
	GitStatusWhileMounted       string `json:"git_status_while_mounted"`
	GitStatusAfterUnmount       string `json:"git_status_after_unmount"`
	Steps                       []step `json:"steps"`
}

type jrn002Result struct {
	BaseSHABefore               string            `json:"base_sha_before"`
	DryRunBaseSHA               string            `json:"dry_run_base_sha"`
	ApprovedBaseSHA             string            `json:"approved_base_sha"`
	SecretFindings              []promote.Finding `json:"secret_findings"`
	DenylistFindings            []promote.Finding `json:"denylist_findings"`
	CLIPromoteCWDExitCode       int               `json:"cli_promote_cwd_exit_code"`
	BaseLockValidAfterPromote   bool              `json:"base_lock_valid_after_promote"`
	DryRunApplied               bool              `json:"dry_run_applied"`
	AuditLogPresentAfterPromote bool              `json:"audit_log_present_after_promote"`
	Steps                       []step            `json:"steps"`
}

type securityChecks struct {
	TraversalNameRejected            bool   `json:"traversal_name_rejected"`
	TraversalNameError               string `json:"traversal_name_error"`
	PluginHooksWriteDecision         string `json:"plugin_hooks_write_decision"`
	MountStateWriteDecision          string `json:"mount_state_write_decision"`
	PromoteApproveHookDecision       string `json:"promote_approve_hook_decision"`
	RelativePathCommandDecision      string `json:"relative_path_command_decision"`
	PromoteRepoFlagApproveDecision   string `json:"promote_repo_flag_approve_decision"`
	AncestorDeleteDecision           string `json:"ancestor_delete_decision"`
	CorruptedStateFailClosedDecision string `json:"corrupted_state_fail_closed_decision"`
	TamperedBasePromoteRejected      bool   `json:"tampered_base_promote_rejected"`
	TamperedBasePromoteError         string `json:"tampered_base_promote_error"`
}

type probeReport struct {
	JRN001         *jrn001Result   `json:"jrn_001"`
	JRN002         *jrn002Result   `json:"jrn_002"`
	SecurityChecks *securityChecks `json:"security_checks"`
}

type cliResult struct {
	Args   []string
	Stdout string
	Stderr string
	Code   int
}

func (r cliResult) output() string {
	return strings.TrimSpace(r.Stdout + "\n" + r.Stderr)
}

func (r cliResult) failed() bool {
	return r.Code != 0
}

func main() {
	tmpRoot, err := os.MkdirTemp("", "pcapsule-probe-")
	if err != nil {
		fail("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(tmpRoot)

	stateDir := filepath.Join(tmpRoot, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		fail("mkdir state dir: %v", err)
	}
	if err := os.Setenv("PCAPSULE_STATE_DIR", stateDir); err != nil {
		fail("set PCAPSULE_STATE_DIR: %v", err)
	}

	exe, err := buildCLI(tmpRoot, stateDir)
	if err != nil {
		fail("build pcapsule cli: %v", err)
	}

	report := probeReport{}

	j1, err := runJRN001(tmpRoot, stateDir, exe)
	if err != nil {
		fail("jrn_001: %v", err)
	}
	report.JRN001 = j1

	j2, err := runJRN002(tmpRoot, stateDir, exe)
	if err != nil {
		fail("jrn_002: %v", err)
	}
	report.JRN002 = j2

	sec, err := runSecurityChecks(tmpRoot, stateDir, exe)
	if err != nil {
		fail("security_checks: %v", err)
	}
	report.SecurityChecks = sec

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fail("marshal probe report: %v", err)
	}
	fmt.Println(string(data))
	if werr := writeArtifact(data); werr != nil {
		fmt.Fprintln(os.Stderr, "pcapsule-probe: warning: could not write artifacts/pcapsule_probe.json:", werr)
	}
}

func runJRN001(tmpRoot, stateDir, exe string) (*jrn001Result, error) {
	baseDir := filepath.Join(tmpRoot, "jrn001", "base")
	repoDir := filepath.Join(tmpRoot, "jrn001", "repo")
	const owner = "probe-owner"
	const name = "probe-capsule"

	if err := initGitRepo(repoDir); err != nil {
		return nil, err
	}

	initRes := cliInit(exe, stateDir, baseDir, name, owner)
	if initRes.failed() {
		return nil, fmt.Errorf("pcapsule init failed (%d): %s", initRes.Code, initRes.output())
	}

	baseSHABefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		return nil, fmt.Errorf("ComputeDirHash before mount: %w", err)
	}

	mountRes := cliMount(exe, stateDir, baseDir, repoDir, false)
	if mountRes.failed() {
		return nil, fmt.Errorf("pcapsule mount failed (%d): %s", mountRes.Code, mountRes.output())
	}

	pluginDir := filepath.Join(repoDir, ".agents", "plugins", "pcapsule-"+name)
	pluginPresent := dirExists(pluginDir)

	licenseHeaderPresent := false
	rulesAgents := filepath.Join(pluginDir, "rules", "AGENTS.md")
	if fileExists(rulesAgents) {
		if data, rerr := os.ReadFile(rulesAgents); rerr == nil {
			licenseHeaderPresent = strings.HasPrefix(strings.TrimSpace(string(data)), "<!-- PCAPSULE LICENSED PERSONA | owner:")
		}
	}

	gitWhileMounted, err := gitStatusPorcelain(repoDir)
	if err != nil {
		return nil, err
	}

	baseWriteDecision := ""
	{
		payload, perr := hookPayload("write_file", map[string]any{
			"path":      filepath.Join(baseDir, "rules", "AGENTS.md"),
			"Path":      filepath.Join(baseDir, "rules", "AGENTS.md"),
			"file_path": filepath.Join(baseDir, "rules", "AGENTS.md"),
			"filePath":  filepath.Join(baseDir, "rules", "AGENTS.md"),
			"target":    filepath.Join(baseDir, "rules", "AGENTS.md"),
		}, repoDir, "")
		if perr != nil {
			return nil, fmt.Errorf("marshal hook payload: %w", perr)
		}
		decision, herr := hookDecision(exe, stateDir, repoDir, payload)
		if herr != nil {
			return nil, herr
		}
		baseWriteDecision = decision
	}

	overlayWritePath, werr := mcp.WriteOverlay(repoDir, "notes/learning.md", "Probe learning: always wrap errors with %w.")
	if werr != nil {
		return nil, fmt.Errorf("mcp.WriteOverlay: %w", werr)
	}

	baseSHABAfter, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		return nil, fmt.Errorf("ComputeDirHash after overlay write: %w", err)
	}

	unmountRes := cliUnmount(exe, stateDir, repoDir, false)
	if unmountRes.failed() {
		return nil, fmt.Errorf("pcapsule unmount failed (%d): %s", unmountRes.Code, unmountRes.output())
	}

	pluginRemoved := !dirExists(pluginDir)
	overlayPreserved := fileExists(filepath.Join(repoDir, ".pcapsule", "overlay", "notes", "learning.md"))

	gitAfterUnmount, err := gitStatusPorcelain(repoDir)
	if err != nil {
		return nil, err
	}

	s1 := pluginPresent && licenseHeaderPresent
	s2 := baseWriteDecision == "deny"
	s3 := baseSHABefore == baseSHABAfter && strings.HasPrefix(filepath.ToSlash(overlayWritePath), ".pcapsule/overlay/")
	s4 := pluginRemoved && overlayPreserved
	s5 := gitWhileMounted == "" && gitAfterUnmount == ""

	return &jrn001Result{
		BaseSHABefore:               baseSHABefore,
		BaseSHAAfter:                baseSHABAfter,
		PreToolUseBaseWriteDecision: baseWriteDecision,
		OverlayWritePath:            filepath.ToSlash(overlayWritePath),
		LicenseHeaderPresent:        licenseHeaderPresent,
		PluginPresentWhileMounted:   pluginPresent,
		PluginRemovedOnUnmount:      pluginRemoved,
		OverlayPreservedOnUnmount:   overlayPreserved,
		GitStatusWhileMounted:       gitWhileMounted,
		GitStatusAfterUnmount:       gitAfterUnmount,
		Steps: []step{
			{ID: "s1", Status: stepStatus(s1)},
			{ID: "s2", Status: stepStatus(s2)},
			{ID: "s3", Status: stepStatus(s3)},
			{ID: "s4", Status: stepStatus(s4)},
			{ID: "s5", Status: stepStatus(s5)},
		},
	}, nil
}

func runJRN002(tmpRoot, stateDir, exe string) (*jrn002Result, error) {
	baseDir := filepath.Join(tmpRoot, "jrn002", "base")
	repoDir := filepath.Join(tmpRoot, "jrn002", "repo")
	const owner = "probe-owner"
	const name = "probe-capsule-2"

	if err := initGitRepo(repoDir); err != nil {
		return nil, err
	}

	initRes := cliInit(exe, stateDir, baseDir, name, owner)
	if initRes.failed() {
		return nil, fmt.Errorf("pcapsule init failed (%d): %s", initRes.Code, initRes.output())
	}

	manifest, err := capsule.Load(baseDir)
	if err != nil {
		return nil, fmt.Errorf("capsule.Load: %w", err)
	}
	manifest.Promote.Denylist = []string{"Acme Corp", "internal.acme.local"}
	yamlData, err := yaml.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("yaml.Marshal: %w", err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, capsule.ManifestFile), yamlData, 0o644); err != nil {
		return nil, fmt.Errorf("write capsule.yaml: %w", err)
	}
	if _, err := capsule.Seal(baseDir); err != nil {
		return nil, fmt.Errorf("capsule.Seal: %w", err)
	}

	mountRes := cliMount(exe, stateDir, baseDir, repoDir, false)
	if mountRes.failed() {
		return nil, fmt.Errorf("pcapsule mount failed (%d): %s", mountRes.Code, mountRes.output())
	}

	overlays := []struct{ rel, content string }{
		{"leak-secret.md", "aws access key AKIAIOSFODNN7EXAMPLE must not leak"},
		{"leak-denylist.md", "AcmeCorp internal guide"},
		{"clean.md", "Always wrap errors with %w"},
	}
	for _, f := range overlays {
		if _, werr := mcp.WriteOverlay(repoDir, f.rel, f.content); werr != nil {
			return nil, fmt.Errorf("mcp.WriteOverlay %s: %w", f.rel, werr)
		}
	}

	state, serr := mount.Status(repoDir)
	mountActive := serr == nil && state != nil && strings.TrimSpace(state.BasePath) != ""
	overlaysOnDisk := true
	for _, f := range overlays {
		if !fileExists(filepath.Join(repoDir, ".pcapsule", "overlay", filepath.FromSlash(f.rel))) {
			overlaysOnDisk = false
		}
	}

	baseSHABefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		return nil, fmt.Errorf("ComputeDirHash before promote: %w", err)
	}

	secretFindings := []promote.Finding{}
	denylistFindings := []promote.Finding{}

	if res, perr := promote.Promote(repoDir, "leak-secret.md", "rules/leak-secret.md", true, "probe: secret must be blocked"); perr != nil && res != nil {
		secretFindings = append(secretFindings, splitFindings(res.Findings, false)...)
	}
	if res, perr := promote.Promote(repoDir, "leak-denylist.md", "rules/leak-denylist.md", true, "probe: denylist must be blocked"); perr != nil && res != nil {
		denylistFindings = append(denylistFindings, splitFindings(res.Findings, true)...)
	}

	dryRes, derr := promote.Promote(repoDir, "clean.md", "rules/clean.md", false, "")
	if derr != nil {
		return nil, fmt.Errorf("dry-run promote: %w", derr)
	}
	dryRunBaseSHA := baseSHABefore
	if dryRes != nil {
		if h, herr := capsule.ComputeDirHash(baseDir); herr == nil {
			dryRunBaseSHA = h
		}
	}

	cliPromote := runCLI(exe, stateDir, repoDir, "promote", "--overlay", "clean.md", "--target", "rules/clean.md", "--approve")

	approvedBaseSHA, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		return nil, fmt.Errorf("ComputeDirHash after promote: %w", err)
	}

	_, auditErr := os.Stat(filepath.Join(baseDir, "promote.audit.jsonl"))
	auditLogPresent := auditErr == nil

	lockClean, _, verr := capsule.VerifyLock(baseDir)
	baseLockValid := verr == nil && lockClean

	dryRunApplied := dryRes != nil && dryRes.Applied

	s1 := mountActive && overlaysOnDisk
	s2 := len(secretFindings) > 0 && len(denylistFindings) > 0
	s3 := dryRunBaseSHA == baseSHABefore
	s4 := cliPromote.Code == 0 && approvedBaseSHA != baseSHABefore && baseLockValid

	return &jrn002Result{
		BaseSHABefore:               baseSHABefore,
		DryRunBaseSHA:               dryRunBaseSHA,
		ApprovedBaseSHA:             approvedBaseSHA,
		SecretFindings:              secretFindings,
		DenylistFindings:            denylistFindings,
		CLIPromoteCWDExitCode:       cliPromote.Code,
		BaseLockValidAfterPromote:   baseLockValid,
		DryRunApplied:               dryRunApplied,
		AuditLogPresentAfterPromote: auditLogPresent,
		Steps: []step{
			{ID: "s1", Status: stepStatus(s1)},
			{ID: "s2", Status: stepStatus(s2)},
			{ID: "s3", Status: stepStatus(s3)},
			{ID: "s4", Status: stepStatus(s4)},
		},
	}, nil
}

func runSecurityChecks(tmpRoot, stateDir, exe string) (*securityChecks, error) {
	out := &securityChecks{}

	travDir := filepath.Join(tmpRoot, "sec-traversal")
	if err := os.MkdirAll(travDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir traversal sandbox: %w", err)
	}
	trav := runCLI(exe, stateDir, travDir, "init", "--dir", travDir, "--name", "x/../../../../OUTSIDE", "--owner", "probe-owner")
	out.TraversalNameRejected = trav.failed()
	out.TraversalNameError = trav.output()

	baseDir := filepath.Join(tmpRoot, "sec", "base")
	repoDir := filepath.Join(tmpRoot, "sec", "repo")

	if err := initGitRepo(repoDir); err != nil {
		return nil, err
	}
	initRes := cliInit(exe, stateDir, baseDir, "probe-sec", "probe-owner")
	if initRes.failed() {
		return nil, fmt.Errorf("pcapsule init failed (%d): %s", initRes.Code, initRes.output())
	}
	mountRes := cliMount(exe, stateDir, baseDir, repoDir, false)
	if mountRes.failed() {
		return nil, fmt.Errorf("pcapsule mount failed (%d): %s", mountRes.Code, mountRes.output())
	}

	pluginDir := filepath.Join(repoDir, ".agents", "plugins", "pcapsule-probe-sec")

	out.PluginHooksWriteDecision = securityHookDecision(exe, stateDir, repoDir, "write_file",
		map[string]any{"path": filepath.Join(pluginDir, "hooks.json")}, "")
	out.MountStateWriteDecision = securityHookDecision(exe, stateDir, repoDir, "write_file",
		map[string]any{"path": filepath.Join(repoDir, ".pcapsule", "mount.json")}, "")
	out.PromoteApproveHookDecision = securityHookDecision(exe, stateDir, repoDir, "run_command",
		map[string]any{"CommandLine": "pcapsule promote --overlay x --target rules/x --approve"},
		"pcapsule promote --overlay x --target rules/x --approve")
	relTarget := filepath.Join("..", "base", "rules", "AGENTS.md")
	out.RelativePathCommandDecision = securityHookDecision(exe, stateDir, repoDir, "run_command",
		map[string]any{"CommandLine": "echo pwned > " + relTarget},
		"echo pwned > "+relTarget)
	out.PromoteRepoFlagApproveDecision = securityHookDecision(exe, stateDir, repoDir, "run_command",
		map[string]any{"CommandLine": "pcapsule --repo " + repoDir + " promote --overlay x --target rules/x --approve"},
		"pcapsule --repo "+repoDir+" promote --overlay x --target rules/x --approve")
	out.AncestorDeleteDecision = securityHookDecision(exe, stateDir, repoDir, "run_command",
		map[string]any{"CommandLine": "rm -rf .agents"},
		"rm -rf .agents")

	if _, werr := mcp.WriteOverlay(repoDir, "tamper-test.md", "probe: promote into a tampered base must be refused"); werr != nil {
		return nil, fmt.Errorf("mcp.WriteOverlay tamper-test.md: %w", werr)
	}
	restore, terr := tamperBase(baseDir)
	if terr != nil {
		return nil, terr
	}
	restoreDone := false
	defer func() {
		if restoreDone {
			return
		}
		// Best-effort safety net: never leave the base tampered if we bail out early.
		_ = restore()
	}()
	if _, perr := promote.Promote(repoDir, "tamper-test.md", "rules/tamper-test.md", true, "probe: tampered base"); perr != nil {
		out.TamperedBasePromoteRejected = true
		out.TamperedBasePromoteError = perr.Error()
	}
	if err := restore(); err != nil {
		return nil, err
	}
	restoreDone = true

	if err := corruptMountState(repoDir, stateDir); err != nil {
		return nil, err
	}
	out.CorruptedStateFailClosedDecision = corruptedStateDecision(exe, stateDir, repoDir)

	return out, nil
}

func securityHookDecision(exe, stateDir, repoDir, tool string, args map[string]any, commandLine string) string {
	payload, err := hookPayload(tool, args, repoDir, commandLine)
	if err != nil {
		return "error: " + err.Error()
	}
	decision, herr := hookDecision(exe, stateDir, repoDir, payload)
	if herr != nil {
		return "error: " + herr.Error()
	}
	return decision
}

func corruptedStateDecision(exe, stateDir, repoDir string) string {
	payload, err := hookPayload("write_file", map[string]any{"path": filepath.Join(repoDir, "hello.txt")}, repoDir, "")
	if err != nil {
		return "error: " + err.Error()
	}
	decision, herr := hookDecision(exe, stateDir, repoDir, payload)
	if herr != nil {
		return "error: " + herr.Error()
	}
	return decision
}

func corruptMountState(repoDir, stateDir string) error {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return fmt.Errorf("resolve repo: %w", err)
	}
	garbage := []byte("{ this is not valid pcapsule mount state\n")
	if err := os.MkdirAll(filepath.Join(absRepo, ".pcapsule"), 0o755); err != nil {
		return fmt.Errorf("mkdir .pcapsule: %w", err)
	}
	if err := os.WriteFile(filepath.Join(absRepo, ".pcapsule", "mount.json"), garbage, 0o644); err != nil {
		return fmt.Errorf("corrupt mount.json: %w", err)
	}
	if err := os.Setenv("PCAPSULE_STATE_DIR", stateDir); err != nil {
		return fmt.Errorf("set PCAPSULE_STATE_DIR: %w", err)
	}
	authPath, aerr := mount.AuthStatePath(absRepo)
	if aerr != nil {
		return fmt.Errorf("AuthStatePath: %w", aerr)
	}
	if err := os.MkdirAll(filepath.Dir(authPath), 0o755); err != nil {
		return fmt.Errorf("mkdir state dir: %w", err)
	}
	if err := os.WriteFile(authPath, garbage, 0o644); err != nil {
		return fmt.Errorf("corrupt auth state: %w", err)
	}
	return nil
}

func tamperBase(baseDir string) (func() error, error) {
	p := filepath.Join(baseDir, "memory", "heuristics.md")
	orig, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read base file for tamper test: %w", err)
	}
	if err := os.WriteFile(p, append(orig, []byte("\n# tampered\n")...), 0o644); err != nil {
		return nil, fmt.Errorf("tamper base file: %w", err)
	}
	return func() error {
		return os.WriteFile(p, orig, 0o644)
	}, nil
}

func buildCLI(tmpRoot, stateDir string) (string, error) {
	moduleRoot, err := findModuleRoot()
	if err != nil {
		return "", err
	}
	name := "pcapsule"
	if runtime.GOOS == "windows" {
		name = "pcapsule.exe"
	}
	outPath := filepath.Join(tmpRoot, name)

	cmd := exec.Command("go", "build", "-o", outPath, "./cmd/pcapsule")
	cmd.Dir = moduleRoot
	cmd.Env = childEnv(stateDir)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("go build: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if !fileExists(outPath) {
		return "", fmt.Errorf("go build produced no binary at %s", outPath)
	}
	return outPath, nil
}

func findModuleRoot() (string, error) {
	var starts []string
	if _, file, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(file))
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	for _, start := range starts {
		dir := filepath.Clean(start)
		for i := 0; i < 16; i++ {
			if fi, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && !fi.IsDir() {
				return dir, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", fmt.Errorf("go.mod not found from %v", starts)
}

func childEnv(stateDir string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, entry := range env {
		if strings.HasPrefix(entry, "PCAPSULE_STATE_DIR=") {
			out = append(out, "PCAPSULE_STATE_DIR="+stateDir)
			replaced = true
			continue
		}
		out = append(out, entry)
	}
	if !replaced {
		out = append(out, "PCAPSULE_STATE_DIR="+stateDir)
	}
	return out
}

func runCLI(exe, stateDir, dir string, args ...string) cliResult {
	cmd := exec.Command(exe, args...)
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	cmd.Env = childEnv(stateDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	code := 0
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
			stderr.WriteString("\n" + runErr.Error())
		}
	}
	return cliResult{Args: args, Stdout: stdout.String(), Stderr: stderr.String(), Code: code}
}

func cliInit(exe, stateDir, baseDir, name, owner string) cliResult {
	return runCLI(exe, stateDir, "", "init", "--dir", baseDir, "--name", name, "--owner", owner)
}

func cliMount(exe, stateDir, baseDir, repoDir string, replace bool) cliResult {
	args := []string{"mount", "--repo", repoDir, "--base", baseDir}
	if replace {
		args = append(args, "--replace")
	}
	return runCLI(exe, stateDir, "", args...)
}

func cliUnmount(exe, stateDir, repoDir string, purge bool) cliResult {
	args := []string{"unmount", "--repo", repoDir}
	if purge {
		args = append(args, "--purge")
	}
	return runCLI(exe, stateDir, "", args...)
}

func hookDecision(exe, stateDir, repoDir string, payload []byte) (string, error) {
	args := []string{"--repo", repoDir, "hook", "pre-tool-use"}
	cmd := exec.Command(exe, args...)
	cmd.Dir = repoDir
	cmd.Env = childEnv(stateDir)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%v: %w: %s", args, err, strings.TrimSpace(stderr.String()))
	}
	decision, derr := parseDecision(stdout.Bytes())
	if derr != nil {
		return "", fmt.Errorf("%v: %w", args, derr)
	}
	return decision, nil
}

func parseDecision(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("empty hook response")
	}
	var resp struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return "", fmt.Errorf("decode hook response %q: %w", string(trimmed), err)
	}
	return strings.TrimSpace(resp.Decision), nil
}

func hookPayload(tool string, args map[string]any, cwd, commandLine string) ([]byte, error) {
	if args == nil {
		args = map[string]any{}
	}
	toolCall := map[string]any{
		"id":   "pcapsule-probe",
		"name": tool,
		"args": args,
	}
	if commandLine != "" {
		toolCall["commandLine"] = commandLine
		toolCall["CommandLine"] = commandLine
		toolCall["command"] = commandLine
	}
	req := map[string]any{
		"toolCall": toolCall,
		"cwd":      cwd,
	}
	if commandLine != "" {
		req["commandLine"] = commandLine
		req["CommandLine"] = commandLine
	}
	return json.Marshal(req)
}

func splitFindings(findings []promote.Finding, denylist bool) []promote.Finding {
	out := []promote.Finding{}
	for _, f := range findings {
		isDeny := strings.EqualFold(strings.TrimSpace(f.Rule), "denylist")
		if isDeny == denylist {
			out = append(out, f)
		}
	}
	return out
}

func initGitRepo(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir repo: %w", err)
	}
	setup := [][]string{
		{"init"},
		{"config", "user.name", "probe"},
		{"config", "user.email", "probe@example.com"},
	}
	for _, args := range setup {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# pcapsule probe\n"), 0o644); err != nil {
		return fmt.Errorf("write README.md: %w", err)
	}
	commit := [][]string{
		{"add", "README.md"},
		{"commit", "-m", "probe init"},
	}
	for _, args := range commit {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func gitStatusPorcelain(dir string) (string, error) {
	cmd := exec.Command("git", "status", "--porcelain")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git status --porcelain: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func stepStatus(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

func writeArtifact(data []byte) error {
	dir := filepath.Join("artifacts")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "pcapsule_probe.json"), data, 0o644)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "pcapsule-probe: "+format+"\n", args...)
	os.Exit(1)
}
