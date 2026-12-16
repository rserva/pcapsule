package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rserva/pcapsule/internal/mount"
)

// captureStdout runs fn with os.Stdout redirected into a buffer and returns
// everything fn printed together with fn's error. Tests are never run in
// parallel, so swapping the global is safe here.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()

	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	os.Stdout = w

	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- result{out: buf.String()}
	}()

	defer func() {
		os.Stdout = orig
	}()

	res := result{err: fn()}

	if closeErr := w.Close(); closeErr != nil {
		t.Fatalf("close stdout pipe: %v", closeErr)
	}
	piped := <-done
	_ = r.Close()

	return piped.out, res.err
}

// mustRun executes the CLI in-process and fails the test on any error.
func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	joined := strings.Join(args, " ")
	out, err := captureStdout(t, func() error { return run(args) })
	if err != nil {
		t.Fatalf("pcapsule %s: %v\noutput:\n%s", joined, err, out)
	}
	return out
}

// mustFail executes the CLI in-process and fails the test when it succeeds.
func mustFail(t *testing.T, wantSubstr string, args ...string) string {
	t.Helper()
	joined := strings.Join(args, " ")
	out, err := captureStdout(t, func() error { return run(args) })
	if err == nil {
		t.Fatalf("pcapsule %s: expected an error, got none\noutput:\n%s", joined, out)
	}
	if wantSubstr != "" && !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("pcapsule %s: error %q does not contain %q", joined, err.Error(), wantSubstr)
	}
	return err.Error()
}

// chdir changes the working directory and guarantees it is restored when the
// test finishes (before t.TempDir cleanup removes the directory).
func chdir(t *testing.T, dir string) {
	t.Helper()
	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("read working directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(prev); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir %s: %v", dir, err)
	}
}

// newCapsuleBase returns a path that does not exist yet; capsule.Init is
// expected to create it.
func newCapsuleBase(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "capsule")
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestExtractRepoForms(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantRepo string
		wantRest []string
	}{
		{
			name:     "no arguments",
			args:     nil,
			wantRepo: "",
			wantRest: []string{},
		},
		{
			name:     "repo before subcommand",
			args:     []string{"--repo", "/tmp/repo", "status"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"status"},
		},
		{
			name:     "repo after subcommand",
			args:     []string{"status", "--repo", "/tmp/repo"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"status"},
		},
		{
			name:     "double dash repo",
			args:     []string{"--repo=/tmp/repo", "status"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"status"},
		},
		{
			name:     "double dash repo after subcommand",
			args:     []string{"status", "--repo=/tmp/repo"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"status"},
		},
		{
			name:     "single dash repo",
			args:     []string{"-repo", "/tmp/repo", "status"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"status"},
		},
		{
			name:     "single dash repo equals",
			args:     []string{"status", "-repo=/tmp/repo"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"status"},
		},
		{
			name:     "repo in the middle",
			args:     []string{"mount", "--repo", "/tmp/repo", "--base", "/tmp/base"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"mount", "--base", "/tmp/base"},
		},
		{
			name:     "repo after value taking flag value",
			args:     []string{"init", "--dir", "/tmp/dir", "--repo", "/tmp/repo"},
			wantRepo: "/tmp/repo",
			wantRest: []string{"init", "--dir", "/tmp/dir"},
		},
		{
			name:     "repo token is a flag value",
			args:     []string{"promote", "--note", "--repo", "--overlay", "a"},
			wantRepo: "",
			wantRest: []string{"promote", "--note", "--repo", "--overlay", "a"},
		},
		{
			name:     "base flag swallows repo token",
			args:     []string{"mount", "--base", "--repo", "/tmp/repo"},
			wantRepo: "",
			wantRest: []string{"mount", "--base", "--repo", "/tmp/repo"},
		},
		{
			name:     "double dash stops extraction",
			args:     []string{"hook", "pre-tool-use", "--", "--repo", "/tmp/repo"},
			wantRepo: "",
			wantRest: []string{"hook", "pre-tool-use", "--", "--repo", "/tmp/repo"},
		},
		{
			name:     "no repo flag",
			args:     []string{"version"},
			wantRepo: "",
			wantRest: []string{"version"},
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			repo, rest, err := extractRepo(tc.args)
			if err != nil {
				t.Fatalf("extractRepo(%q): unexpected error: %v", tc.args, err)
			}
			if repo != tc.wantRepo {
				t.Errorf("repo = %q, want %q", repo, tc.wantRepo)
			}
			if len(rest) != len(tc.wantRest) {
				t.Fatalf("rest = %q, want %q", rest, tc.wantRest)
			}
			for i := range rest {
				if rest[i] != tc.wantRest[i] {
					t.Fatalf("rest = %q, want %q", rest, tc.wantRest)
				}
			}
		})
	}
}

func TestExtractRepoMissingValue(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"bare repo flag", []string{"--repo"}},
		{"single dash repo flag", []string{"-repo"}},
		{"after subcommand", []string{"unmount", "--repo"}},
		{"after other flags", []string{"mount", "--base", "/tmp/base", "--repo"}},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			repo, rest, err := extractRepo(tc.args)
			if err == nil {
				t.Fatalf("extractRepo(%q): expected an error, got repo=%q rest=%q", tc.args, repo, rest)
			}
			if !strings.Contains(err.Error(), "--repo") {
				t.Errorf("error %q does not mention --repo", err.Error())
			}
		})
	}
}

func TestRunRepoFlagWithoutValueFails(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	tests := []struct {
		name string
		args []string
	}{
		{"unmount", []string{"unmount", "--repo"}},
		{"status", []string{"status", "--repo"}},
		{"mount", []string{"mount", "--repo"}},
		{"promote", []string{"promote", "--repo"}},
		{"hook", []string{"hook", "pre-tool-use", "--repo"}},
		{"mcp", []string{"mcp", "--repo"}},
		{"global only", []string{"--repo"}},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			mustFail(t, "--repo", tc.args...)
		})
	}
}

func TestMissingRepoValueDoesNotTouchWorkingDirectory(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	mustRun(t, "init", "--dir", base, "--name", "cwdguard", "--owner", "acme")
	mustRun(t, "mount", "--base", base, "--repo", repo)

	state, err := mount.Status(repo)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	overlayDir := state.OverlayDir
	if overlayDir == "" {
		t.Fatal("mount.Status returned an empty overlay directory")
	}

	chdir(t, repo)

	mustFail(t, "--repo", "unmount", "--repo")

	// The capsule in the working directory must still be mounted.
	out := mustRun(t, "status")
	if !strings.Contains(out, "cwdguard") {
		t.Errorf("status output does not mention the capsule:\n%s", out)
	}
	if !pathExists(overlayDir) {
		t.Errorf("overlay directory %s disappeared after a failed unmount", overlayDir)
	}
}

func TestRunVersionCommands(t *testing.T) {
	for _, arg := range []string{"version", "--version", "-version"} {
		arg := arg
		t.Run(arg, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return run([]string{arg}) })
			if err != nil {
				t.Fatalf("run(%q): %v", arg, err)
			}
			if !strings.Contains(out, "pcapsule") {
				t.Errorf("run(%q) output does not mention pcapsule: %q", arg, out)
			}
		})
	}
}

func TestRunHelpCommands(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		arg := arg
		t.Run(arg, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return run([]string{arg}) })
			if err != nil && !errors.Is(err, flag.ErrHelp) {
				t.Fatalf("run(%q): %v", arg, err)
			}
			if !strings.Contains(out, "Usage:") {
				t.Errorf("run(%q) did not print usage:\n%s", arg, out)
			}
		})
	}
}

func TestRunHookHelpReturnsErrHelp(t *testing.T) {
	for _, arg := range []string{"-h", "--help", "help"} {
		arg := arg
		t.Run(arg, func(t *testing.T) {
			out, err := captureStdout(t, func() error {
				return run([]string{"hook", arg})
			})
			if !errors.Is(err, flag.ErrHelp) {
				t.Fatalf("run(%q, %q): err = %v, want flag.ErrHelp", "hook", arg, err)
			}
			if !strings.Contains(out, "pre-tool-use") {
				t.Errorf("hook usage does not mention pre-tool-use:\n%s", out)
			}
		})
	}
}

func TestRunNoCommand(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	mustFail(t, "no command specified")
	mustFail(t, "no command specified", "--repo", t.TempDir())
}

func TestRunUnknownCommand(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	mustFail(t, "unknown command", "frobnicate")
}

func TestRunRejectsPositionalArguments(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
	dir := t.TempDir()

	tests := []struct {
		name string
		args []string
	}{
		{"init", []string{"init", "--dir", dir, "--name", "capsule", "--owner", "acme", "extra"}},
		{"mount", []string{"mount", "--base", dir, "extra"}},
		{"unmount", []string{"unmount", "extra"}},
		{"status", []string{"status", "extra"}},
		{"promote", []string{"promote", "--overlay", "a.md", "--target", "b.md", "extra"}},
		{"hook", []string{"hook", "pre-tool-use", "extra"}},
		{"mcp", []string{"mcp", "extra"}},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			mustFail(t, "positional", tc.args...)
		})
	}
}

func TestRunRequiresFlags(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
	dir := t.TempDir()

	tests := []struct {
		name string
		want string
		args []string
	}{
		{"init without dir", "--dir is required", []string{"init"}},
		{"init without name", "--name is required", []string{"init", "--dir", dir}},
		{"init without owner", "--owner is required", []string{"init", "--dir", dir, "--name", "capsule"}},
		{"mount without base", "--base is required", []string{"mount"}},
		{"promote without target", "--target is required", []string{"promote", "--overlay", "a.md"}},
		{"hook without subcommand", "subcommand", []string{"hook"}},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			mustFail(t, tc.want, tc.args...)
		})
	}
}

func TestRunPromoteForceAndAppendAreExclusive(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	mustFail(t, "mutually exclusive",
		"promote", "--overlay", "a.md", "--target", "b.md", "--force", "--append")
}

func TestRunHookUnknownSubcommand(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	mustFail(t, "unknown hook subcommand", "hook", "post-tool-use")
}

func TestInitIgnoresRepoFlag(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	repo := t.TempDir()
	base := newCapsuleBase(t)

	out := mustRun(t, "init", "--repo", repo, "--dir", base, "--name", "repofree", "--owner", "acme")
	if !strings.Contains(out, "initialized capsule") {
		t.Errorf("init output does not confirm initialization:\n%s", out)
	}

	entries, err := os.ReadDir(repo)
	if err != nil {
		t.Fatalf("read repo dir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("init wrote %d entries into the --repo directory", len(entries))
	}

	entries, err = os.ReadDir(base)
	if err != nil {
		t.Fatalf("read capsule dir: %v", err)
	}
	if len(entries) == 0 {
		t.Errorf("capsule was not created at %s", base)
	}
}

func TestInitRejectsRepoOnlyInvocation(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	repo := t.TempDir()
	mustFail(t, "--dir is required", "init", "--repo", repo)

	entries, err := os.ReadDir(repo)
	if err != nil {
		t.Fatalf("read repo dir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("init touched the repo directory: %d entries", len(entries))
	}
}

func TestCLIWorkflowSmoke(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	initOut := mustRun(t, "init", "--dir", base, "--name", "smoke", "--owner", "acme")
	if !strings.Contains(initOut, "smoke") {
		t.Errorf("init output does not mention the capsule name:\n%s", initOut)
	}

	mountOut := mustRun(t, "mount", "--base", base, "--repo", repo)
	if !strings.Contains(mountOut, "smoke") {
		t.Errorf("mount output does not mention the capsule name:\n%s", mountOut)
	}

	state, err := mount.Status(repo)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	if state.CapsuleName != "smoke" {
		t.Errorf("mount.Status capsule = %q, want %q", state.CapsuleName, "smoke")
	}
	if state.Owner != "acme" {
		t.Errorf("mount.Status owner = %q, want %q", state.Owner, "acme")
	}
	overlayDir := state.OverlayDir
	if overlayDir == "" {
		t.Fatal("mount.Status returned an empty overlay directory")
	}

	statusOut := mustRun(t, "status", "--repo", repo)
	if !strings.Contains(statusOut, "smoke") {
		t.Errorf("status output does not mention the capsule:\n%s", statusOut)
	}
	if !strings.Contains(statusOut, "acme") {
		t.Errorf("status output does not mention the owner:\n%s", statusOut)
	}

	if err := os.MkdirAll(overlayDir, 0o755); err != nil {
		t.Fatalf("create overlay dir: %v", err)
	}
	note := "hello from the capsule overlay\n"
	if err := os.WriteFile(filepath.Join(overlayDir, "smoke-note.md"), []byte(note), 0o644); err != nil {
		t.Fatalf("write overlay file: %v", err)
	}

	promoteOut := mustRun(t, "promote",
		"--overlay", "smoke-note.md",
		"--target", "docs/smoke-note.md",
		"--approve",
		"--note", "smoke test promotion",
		"--repo", repo)
	if !strings.Contains(promoteOut, "smoke-note.md") {
		t.Errorf("promote output does not mention the promoted file:\n%s", promoteOut)
	}

	unmountOut := mustRun(t, "unmount", "--repo", repo)
	if !strings.Contains(unmountOut, "smoke") {
		t.Errorf("unmount output does not mention the capsule:\n%s", unmountOut)
	}
	if !pathExists(overlayDir) {
		t.Errorf("overlay directory %s was removed without --purge", overlayDir)
	}

	mustRun(t, "unmount", "--purge", "--repo", repo)
	if pathExists(overlayDir) {
		t.Errorf("overlay directory %s survived --purge", overlayDir)
	}
}

func TestUnmountPreservesOverlay(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	mustRun(t, "init", "--dir", base, "--name", "keepoverlay", "--owner", "acme")
	mustRun(t, "mount", "--base", base, "--repo", repo)

	state, err := mount.Status(repo)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	overlayDir := state.OverlayDir
	if overlayDir == "" {
		t.Fatal("mount.Status returned an empty overlay directory")
	}

	out := mustRun(t, "unmount", "--repo", repo)
	if !strings.Contains(out, "preserved") {
		t.Errorf("unmount output does not mention the preserved overlay:\n%s", out)
	}
	if !pathExists(overlayDir) {
		t.Errorf("overlay directory %s was removed without --purge", overlayDir)
	}
}

func TestUnmountPurgeRemovesOverlay(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	mustRun(t, "init", "--dir", base, "--name", "purgeoverlay", "--owner", "acme")
	mustRun(t, "mount", "--base", base, "--repo", repo)

	state, err := mount.Status(repo)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	overlayDir := state.OverlayDir
	if overlayDir == "" {
		t.Fatal("mount.Status returned an empty overlay directory")
	}

	out := mustRun(t, "unmount", "--purge", "--repo", repo)
	if !strings.Contains(out, "purged") {
		t.Errorf("unmount output does not mention purging:\n%s", out)
	}
	if pathExists(overlayDir) {
		t.Errorf("overlay directory %s survived --purge", overlayDir)
	}
}

func TestRunResolvesRepoFromWorkingDirectory(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	mustRun(t, "init", "--dir", base, "--name", "cwdcapsule", "--owner", "acme")
	mustRun(t, "mount", "--base", base, "--repo", repo)

	state, err := mount.Status(repo)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	overlayDir := state.OverlayDir
	if overlayDir == "" {
		t.Fatal("mount.Status returned an empty overlay directory")
	}

	if err := os.MkdirAll(overlayDir, 0o755); err != nil {
		t.Fatalf("create overlay dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(overlayDir, "cwd-note.md"), []byte("cwd promotion\n"), 0o644); err != nil {
		t.Fatalf("write overlay file: %v", err)
	}

	chdir(t, repo)

	statusOut := mustRun(t, "status")
	if !strings.Contains(statusOut, "cwdcapsule") {
		t.Errorf("status output does not mention the capsule:\n%s", statusOut)
	}

	promoteOut := mustRun(t, "promote", "--overlay", "cwd-note.md", "--target", "docs/cwd-note.md", "--approve")
	if !strings.Contains(promoteOut, "cwd-note.md") {
		t.Errorf("promote output does not mention the promoted file:\n%s", promoteOut)
	}

	mustRun(t, "unmount", "--purge")
	if pathExists(overlayDir) {
		t.Errorf("overlay directory %s survived --purge", overlayDir)
	}
}

func TestMountTwiceWithoutReplaceFails(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	mustRun(t, "init", "--dir", base, "--name", "twice", "--owner", "acme")
	mustRun(t, "mount", "--base", base, "--repo", repo)

	if _, err := captureStdout(t, func() error {
		return run([]string{"mount", "--base", base, "--repo", repo})
	}); err == nil {
		t.Fatal("second mount without --replace succeeded, want an error")
	}

	mustRun(t, "mount", "--replace", "--base", base, "--repo", repo)
}

func TestRunRejectsEmptyRepoFlagValues(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	mustRun(t, "init", "--dir", base, "--name", "emptyrepo", "--owner", "acme")
	mustRun(t, "mount", "--base", base, "--repo", repo)

	cwd := t.TempDir()
	chdir(t, cwd)

	tests := []struct {
		name string
		args []string
	}{
		{"double dash equals", []string{"status", "--repo="}},
		{"double dash space", []string{"status", "--repo", ""}},
		{"single dash equals", []string{"status", "-repo="}},
		{"single dash space", []string{"status", "-repo", ""}},
		{"double dash whitespace", []string{"status", "--repo=   "}},
		{"single dash whitespace", []string{"status", "-repo", "   "}},
		{"global double dash equals", []string{"--repo=", "status"}},
		{"global double dash space", []string{"--repo", "", "status"}},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if _, err := captureStdout(t, func() error { return run(tc.args) }); err == nil {
				t.Fatalf("run(%q) succeeded, want an error for an empty --repo value", tc.args)
			}
			if _, err := mount.Status(cwd); err == nil {
				t.Errorf("mount.Status(%q) succeeded, want the working directory to stay unmounted", cwd)
			}
		})
	}

	if _, err := mount.Status(repo); err != nil {
		t.Errorf("mount.Status(%q) after the empty --repo runs: %v", repo, err)
	}
}

func TestRunRepoFlagAfterRepeatedValueFlag(t *testing.T) {
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	base := newCapsuleBase(t)
	repo := t.TempDir()

	mustRun(t, "init", "--dir", base, "--name", "repeatflag", "--owner", "acme")
	mustRun(t, "mount", "--base", base, "--repo", repo)

	overlayPath := filepath.Join(repo, ".pcapsule", "overlay", "note-test.md")
	if err := os.MkdirAll(filepath.Dir(overlayPath), 0o755); err != nil {
		t.Fatalf("mkdir overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, []byte("clean note\n"), 0o644); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	other := t.TempDir()
	chdir(t, other)

	// "--note" takes a value, so the second "--note" is its literal value and
	// the "--repo" that follows must still be recognised as a flag.
	out := mustRun(t, "promote", "--overlay", "note-test.md", "--target", "rules/note-test.md", "--note", "--note", "--repo", repo)
	if !strings.Contains(out, "note-test.md") {
		t.Errorf("promote output does not mention note-test.md:\n%s", out)
	}

	if _, err := mount.Status(other); err == nil {
		t.Errorf("mount.Status(%q) succeeded, want the working directory to stay unmounted", other)
	}
}
