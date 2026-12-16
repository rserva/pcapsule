package main

import "errors"

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/rserva/pcapsule/internal/capsule"
	"github.com/rserva/pcapsule/internal/hook"
	"github.com/rserva/pcapsule/internal/mcp"
	"github.com/rserva/pcapsule/internal/mount"
	"github.com/rserva/pcapsule/internal/promote"
)

// version is reported by the `version` subcommand.
const version = "pcapsule v0.1.0"

const usageText = `pcapsule - portable, license-governed agent capsule

Usage:
  pcapsule [--repo <dir>] <command> [arguments]

Commands:
  init    --dir <dir> --name <name> --owner <owner>           Create a new capsule
  mount   --base <dir> [--replace] [--repo <dir>]              Mount a capsule into a repo
  unmount [--repo <dir>] [--purge]                             Unmount the active capsule
  status  [--repo <dir>]                                       Show mount status
  promote --overlay <rel> --target <rel> [--approve] [--force] [--append] [--note <msg>] [--repo <dir>]
  hook    pre-tool-use [--repo <dir>]                          Hook handler for pre-tool-use
  hook    session-start [--repo <dir>]                         Hook handler for session-start
  mcp     [--repo <dir>]                                       Run MCP stdio server
  version                                                       Print the pcapsule version
  help                                                          Show this help

The --repo flag may be specified before or after the subcommand.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	repo, rest, err := extractRepo(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		fmt.Fprint(os.Stderr, usageText)
		return fmt.Errorf("no command specified")
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "init":
		return cmdInit(cmdArgs)
	case "mount":
		return cmdMount(repo, cmdArgs)
	case "unmount":
		return cmdUnmount(repo, cmdArgs)
	case "status":
		return cmdStatus(repo, cmdArgs)
	case "promote":
		return cmdPromote(repo, cmdArgs)
	case "hook":
		return cmdHook(repo, cmdArgs)
	case "mcp":
		return cmdMCP(repo, cmdArgs)
	case "version", "--version", "-version":
		fmt.Println(version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usageText)
		return nil
	default:
		fmt.Fprint(os.Stderr, usageText)
		return fmt.Errorf("unknown command: %s", cmd)
	}
}

// valueTakingFlags lists flags that consume the next argument as their value,
// so a following --repo token belongs to that flag instead of the CLI.
var valueTakingFlags = map[string]bool{
	"--dir": true, "-dir": true,
	"--name": true, "-name": true,
	"--owner": true, "-owner": true,
	"--base": true, "-base": true,
	"--overlay": true, "-overlay": true,
	"--target": true, "-target": true,
	"--note": true, "-note": true,
}

// extractRepo pulls a --repo value (either "--repo <dir>", "--repo=<dir>",
// "-repo <dir>" or "-repo=<dir>") out of args from anywhere, returning the
// remaining tokens. This allows --repo to appear before or after the
// subcommand. A token that directly follows a value-taking flag is treated as
// that flag's value (so "--note --note --repo /dir" still recognizes --repo),
// an empty --repo value is rejected, and scanning stops at a bare "--"
// separator.
func extractRepo(args []string) (string, []string, error) {
	repo := ""
	rest := make([]string, 0, len(args))
	expectVal := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if expectVal {
			// This token is the value of the preceding flag, so a --repo
			// token here belongs to that flag instead of the CLI.
			expectVal = false
			rest = append(rest, a)
			continue
		}
		switch {
		case a == "--repo" || a == "-repo":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--repo requires a directory argument")
			}
			if strings.TrimSpace(args[i+1]) == "" {
				return "", nil, fmt.Errorf("--repo requires a non-empty directory argument")
			}
			repo = args[i+1]
			i++
		case strings.HasPrefix(a, "--repo="):
			v := strings.TrimPrefix(a, "--repo=")
			if strings.TrimSpace(v) == "" {
				return "", nil, fmt.Errorf("--repo requires a non-empty directory argument")
			}
			repo = v
		case strings.HasPrefix(a, "-repo="):
			v := strings.TrimPrefix(a, "-repo=")
			if strings.TrimSpace(v) == "" {
				return "", nil, fmt.Errorf("--repo requires a non-empty directory argument")
			}
			repo = v
		case valueTakingFlags[a]:
			expectVal = true
			rest = append(rest, a)
		default:
			rest = append(rest, a)
		}
	}
	return repo, rest, nil
}

// resolveRepo returns the explicit repo dir if set, otherwise the current
// working directory.
func resolveRepo(repo string) (string, error) {
	if repo != "" {
		return repo, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	return cwd, nil
}

// parseFlags parses args with the given FlagSet. flag.ErrHelp is returned
// unchanged so callers (and main) can exit cleanly without printing an error.
func parseFlags(fs *flag.FlagSet, args []string) error {
	return fs.Parse(args)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", "", "capsule base directory")
	name := fs.String("name", "", "capsule name")
	owner := fs.String("owner", "", "license owner (required)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	if *dir == "" {
		return fmt.Errorf("--dir is required")
	}
	if *name == "" {
		return fmt.Errorf("--name is required")
	}
	if *owner == "" {
		return fmt.Errorf("--owner is required")
	}
	if err := capsule.Init(*dir, *name, *owner); err != nil {
		return err
	}
	fmt.Printf("initialized capsule %q at %s\n", *name, *dir)
	fmt.Printf("  owner:   %s\n", *owner)
	return nil
}

func cmdMount(repo string, args []string) error {
	fs := flag.NewFlagSet("mount", flag.ContinueOnError)
	base := fs.String("base", "", "capsule base directory")
	replace := fs.Bool("replace", false, "replace an already-mounted capsule")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	if *base == "" {
		return fmt.Errorf("--base is required")
	}
	target, err := resolveRepo(repo)
	if err != nil {
		return err
	}
	state, err := mount.MountWithOptions(*base, target, mount.MountOptions{Replace: *replace})
	if err != nil {
		return err
	}
	fmt.Printf("mounted capsule %q\n", state.CapsuleName)
	fmt.Printf("  base:    %s\n", state.BasePath)
	fmt.Printf("  plugin:  %s\n", state.PluginDir)
	fmt.Printf("  overlay: %s\n", state.OverlayDir)
	fmt.Printf("  license: %s\n", state.LicenseID)
	fmt.Printf("  owner:   %s\n", state.Owner)
	return nil
}

func cmdUnmount(repo string, args []string) error {
	fs := flag.NewFlagSet("unmount", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "remove the overlay directory as well")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	target, err := resolveRepo(repo)
	if err != nil {
		return err
	}
	state, err := mount.Unmount(target, *purge)
	if err != nil {
		return err
	}
	fmt.Printf("unmounted capsule %q\n", state.CapsuleName)
	if *purge {
		fmt.Println("  overlay purged")
	} else {
		fmt.Printf("  overlay preserved: %s\n", state.OverlayDir)
	}
	return nil
}

func cmdStatus(repo string, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	target, err := resolveRepo(repo)
	if err != nil {
		return err
	}
	state, err := mount.Status(target)
	if err != nil {
		return err
	}
	fmt.Printf("capsule:   %s\n", state.CapsuleName)
	fmt.Printf("status:    %s\n", state.Status)
	fmt.Printf("base:      %s\n", state.BasePath)
	fmt.Printf("base sha:  %s\n", state.BaseSHA256)
	fmt.Printf("license:   %s\n", state.LicenseID)
	fmt.Printf("owner:     %s\n", state.Owner)
	fmt.Printf("plugin:    %s\n", state.PluginDir)
	fmt.Printf("overlay:   %s\n", state.OverlayDir)
	if state.MountedAt != "" {
		fmt.Printf("mounted:   %s\n", state.MountedAt)
	}
	if state.UnmountedAt != "" {
		fmt.Printf("unmounted: %s\n", state.UnmountedAt)
	}
	return nil
}

func cmdPromote(repo string, args []string) error {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	overlay := fs.String("overlay", "", "overlay-relative source path")
	target := fs.String("target", "", "base-relative target path")
	approve := fs.Bool("approve", false, "apply the promotion")
	force := fs.Bool("force", false, "overwrite an existing target file")
	appendMode := fs.Bool("append", false, "append to an existing target file")
	note := fs.String("note", "", "audit note")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	if *overlay == "" {
		return fmt.Errorf("--overlay is required")
	}
	if *target == "" {
		return fmt.Errorf("--target is required")
	}
	if *force && *appendMode {
		return fmt.Errorf("--force and --append are mutually exclusive")
	}
	repoDir, err := resolveRepo(repo)
	if err != nil {
		return err
	}
	res, err := promote.PromoteWithOptions(repoDir, *overlay, *target, promote.PromoteOptions{
		Approve: *approve,
		Force:   *force,
		Append:  *appendMode,
		Note:    *note,
	})
	if res != nil {
		printPromoteResult(res)
	}
	if err != nil {
		return err
	}
	return nil
}

func printPromoteResult(res *promote.PromoteResult) {
	fmt.Printf("overlay:  %s\n", res.OverlayPath)
	fmt.Printf("target:   %s\n", res.TargetBasePath)
	fmt.Printf("applied:  %v\n", res.Applied)
	fmt.Printf("approval: %v\n", res.RequiresApproval)
	if len(res.Findings) > 0 {
		fmt.Printf("findings: %d\n", len(res.Findings))
		for _, f := range res.Findings {
			fmt.Printf("  - [%s] line %d: %s\n", f.Rule, f.Line, f.Match)
		}
	}
	if res.DiffPreview != "" {
		fmt.Printf("diff:\n%s\n", res.DiffPreview)
	}
	if res.NewBaseSHA != "" {
		fmt.Printf("new sha:  %s\n", res.NewBaseSHA)
	}
}

func cmdHook(repo string, args []string) error {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprint(os.Stdout, "usage: pcapsule hook pre-tool-use|session-start\n")
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("hook requires a subcommand: pre-tool-use | session-start")
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("hook: unexpected positional arguments: %v", fs.Args()[1:])
	}
	sub := fs.Arg(0)
	target, err := resolveRepo(repo)
	if err != nil {
		return err
	}
	switch sub {
	case "pre-tool-use":
		return hook.HandlePreToolUse(target, os.Stdin, os.Stdout)
	case "session-start":
		return hook.HandleSessionStart(target, os.Stdin, os.Stdout)
	default:
		return fmt.Errorf("unknown hook subcommand: %s", sub)
	}
}

func cmdMCP(repo string, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	target, err := resolveRepo(repo)
	if err != nil {
		return err
	}
	return mcp.ServeStdio(target, os.Stdin, os.Stdout)
}
