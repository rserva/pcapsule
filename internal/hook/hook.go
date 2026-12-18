// Package hook implements the Antigravity hook endpoints used by pcapsule to
// keep a mounted personal capsule base directory read-only for the host agent.
//
// The hook is fail-closed for anything that could touch the capsule surface:
// when a generated plugin is present, an unreadable payload or an unreadable
// (or tampered) mount state produces a deny instead of an allow, so a broken
// or corrupted state file can never silently disable the firewall.
package hook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"

	"github.com/rserva/pcapsule/internal/mount"
)

// DenyReason is the human-readable reason returned whenever a tool call is
// blocked from touching the mounted personal base.
const DenyReason = "pcapsule: personal base is read-only while mounted; write to .pcapsule/overlay or run pcapsule promote"

// ForceAskReason is returned for capsule lifecycle and approval commands,
// which must always be confirmed by a human rather than blocked outright.
const ForceAskReason = "pcapsule: capsule lifecycle/approval commands require explicit human confirmation"

const (
	failClosedPayloadReason = "pcapsule: invalid hook payload while capsule is mounted (fail-closed)"
	failClosedStateReason   = "pcapsule: mount state unreadable or tampered while plugin is active (fail-closed)"

	decisionAllow    = "allow"
	decisionDeny     = "deny"
	decisionForceAsk = "force_ask"

	agentsDirName  = ".agents"
	pluginsDirName = "plugins"
	pluginPrefix   = "pcapsule-"
	stateDirName   = ".pcapsule"
	stateFileName  = "mount.json"
)

// readOnlyTools are the Antigravity tool names that are known to be read-only
// and therefore never need inspection. Every other tool is inspected.
var readOnlyTools = map[string]struct{}{
	"read_file":             {},
	"view_file":             {},
	"list_dir":              {},
	"find_by_name":          {},
	"grep_search":           {},
	"search_web":            {},
	"read_url_content":      {},
	"list_resources":        {},
	"read_resource":         {},
	"pcapsule_read_base":    {},
	"pcapsule_read_overlay": {},
	"pcapsule_list_overlay": {},
	"local_list_models":     {},
	"local_token_report":    {},
	"update_focus":          {},
	"update_steps":          {},
}

// commandArgKeys are the argument keys that carry a shell command line.
var commandArgKeys = []string{"CommandLine", "commandLine", "command", "Command", "cmd", "script"}

// contentArgKeys are argument keys whose values are prose/content and must not
// be treated as filesystem path candidates.
var contentArgKeys = map[string]struct{}{
	"content":            {},
	"text":               {},
	"description":        {},
	"replacement":        {},
	"targetcontent":      {},
	"codecontent":        {},
	"replacementcontent": {},
}

// destructiveCommands are the shell command names that delete or move files.
var destructiveCommands = map[string]struct{}{
	"rm":          {},
	"rmdir":       {},
	"mv":          {},
	"del":         {},
	"rd":          {},
	"erase":       {},
	"remove-item": {},
	"ri":          {},
	"move":        {},
	"ren":         {},
	"rename":      {},
	"move-item":   {},
	"mi":          {},
	"rename-item": {},
	"rni":         {},
}

// deleteCommands are the shell command names that delete files or directories.
var deleteCommands = map[string]struct{}{
	"rm":          {},
	"rmdir":       {},
	"del":         {},
	"rd":          {},
	"erase":       {},
	"remove-item": {},
	"ri":          {},
}

// localAskArgKeys restricts inspection for local_ask: only mutation targets are
// considered, never the read-only file_paths inputs.
var localAskArgKeys = []string{"edit_path", "output_path"}

const localAskTool = "local_ask"

// lifecycleSubcommands are the pcapsule subcommands that change or approve
// capsule state and must never run without explicit human confirmation.
var lifecycleSubcommands = map[string]struct{}{
	"promote": {},
	"mount":   {},
	"unmount": {},
	"init":    {},
}

// protectedFileNames are basenames that are always part of the capsule
// surface, even when a command line mentions them without a directory.
var protectedFileNames = map[string]struct{}{
	"mount.json":          {},
	"hooks.json":          {},
	"plugin.json":         {},
	"mcp_config.json":     {},
	"agents.md":           {},
	"capsule.lock.json":   {},
	"promote.audit.jsonl": {},
	"capsule.yaml":        {},
	"heuristics.md":       {},
}

// toolCall is the Antigravity PreToolUse tool invocation payload.
type toolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

// preToolUseRequest is the camelCase JSON document delivered on stdin.
type preToolUseRequest struct {
	ToolCall toolCall `json:"toolCall"`
	CWD      string   `json:"cwd"`
}

// decision is the PreToolUse response document.
type decision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// systemMessage wraps the injected system message text.
type systemMessage struct {
	SystemMessage string `json:"systemMessage"`
}

// injectStep is one Antigravity SessionStart injection step.
type injectStep struct {
	SystemMessage systemMessage `json:"systemMessage"`
}

// sessionStartResponse is the SessionStart response document.
type sessionStartResponse struct {
	InjectSteps []injectStep `json:"injectSteps,omitempty"`
}

// candidate is a single extracted target: either a filesystem path or a
// command line that may embed a path.
type candidate struct {
	value     string
	isCommand bool
}

// HandlePreToolUse inspects an Antigravity PreToolUse request from r and writes
// the allow/deny/force_ask decision to w. Writes that target the mounted
// capsule base, the in-repo mount state, the generated plugin surface, or the
// authoritative out-of-repo state file are denied. Capsule lifecycle and
// approval commands are escalated to force_ask.
func HandlePreToolUse(repoDir string, r io.Reader, w io.Writer) error {
	if w == nil {
		return errors.New("nil decision writer")
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		absRepo = filepath.Clean(repoDir)
	}
	pluginActive := hasMountedPlugin(absRepo)

	req, err := decodeRequest(r)
	if err != nil {
		// A malformed payload is only safe to ignore when no capsule surface
		// exists at all; otherwise the firewall fails closed.
		if pluginActive {
			return writeDecision(w, decision{Decision: decisionDeny, Reason: failClosedPayloadReason})
		}
		if state, serr := mount.Status(absRepo); (serr != nil && !errors.Is(serr, mount.ErrNotMounted)) || (serr == nil && state != nil && state.Status == mount.StatusMounted) {
			return writeDecision(w, decision{Decision: decisionDeny, Reason: failClosedPayloadReason})
		}
		return writeDecision(w, decision{Decision: decisionAllow})
	}

	state, err := mount.Status(absRepo)
	if err != nil || state == nil || strings.TrimSpace(state.BasePath) == "" {
		if err != nil && !errors.Is(err, mount.ErrNotMounted) {
			return writeDecision(w, decision{Decision: decisionDeny, Reason: failClosedStateReason})
		}
		if pluginActive {
			return writeDecision(w, decision{Decision: decisionDeny, Reason: failClosedStateReason})
		}
		if err == nil && state != nil && state.Status == mount.StatusMounted {
			return writeDecision(w, decision{Decision: decisionDeny, Reason: failClosedStateReason})
		}
		return writeDecision(w, decision{Decision: decisionAllow})
	}
	if state.Status != mount.StatusMounted {
		if pluginActive {
			return writeDecision(w, decision{Decision: decisionDeny, Reason: failClosedStateReason})
		}
		return writeDecision(w, decision{Decision: decisionAllow})
	}

	name := strings.ToLower(strings.TrimSpace(req.ToolCall.Name))
	if name == "" {
		return writeDecision(w, decision{Decision: decisionDeny, Reason: failClosedPayloadReason})
	}
	if !shouldInspectTool(name) {
		return writeDecision(w, decision{Decision: decisionAllow})
	}

	protected := protectedTargets(absRepo, state)

	sawLifecycle := false
	for _, c := range extractCandidates(name, req.ToolCall.Args) {
		if c.isCommand {
			if commandTouchesProtected(c.value, req.CWD, absRepo, state, protected) {
				return writeDecision(w, decision{Decision: decisionDeny, Reason: DenyReason})
			}
			sawLifecycle = sawLifecycle || isLifecycleCommand(c.value)
			continue
		}
		if resolved, ok := resolvePathToken(c.value, req.CWD, absRepo); ok && pathTouchesProtected(resolved, absRepo, state, protected, false) {
			return writeDecision(w, decision{Decision: decisionDeny, Reason: DenyReason})
		}
		if strings.TrimSpace(req.CWD) != "" && pathWithin(resolveDeepestSymlinks(req.CWD), protected) {
			if resolved, ok := resolveBareOrPathToken(c.value, req.CWD, absRepo); ok && pathTouchesProtected(resolved, absRepo, state, protected, false) {
				return writeDecision(w, decision{Decision: decisionDeny, Reason: DenyReason})
			}
		}
	}
	if sawLifecycle {
		return writeDecision(w, decision{Decision: decisionForceAsk, Reason: ForceAskReason})
	}

	return writeDecision(w, decision{Decision: decisionAllow})
}

// HandleSessionStart reads the (optional) SessionStart payload from r and
// writes the Antigravity response to w. When no capsule is mounted the response
// is an empty object.
func HandleSessionStart(repoDir string, r io.Reader, w io.Writer) error {
	if w == nil {
		return errors.New("nil response writer")
	}

	// stdin is best-effort: the payload is not needed to build the response, so
	// read and discard it, ignoring any error including empty stdin.
	if r != nil {
		_, _ = io.ReadAll(r)
	}

	state, err := mount.Status(repoDir)
	if err != nil || state == nil || state.Status != mount.StatusMounted {
		if hasMountedPlugin(repoDir) {
			return writeJSON(w, sessionStartResponse{
				InjectSteps: []injectStep{{SystemMessage: systemMessage{SystemMessage: "pcapsule WARNING: mounted plugin detected but mount state is unreadable or inactive; write guard is failing closed."}}},
			})
		}
		return writeJSON(w, struct{}{})
	}

	msg := fmt.Sprintf(
		"pcapsule active: %s (owner: %s, license: %s). Base is read-only; write work learnings to %s.",
		state.CapsuleName,
		state.Owner,
		state.LicenseID,
		state.OverlayDir,
	)

	return writeJSON(w, sessionStartResponse{
		InjectSteps: []injectStep{{SystemMessage: systemMessage{SystemMessage: msg}}},
	})
}

// hasMountedPlugin reports whether a generated pcapsule plugin directory is
// present in the repository. Its presence means the capsule surface is live,
// so any state that cannot be read must be treated as hostile.
func hasMountedPlugin(repoDir string) bool {
	pluginsRoot := filepath.Join(repoDir, agentsDirName, pluginsDirName)
	matches, err := filepath.Glob(filepath.Join(pluginsRoot, pluginPrefix+"*"))
	if err != nil {
		return false
	}
	for _, m := range matches {
		info, statErr := os.Stat(m)
		if statErr != nil {
			continue
		}
		if info.IsDir() {
			return true
		}
	}
	return false
}

// protectedTargets collects every normalized path that mutating tool calls must
// never reach while a capsule is mounted. Each target is canonicalized through
// resolveDeepestSymlinks so symlink escapes are caught.
func protectedTargets(absRepo string, state *mount.MountState) []string {
	out := make([]string, 0, 5)
	if state != nil && strings.TrimSpace(state.BasePath) != "" {
		out = append(out, normalizeForCompare(resolveDeepestSymlinks(state.BasePath)))
	}
	out = append(out, normalizeForCompare(resolveDeepestSymlinks(filepath.Join(absRepo, stateDirName, stateFileName))))
	out = append(out, normalizeForCompare(resolveDeepestSymlinks(filepath.Join(absRepo, agentsDirName, pluginsDirName))))
	out = append(out, normalizeForCompare(resolveDeepestSymlinks(filepath.Join(absRepo, agentsDirName, "hooks.json"))))
	if p, err := mount.AuthStatePath(absRepo); err == nil && strings.TrimSpace(p) != "" {
		out = append(out, normalizeForCompare(resolveDeepestSymlinks(p)))
	}
	return out
}

// pathWithin reports whether resolved is the protected path itself or lives
// inside it. Plugin directories are matched by the pcapsule- prefix.
func pathWithin(resolved string, protected []string) bool {
	c := normalizeForCompare(stripWindowsADS(resolved))
	if c == "" {
		return false
	}
	for _, p := range protected {
		if p == "" {
			continue
		}
		if c == p {
			return true
		}
		if !strings.HasPrefix(c, p+"/") {
			continue
		}
		rel := strings.TrimPrefix(c[len(p):], "/")
		if rel == "" {
			return true
		}
		// Inside the plugins root: only generated pcapsule plugins are protected.
		if strings.HasSuffix(p, "/"+agentsDirName+"/"+pluginsDirName) {
			first := rel
			if i := strings.Index(rel, "/"); i >= 0 {
				first = rel[:i]
			}
			if strings.HasPrefix(first, pluginPrefix) {
				return true
			}
			continue
		}
		return true
	}
	return false
}

// pathTouchesProtected reports whether resolved is a protected target, lives
// inside one, or is a protected ancestor directory. When destructive is true,
// strict ancestors of protected targets are also denied.
func pathTouchesProtected(resolved, absRepo string, state *mount.MountState, protected []string, destructive bool) bool {
	return pathTouchesProtectedMode(resolved, absRepo, state, protected, destructive, false)
}

// pathTouchesProtectedMode is pathTouchesProtected with an explicit strictDelete
// flag. When strictDelete is true, strict ancestors of protected targets are
// denied even when they are filesystem roots, home directories, or temp roots
// (so `rm -rf ~` is denied while `mv file ~` is allowed).
func pathTouchesProtectedMode(resolved, absRepo string, state *mount.MountState, protected []string, destructive, strictDelete bool) bool {
	if pathWithin(resolved, protected) {
		return true
	}
	if isProtectedAncestor(resolved, absRepo, state, destructive, strictDelete) {
		return true
	}
	if strings.ContainsAny(resolved, "*?[") && pathMatchesProtectedGlob(resolved, absRepo, state, protected, destructive, strictDelete) {
		return true
	}
	return false
}

// pathMatchesProtectedGlob reports whether a glob pattern (resolved) matches any
// protected path or protected ancestor. It is only invoked when resolved contains
// glob metacharacters (*, ?, or [).
func pathMatchesProtectedGlob(resolved, absRepo string, state *mount.MountState, protected []string, destructive, strictDelete bool) bool {
	pat := normalizeGlobPattern(stripWindowsADS(resolved))
	if pat == "" {
		return false
	}
	caseInsensitive := runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	allowLeadingDotProtected := runtime.GOOS == "windows"
	allowLeadingDotExact := runtime.GOOS == "windows" && destructive
	matchProtectedTarget := func(rawProtected string, caseInsensitive bool) bool {
		var p string
		if caseInsensitive {
			p = normalizeForCompare(stripWindowsADS(rawProtected))
		} else {
			p = normalizeGlobPattern(stripWindowsADS(rawProtected))
		}
		if p == "" {
			return false
		}
		if strings.HasSuffix(p, "/"+agentsDirName+"/"+pluginsDirName) {
			// Exact check against the plugins dir itself (e.g. `.agents/*`):
			// matches `<absRepo>/.agents/plugins` itself, not children unless
			// they match the pcapsule- prefix.
			// (Slice A: pat is now normalized via normalizeGlobPattern so bracket
			// class casing is preserved; p remains lowercased via normalizeForCompare.)
			if globMatchesPathCase(pat, p, false, destructive, strictDelete, caseInsensitive, allowLeadingDotProtected) {
				return true
			}
			// Child check: `rm -rf .agents/plugins/*` and
			// `rm -rf .agents/plugins/pcapsule-*` match, but
			// `.agents/plugins/other-*` does not.
			if globMatchesPathCase(pat, p+"/"+pluginPrefix+"x", true, destructive, strictDelete, caseInsensitive, allowLeadingDotProtected) {
				return true
			}
			if state != nil && strings.TrimSpace(state.CapsuleName) != "" {
				if globMatchesPathCase(pat, p+"/"+pluginPrefix+strings.TrimSpace(state.CapsuleName), true, destructive, strictDelete, caseInsensitive, allowLeadingDotProtected) {
					return true
				}
			}
			if entries, err := os.ReadDir(filepath.Join(absRepo, agentsDirName, pluginsDirName)); err == nil {
				for _, entry := range entries {
					name := entry.Name()
					if strings.HasPrefix(name, pluginPrefix) {
						if globMatchesPathCase(pat, p+"/"+name, true, destructive, strictDelete, caseInsensitive, allowLeadingDotProtected) {
							return true
						}
					}
				}
			}
			pSegs := splitGlobSegs(p)
			patSegs := collapseGlobstars(splitGlobSegs(pat))
			for k := 1; k < len(patSegs); k++ {
				if matchSegmentsCase(patSegs[:k], pSegs, caseInsensitive, allowLeadingDotProtected) {
					childSeg := patSegs[k]
					if childSeg == "**" || globCanMatchPrefixCase(childSeg, pluginPrefix, caseInsensitive, allowLeadingDotProtected) {
						return true
					}
				}
			}
			return false
		}
		return globMatchesPathCase(pat, p, true, destructive, strictDelete, caseInsensitive, allowLeadingDotProtected)
	}
	for _, rawProtected := range protected {
		rawProtected = strings.TrimSpace(rawProtected)
		if rawProtected == "" {
			continue
		}
		if matchProtectedTarget(rawProtected, caseInsensitive) {
			return true
		}
		if caseInsensitive {
			rawNorm := normalizeGlobPattern(stripWindowsADS(rawProtected))
			if matchProtectedTarget(rawNorm, false) {
				return true
			}
		}
	}
	// Exact protected dirs.
	exact := []string{
		resolveDeepestSymlinks(filepath.Join(absRepo, agentsDirName)),
		resolveDeepestSymlinks(filepath.Join(absRepo, agentsDirName, pluginsDirName)),
		resolveDeepestSymlinks(filepath.Join(absRepo, stateDirName)),
	}
	if p, err := mount.AuthStatePath(absRepo); err == nil && strings.TrimSpace(p) != "" {
		exact = append(exact, resolveDeepestSymlinks(filepath.Dir(p)))
	}
	for _, e := range exact {
		if strings.TrimSpace(e) == "" {
			continue
		}
		if globMatchesPathCase(pat, normalizeForCompare(e), false, destructive, strictDelete, caseInsensitive, allowLeadingDotExact) {
			return true
		}
		if caseInsensitive {
			if globMatchesPathCase(pat, normalizeGlobPattern(e), false, destructive, strictDelete, false, allowLeadingDotExact) {
				return true
			}
		}
	}
	if destructive {
		targets := []string{}
		if state != nil && strings.TrimSpace(state.BasePath) != "" {
			targets = append(targets, state.BasePath)
		}
		targets = append(targets, filepath.Join(absRepo, stateDirName, stateFileName))
		if p, err := mount.AuthStatePath(absRepo); err == nil && strings.TrimSpace(p) != "" {
			targets = append(targets, p)
		}
		for _, t := range targets {
			if strings.TrimSpace(t) == "" {
				continue
			}
			res := resolveDeepestSymlinks(t)
			if globMatchesPathCase(pat, normalizeForCompare(res), true, true, strictDelete, caseInsensitive, allowLeadingDotProtected) {
				return true
			}
			if caseInsensitive {
				if globMatchesPathCase(pat, normalizeGlobPattern(res), true, true, strictDelete, false, allowLeadingDotProtected) {
					return true
				}
			}
		}
	}
	return false
}

// globMatchesPath reports whether the glob pattern pattern matches target. When
// allowDescendant is true, a pattern that is deeper than target still matches
// (e.g. `base/rules/*.md` matches `base`). When allowAncestor is true, a pattern
// that ends before target still matches (e.g. `temp` matches `temp/base`),
// subject to the strictDelete exemption rules.
func globMatchesPath(pattern, target string, allowDescendant, allowAncestor, strictDelete bool) bool {
	return globMatchesPathCase(pattern, target, allowDescendant, allowAncestor, strictDelete, runtime.GOOS == "windows" || runtime.GOOS == "darwin", false)
}

func globMatchesPathCase(pattern, target string, allowDescendant, allowAncestor, strictDelete, caseInsensitive, allowLeadingDot bool) bool {
	patSegs := collapseGlobstars(splitGlobSegs(pattern))
	tgtSegs := splitGlobSegs(target)
	if len(patSegs) == 0 || len(tgtSegs) == 0 {
		return false
	}
	// Full match.
	if matchSegmentsCase(patSegs, tgtSegs, caseInsensitive, allowLeadingDot) {
		return true
	}
	// Pattern descends inside target (allowDescendant).
	if allowDescendant && matchDescendantCase(patSegs, tgtSegs, caseInsensitive, allowLeadingDot) {
		return true
	}
	// Pattern ends before target (allowAncestor); verify the matched prefix
	// isn't exempted.
	if allowAncestor {
		if prefixLen, ok := matchAncestorPrefixLenCase(patSegs, tgtSegs, caseInsensitive, allowLeadingDot); ok {
			matchedPrefix := reconstructPath(tgtSegs[:prefixLen])
			if !strictDelete && isExemptAncestor(normalizeForCompare(matchedPrefix)) {
				return false
			}
			return true
		}
	}
	return false
}

// collapseGlobstars collapses consecutive `**` segments into a single `**` so
// that globstar matching does not blow up exponentially on patterns like
// `a/**/**/b`.
func collapseGlobstars(segs []string) []string {
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		if s == "**" && len(out) > 0 && out[len(out)-1] == "**" {
			continue
		}
		out = append(out, s)
	}
	return out
}

// matchSegments reports whether patSegs fully matches tgtSegs, allowing `**`
// globstar segments to match zero or more target segments. A `**` segment only
// consumes non-dot target segments, so hidden entries (e.g. `.pcapsule`) are
// never matched implicitly.
func matchSegments(patSegs, tgtSegs []string) bool {
	return matchSegmentsCase(patSegs, tgtSegs, runtime.GOOS == "windows" || runtime.GOOS == "darwin", false)
}

func matchSegmentsCase(patSegs, tgtSegs []string, caseInsensitive, allowLeadingDot bool) bool {
	if len(patSegs) == 0 {
		return len(tgtSegs) == 0
	}
	if patSegs[0] == "**" {
		// `**` matches zero or more non-dot target segments.
		for k := 0; k <= len(tgtSegs); k++ {
			if k > 0 && !allowLeadingDot && strings.HasPrefix(tgtSegs[k-1], ".") {
				break
			}
			if matchSegmentsCase(patSegs[1:], tgtSegs[k:], caseInsensitive, allowLeadingDot) {
				return true
			}
		}
		return false
	}
	if len(tgtSegs) == 0 {
		return false
	}
	if !segMatchCase(patSegs[0], tgtSegs[0], caseInsensitive, allowLeadingDot) {
		return false
	}
	return matchSegmentsCase(patSegs[1:], tgtSegs[1:], caseInsensitive, allowLeadingDot)
}

// matchDescendant reports whether the pattern descends INSIDE the target, i.e.
// the target is a prefix of a potential match of the pattern (e.g. pattern
// `base/rules/*.md` descends inside target `base`). A `**` segment only
// consumes non-dot target segments.
func matchDescendant(patSegs, tgtSegs []string) bool {
	return matchDescendantCase(patSegs, tgtSegs, runtime.GOOS == "windows" || runtime.GOOS == "darwin", false)
}

func matchDescendantCase(patSegs, tgtSegs []string, caseInsensitive, allowLeadingDot bool) bool {
	if len(tgtSegs) == 0 {
		return true
	}
	if len(patSegs) == 0 {
		return false
	}
	if patSegs[0] == "**" {
		// A trailing `**` matches any remaining (non-dot) path.
		if len(patSegs) == 1 {
			return true
		}
		// `**` consumes 0..len(tgtSegs) non-dot target segments.
		for k := 0; k <= len(tgtSegs); k++ {
			if k > 0 && !allowLeadingDot && strings.HasPrefix(tgtSegs[k-1], ".") {
				break
			}
			if matchDescendantCase(patSegs[1:], tgtSegs[k:], caseInsensitive, allowLeadingDot) {
				return true
			}
		}
		return false
	}
	if !segMatchCase(patSegs[0], tgtSegs[0], caseInsensitive, allowLeadingDot) {
		return false
	}
	return matchDescendantCase(patSegs[1:], tgtSegs[1:], caseInsensitive, allowLeadingDot)
}

// matchAncestorPrefixLen reports whether patSegs matches a strict prefix
// tgtSegs[:prefixLen] with prefixLen < len(tgtSegs), returning the matched
// prefix length. A `**` segment only consumes non-dot target segments.
func matchAncestorPrefixLen(patSegs, tgtSegs []string) (int, bool) {
	return matchAncestorPrefixLenCase(patSegs, tgtSegs, runtime.GOOS == "windows" || runtime.GOOS == "darwin", false)
}

func matchAncestorPrefixLenCase(patSegs, tgtSegs []string, caseInsensitive, allowLeadingDot bool) (int, bool) {
	patSegs = collapseGlobstars(patSegs)
	var find func(pi, ti int) (int, bool)
	find = func(pi, ti int) (int, bool) {
		if pi == len(patSegs) {
			if ti < len(tgtSegs) {
				return ti, true
			}
			return 0, false
		}
		if ti >= len(tgtSegs) {
			return 0, false
		}
		if patSegs[pi] == "**" {
			// `**` consumes 0..len(tgtSegs)-1 non-dot target segments, leaving
			// at least one target segment unconsumed (strict prefix).
			for k := ti; k <= len(tgtSegs)-1; k++ {
				if k > ti && !allowLeadingDot && strings.HasPrefix(tgtSegs[k-1], ".") {
					break
				}
				if used, ok := find(pi+1, k); ok {
					return used, true
				}
			}
			return 0, false
		}
		if !segMatchCase(patSegs[pi], tgtSegs[ti], caseInsensitive, allowLeadingDot) {
			return 0, false
		}
		return find(pi+1, ti+1)
	}
	return find(0, 0)
}

// posixToGoGlob converts unescaped POSIX negated `[!...]` bracket classes to
// Go `[^...]` while leaving `\` escapes intact. A `]` immediately following
// `[` or `[!` is treated as a literal character inside the class.
func posixToGoGlob(pat string) string {
	return posixToGoGlobCase(pat, runtime.GOOS == "windows" || runtime.GOOS == "darwin")
}

func posixToGoGlobCase(pat string, caseInsensitive bool) string {
	var b strings.Builder
	runes := []rune(pat)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if c == '\\' && i+1 < len(runes) {
			b.WriteRune(c)
			if caseInsensitive {
				b.WriteRune(foldASCIIRuneLower(runes[i+1]))
			} else {
				b.WriteRune(runes[i+1])
			}
			i++
			continue
		}
		if c == '[' {
			j := i + 1
			negated := false
			if j < len(runes) && (runes[j] == '!' || runes[j] == '^') {
				negated = true
				j++
			}
			if j < len(runes) && runes[j] == ']' {
				j++
			}
			closed := false
			for ; j < len(runes); j++ {
				if runes[j] == '\\' && j+1 < len(runes) {
					j++
					continue
				}
				if runes[j] == '[' && j+1 < len(runes) && (runes[j+1] == ':' || runes[j+1] == '.' || runes[j+1] == '=') {
					closeMarker := runes[j+1]
					for k := j + 2; k < len(runes); k++ {
						if runes[k] == closeMarker && k+1 < len(runes) && runes[k+1] == ']' {
							j = k + 1
							break
						}
					}
					continue
				}
				if runes[j] == ']' {
					closed = true
					break
				}
			}
			if !closed {
				b.WriteRune(c)
				continue
			}
			start := i + 1
			if negated {
				start = i + 2
			}
			inner := string(runes[start:j])
			if strings.Contains(inner, "[:") || strings.Contains(inner, "[.") || strings.Contains(inner, "[=") {
				if !negated {
					cls := ""
					switch inner {
					case "[:lower:]":
						cls = "a-z"
					case "[:upper:]":
						cls = "A-Z"
					case "[:alpha:]":
						cls = "a-zA-Z"
					case "[:digit:]":
						cls = "0-9"
					case "[:alnum:]":
						cls = "a-zA-Z0-9"
					case "[:xdigit:]":
						cls = "0-9a-fA-F"
					case "[:blank:]":
						cls = " \t"
					case "[:space:]":
						cls = " \t\n\v\f\r"
					}
					if cls != "" {
						b.WriteRune('[')
						b.WriteString(foldGlobRangesCase([]rune(cls), false, caseInsensitive))
						b.WriteRune(']')
						i = j
						continue
					}
				}
				b.WriteRune('?')
				i = j
				continue
			}
			if negated {
				b.WriteString("[^")
			} else {
				b.WriteString("[")
			}
			b.WriteString(foldGlobRangesCase(runes[start:j], negated, caseInsensitive))
			b.WriteRune(']')
			i = j
			continue
		}
		if caseInsensitive {
			b.WriteRune(foldASCIIRuneLower(c))
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// foldASCIIRuneLower lowercases ASCII letters only, leaving all other runes
// untouched. It avoids pulling in the unicode package for the common glob
// case where pattern literals are ASCII.
func foldASCIIRuneLower(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

// foldASCIIRuneUpper uppercases ASCII letters only, leaving all other runes
// untouched.
func foldASCIIRuneUpper(r rune) rune {
	if r >= 'a' && r <= 'z' {
		return r - ('a' - 'A')
	}
	return r
}

// escapeGlobClassRune escapes a rune so it is treated as a literal inside a
// Go character class. Backslash, hyphen, closing bracket, and caret are the
// characters that carry special meaning inside `[...]`.
func escapeGlobClassRune(r rune) string {
	switch r {
	case '\\', '-', ']', '^':
		return "\\" + string(r)
	default:
		return string(r)
	}
}

// foldGlobRangesCase rewrites the body of a POSIX bracket class so that
// case-insensitive platforms (Windows, macOS) match both cases without ever
// producing an inverted range that path.Match would reject.
//
// For non-negated classes each `lo-hi` range and single literal atom is
// expanded, emitting both the rune and its case-flipped counterpart. Ranges
// wider than 256 runes fall back to emitting just the (case-flipped)
// endpoints so the class stays a valid, bounded Go pattern.
//
// For negated classes ranges are preserved verbatim (so `[!B-a]` keeps
// matching 'b' and `[^M]` does not falsely exclude 'm'), while standalone
// lowercase letters are widened with their uppercase counterpart so `[^p]`
// becomes `[^pP]` and excludes both cases.
func foldGlobRangesCase(body []rune, negated bool, caseInsensitive bool) string {
	var b strings.Builder
	i := 0
	for i < len(body) {
		c := body[i]
		// Escaped atom: consume the escape and the following rune.
		if c == '\\' && i+1 < len(body) {
			b.WriteRune(c)
			b.WriteRune(body[i+1])
			i += 2
			continue
		}
		// Range atom: lo-hi, where lo is the current rune (or a leading ']' /
		// escaped rune) and hi is the rune after the '-'.
		if i+2 < len(body) && body[i+1] == '-' {
			lo := c
			hi := body[i+2]
			nextIdx := i + 3
			if hi == '\\' && i+3 < len(body) {
				hi = body[i+3]
				nextIdx = i + 4
			}
			if negated {
				if hi > lo {
					b.WriteString(escapeGlobClassRune(lo))
					b.WriteRune('-')
					b.WriteString(escapeGlobClassRune(hi))
				} else {
					b.WriteString(escapeGlobClassRune(lo))
					b.WriteString("\\-")
					b.WriteString(escapeGlobClassRune(hi))
				}
				i = nextIdx
				continue
			}
			if !caseInsensitive {
				if hi >= lo {
					b.WriteString(escapeGlobClassRune(lo))
					b.WriteRune('-')
					b.WriteString(escapeGlobClassRune(hi))
				} else {
					b.WriteString(escapeGlobClassRune(lo))
					b.WriteString("\\-")
					b.WriteString(escapeGlobClassRune(hi))
				}
				i = nextIdx
				continue
			}
			if hi > lo && hi-lo <= 256 {
				for r := lo; r <= hi; r++ {
					b.WriteString(escapeGlobClassRune(r))
					if flipped := foldASCIIRuneUpper(r); flipped != r {
						b.WriteString(escapeGlobClassRune(flipped))
					} else if flipped := foldASCIIRuneLower(r); flipped != r {
						b.WriteString(escapeGlobClassRune(flipped))
					}
				}
				i = nextIdx
				continue
			}
			// Too-wide or inverted range: emit the endpoints (case-flipped)
			// rather than an invalid `[hi-lo]` range.
			b.WriteString(escapeGlobClassRune(lo))
			if flipped := foldASCIIRuneUpper(lo); flipped != lo {
				b.WriteString(escapeGlobClassRune(flipped))
			} else if flipped := foldASCIIRuneLower(lo); flipped != lo {
				b.WriteString(escapeGlobClassRune(flipped))
			}
			b.WriteString(escapeGlobClassRune(hi))
			if flipped := foldASCIIRuneUpper(hi); flipped != hi {
				b.WriteString(escapeGlobClassRune(flipped))
			} else if flipped := foldASCIIRuneLower(hi); flipped != hi {
				b.WriteString(escapeGlobClassRune(flipped))
			}
			i = nextIdx
			continue
		}
		// Single literal atom.
		if !caseInsensitive {
			b.WriteString(escapeGlobClassRune(c))
		} else if !negated {
			b.WriteString(escapeGlobClassRune(c))
			if flipped := foldASCIIRuneUpper(c); flipped != c {
				b.WriteString(escapeGlobClassRune(flipped))
			} else if flipped := foldASCIIRuneLower(c); flipped != c {
				b.WriteString(escapeGlobClassRune(flipped))
			}
		} else if c >= 'a' && c <= 'z' {
			// Negated: widen standalone lowercase letters with uppercase so
			// both cases are excluded; ranges and uppercase letters pass through.
			b.WriteString(escapeGlobClassRune(c))
			b.WriteString(escapeGlobClassRune(foldASCIIRuneUpper(c)))
		} else {
			b.WriteString(escapeGlobClassRune(c))
		}
		i++
	}
	return b.String()
}

// segMatch reports whether a single pattern segment matches a single target
// segment, enforcing the POSIX dot-prefix rule (a pattern segment without a
// leading dot does not match a target segment with a leading dot).
func segMatch(patSeg, tgtSeg string) bool {
	return segMatchCase(patSeg, tgtSeg, runtime.GOOS == "windows" || runtime.GOOS == "darwin", false)
}

func segMatchCase(patSeg, tgtSeg string, caseInsensitive, allowLeadingDot bool) bool {
	if !allowLeadingDot && strings.HasPrefix(tgtSeg, ".") && !strings.HasPrefix(patSeg, ".") {
		return false
	}
	ok, err := path.Match(posixToGoGlobCase(patSeg, caseInsensitive), tgtSeg)
	return err == nil && ok
}

// globCanMatchPrefix reports whether the glob pattern patSeg can match some
// string that starts with prefix. It is used to determine whether a pattern
// targeting a child of `.agents/plugins/` could match a `pcapsule-*` entry.
func globCanMatchPrefix(patSeg, prefix string) bool {
	return globCanMatchPrefixCase(patSeg, prefix, runtime.GOOS == "windows" || runtime.GOOS == "darwin", false)
}

func globCanMatchPrefixCase(patSeg, prefix string, caseInsensitive, allowLeadingDot bool) bool {
	if !allowLeadingDot && strings.HasPrefix(prefix, ".") && !strings.HasPrefix(patSeg, ".") {
		return false
	}
	g := posixToGoGlobCase(patSeg, caseInsensitive)
	atoms, ok := globAtoms(g)
	if !ok {
		return false
	}
	reach := make([]bool, len(prefix)+1)
	reach[0] = true
	for _, atom := range atoms {
		next := make([]bool, len(prefix)+1)
		if atom == "*" {
			for p := 0; p <= len(prefix); p++ {
				if reach[p] {
					next[p] = true
				}
			}
			for p := 1; p <= len(prefix); p++ {
				if next[p-1] {
					next[p] = true
				}
			}
		} else {
			for p := 0; p < len(prefix); p++ {
				if reach[p] {
					ok, err := path.Match(atom, prefix[p:p+1])
					if err == nil && ok {
						next[p+1] = true
					}
				}
			}
		}
		reach = next
		if reach[len(prefix)] {
			return true
		}
	}
	return reach[len(prefix)]
}

// globAtoms converts a Go glob pattern into a slice of single-unit atoms:
// `"*"`, `"?"`, a character class `"[...]"`, or a literal rune. Returns false
// if the pattern contains a malformed (unclosed) character class.
func globAtoms(g string) ([]string, bool) {
	var atoms []string
	runes := []rune(g)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if c == '\\' && i+1 < len(runes) {
			atoms = append(atoms, string(runes[i:i+2]))
			i++
			continue
		}
		if c == '*' {
			atoms = append(atoms, "*")
			continue
		}
		if c == '?' {
			atoms = append(atoms, "?")
			continue
		}
		if c == '[' {
			j := i + 1
			if j < len(runes) && (runes[j] == '!' || runes[j] == '^') {
				j++
			}
			if j < len(runes) && runes[j] == ']' {
				j++
			}
			closed := false
			for ; j < len(runes); j++ {
				if runes[j] == '\\' && j+1 < len(runes) {
					j++
					continue
				}
				if runes[j] == ']' {
					closed = true
					break
				}
			}
			if !closed {
				return nil, false
			}
			atoms = append(atoms, string(runes[i:j+1]))
			i = j
			continue
		}
		atoms = append(atoms, string(c))
	}
	return atoms, true
}

// splitGlobSegs splits a normalized path into segments by `/`, dropping empty
// segments so that pattern and target segments align cleanly.
func splitGlobSegs(p string) []string {
	p = strings.ReplaceAll(p, "\\", "/")
	parts := strings.Split(p, "/")
	segs := make([]string, 0, len(parts))
	for _, s := range parts {
		if s != "" {
			segs = append(segs, s)
		}
	}
	return segs
}

// reconstructPath joins segments back into a path string for exemption checks.
func reconstructPath(segs []string) string {
	if len(segs) == 0 {
		return ""
	}
	// Preserve drive root if present (e.g. "c:").
	if len(segs[0]) == 2 && segs[0][1] == ':' {
		return segs[0] + "/" + strings.Join(segs[1:], "/")
	}
	return "/" + strings.Join(segs, "/")
}

// isExemptAncestor reports whether p is a filesystem root, drive root, home
// directory, or system temp root (exempted when !strictDelete).
func isExemptAncestor(p string) bool {
	if p == "" {
		return false
	}
	if p == "/" || p == "\\" || (len(p) == 2 && p[1] == ':') ||
		(len(p) == 3 && p[1] == ':' && p[2] == '/') {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		normHome := normalizeForCompare(resolveDeepestSymlinks(home))
		if p == normHome || strings.HasPrefix(normHome, p+"/") {
			return true
		}
	}
	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
		normTmp := normalizeForCompare(resolveDeepestSymlinks(tmp))
		if p == normTmp || strings.HasPrefix(normTmp, p+"/") {
			return true
		}
	}
	return false
}

// protEvalCache holds per-invocation caches for protected-path evaluation so
// repeated symlink resolution and home/temp lookups are not repeated for every
// token in a single command.
type protEvalCache struct {
	exact      []string
	ancTargets []string
	normHome   string
	normTemp   string
	symCache   map[string]string
}

// newProtEvalCache precomputes the exact protected ancestor set, the strict
// ancestor targets, and the normalized home/temp roots for absRepo.
func newProtEvalCache(absRepo string, state *mount.MountState) *protEvalCache {
	c := &protEvalCache{symCache: make(map[string]string)}
	exactPaths := []string{
		filepath.Join(absRepo, agentsDirName),
		filepath.Join(absRepo, agentsDirName, pluginsDirName),
		filepath.Join(absRepo, stateDirName),
	}
	if p, err := mount.AuthStatePath(absRepo); err == nil && strings.TrimSpace(p) != "" {
		exactPaths = append(exactPaths, filepath.Dir(p))
	}
	for _, p := range exactPaths {
		if n := normalizeForCompare(c.resolveDeep(p)); n != "" {
			c.exact = append(c.exact, n)
		}
	}
	targets := []string{}
	if state != nil && strings.TrimSpace(state.BasePath) != "" {
		targets = append(targets, state.BasePath)
	}
	targets = append(targets, filepath.Join(absRepo, stateDirName, stateFileName))
	targets = append(targets, filepath.Join(absRepo, agentsDirName, pluginsDirName))
	if p, err := mount.AuthStatePath(absRepo); err == nil && strings.TrimSpace(p) != "" {
		targets = append(targets, p)
	}
	for _, t := range targets {
		if strings.TrimSpace(t) == "" {
			continue
		}
		if n := normalizeForCompare(c.resolveDeep(t)); n != "" {
			c.ancTargets = append(c.ancTargets, n)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		c.normHome = normalizeForCompare(c.resolveDeep(home))
	}
	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
		c.normTemp = normalizeForCompare(c.resolveDeep(tmp))
	}
	return c
}

// resolveDeep canonicalizes p through the per-invocation symlink cache.
func (c *protEvalCache) resolveDeep(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if stripWindowsADS(trimmed) == "" {
		return ""
	}
	if res, ok := c.symCache[p]; ok {
		return res
	}
	res := resolveDeepestSymlinks(p)
	c.symCache[p] = res
	return res
}

// isStrictAncestor mirrors the package-level isStrictAncestor using the
// precomputed home and temp roots.
func (c *protEvalCache) isStrictAncestor(ancestor, target string, strictDelete bool) bool {
	if ancestor == "" || target == "" || ancestor == target {
		return false
	}
	prefix := ancestor
	if len(ancestor) == 2 && ancestor[1] == ':' {
		prefix = ancestor + "/"
	} else if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if !strings.HasPrefix(target, prefix) {
		return false
	}
	if !strictDelete {
		// Exclude filesystem roots and drive roots.
		if ancestor == "/" || ancestor == "\\" || len(ancestor) == 2 && ancestor[1] == ':' ||
			len(ancestor) == 3 && ancestor[1] == ':' && ancestor[2] == '/' {
			return false
		}
		ancPrefix := prefix
		if !strings.HasSuffix(ancPrefix, "/") {
			ancPrefix += "/"
		}
		if c.normHome != "" && (ancestor == c.normHome || strings.HasPrefix(c.normHome, ancPrefix)) {
			return false
		}
		if c.normTemp != "" && (ancestor == c.normTemp || strings.HasPrefix(c.normTemp, ancPrefix)) {
			return false
		}
	}
	return true
}

// isProtectedAncestor mirrors the package-level isProtectedAncestor using the
// precomputed protected sets.
func (c *protEvalCache) isProtectedAncestor(resolved string, destructive, strictDelete bool) bool {
	comp := normalizeForCompare(stripWindowsADS(resolved))
	if comp == "" {
		return false
	}
	for _, e := range c.exact {
		if e == "" {
			continue
		}
		if comp == e {
			return true
		}
	}
	if !destructive {
		return false
	}
	for _, t := range c.ancTargets {
		if strings.TrimSpace(t) == "" {
			continue
		}
		if c.isStrictAncestor(comp, t, strictDelete) {
			return true
		}
	}
	return false
}

// pathTouchesProtected mirrors pathTouchesProtected using cached evaluation.
func (c *protEvalCache) pathTouchesProtected(resolved, absRepo string, state *mount.MountState, protected []string, destructive, strictDelete bool) bool {
	if pathWithin(resolved, protected) {
		return true
	}
	if c.isProtectedAncestor(resolved, destructive, strictDelete) {
		return true
	}
	if strings.ContainsAny(resolved, "*?[") && pathMatchesProtectedGlob(resolved, absRepo, state, protected, destructive, strictDelete) {
		return true
	}
	return false
}

// resolvePathToken mirrors resolvePathToken, canonicalizing through the
// per-invocation symlink cache.
func (c *protEvalCache) resolvePathToken(token, cwd, repoDir string) (string, bool) {
	t := strings.Trim(strings.TrimSpace(token), "\"'`")
	if stripped, ok := stripFlagValuePrefix(t); ok {
		t = stripped
	}
	if t == "" {
		return "", false
	}
	if !isPathLike(t) {
		return "", false
	}
	expanded := stripWindowsADS(expandHome(expandTildePlus(t, cwd, repoDir)))
	base := strings.TrimSpace(cwd)
	if base == "" {
		base = strings.TrimSpace(repoDir)
	}
	if dr, ok := resolveDriveRelativeWindows(expanded, base); ok {
		return c.resolveDeep(dr), true
	}
	slash := filepath.ToSlash(expanded)
	if rr, ok := resolveRootRelativeWindows(slash, base, repoDir); ok {
		return c.resolveDeep(rr), true
	}
	if filepath.IsAbs(expanded) || strings.HasPrefix(slash, "/") || strings.HasPrefix(slash, "//") {
		return c.resolveDeep(filepath.Clean(filepath.FromSlash(slash))), true
	}
	if base == "" {
		return filepath.Clean(filepath.FromSlash(slash)), true
	}
	joined := filepath.Join(base, filepath.FromSlash(slash))
	return c.resolveDeep(filepath.Clean(joined)), true
}

// resolveBareOrPathToken mirrors resolveBareOrPathToken, canonicalizing through
// the per-invocation symlink cache.
func (c *protEvalCache) resolveBareOrPathToken(token, cwd, repoDir string) (string, bool) {
	t := strings.Trim(strings.TrimSpace(token), "\"'`")
	if stripped, ok := stripFlagValuePrefix(t); ok {
		t = stripped
	}
	if t == "" {
		return "", false
	}
	if isPathLike(t) {
		return c.resolvePathToken(t, cwd, repoDir)
	}
	if _, ok := protectedFileNames[pathBaseLower(stripWindowsADS(t))]; ok {
		return c.resolvePathToken(t, cwd, repoDir)
	}
	cleanT := stripWindowsADS(t)
	base := strings.TrimSpace(cwd)
	if base == "" {
		base = strings.TrimSpace(repoDir)
	}
	if base == "" {
		return "", false
	}
	return c.resolveDeep(filepath.Clean(filepath.Join(base, filepath.FromSlash(cleanT)))), true
}

// isProtectedAncestor reports whether resolved is one of the exact protected
// ancestor directories (.agents, .agents/plugins, .pcapsule, or the auth state
// directory). When destructive is true, strict ancestors of BasePath, mount.json,
// the plugin dir, or the auth state are also denied.
func isProtectedAncestor(resolved, absRepo string, state *mount.MountState, destructive, strictDelete bool) bool {
	c := normalizeForCompare(stripWindowsADS(resolved))
	if c == "" {
		return false
	}
	exact := []string{
		normalizeForCompare(resolveDeepestSymlinks(filepath.Join(absRepo, agentsDirName))),
		normalizeForCompare(resolveDeepestSymlinks(filepath.Join(absRepo, agentsDirName, pluginsDirName))),
		normalizeForCompare(resolveDeepestSymlinks(filepath.Join(absRepo, stateDirName))),
	}
	if p, err := mount.AuthStatePath(absRepo); err == nil && strings.TrimSpace(p) != "" {
		exact = append(exact, normalizeForCompare(resolveDeepestSymlinks(filepath.Dir(p))))
	}
	for _, e := range exact {
		if e == "" {
			continue
		}
		if c == e {
			return true
		}
	}
	if !destructive {
		return false
	}
	targets := []string{}
	if state != nil && strings.TrimSpace(state.BasePath) != "" {
		targets = append(targets, state.BasePath)
	}
	targets = append(targets, filepath.Join(absRepo, stateDirName, stateFileName))
	targets = append(targets, filepath.Join(absRepo, agentsDirName, pluginsDirName))
	if p, err := mount.AuthStatePath(absRepo); err == nil && strings.TrimSpace(p) != "" {
		targets = append(targets, p)
	}
	for _, t := range targets {
		if strings.TrimSpace(t) == "" {
			continue
		}
		if isStrictAncestor(c, normalizeForCompare(resolveDeepestSymlinks(t)), strictDelete) {
			return true
		}
	}
	return false
}

// isStrictAncestor reports whether ancestor is a strict parent directory of
// target (i.e. target lives inside ancestor but is not equal to it), excluding
// filesystem roots, home directories, and system temp roots so benign actions
// like `mv build.log ~` do not trigger false positives.
func isStrictAncestor(ancestor, target string, strictDelete bool) bool {
	if ancestor == "" || target == "" || ancestor == target {
		return false
	}
	prefix := ancestor
	if len(ancestor) == 2 && ancestor[1] == ':' {
		prefix = ancestor + "/"
	} else if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if !strings.HasPrefix(target, prefix) {
		return false
	}
	if !strictDelete {
		// Exclude filesystem roots and drive roots.
		if ancestor == "/" || ancestor == "\\" || len(ancestor) == 2 && ancestor[1] == ':' ||
			len(ancestor) == 3 && ancestor[1] == ':' && ancestor[2] == '/' {
			return false
		}
		ancPrefix := prefix
		if !strings.HasSuffix(ancPrefix, "/") {
			ancPrefix += "/"
		}
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			normHome := normalizeForCompare(resolveDeepestSymlinks(home))
			if ancestor == normHome || strings.HasPrefix(normHome, ancPrefix) {
				return false
			}
		}
		if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
			normTmp := normalizeForCompare(resolveDeepestSymlinks(tmp))
			if ancestor == normTmp || strings.HasPrefix(normTmp, ancPrefix) {
				return false
			}
		}
	}
	return true
}

// resolveDeepestSymlinks canonicalizes p by walking its existing ancestors and
// evaluating symlinks, then re-attaching the remaining (possibly non-existent)
// suffix. This mirrors promote.resolveReal so symlink escapes are caught.
func resolveDeepestSymlinks(p string) string {
	p = stripWindowsADS(strings.TrimSpace(p))
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return real
	}
	// Walk up to the deepest existing ancestor, evaluate it, then re-attach.
	cur := abs
	var suffix []string
	for {
		r, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				r = filepath.Join(r, suffix[i])
			}
			return r
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func decodeRequest(r io.Reader) (*preToolUseRequest, error) {
	if r == nil {
		return nil, errors.New("nil hook payload reader")
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read hook payload: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("empty hook payload")
	}
	var req preToolUseRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("parse hook payload: %w", err)
	}
	return &req, nil
}

// shouldInspectTool reports whether a tool invocation must be inspected. Any
// tool NOT in the readOnlyTools allow-list is inspected.
func shouldInspectTool(name string) bool {
	if name == "" {
		return false
	}
	if _, ok := readOnlyTools[name]; ok {
		return false
	}
	return true
}

// extractCandidates pulls every inspectable target out of the tool arguments.
// For local_ask only edit_path/output_path are considered so that read-only
// file_paths inputs never trigger a denial. For shell tools, command keys are
// inspected as command lines and every other string leaf as a path. For all
// other inspected tools, every string leaf is inspected as a path candidate and
// any command keys are also inspected as command lines.
func extractCandidates(toolName string, args map[string]any) []candidate {
	if len(args) == 0 {
		return nil
	}

	if toolName == localAskTool {
		var out []candidate
		for _, key := range localAskArgKeys {
			raw, ok := lookupArg(args, key)
			if !ok {
				continue
			}
			for _, v := range stringValues(raw) {
				if strings.TrimSpace(v) == "" {
					continue
				}
				out = append(out, candidate{value: v, isCommand: false})
			}
		}
		return out
	}

	var out []candidate
	seen := make(map[string]struct{})

	addCandidate := func(v string, isCmd bool) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		key := v
		if isCmd {
			key = "cmd:" + v
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, candidate{value: v, isCommand: isCmd})
	}

	// Command keys are always inspected as command lines.
	for _, key := range commandArgKeys {
		raw, ok := lookupArg(args, key)
		if !ok {
			continue
		}
		for _, v := range stringValues(raw) {
			addCandidate(v, true)
		}
	}

	// For shell tools and all other inspected tools, every string leaf is also
	// inspected as a path candidate, except values under content/prose keys.
	for _, v := range pathCandidateValues(args) {
		addCandidate(v, false)
	}
	return out
}

// lookupArg resolves an argument key exactly, then case-insensitively, so that
// casing drift in the host payload cannot bypass the firewall.
func lookupArg(args map[string]any, key string) (any, bool) {
	if v, ok := args[key]; ok {
		return v, true
	}
	for k, v := range args {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// stringValues flattens a JSON argument value into its string leaves.
func stringValues(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, item := range t {
			out = append(out, stringValues(item)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, item := range t {
			out = append(out, stringValues(item)...)
		}
		return out
	default:
		return nil
	}
}

// pathCandidateValues flattens a JSON argument value into its string leaves,
// skipping values under content/prose keys so they are never treated as paths.
func pathCandidateValues(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, item := range t {
			out = append(out, pathCandidateValues(item)...)
		}
		return out
	case map[string]any:
		var out []string
		for k, item := range t {
			if _, skip := contentArgKeys[strings.ToLower(k)]; skip {
				continue
			}
			out = append(out, pathCandidateValues(item)...)
		}
		return out
	default:
		return nil
	}
}

// tokenizeWinArgv splits a Windows command line into arguments using the same
// backslash and double-quote rules as CommandLineToArgvW.
func tokenizeWinArgv(s string) []string {
	runes := []rune(s)
	var args []string
	var cur []rune
	inQuotes := false
	bsCount := 0
	hadToken := false
	flushBackslashes := func() {
		for i := 0; i < bsCount; i++ {
			cur = append(cur, '\\')
		}
		bsCount = 0
	}
	flushArg := func() {
		if hadToken {
			args = append(args, string(cur))
			cur = cur[:0]
			hadToken = false
		}
	}
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == '\\':
			bsCount++
		case r == '"':
			for j := 0; j < bsCount/2; j++ {
				cur = append(cur, '\\')
			}
			if bsCount%2 == 1 {
				cur = append(cur, '"')
			} else if inQuotes && i+1 < len(runes) && runes[i+1] == '"' {
				cur = append(cur, '"')
				i++
			} else {
				inQuotes = !inQuotes
			}
			bsCount = 0
			hadToken = true
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			if !inQuotes {
				flushBackslashes()
				flushArg()
			} else {
				flushBackslashes()
				cur = append(cur, r)
				hadToken = true
			}
		default:
			flushBackslashes()
			cur = append(cur, r)
			hadToken = true
		}
	}
	flushBackslashes()
	flushArg()
	return args
}

// isLifecycleCommand reports whether a shell command line invokes pcapsule with
// a subcommand that changes or approves capsule state. The command is split into
// shell segments on ;, &&, ||, |, and newline so chained commands are all
// inspected. Quoted payloads are recursively inspected by isLifecycleCommand.
func commandMentionsPOSIXInterpreter(cmd string) bool {
	for _, tok := range tokenizeCommandLineWithEscapes(cmd, false) {
		if isPOSIXEscapeInterpreter(tok) {
			return true
		}
	}
	for _, tok := range tokenizeCommandLineWithEscapes(cmd, true) {
		if isPOSIXEscapeInterpreter(tok) {
			return true
		}
	}
	for _, tok := range tokenizeWinArgv(cmd) {
		if isPOSIXEscapeInterpreter(tok) {
			return true
		}
	}
	return false
}

func isLifecycleCommand(command string) bool {
	return isLifecycleCommandMode(command, 0, runtime.GOOS != "windows", nil)
}

func isLifecycleCommandDepth(command string, depth int) bool {
	return isLifecycleCommandMode(command, depth, runtime.GOOS != "windows", nil)
}

func isLifecycleCommandMode(command string, depth int, posixCtx bool, visited map[string]struct{}) bool {
	if depth > 8 {
		return true
	}
	if visited == nil {
		visited = make(map[string]struct{})
	}
	basePOSIX := posixCtx
	visitKey := "0\x00" + command
	if basePOSIX {
		visitKey = "1\x00" + command
	}
	if _, seen := visited[visitKey]; seen {
		return false
	}
	if len(visited) >= 512 {
		return true
	}
	visited[visitKey] = struct{}{}
	recurseMode := func(payload string, childPOSIX bool) bool {
		return isLifecycleCommandMode(payload, depth+1, childPOSIX, visited)
	}
	for _, cand := range extractRawCmdExecPayloads(command) {
		if isLifecycleCommandMode(cand, depth+1, false, visited) {
			return true
		}
	}
	if elided, subOv := stripCommandSubstitutionsCheckedMode(command, basePOSIX); subOv {
		return true
	} else if elided != command {
		if recurseMode(elided, basePOSIX) {
			return true
		}
	}
	if !basePOSIX && strings.Contains(command, `\"`) && (segmentUsesPOSIX(command, false) || commandMentionsPOSIXInterpreter(command)) {
		if recurseMode(command, true) {
			return true
		}
	}
	if depth == 0 && !basePOSIX && (strings.Contains(command, "$'") || strings.ContainsRune(command, '`')) {
		if recurseMode(command, true) {
			return true
		}
	}
	if uncont := stripPOSIXLineContinuations(command); uncont != command {
		if recurseMode(uncont, basePOSIX) {
			return true
		}
	}
	if strings.ContainsAny(command, ";,=") {
		lowerCmd := strings.ToLower(command)
		if strings.Contains(lowerCmd, "cmd") || strings.Contains(lowerCmd, "start") {
			if norm := normalizeCmdExePayload(command); norm != command && recurseMode(norm, false) {
				return true
			}
		}
	}
	if fExp, ok, fOv := expandCmdForAll(command); fOv {
		return true
	} else if ok && fExp != command {
		if recurseMode(fExp, basePOSIX) {
			return true
		}
	}
	if (strings.Contains(command, "qx") || strings.Contains(command, "%x")) && outerHasScriptRuntime(command) {
		for _, qp := range extractQxExecPayloads(command) {
			if recurseMode(qp, true) {
				return true
			}
		}
	}
	if strippedComments := stripShellComments(command, func(p string) bool { return posixCtx || hasPOSIXShellPrefix(p) }); strippedComments != command {
		if recurseMode(strippedComments, basePOSIX) {
			return true
		}
	}
	if expSub, ok := expandInlineCommandSubs(command); ok && expSub != command {
		if recurseMode(expSub, basePOSIX) {
			return true
		}
	}
	strippedHD, bodies := extractAndStripHereDocs(command)
	isOuterShell := outerMentionsShellInterpreter(command)
	outerPOSIXShell := basePOSIX || commandMentionsPOSIXInterpreter(command)
	outerPS := outerTargetsPowerShell(strippedHD)
	outerRuntime := outerHasScriptRuntime(strippedHD)
	for _, b := range bodies {
		if outerRuntime && scriptRuntimePayloadHasLifecycle(b.text) {
			return true
		}
		if outerPS {
			if recurseMode(b.text, false) {
				return true
			}
		}
		if isOuterShell {
			if recurseMode(b.text, outerPOSIXShell) {
				return true
			}
		} else if !b.quoted {
			for _, p := range extractDollarParenPayloadsUnquotedMode(b.text, outerPOSIXShell) {
				if recurseMode(p, true) {
					return true
				}
			}
			for _, p := range extractBacktickPayloadsUnquoted(b.text) {
				if recurseMode(p, true) {
					return true
				}
			}
		}
	}
	if strippedHD != command {
		if recurseMode(strippedHD, basePOSIX) {
			return true
		}
	}
	if len(bodies) > 0 {
		for _, seg := range splitCommandSegmentsWithEscapes(strippedHD, basePOSIX) {
			arg0, posArgs, isFish := extractStdinShellPositionalArgsWithZero(seg, segmentUsesPOSIX(seg, basePOSIX))
			if arg0 != "" || len(posArgs) > 0 {
				for _, b := range bodies {
					if exp, ok := expandPositionalArgsForShell(b.text, arg0, posArgs, isFish); ok && recurseMode(exp, true) {
						return true
					}
				}
			}
		}
	}
	for _, seg := range splitCommandSegmentsWithEscapes(strippedHD, basePOSIX) {
		xCmdIdx, xTokens, xOk := xargsSinkCommand(seg, segmentUsesPOSIX(seg, basePOSIX))
		if xOk && (xCmdIdx < 0 || xCmdIdx >= len(xTokens)) {
			xOk = false
		}
		if xOk {
			xCmdBase := strings.TrimSuffix(pathBaseLower(xTokens[xCmdIdx]), ".exe")
			hdXPOSIX := !isPowerShellInterpreter(xTokens[xCmdIdx])
			xSubIdx, _, _ := scanWrapperPrefix(xTokens[xCmdIdx:])
			xEffIdx := xCmdIdx + xSubIdx
			if xEffIdx < len(xTokens) {
				xCmdBase = normalizeCmdBase(xTokens[xEffIdx])
			}
			if xCmdBase == "find" {
				for _, sub := range extractFindExecSubcommands(xTokens[xEffIdx:]) {
					if recurseMode(joinShellQuotedPOSIX(sub.tokens), true) {
						return true
					}
				}
			}
			xIsExec := xCmdBase == "pcapsule" || (xEffIdx < len(xTokens) && isShellInterpreter(xTokens[xEffIdx])) || xCmdBase == "eval"
			for _, b := range bodies {
				if xIsExec && recurseMode(b.text, outerPOSIXShell) {
					return true
				}
				hdSeen := make(map[string]struct{})
				hdCands := append([]string{}, unquoteXargsInputs(b.text)...)
				for _, hdLine := range strings.Split(b.text, "\n") {
					if trimmed := strings.TrimSpace(hdLine); trimmed != "" {
						hdCands = append(hdCands, trimmed)
					}
				}
				for _, cand := range hdCands {
					if _, ok := hdSeen[cand]; ok {
						continue
					}
					hdSeen[cand] = struct{}{}
					synths, _, _, _, _, _ := xargsBuildSynths(xTokens, xCmdIdx, cand)
					for _, s := range synths {
						if recurseMode(s, hdXPOSIX && !segmentTargetsPowerShell(s)) {
							return true
						}
					}
					if xIsExec && recurseMode(cand, hdXPOSIX) {
						return true
					}
					if xCmdBase == "pcapsule" {
						for _, tok := range tokenizeCommandLineWithEscapes(cand, false) {
							switch strings.ToLower(strings.TrimSpace(tok)) {
							case "promote", "mount", "unmount", "init":
								return true
							}
							if pcapsuleLifecycleInTokensMode([]string{tok}, false) {
								return true
							}
						}
					}
				}
			}
		}
		psHeredocRecurse := func(target string) bool {
			if _, ok := replacePSPipelineVars(target, ""); !ok {
				return false
			}
			for _, b := range bodies {
				trimmedBody := strings.TrimSpace(b.text)
				hdCands := []string{b.text, trimmedBody, "'" + strings.ReplaceAll(trimmedBody, "'", "''") + "'"}
				for _, hdLine := range strings.Split(b.text, "\n") {
					if trimmed := strings.TrimSpace(hdLine); trimmed != "" {
						hdCands = append(hdCands, trimmed, "'"+strings.ReplaceAll(trimmed, "'", "''")+"'")
					}
				}
				for _, cand := range hdCands {
					replaced, ok := replacePSPipelineVars(target, cand)
					if !ok {
						continue
					}
					if recurseMode(replaced, false) {
						return true
					}
					for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
						if recurseMode(blk, false) {
							return true
						}
					}
				}
			}
			return false
		}
		if psHeredocRecurse(seg) {
			return true
		}
		for _, sink := range func() []inlineXargsSink {
			s, _ := extractInlineXargsSinks(seg, segmentUsesPOSIX(seg, basePOSIX))
			return s
		}() {
			for _, b := range bodies {
				hdSeen := make(map[string]struct{})
				hdCands := append([]string{b.text}, unquoteXargsInputs(b.text)...)
				for _, hdLine := range strings.Split(b.text, "\n") {
					if trimmed := strings.TrimSpace(hdLine); trimmed != "" {
						hdCands = append(hdCands, trimmed)
					}
				}
				for _, cand := range hdCands {
					if _, ok := hdSeen[cand]; ok {
						continue
					}
					hdSeen[cand] = struct{}{}
					synths, _, _, _, _, _ := xargsBuildSynths(sink.tokens, sink.cmdIdx, cand)
					for _, s := range synths {
						if recurseMode(s, sink.posix && !segmentTargetsPowerShell(s)) {
							return true
						}
					}
				}
			}
		}
		if scripts, _, inPOSIX := extractInlineShellCScripts(seg, segmentUsesPOSIX(seg, basePOSIX)); len(scripts) > 0 {
			for _, script := range scripts {
				if psHeredocRecurse(script) {
					return true
				}
				if _, ok := replaceCatSubstitutions(script, ""); ok {
					for _, b := range bodies {
						rawBody := strings.TrimSpace(b.text)
						ifsBody := strings.Join(strings.Fields(b.text), " ")
						quotedRaw := joinShellQuotedPOSIX([]string{rawBody})
						for _, cand := range []string{rawBody, ifsBody, quotedRaw} {
							if replaced, ok := replaceCatSubstitutions(script, cand); ok {
								if recurseMode(replaced, inPOSIX) {
									return true
								}
							}
						}
						for _, hdLine := range strings.Split(b.text, "\n") {
							if trimmed := strings.TrimSpace(hdLine); trimmed != "" {
								quoted := joinShellQuotedPOSIX([]string{trimmed})
								for _, cand := range []string{trimmed, quoted} {
									if replaced, ok := replaceCatSubstitutions(script, cand); ok {
										if recurseMode(replaced, inPOSIX) {
											return true
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	for _, payload := range extractBacktickPayloadsSafe(command) {
		if recurseMode(payload, true) {
			return true
		}
	}
	dpPayloads, dpOv := collectDollarParenPayloadsCheckedMode(command, basePOSIX)
	if dpOv {
		return true
	}
	for _, payload := range dpPayloads {
		if recurseMode(payload, true) {
			return true
		}
		if (!basePOSIX || strings.Contains(payload, "@'") || strings.Contains(payload, `@"`)) && recurseMode(payload, false) {
			return true
		}
	}
	psPayloads, psOv := extractProcessSubPayloadsChecked(command)
	if psOv {
		return true
	}
	for _, payload := range psPayloads {
		if recurseMode(payload, true) {
			return true
		}
	}
	psArrayPayloads, psArrayOv := extractPSArraySubPayloadsChecked(command)
	if psArrayOv {
		return true
	}
	for _, p := range psArrayPayloads {
		if recurseMode(p, false) || (basePOSIX && recurseMode(p, true)) {
			return true
		}
	}
	if unwrapped := unwrapPSArraySubexpressions(command); unwrapped != command {
		if recurseMode(unwrapped, basePOSIX) || recurseMode(unwrapped, false) {
			return true
		}
	}
	if unwrapped := unwrapPSArraySubexpressionsMode(command, false); unwrapped != command {
		if recurseMode(unwrapped, false) {
			return true
		}
	}
	if basePOSIX {
		if unwrapped := unwrapPSArraySubexpressionsMode(command, true); unwrapped != command {
			if recurseMode(unwrapped, true) {
				return true
			}
		}
	}
	for _, blk := range extractUnquotedBraceBlockPayloadsMode(command, basePOSIX) {
		if recurseMode(blk, basePOSIX) {
			return true
		}
	}
	if (runtime.GOOS == "windows" || commandMentionsPowerShell(command)) && strings.ContainsRune(command, '`') {
		if unescaped := stripPowerShellBackticks(command); unescaped != command {
			if recurseMode(unescaped, false) {
				return true
			}
		}
		if unescaped := stripPowerShellEscapedQuotes(command); unescaped != command {
			if recurseMode(unescaped, false) {
				return true
			}
		}
		if unescaped := expandPowerShellNewlineEscapes(command); unescaped != command {
			if recurseMode(unescaped, false) {
				return true
			}
		}
	}
	if runtime.GOOS == "windows" && strings.ContainsRune(command, '^') {
		if unescaped := stripCmdCarets(command); unescaped != command {
			if recurseMode(unescaped, false) {
				return true
			}
		}
	}
	segments := splitCommandSegmentsWithEscapes(command, basePOSIX)
	openBraces := 0
	for idx, segment := range segments {
		segPOSIX := segmentUsesPOSIX(segment, basePOSIX)
		xCmdIdx, xTokens, xOk := xargsSinkCommand(segment, segPOSIX)
		if xOk && recurseMode(joinShellQuotedPOSIX(xTokens[xCmdIdx:]), !isPowerShellInterpreter(xTokens[xCmdIdx])) {
			return true
		}
		if xOk {
			if xArg0 := xargsWrapperArgv0Prefix(xTokens, xCmdIdx); xArg0 != "" {
				if recurseMode(joinShellQuotedPOSIX(append([]string{"env", "-a", xArg0}, xTokens[xCmdIdx:]...)), !isPowerShellInterpreter(xTokens[xCmdIdx])) {
					return true
				}
			}
		}
		inlineSinks, _ := extractInlineXargsSinks(segment, segPOSIX)
		inPSPayloads, inPSOv := extractInputProcessSubPayloadsChecked(segment)
		if inPSOv {
			return true
		}
		inCands := []string{}
		for _, inP := range inPSPayloads {
			inCands = append(inCands, inP)
			for _, subSeg := range splitCommandSegmentsWithEscapes(inP, segPOSIX) {
				subToks := tokenizeShellArgsWithEscapes(subSeg, segPOSIX)
				if len(subToks) > 1 {
					inCands = append(inCands, strings.Join(subToks[1:], " "))
					inCands = append(inCands, strings.Join(subToks[1:], "\n"))
				}
				for _, tok := range subToks[1:] {
					inCands = append(inCands, unquoteXargsInputs(tok)...)
				}
			}
			subCands, subCandOv := extractUpstreamScriptPayloadsWithEscapes(splitCommandSegmentsWithEscapes(inP, true), segPOSIX)
			if subCandOv {
				return true
			}
			inCands = append(inCands, subCands...)
		}
		if len(inCands) > 0 {
			catTargets := []string{segment}
			catTargetPOSIX := []bool{segPOSIX}
			inCatScripts, _, inCatPOSIX := extractInlineShellCScripts(segment, segPOSIX)
			for _, cs := range inCatScripts {
				catTargets = append(catTargets, cs)
				catTargetPOSIX = append(catTargetPOSIX, inCatPOSIX)
			}
			for ti, ct := range catTargets {
				targetPOSIX := catTargetPOSIX[ti]
				for _, cand := range inCands {
					trimmed := strings.TrimSpace(cand)
					for _, sub := range []string{cand, trimmed, joinShellQuotedPOSIX([]string{trimmed})} {
						replaced, ok := replaceCatSubstitutions(ct, sub)
						if !ok {
							continue
						}
						if recurseMode(replaced, targetPOSIX) {
							return true
						}
					}
				}
			}
		}
		if outerHasScriptRuntime(segment) {
			if scriptRuntimePayloadHasLifecycle(segment) {
				return true
			}
			for _, cand := range inCands {
				if scriptRuntimePayloadHasLifecycle(cand) {
					return true
				}
			}
			hasExec := !segmentTargetsPowerShell(segment) && scriptHasExecAPI(segment)
			if hasExec {
				for _, cand := range inCands {
					if recurseMode(cand, true) {
						return true
					}
				}
			}
			if idx > 0 {
				upCands, upOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], segPOSIX)
				if upOv {
					return true
				}
				for _, cand := range upCands {
					if scriptRuntimePayloadHasLifecycle(cand) {
						return true
					}
				}
				for _, prev := range segments[:idx] {
					prevPOSIX := segPOSIX || commandMentionsPOSIXInterpreter(prev)
					for _, tok := range tokenizeCommandLineWithEscapes(prev, prevPOSIX) {
						if scriptRuntimePayloadHasLifecycle(tok) {
							return true
						}
					}
					prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
					if len(prevArgs) > 1 {
						if scriptRuntimePayloadHasLifecycle(strings.Join(prevArgs[1:], " ")) {
							return true
						}
						if scriptRuntimePayloadHasLifecycle(strings.Join(prevArgs[1:], "\n")) {
							return true
						}
					}
				}
				if hasExec {
					for _, cand := range upCands {
						if recurseMode(cand, true) {
							return true
						}
					}
					for _, prev := range segments[:idx] {
						prevPOSIX := segPOSIX || commandMentionsPOSIXInterpreter(prev)
						for _, tok := range tokenizeCommandLineWithEscapes(prev, prevPOSIX) {
							if recurseMode(tok, true) {
								return true
							}
						}
						prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
						if len(prevArgs) > 1 {
							if recurseMode(strings.Join(prevArgs[1:], " "), true) {
								return true
							}
							if recurseMode(strings.Join(prevArgs[1:], "\n"), true) {
								return true
							}
						}
					}
				}
			}
		}
		if bareShellSinkWithEscapes(segment, segPOSIX) || xOk || len(inlineSinks) > 0 {
			sinkPOSIX := segPOSIX || commandMentionsPOSIXInterpreter(segment)
			if segmentTargetsPowerShell(segment) {
				sinkPOSIX = false
			}
			var stdinArg0 string
			var stdinPosArgs []string
			var stdinIsFish bool
			if bareShellSinkWithEscapes(segment, segPOSIX) {
				stdinArg0, stdinPosArgs, stdinIsFish = extractStdinShellPositionalArgsWithZero(segment, segPOSIX)
			}
			seenCand := make(map[string]struct{})
			var tryUpstream func(string) bool
			tryUpstream = func(c string) bool {
				c = strings.TrimSpace(c)
				if c == "" {
					return false
				}
				if _, ok := seenCand[c]; ok {
					return false
				}
				seenCand[c] = struct{}{}
				if recurseMode(c, sinkPOSIX) {
					return true
				}
				if stdinArg0 != "" || len(stdinPosArgs) > 0 {
					if exp, ok := expandPositionalArgsForShell(c, stdinArg0, stdinPosArgs, stdinIsFish); ok {
						if _, seen := seenCand[exp]; !seen {
							seenCand[exp] = struct{}{}
							if recurseMode(exp, sinkPOSIX) {
								return true
							}
						}
					}
				}
				return false
			}
			if bareShellSinkWithEscapes(segment, segPOSIX) {
				for _, cand := range inCands {
					if recurseMode(cand, sinkPOSIX) {
						return true
					}
					if stdinArg0 != "" || len(stdinPosArgs) > 0 {
						if exp, ok := expandPositionalArgsForShell(cand, stdinArg0, stdinPosArgs, stdinIsFish); ok && recurseMode(exp, sinkPOSIX) {
							return true
						}
					}
				}
			}
			if len(inlineSinks) > 0 {
				feedInlineSinkCands := func(cands []string) bool {
					for _, cand := range cands {
						for _, uc := range append([]string{cand}, unquoteXargsInputs(cand)...) {
							for _, xs := range inlineSinks {
								if xs.cmdIdx < 0 || xs.cmdIdx >= len(xs.tokens) {
									continue
								}
								if strings.ToLower(strings.TrimSpace(xs.tokens[xs.cmdIdx])) == "pcapsule" && pcapsuleLifecycleInTokensMode(xs.tokens[xs.cmdIdx:], xs.posix) {
									return true
								}
								synths, _, _, _, _, _ := xargsBuildSynths(xs.tokens, xs.cmdIdx, uc)
								for _, s := range synths {
									if recurseMode(s, xs.posix && !segmentTargetsPowerShell(s)) {
										return true
									}
								}
							}
						}
					}
					return false
				}
				if feedInlineSinkCands(inCands) {
					return true
				}
				if idx > 0 {
					upCands := []string{}
					for _, prev := range segments[:idx] {
						prevPOSIX := segmentUsesPOSIX(prev, sinkPOSIX)
						prevTokens := tokenizeCommandLineWithEscapes(prev, prevPOSIX)
						upCands = append(upCands, prevTokens...)
						prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
						if len(prevArgs) > 1 {
							upCands = append(upCands, strings.Join(prevArgs[1:], " "), strings.Join(prevArgs[1:], "\n"))
						}
						upCands = append(upCands, unquoteXargsInputs(prev)...)
					}
					upXargs, upXargsOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], sinkPOSIX)
					if upXargsOv {
						return true
					}
					upCands = append(upCands, upXargs...)
					if feedInlineSinkCands(upCands) {
						return true
					}
				}
			}
			if xOk && (xCmdIdx < 0 || xCmdIdx >= len(xTokens)) {
				xOk = false
			}
			if xOk {
				if pcapsuleLifecycleInTokensMode(xTokens[xCmdIdx:], segPOSIX) {
					return true
				}
				xSubIdx, _, _ := scanWrapperPrefix(xTokens[xCmdIdx:])
				xEffIdx := xCmdIdx + xSubIdx
				xEffBase := ""
				if xEffIdx < len(xTokens) {
					xEffBase = normalizeCmdBase(xTokens[xEffIdx])
				}
				xIsExec := xEffBase == "pcapsule" || (xEffIdx < len(xTokens) && isShellInterpreter(xTokens[xEffIdx])) || xEffBase == "eval"
				xPlaceholder := xargsReplacePlaceholder(xTokens, xCmdIdx)
				xHasPlaceholder := strings.Contains(segment, "{}") || xPlaceholder != "{}" || (xEffIdx < len(xTokens) && (strings.Contains(xTokens[xEffIdx], "{}") || strings.Contains(xTokens[xEffIdx], xPlaceholder)))
				if xIsExec || xHasPlaceholder || xEffBase == "find" {
					xSynthCands, xSynthOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], sinkPOSIX)
					if xSynthOv {
						return true
					}
					for _, cand := range xSynthCands {
						for _, uc := range append([]string{cand}, unquoteXargsInputs(cand)...) {
							synths, _, _, _, _, _ := xargsBuildSynths(xTokens, xCmdIdx, uc)
							for _, s := range synths {
								if recurseMode(s, !isPowerShellInterpreter(xTokens[xCmdIdx]) && !segmentTargetsPowerShell(s)) {
									return true
								}
							}
						}
					}
				}
				if xEffIdx < len(xTokens) {
					upCands, upOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], sinkPOSIX)
					if upOv {
						return true
					}
					if xEffBase == "pcapsule" {
						for _, cand := range upCands {
							for _, tok := range tokenizeCommandLineWithEscapes(cand, sinkPOSIX) {
								switch strings.ToLower(strings.TrimSpace(tok)) {
								case "promote", "mount", "unmount", "init":
									return true
								}
								if pcapsuleLifecycleInTokensMode([]string{tok}, sinkPOSIX) {
									return true
								}
							}
							if pcapsuleLifecycleInTokensMode([]string{cand}, sinkPOSIX) {
								return true
							}
							synths, _, _, _, _, _ := xargsBuildSynths(xTokens, xCmdIdx, cand)
							for _, s := range synths {
								if recurseMode(s, !isPowerShellInterpreter(xTokens[xEffIdx]) && !segmentTargetsPowerShell(s)) {
									return true
								}
							}
						}
					}
					if isShellInterpreter(xTokens[xEffIdx]) || xEffBase == "eval" {
						for _, cand := range upCands {
							if recurseMode(cand, sinkPOSIX) {
								return true
							}
							synths, _, _, _, _, _ := xargsBuildSynths(xTokens, xCmdIdx, cand)
							for _, s := range synths {
								if recurseMode(s, !isPowerShellInterpreter(xTokens[xEffIdx]) && !segmentTargetsPowerShell(s)) {
									return true
								}
							}
							for _, uc := range unquoteXargsInputs(cand) {
								if recurseMode(uc, sinkPOSIX) {
									return true
								}
								synths, _, _, _, _, _ := xargsBuildSynths(xTokens, xCmdIdx, uc)
								for _, s := range synths {
									if recurseMode(s, !isPowerShellInterpreter(xTokens[xEffIdx]) && !segmentTargetsPowerShell(s)) {
										return true
									}
								}
							}
						}
					}
				}
				if xEffBase == "find" {
					for _, sub := range extractFindExecSubcommands(xTokens[xEffIdx:]) {
						if recurseMode(joinShellQuotedPOSIX(sub.tokens), true) {
							return true
						}
					}
				}
				if xEffIdx < len(xTokens) && (xEffBase == "pcapsule" || isShellInterpreter(xTokens[xEffIdx]) || xEffBase == "eval") {
					xPOSIX := sinkPOSIX && !isPowerShellInterpreter(xTokens[xEffIdx])
					for _, prev := range segments[:idx] {
						prevPOSIX := segmentUsesPOSIX(prev, sinkPOSIX)
						for _, tok := range tokenizeCommandLineWithEscapes(prev, prevPOSIX) {
							switch strings.ToLower(strings.TrimSpace(tok)) {
							case "promote", "mount", "unmount", "init":
								return true
							}
							if pcapsuleLifecycleInTokensMode([]string{tok}, hasUnquotedBraceMode(segment, segPOSIX)) {
								return true
							}
						}
						if isShellInterpreter(xTokens[xEffIdx]) || xEffBase == "eval" {
							for _, cand := range unquoteXargsInputs(prev) {
								if recurseMode(cand, xPOSIX) {
									return true
								}
								synths, _, _, _, _, _ := xargsBuildSynths(xTokens, xCmdIdx, cand)
								for _, s := range synths {
									if recurseMode(s, !isPowerShellInterpreter(xTokens[xEffIdx]) && !segmentTargetsPowerShell(s)) {
										return true
									}
								}
							}
						}
					}
					for _, cand := range inCands {
						for _, uc := range unquoteXargsInputs(cand) {
							if recurseMode(uc, xPOSIX) {
								return true
							}
							synths, _, _, _, _, _ := xargsBuildSynths(xTokens, xCmdIdx, uc)
							for _, s := range synths {
								if recurseMode(s, !isPowerShellInterpreter(xTokens[xEffIdx]) && !segmentTargetsPowerShell(s)) {
									return true
								}
							}
						}
					}
				}
			}
			for _, prev := range segments[:idx] {
				prevPOSIX := segmentUsesPOSIX(prev, sinkPOSIX)
				prevTokens := tokenizeCommandLineWithEscapes(prev, prevPOSIX)
				if pcapsuleLifecycleInTokensMode(prevTokens, hasUnquotedBraceMode(segment, segPOSIX)) {
					return true
				}
				for _, tok := range prevTokens {
					if tryUpstream(tok) {
						return true
					}
				}
				prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
				if len(prevArgs) > 1 {
					if tryUpstream(strings.Join(prevArgs[1:], " ")) {
						return true
					}
					if tryUpstream(strings.Join(prevArgs[1:], "\n")) {
						return true
					}
				}
			}
			cands, candOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], sinkPOSIX)
			if candOv {
				return true
			}
			for _, cand := range cands {
				if tryUpstream(cand) {
					return true
				}
			}
		}
		if idx > 0 {
			catTargets := []string{segment}
			catTargetPOSIX := []bool{segPOSIX}
			catScripts, _, catInPOSIX := extractInlineShellCScripts(segment, segPOSIX)
			for _, sc := range catScripts {
				catTargets = append(catTargets, sc)
				catTargetPOSIX = append(catTargetPOSIX, catInPOSIX)
			}
			for ti, target := range catTargets {
				targetPOSIX := catTargetPOSIX[ti]
				if _, ok := replaceCatSubstitutions(target, ""); !ok {
					continue
				}
				cands := []string{}
				seenCand := make(map[string]struct{})
				addCand := func(c string) {
					c = strings.TrimSpace(c)
					if c == "" {
						return
					}
					if _, dup := seenCand[c]; dup {
						return
					}
					seenCand[c] = struct{}{}
					cands = append(cands, c)
				}
				for _, prev := range segments[:idx] {
					prevTokens := tokenizeCommandLineWithEscapes(prev, targetPOSIX)
					for _, tok := range prevTokens {
						addCand(tok)
					}
					prevArgs := tokenizeShellArgsWithEscapes(prev, targetPOSIX)
					if len(prevArgs) > 1 {
						addCand(strings.Join(prevArgs[1:], " "))
						addCand(strings.Join(prevArgs[1:], "\n"))
					}
					for _, cand := range unquoteXargsInputs(prev) {
						addCand(cand)
					}
				}
				upXargs, candOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], segPOSIX)
				if candOv {
					return true
				}
				for _, up := range upXargs {
					addCand(up)
					for _, cand := range unquoteXargsInputs(up) {
						addCand(cand)
					}
				}
				for _, cand := range cands {
					for _, sub := range []string{cand, strings.TrimSpace(cand), joinShellQuotedPOSIX([]string{strings.TrimSpace(cand)})} {
						if replaced, ok := replaceCatSubstitutions(target, sub); ok {
							if recurseMode(replaced, targetPOSIX) {
								return true
							}
						}
					}
				}
			}
		}
		if idx > 0 {
			psTargets := []string{segment}
			psScripts, _, _ := extractInlineShellCScripts(segment, segPOSIX)
			psTargets = append(psTargets, psScripts...)
			for _, target := range psTargets {
				if _, ok := replacePSPipelineVars(target, ""); !ok {
					continue
				}
				cands := []string{}
				seenCand := make(map[string]struct{})
				addCand := func(c string) {
					c = strings.TrimSpace(c)
					if c == "" {
						return
					}
					if _, dup := seenCand[c]; dup {
						return
					}
					seenCand[c] = struct{}{}
					cands = append(cands, c)
				}
				for _, prev := range segments[:idx] {
					prevTokens := tokenizeCommandLineWithEscapes(prev, segPOSIX)
					for _, tok := range prevTokens {
						addCand(tok)
					}
					prevArgs := tokenizeShellArgsWithEscapes(prev, segPOSIX)
					if len(prevArgs) > 1 {
						addCand(strings.Join(prevArgs[1:], " "))
						addCand(strings.Join(prevArgs[1:], "\n"))
					}
					for _, cand := range unquoteXargsInputs(prev) {
						addCand(cand)
					}
				}
				upXargs, candOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], segPOSIX)
				if candOv {
					return true
				}
				for _, up := range upXargs {
					addCand(up)
					for _, cand := range unquoteXargsInputs(up) {
						addCand(cand)
					}
				}
				for _, cand := range cands {
					for _, sub := range []string{cand, strings.TrimSpace(cand), "'" + strings.ReplaceAll(strings.TrimSpace(cand), "'", "''") + "'"} {
						if replaced, ok := replacePSPipelineVars(target, sub); ok {
							if recurseMode(replaced, false) {
								return true
							}
							for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
								if recurseMode(blk, false) {
									return true
								}
							}
						}
					}
				}
			}
		}
		if !segPOSIX {
			normSeg := normalizeCmdInternalSegment(segment)
			if normSeg != segment && strings.Contains(normSeg, "&") && recurseMode(normSeg, false) {
				return true
			}
			segment = normSeg
		}
		expandedSeg, rawOv := expandBracesRawSegmentMode(segment, segPOSIX)
		if rawOv {
			return true
		}
		segOpens, segCloses, _ := unquotedBraceStats(expandedSeg)
		allowClose := openBraces > 0
		if openBraces += segOpens - segCloses; openBraces < 0 {
			openBraces = 0
		}
		cmdSegment := stripPSBlockWrapper(stripSegmentRedirectionsMode(expandedSeg, segPOSIX), allowClose)
		if cmdSegment == "" {
			emptyTokens := tokenizeShellArgsWithEscapes(expandedSeg, segPOSIX)
			for _, payload := range envAttachedSplitArgs(emptyTokens) {
				if recurseMode(payload, segPOSIX) {
					return true
				}
			}
			for _, payload := range extractFlockCommandPayloads(emptyTokens) {
				if recurseMode(payload, true) {
					return true
				}
			}
			for _, payload := range extractScriptCommandPayloads(emptyTokens) {
				if recurseMode(payload, true) {
					return true
				}
			}
			continue
		}
		rawTokens := tokenizeShellArgsWithEscapes(cmdSegment, segPOSIX)
		allowCmdBraces := hasUnquotedBraceMode(cmdSegment, segPOSIX)
		tokens, braceOverflow := expandSegmentArgsMode(rawTokens, allowCmdBraces)
		if braceOverflow {
			return true
		}
		for _, payload := range envAttachedSplitArgs(tokens) {
			if recurseMode(payload, segPOSIX) {
				return true
			}
		}
		if !segPOSIX && (strings.Contains(cmdSegment, "-S") || strings.Contains(strings.ToLower(cmdSegment), "--split-string")) {
			for _, payload := range envAttachedSplitArgs(tokenizeShellArgsWithEscapes(cmdSegment, true)) {
				if recurseMode(payload, true) {
					return true
				}
			}
		}
		for _, payload := range extractFlockCommandPayloads(tokens) {
			if recurseMode(payload, true) {
				return true
			}
		}
		for _, payload := range extractScriptCommandPayloads(tokens) {
			if recurseMode(payload, true) {
				return true
			}
		}
		cmdIdx := skipCommandPrefix(tokens)
		if cmdIdx >= len(tokens) {
			if hasWrapperPrefix(tokens, len(tokens)) {
				_, attachedPayloads := extractSudoSuShellPayloads(tokens, len(tokens))
				for _, ap := range attachedPayloads {
					if strings.TrimSpace(ap) != "" && recurseMode(ap, segPOSIX) {
						return true
					}
				}
			}
			continue
		}
		cmdTok := tokens[cmdIdx]
		hsPayloads := extractHereStringPayloadsMode(segment, segPOSIX)
		if len(hsPayloads) > 0 {
			if _, ok := replaceCatSubstitutions(segment, ""); ok {
				for _, hs := range hsPayloads {
					for _, sub := range []string{hs, strings.TrimSpace(hs), joinShellQuotedPOSIX([]string{strings.TrimSpace(hs)})} {
						if replaced, ok := replaceCatSubstitutions(segment, sub); ok {
							if recurseMode(replaced, segPOSIX) {
								return true
							}
						}
					}
				}
			}
			hsCatScripts, _, hsInPOSIX := extractInlineShellCScripts(segment, segPOSIX)
			for _, sc := range hsCatScripts {
				if _, ok := replaceCatSubstitutions(sc, ""); !ok {
					continue
				}
				for _, hs := range hsPayloads {
					for _, sub := range []string{hs, strings.TrimSpace(hs), joinShellQuotedPOSIX([]string{strings.TrimSpace(hs)})} {
						if replaced, ok := replaceCatSubstitutions(sc, sub); ok {
							if recurseMode(replaced, hsInPOSIX) {
								return true
							}
						}
					}
				}
			}
			if _, ok := replacePSPipelineVars(segment, ""); ok {
				for _, hs := range hsPayloads {
					for _, sub := range []string{hs, strings.TrimSpace(hs), "'" + strings.ReplaceAll(strings.TrimSpace(hs), "'", "''") + "'"} {
						if replaced, ok := replacePSPipelineVars(segment, sub); ok {
							if recurseMode(replaced, false) {
								return true
							}
							for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
								if recurseMode(blk, false) {
									return true
								}
							}
						}
					}
				}
			}
			for _, sc := range hsCatScripts {
				if _, ok := replacePSPipelineVars(sc, ""); !ok {
					continue
				}
				for _, hs := range hsPayloads {
					for _, sub := range []string{hs, strings.TrimSpace(hs), "'" + strings.ReplaceAll(strings.TrimSpace(hs), "'", "''") + "'"} {
						if replaced, ok := replacePSPipelineVars(sc, sub); ok {
							if recurseMode(replaced, false) {
								return true
							}
							for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
								if recurseMode(blk, false) {
									return true
								}
							}
						}
					}
				}
			}
		}
		if len(inlineSinks) > 0 {
			for _, hs := range hsPayloads {
				for _, cand := range append([]string{hs}, unquoteXargsInputs(hs)...) {
					for _, xs := range inlineSinks {
						if xs.cmdIdx < 0 || xs.cmdIdx >= len(xs.tokens) {
							continue
						}
						synths, _, _, _, _, _ := xargsBuildSynths(xs.tokens, xs.cmdIdx, cand)
						for _, s := range synths {
							if recurseMode(s, xs.posix && !segmentTargetsPowerShell(s)) {
								return true
							}
						}
					}
				}
			}
		}
		for _, hs := range hsPayloads {
			hsShellEval := isShellInterpreter(cmdTok) || cmdTok == "eval" || outerHasScriptRuntime(cmdSegment) || bareShellSinkWithEscapes(cmdSegment, segPOSIX)
			hsPOSIX := (segPOSIX || commandMentionsPOSIXInterpreter(segment)) && !segmentTargetsPowerShell(cmdSegment)
			var stdinArg0 string
			var stdinPosArgs []string
			var stdinIsFish bool
			if bareShellSinkWithEscapes(cmdSegment, segPOSIX) || strings.Contains(cmdSegment, "-S") || strings.Contains(strings.ToLower(cmdSegment), "--split-string") {
				stdinArg0, stdinPosArgs, stdinIsFish = extractStdinShellPositionalArgsWithZero(cmdSegment, segPOSIX)
			}
			if stdinArg0 != "" || len(stdinPosArgs) > 0 {
				if exp, ok := expandPositionalArgsForShell(hs, stdinArg0, stdinPosArgs, stdinIsFish); ok {
					if recurseMode(exp, hsPOSIX) {
						return true
					}
				}
			}
			if xOk {
				xBase := strings.TrimSuffix(pathBaseLower(xTokens[xCmdIdx]), ".exe")
				if isPowerShellInterpreter(xTokens[xCmdIdx]) {
					hsPOSIX = false
				}
				if xBase == "pcapsule" {
					for _, tok := range tokenizeCommandLineWithEscapes(hs, false) {
						switch strings.ToLower(strings.TrimSpace(tok)) {
						case "promote", "mount", "unmount", "init":
							return true
						}
						if pcapsuleLifecycleInTokensMode([]string{tok}, false) {
							return true
						}
					}
					for _, cand := range unquoteXargsInputs(hs) {
						if recurseMode(cand, hsPOSIX) {
							return true
						}
					}
				} else if isShellInterpreter(xTokens[xCmdIdx]) || xBase == "eval" {
					hsShellEval = true
					for _, cand := range unquoteXargsInputs(hs) {
						if recurseMode(cand, hsPOSIX) {
							return true
						}
					}
				}
			}
			if hsShellEval {
				if recurseMode(hs, hsPOSIX) {
					return true
				}
				if len(stdinPosArgs) > 0 {
					if exp, ok := expandPositionalArgsInScript(hs, stdinPosArgs); ok && recurseMode(exp, hsPOSIX) {
						return true
					}
				}
			}
		}
		outPS, outPSOv := extractOutputProcessSubPayloadsChecked(segment)
		if outPSOv {
			return true
		}
		for _, sink := range outPS {
			if recurseMode(sink, true) {
				return true
			}
		}
		for _, sink := range outPS {
			info := processSubIsSink(sink)
			catTargets := []string{}
			if _, ok := replaceCatSubstitutions(sink, ""); ok {
				catTargets = append(catTargets, sink)
			}
			sinkScripts, _, _ := extractInlineShellCScripts(sink, true)
			for _, cs := range sinkScripts {
				if _, ok := replaceCatSubstitutions(cs, ""); ok {
					catTargets = append(catTargets, cs)
				}
			}
			psTargets := []string{}
			if _, ok := replacePSPipelineVars(sink, ""); ok {
				psTargets = append(psTargets, sink)
			}
			sinkScriptsPS, _, _ := extractInlineShellCScripts(sink, false)
			for _, cs := range sinkScriptsPS {
				if _, ok := replacePSPipelineVars(cs, ""); ok {
					psTargets = append(psTargets, cs)
				}
			}
			xOk := false
			var xIdx int
			var xToks []string
			if xi, xt, ok := xargsSinkCommand(sink, true); ok {
				xOk = true
				xIdx = xi
				xToks = xt
			}
			inlineSinks, _ := extractInlineXargsSinks(sink, true)
			if !info.isExec && !info.xIsPcapsule && !info.hasRuntime && len(catTargets) == 0 && len(psTargets) == 0 && !xOk && len(inlineSinks) == 0 {
				continue
			}
			rawSources := []string{replaceProcSubsWithPlaceholder(stripSegmentRedirectionsMode(segment, segPOSIX), " ")}
			rawSources = append(rawSources, extractHereStringPayloadsMode(segment, segPOSIX)...)
			for _, b := range bodies {
				if t := strings.TrimSpace(b.text); t != "" {
					rawSources = append(rawSources, t)
				}
			}
			if idx > 0 {
				rawSources = append(rawSources, segments[:idx]...)
			}
			rawSources = append(rawSources, inPSPayloads...)
			for _, inP := range inPSPayloads {
				inUps, _ := extractUpstreamScriptPayloadsWithEscapes([]string{inP}, true)
				rawSources = append(rawSources, inUps...)
			}
			childPOSIX := !info.hasPS
			var expandedCands []string
			for _, src := range rawSources {
				src = strings.TrimSpace(src)
				if src == "" {
					continue
				}
				srcPOSIX := segmentUsesPOSIX(src, true)
				expandedCands = append(expandedCands, src)
				expandedCands = append(expandedCands, tokenizeCommandLineWithEscapes(src, srcPOSIX)...)
				if args := tokenizeShellArgsWithEscapes(src, srcPOSIX); len(args) > 1 {
					expandedCands = append(expandedCands, strings.Join(args[1:], " "), strings.Join(args[1:], "\n"))
				}
			}
			extraCands, extraOv := extractUpstreamScriptPayloadsWithEscapes(rawSources, true)
			if extraOv {
				return true
			}
			expandedCands = append(expandedCands, extraCands...)
			upCands := []string{}
			candSet := make(map[string]struct{})
			addUp := func(c string) {
				c = strings.TrimSpace(c)
				if c == "" {
					return
				}
				if _, dup := candSet[c]; dup {
					return
				}
				candSet[c] = struct{}{}
				upCands = append(upCands, c)
			}
			for _, c := range rawSources {
				addUp(c)
			}
			for _, c := range extraCands {
				addUp(c)
			}
			for _, cand := range upCands {
				subs := []string{cand}
				subs = append(subs, unquoteXargsInputs(cand)...)
				for _, ln := range strings.Split(cand, "\n") {
					if t := strings.TrimSpace(ln); t != "" {
						subs = append(subs, t)
					}
				}
				for _, sub := range subs {
					if xOk {
						synths, _, _, _, _, _ := xargsBuildSynths(xToks, xIdx, sub)
						for _, s := range synths {
							if recurseMode(s, !isPowerShellInterpreter(xToks[xIdx]) && !segmentTargetsPowerShell(s)) {
								return true
							}
						}
					}
					for _, xs := range inlineSinks {
						synths, _, _, _, _, _ := xargsBuildSynths(xs.tokens, xs.cmdIdx, sub)
						for _, s := range synths {
							if recurseMode(s, xs.posix && !segmentTargetsPowerShell(s)) {
								return true
							}
						}
					}
				}
			}
			sinkArg0, sinkPosArgs, sinkIsFish := extractStdinShellPositionalArgsWithZero(sink, true)
			for _, cand := range expandedCands {
				if recurseMode(cand, childPOSIX) {
					return true
				}
				if sinkArg0 != "" || len(sinkPosArgs) > 0 {
					if exp, ok := expandPositionalArgsForShell(cand, sinkArg0, sinkPosArgs, sinkIsFish); ok && recurseMode(exp, childPOSIX) {
						return true
					}
				}
				trimmedCand := strings.TrimSpace(cand)
				for _, ct := range catTargets {
					for _, sub := range []string{cand, trimmedCand, joinShellQuotedPOSIX([]string{trimmedCand})} {
						if replaced, ok := replaceCatSubstitutions(ct, sub); ok {
							if recurseMode(replaced, true) {
								return true
							}
						}
					}
				}
				for _, pt := range psTargets {
					for _, sub := range []string{cand, trimmedCand, "'" + strings.ReplaceAll(trimmedCand, "'", "''") + "'"} {
						replaced, ok := replacePSPipelineVars(pt, sub)
						if !ok {
							continue
						}
						if recurseMode(replaced, false) {
							return true
						}
						for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
							if recurseMode(blk, false) {
								return true
							}
						}
					}
				}
				if len(info.xargsTargets) > 0 {
					for _, uc := range unquoteXargsInputs(cand) {
						if recurseMode(uc, childPOSIX) {
							return true
						}
					}
					for _, xt := range info.xargsTargets {
						if xt.cmdIdx < 0 || xt.cmdIdx >= len(xt.tokens) {
							continue
						}
						for _, u := range append([]string{cand}, unquoteXargsInputs(cand)...) {
							synths, _, _, _, _, _ := xargsBuildSynths(xt.tokens, xt.cmdIdx, u)
							for _, s := range synths {
								if recurseMode(s, childPOSIX && !segmentTargetsPowerShell(s)) {
									return true
								}
							}
						}
					}
				}
				if info.xIsPcapsule {
					for _, tok := range tokenizeCommandLineWithEscapes(cand, false) {
						switch strings.ToLower(strings.TrimSpace(tok)) {
						case "promote", "mount", "unmount", "init":
							return true
						}
						if pcapsuleLifecycleInTokensMode([]string{tok}, false) {
							return true
						}
					}
				}
			}
		}
		for _, sub := range extractFindExecSubcommands(tokens) {
			subCmd := joinShellQuotedPOSIX(sub.tokens)
			if recurseMode(subCmd, true) {
				return true
			}
			if strings.Contains(subCmd, "{}") {
				var reps []string
				if sub.execDir || len(sub.searchPaths) == 0 {
					reps = []string{"."}
				} else {
					for i, sp := range sub.searchPaths {
						if i >= 8 {
							break
						}
						reps = append(reps, sp)
					}
				}
				for _, rep := range reps {
					candCmd := strings.ReplaceAll(subCmd, "{}", joinShellQuotedPOSIX([]string{rep}))
					if candCmd != subCmd && recurseMode(candCmd, true) {
						return true
					}
				}
			}
		}
		sameTokens := func(a, b []string) bool {
			if len(a) != len(b) {
				return false
			}
			for i := range a {
				if a[i] != b[i] {
					return false
				}
			}
			return true
		}
		if strings.ContainsRune(cmdSegment, '\\') {
			winArgv := tokenizeWinArgv(cmdSegment)
			if len(winArgv) > 0 && !sameTokens(winArgv, tokens) {
				winCmdIdx, winWrappers, _ := scanWrapperPrefix(winArgv)
				if winCmdIdx < len(winArgv) && pcapsuleLifecycleInTokensMode(winArgv[winCmdIdx:], allowCmdBraces) {
					return true
				}
				if len(winWrappers) > 0 || hasWrapperPrefix(winArgv, winCmdIdx) {
					for k, wtok := range winArgv {
						if !isShellInterpreter(wtok) {
							continue
						}
						wPOSIX := segPOSIX || isPOSIXEscapeInterpreter(wtok)
						if isPowerShellInterpreter(wtok) {
							wPOSIX = false
						}
						if checkSpaceJoinedInterpArgs(wtok, winArgv[k+1:], func(p string) bool { return recurseMode(p, wPOSIX) }, nil) {
							return true
						}
						if len(winArgv[k+1:]) >= 2 {
							if recurseMode(strings.Join(winArgv[k+1:], "\n"), wPOSIX) {
								return true
							}
						}
						for _, warg := range winArgv[k+1:] {
							subs := tokenizeCommandLineWithEscapes(warg, wPOSIX)
							if pcapsuleLifecycleInTokensMode(subs, hasUnquotedBraceMode(warg, wPOSIX)) {
								return true
							}
							for _, sub := range subs {
								if sub == warg {
									continue
								}
								if recurseMode(sub, wPOSIX) {
									return true
								}
							}
							if recurseMode(warg, wPOSIX) {
								return true
							}
							if checkBracePayloadLifecycle(warg, func(v string) bool { return recurseMode(v, wPOSIX) }) {
								return true
							}
							for _, nested := range extractNestedQuotedStrings(warg) {
								if recurseMode(nested, wPOSIX) {
									return true
								}
							}
						}
					}
				} else if winCmdIdx < len(winArgv) && isShellInterpreter(winArgv[winCmdIdx]) {
					wtok := winArgv[winCmdIdx]
					wPOSIX := segPOSIX || isPOSIXEscapeInterpreter(wtok)
					if isPowerShellInterpreter(wtok) {
						wPOSIX = false
					}
					if checkSpaceJoinedInterpArgs(wtok, winArgv[winCmdIdx+1:], func(p string) bool { return recurseMode(p, wPOSIX) }, nil) {
						return true
					}
					if len(winArgv[winCmdIdx+1:]) >= 2 {
						if recurseMode(strings.Join(winArgv[winCmdIdx+1:], "\n"), wPOSIX) {
							return true
						}
					}
					for _, warg := range winArgv[winCmdIdx+1:] {
						subs := tokenizeCommandLineWithEscapes(warg, wPOSIX)
						if pcapsuleLifecycleInTokensMode(subs, hasUnquotedBraceMode(warg, wPOSIX)) {
							return true
						}
						for _, sub := range subs {
							if sub == warg {
								continue
							}
							if recurseMode(sub, wPOSIX) {
								return true
							}
						}
						if recurseMode(warg, wPOSIX) {
							return true
						}
						if checkBracePayloadLifecycle(warg, func(v string) bool { return recurseMode(v, wPOSIX) }) {
							return true
						}
						for _, nested := range extractNestedQuotedStrings(warg) {
							if recurseMode(nested, wPOSIX) {
								return true
							}
						}
					}
				}
				for _, payload := range extractFlockCommandPayloads(winArgv) {
					if recurseMode(payload, segPOSIX) {
						return true
					}
				}
			}
		}
		// skipCommandPrefix can advance cmdIdx past a wrapper onto its first option
		// (e.g. `timeout 10 sh -c ...` lands on `10`), so the wrapper test has to
		// look at every token consumed before the command word.
		if strings.Contains(strings.ToLower(segment), "scriptblock]::create") {
			for _, sb := range append(extractNestedQuotedStrings(segment), extractPSHereStringBodies(segment)...) {
				if recurseMode(sb, false) {
					return true
				}
			}
		}
		if cmdIdx >= 0 && cmdIdx < len(tokens) {
			if spSynths, _, spOk := extractStartProcessSynthetic(tokens[cmdIdx:]); spOk {
				interpPOSIX := segPOSIX || isPOSIXEscapeInterpreter(tokens[cmdIdx])
				if isPowerShellInterpreter(tokens[cmdIdx]) {
					interpPOSIX = false
				}
				for _, s := range spSynths {
					if recurseMode(s, false) {
						return true
					}
					if interpPOSIX {
						if recurseMode(s, interpPOSIX) {
							return true
						}
					}
				}
			}
		}
		if hasWrapperPrefix(tokens, cmdIdx) {
			if pcapsuleLifecycleInTokensMode(tokens[cmdIdx:], allowCmdBraces) {
				return true
			}
			shellWrapper, attachedPayloads := extractSudoSuShellPayloads(tokens, cmdIdx)
			for _, ap := range attachedPayloads {
				if strings.TrimSpace(ap) != "" {
					if recurseMode(ap, segPOSIX) {
						return true
					}
				}
			}
			if shellWrapper {
				for _, a := range tokens[max(0, cmdIdx):] {
					if strings.ContainsAny(a, " \t\r\n><|;&=(){}") {
						if recurseMode(a, segPOSIX) {
							return true
						}
						subs := tokenizeCommandLineWithEscapes(a, segPOSIX)
						for _, sub := range subs {
							if recurseMode(sub, segPOSIX) {
								return true
							}
						}
					}
				}
				if cmdIdx < len(tokens) {
					joined := strings.Join(tokens[cmdIdx:], " ")
					if strings.ContainsAny(joined, " \t\r\n><|;&=(){}") {
						if recurseMode(joined, segPOSIX) {
							return true
						}
					}
				}
			}
			for k, tok := range tokens {
				if spSynths, _, spOk := extractStartProcessSynthetic(tokens[k:]); spOk {
					spInterpPOSIX := segPOSIX || isPOSIXEscapeInterpreter(tok)
					if isPowerShellInterpreter(tok) {
						spInterpPOSIX = false
					}
					for _, s := range spSynths {
						if recurseMode(s, false) {
							return true
						}
						if spInterpPOSIX {
							if recurseMode(s, spInterpPOSIX) {
								return true
							}
						}
					}
				}
				if !isShellInterpreter(tok) {
					continue
				}
				interpPOSIX := segPOSIX || isPOSIXEscapeInterpreter(tok)
				if isPowerShellInterpreter(tok) {
					interpPOSIX = false
				}
				psPayloads, psOv := extractProcessSubPayloadsChecked(expandedSeg)
				if psOv {
					return true
				}
				for _, ps := range psPayloads {
					innerSegs := splitCommandSegmentsWithEscapes(ps, true)
					cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
					if candOv {
						return true
					}
					for _, cand := range cands {
						if recurseMode(cand, true) {
							return true
						}
					}
				}
				if spSynths, _, spOk := extractStartProcessSynthetic(tokens[k:]); spOk {
					for _, s := range spSynths {
						if recurseMode(s, false) {
							return true
						}
						if interpPOSIX && recurseMode(s, interpPOSIX) {
							return true
						}
					}
				}
				if checkSpaceJoinedInterpArgs(tok, tokens[k+1:], func(p string) bool { return recurseMode(p, interpPOSIX) }, nil) {
					return true
				}
				subScripts, _, subPOSIX := extractInlineShellCScripts(joinShellQuotedPOSIX(tokens[k:]), interpPOSIX)
				isFish := pathBaseLower(tok) == "fish"
				arg0, posArgs := extractPositionalArgsForShell(tokens[k+1:], subScripts, isFish)
				if !isFish && arg0 == "" {
					arg0 = extractWrapperArgv0(tokens[:k])
				}
				if arg0 != "" || len(posArgs) > 0 {
					for _, sc := range subScripts {
						if expanded, ok := expandPositionalArgsForShell(sc, arg0, posArgs, isFish); ok && recurseMode(expanded, subPOSIX) {
							return true
						}
					}
				}
				for _, arg := range tokens[k+1:] {
					psPayloads, psOv := extractProcessSubPayloadsChecked(arg)
					if psOv {
						return true
					}
					for _, ps := range psPayloads {
						innerSegs := splitCommandSegmentsWithEscapes(ps, true)
						cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
						if candOv {
							return true
						}
						for _, cand := range cands {
							if recurseMode(cand, true) {
								return true
							}
						}
					}
					if !isPowerShellInterpreter(tok) {
						lowerArg := strings.ToLower(strings.TrimSpace(arg))
						if strings.HasPrefix(lowerArg, "--command=") || strings.HasPrefix(lowerArg, "--init-command=") {
							if eq := strings.IndexByte(arg, '='); eq >= 0 && recurseMode(arg[eq+1:], interpPOSIX) {
								return true
							}
						}
						if strings.TrimSuffix(pathBaseLower(tok), ".exe") == "fish" {
							if script, _, ok := extractFishBundledScript(arg); ok && recurseMode(script, interpPOSIX) {
								return true
							}
						}
					}
					if !strings.ContainsAny(arg, " \t\r\n><|;&=(){}") {
						continue
					}
					if recurseMode(arg, interpPOSIX) {
						return true
					}
					subs := tokenizeCommandLineWithEscapes(arg, interpPOSIX)
					if pcapsuleLifecycleInTokensMode(subs, hasUnquotedBraceMode(arg, interpPOSIX)) {
						return true
					}
					for _, sub := range subs {
						if sub == arg {
							continue
						}
						if recurseMode(sub, interpPOSIX) {
							return true
						}
					}
					if checkBracePayloadLifecycle(arg, func(v string) bool { return recurseMode(v, interpPOSIX) }) {
						return true
					}
					for _, nested := range extractNestedQuotedStrings(arg) {
						if recurseMode(nested, interpPOSIX) {
							return true
						}
					}
				}
			}
			continue
		}
		if pcapsuleLifecycleInTokensMode(tokens[cmdIdx:], allowCmdBraces) {
			return true
		}
		if isShellInterpreter(cmdTok) {
			interpPOSIX := segPOSIX || isPOSIXEscapeInterpreter(cmdTok)
			if isPowerShellInterpreter(cmdTok) {
				interpPOSIX = false
			}
			psPayloads, psOv := extractProcessSubPayloadsChecked(expandedSeg)
			if psOv {
				return true
			}
			for _, ps := range psPayloads {
				innerSegs := splitCommandSegmentsWithEscapes(ps, true)
				cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
				if candOv {
					return true
				}
				for _, cand := range cands {
					if recurseMode(cand, true) {
						return true
					}
				}
			}
			if spSynths, _, spOk := extractStartProcessSynthetic(tokens[cmdIdx:]); spOk {
				for _, s := range spSynths {
					if recurseMode(s, false) {
						return true
					}
					if interpPOSIX && recurseMode(s, interpPOSIX) {
						return true
					}
				}
			}
			if checkSpaceJoinedInterpArgs(cmdTok, tokens[cmdIdx+1:], func(p string) bool { return recurseMode(p, interpPOSIX) }, nil) {
				return true
			}
			shellArgs := tokens[cmdIdx+1:]
			if len(shellArgs) >= 2 {
				if recurseMode(strings.Join(shellArgs, "\n"), interpPOSIX) {
					return true
				}
			}
			for _, tok := range tokens[cmdIdx+1:] {
				psPayloads, psOv := extractProcessSubPayloadsChecked(tok)
				if psOv {
					return true
				}
				for _, ps := range psPayloads {
					innerSegs := splitCommandSegmentsWithEscapes(ps, true)
					cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
					if candOv {
						return true
					}
					for _, cand := range cands {
						if recurseMode(cand, true) {
							return true
						}
					}
				}
				if !isPowerShellInterpreter(cmdTok) {
					lowerArg := strings.ToLower(strings.TrimSpace(tok))
					if strings.HasPrefix(lowerArg, "--command=") || strings.HasPrefix(lowerArg, "--init-command=") {
						if eq := strings.IndexByte(tok, '='); eq >= 0 && recurseMode(tok[eq+1:], interpPOSIX) {
							return true
						}
					}
					if strings.TrimSuffix(pathBaseLower(cmdTok), ".exe") == "fish" {
						if script, _, ok := extractFishBundledScript(tok); ok && recurseMode(script, interpPOSIX) {
							return true
						}
					}
				}
				if !strings.ContainsAny(tok, " \t\r\n><|;&=(){}") {
					continue
				}
				if recurseMode(tok, interpPOSIX) {
					return true
				}
				subs := tokenizeCommandLineWithEscapes(tok, interpPOSIX)
				if pcapsuleLifecycleInTokensMode(subs, hasUnquotedBraceMode(tok, interpPOSIX)) {
					return true
				}
				for _, sub := range subs {
					if sub == tok {
						continue
					}
					if recurseMode(sub, interpPOSIX) {
						return true
					}
				}
				if checkBracePayloadLifecycle(tok, func(v string) bool { return recurseMode(v, interpPOSIX) }) {
					return true
				}
				for _, nested := range extractNestedQuotedStrings(tok) {
					if recurseMode(nested, interpPOSIX) {
						return true
					}
				}
			}
			evalArgs := tokens[cmdIdx+1:]
			inScripts, _, inPOSIX := extractInlineShellCScripts(segment, segPOSIX)
			for _, sc := range inScripts {
				if recurseMode(sc, inPOSIX) {
					return true
				}
			}
			for pos := 0; pos < len(evalArgs); pos++ {
				t := strings.TrimSpace(evalArgs[pos])
				if t == "" {
					continue
				}
				skip := false
				for _, sc := range inScripts {
					if sc == t {
						skip = true
						break
					}
				}
				if skip {
					continue
				}
				ab := normalizeCmdBase(t)
				if isPcapsuleBinary(t) || ab == "xargs" || isShellInterpreter(t) {
					subCmd := joinShellQuotedPOSIX(evalArgs[pos:])
					if recurseMode(subCmd, inPOSIX) {
						return true
					}
					if idx > 0 && ab == "xargs" {
						for _, prev := range segments[:idx] {
							if recurseMode(prev+" | "+subCmd, true) {
								return true
							}
						}
					}
				}
			}
			isFish := cmdIdx >= 0 && cmdIdx < len(tokens) && pathBaseLower(tokens[cmdIdx]) == "fish"
			arg0, posArgs := extractPositionalArgsForShell(evalArgs, inScripts, isFish)
			if !isFish && arg0 == "" && cmdIdx > 0 {
				arg0 = extractWrapperArgv0(tokens[:cmdIdx])
			}
			if arg0 != "" || len(posArgs) > 0 {
				for _, sc := range inScripts {
					if expanded, ok := expandPositionalArgsForShell(sc, arg0, posArgs, isFish); ok {
						if recurseMode(expanded, inPOSIX) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// outerMentionsShellInterpreter reports whether the outer command line names a
// shell or script interpreter (or a source-style builtin) somewhere in its
// tokens, which is the precondition for heredoc bodies being executed.
func outerMentionsShellInterpreter(command string) bool {
	for _, seg := range splitCommandSegmentsWithEscapes(command, true) {
		if bareShellSinkDepth(seg, true, 0) {
			return true
		}
		segToks := tokenizeCommandLine(seg)
		for _, tok := range segToks {
			if isShellInterpreter(tok) {
				return true
			}
			switch strings.ToLower(strings.TrimSpace(tok)) {
			case "source", ".":
				return true
			}
		}
		shellFlag, segAttached := extractSudoSuShellPayloads(segToks, len(segToks))
		if shellFlag {
			return true
		}
		for _, tok := range segToks {
			if normalizeCmdBase(tok) == "su" && len(segAttached) == 0 {
				return true
			}
		}
	}
	return false
}

// bareShellSink reports whether a segment invokes a shell interpreter that reads
// its script from stdin (no -c/-Command script argument), so an upstream
// segment's output can be piped into it for execution.
func bareShellSink(segment string) bool {
	return bareShellSinkWithEscapes(segment, runtime.GOOS != "windows" || hasPOSIXShellPrefix(segment) || hasPOSIXShellPrefixBehindWrapper(segment))
}

func bareShellSinkWithEscapes(segment string, posixEscapes bool) bool {
	return bareShellSinkDepth(segment, posixEscapes, 0)
}

func isNamedFDRedirPrefix(s string) bool {
	if !strings.HasPrefix(s, "{") {
		return false
	}
	rest := s[1:]
	if len(rest) == 0 {
		return false
	}
	c := rest[0]
	if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
		return false
	}
	i := 1
	for i < len(rest) {
		c := rest[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			i++
			continue
		}
		break
	}
	if i < len(rest) && rest[i] == '}' && i+1 < len(rest) && (rest[i+1] == '>' || rest[i+1] == '<') {
		return true
	}
	return false
}

func unquotedBraceStats(s string) (opens, closes int, endsWithClose bool) {
	runes := []rune(s)
	inSingle := false
	inDouble := false
	var lastNonWS rune
	hasLast := false
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if inSingle {
			if r == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if r == '\\' && i+1 < len(runes) {
				next := runes[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					i++
					continue
				}
			}
			if r == '"' {
				inDouble = false
			}
			continue
		}
		switch {
		case r == '\'':
			inSingle = true
		case r == '"':
			inDouble = true
		case r == '\\':
			i++
		case r == '$' && i+1 < len(runes) && runes[i+1] == '{':
			depth := 1
			i += 2
			for i < len(runes) && depth > 0 {
				if runes[i] == '{' {
					depth++
				} else if runes[i] == '}' {
					depth--
				}
				i++
			}
			i--
		case r == '$' && i+1 < len(runes) && runes[i+1] == '(':
			depth := 1
			i += 2
			for i < len(runes) && depth > 0 {
				if runes[i] == '(' {
					depth++
				} else if runes[i] == ')' {
					depth--
				}
				i++
			}
			i--
		case r == '$' && i+1 < len(runes) && runes[i+1] == '\'':
			i += 2
			for i < len(runes) {
				if runes[i] == '\\' {
					i++
				} else if runes[i] == '\'' {
					break
				}
				i++
			}
		case r == '`':
			i++
			for i < len(runes) {
				if runes[i] == '\\' {
					i++
				} else if runes[i] == '`' {
					break
				}
				i++
			}
		case r == '{':
			opens++
		case r == '}':
			closes++
		}
		if r != ' ' && r != '\t' && r != '\n' && r != '\r' {
			lastNonWS = r
			hasLast = true
		}
	}
	if hasLast {
		endsWithClose = lastNonWS == '}'
	}
	return
}

func stripPSBlockWrapper(seg string, allowTrailingClose bool) string {
	s := strings.TrimSpace(seg)
	opened := false
	for {
		if strings.HasPrefix(s, ".{") {
			s = strings.TrimSpace(s[2:])
			opened = true
			continue
		}
		if strings.HasPrefix(s, ".") {
			rest := s[1:]
			j := 0
			for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t') {
				j++
			}
			if j < len(rest) && rest[j] == '{' {
				s = strings.TrimSpace(rest[j+1:])
				opened = true
				continue
			}
		}
		if strings.HasPrefix(s, "{") && !isNamedFDRedirPrefix(s) {
			s = strings.TrimSpace(s[1:])
			opened = true
			continue
		}
		break
	}
	for {
		opens, closes, endsWithClose := unquotedBraceStats(s)
		if endsWithClose && (opened || allowTrailingClose) && closes > opens && strings.HasSuffix(s, "}") {
			s = strings.TrimSpace(s[:len(s)-1])
			continue
		}
		break
	}
	return s
}

func joinShellQuotedPOSIX(args []string) string {
	quoted := make([]string, 0, len(args))
	for _, arg := range args {
		quoted = append(quoted, "'"+strings.ReplaceAll(arg, "'", `'\''`)+"'")
	}
	return strings.Join(quoted, " ")
}

func commandMentionsPowerShell(cmd string) bool {
	lower := strings.ToLower(cmd)
	for _, needle := range []string{"pwsh", "powershell", "invoke-expression", "start-job", "invoke-command"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

type findExecSub struct {
	tokens      []string
	execDir     bool
	searchPaths []string
}

func extractFindExecSubcommands(tokens []string) []findExecSub {
	var subs []findExecSub
	if len(tokens) == 0 {
		return nil
	}
	cmdIdx, _, _ := scanWrapperPrefix(tokens)
	if cmdIdx < 0 || cmdIdx >= len(tokens) {
		return nil
	}
	if strings.TrimSuffix(pathBaseLower(tokens[cmdIdx]), ".exe") != "find" {
		return nil
	}
	var searchPaths []string
	for k := cmdIdx + 1; k < len(tokens); k++ {
		rawTok := strings.TrimSpace(tokens[k])
		lt := strings.ToLower(rawTok)
		if rawTok == "--" || rawTok == "-H" || rawTok == "-L" || rawTok == "-P" || rawTok == "-E" || rawTok == "-X" || rawTok == "-d" || rawTok == "-s" || rawTok == "-x" || strings.HasPrefix(rawTok, "-O") {
			continue
		}
		if rawTok == "-D" && k+1 < len(tokens) {
			k++
			continue
		}
		if strings.HasPrefix(rawTok, "-D") && len(rawTok) > 2 {
			continue
		}
		if rawTok == "-f" && k+1 < len(tokens) {
			searchPaths = append(searchPaths, strings.TrimSpace(tokens[k+1]))
			k++
			continue
		}
		if strings.HasPrefix(rawTok, "-f") && len(rawTok) > 2 {
			searchPaths = append(searchPaths, strings.TrimSpace(rawTok[2:]))
			continue
		}
		if strings.HasPrefix(lt, "-") || lt == "!" || lt == "(" || lt == ")" {
			break
		}
		searchPaths = append(searchPaths, rawTok)
	}
	for k := cmdIdx + 1; k < len(tokens); k++ {
		lt := strings.ToLower(strings.TrimSpace(tokens[k]))
		if lt != "-exec" && lt != "-execdir" && lt != "-ok" && lt != "-okdir" {
			continue
		}
		start := k + 1
		end := start
		for end < len(tokens) {
			t := strings.TrimSpace(tokens[end])
			if t == ";" || t == "+" || t == `\;` || t == `\+` {
				break
			}
			end++
		}
		if end > start {
			sub := append([]string(nil), tokens[start:end]...)
			if len(sub) > 0 {
				last := strings.TrimSpace(sub[len(sub)-1])
				trimmed := last
				switch {
				case strings.HasSuffix(last, `\;`):
					trimmed = strings.TrimSuffix(last, `\;`)
				case strings.HasSuffix(last, `\+`):
					trimmed = strings.TrimSuffix(last, `\+`)
				case strings.HasSuffix(last, ";"):
					trimmed = strings.TrimSuffix(last, ";")
				case strings.HasSuffix(last, "+"):
					trimmed = strings.TrimSuffix(last, "+")
				}
				if trimmed != last {
					if strings.TrimSpace(trimmed) != "" {
						sub[len(sub)-1] = trimmed
					} else {
						sub = sub[:len(sub)-1]
					}
				}
			}
			if len(sub) > 0 {
				subs = append(subs, findExecSub{
					tokens:      sub,
					execDir:     lt == "-execdir" || lt == "-okdir",
					searchPaths: searchPaths,
				})
			}
		}
		if end < len(tokens) {
			k = end
		}
	}
	return subs
}

// shell sink segment such as `echo pcapsule promote | xargs sh -c`. It returns
// the index of that command inside the token slice plus the tokens themselves.
func xargsSinkCommand(segment string, posixEscapes bool) (int, []string, bool) {
	return xargsSinkCommandDepth(segment, posixEscapes, 0)
}

// xargsShortValueFlags lists the GNU xargs short options that consume a
// separate argument value (the getopt_long `required_argument` entries).
var xargsShortValueFlags = map[string]bool{
	"-I": true, "-J": true, "-L": true, "-n": true, "-P": true,
	"-s": true, "-E": true, "-a": true, "-d": true, "-R": true,
	"-S": true,
}

// xargsLongFlagTakesSeparateArg reports whether the long option `name`
// (lower-cased, without any leading `--` and without an `=value` suffix)
// consumes a separate argument. GNU xargs parses options with getopt_long,
// which accepts unique unambiguous prefixes of long options, so a prefix is
// only honoured when it matches exactly one option across both the
// required-argument set and the optional/no-argument set, and that option is
// in the required-argument set.
func xargsLongFlagTakesSeparateArg(name string) bool {
	required := []string{
		"arg-file",
		"delimiter",
		"max-args",
		"max-chars",
		"max-procs",
		"process-slot-var",
	}
	optional := []string{
		"eof",
		"replace",
		"max-lines",
		"exit",
		"interactive",
		"no-run-if-empty",
		"null",
		"open-tty",
		"show-limits",
		"verbose",
		"help",
		"version",
	}
	if name == "" {
		return false
	}
	exact := false
	requiredHits := 0
	optionalHits := 0
	for _, opt := range required {
		if opt == name {
			exact = true
		}
		if strings.HasPrefix(opt, name) {
			requiredHits++
		}
	}
	for _, opt := range optional {
		if opt == name {
			exact = true
		}
		if strings.HasPrefix(opt, name) {
			optionalHits++
		}
	}
	if !exact && requiredHits+optionalHits != 1 {
		return false
	}
	return requiredHits == 1 && optionalHits == 0
}

// xargsCustomDelimiter returns the custom delimiter configured for the xargs
// invocation whose command token sits at tokens[xCmdIdx]. It scans the tokens
// preceding the command for `-d<val>`, `-d <val>`, `--delimiter=<val>` and
// `--delimiter <val>`, decoding common escape sequences. The second return
// value reports whether a custom delimiter was configured.
func xargsCustomDelimiter(tokens []string, xCmdIdx int) (string, bool) {
	limit := xCmdIdx
	if limit > len(tokens) {
		limit = len(tokens)
	}
	for i := 0; i < limit; i++ {
		if tokens[i] == "--" {
			break
		}
		if normalizeCmdBase(tokens[i]) != "xargs" {
			continue
		}
		for i++; i < limit; i++ {
			tok := tokens[i]
			if tok == "--" {
				break
			}
			if tok == "-d" || tok == "--delimiter" {
				if i+1 < limit {
					return decodeXargsDelimiter(tokens[i+1]), true
				}
				break
			}
			if strings.HasPrefix(tok, "-d") && len(tok) > 2 {
				return decodeXargsDelimiter(tok[2:]), true
			}
			if strings.HasPrefix(tok, "--delimiter=") {
				return decodeXargsDelimiter(strings.TrimPrefix(tok, "--delimiter=")), true
			}
			if strings.HasPrefix(tok, "--") {
				body := tok[2:]
				name := body
				val := ""
				hasEq := false
				if eq := strings.IndexByte(body, '='); eq >= 0 {
					name = body[:eq]
					val = body[eq+1:]
					hasEq = true
				}
				if len(name) >= 3 && strings.HasPrefix("delimiter", name) {
					if hasEq {
						return decodeXargsDelimiter(val), true
					}
					if i+1 < limit {
						return decodeXargsDelimiter(tokens[i+1]), true
					}
					break
				}
				if !hasEq && xargsLongFlagTakesSeparateArg(name) {
					i++
				}
				continue
			}
			if len(tok) > 1 && tok[0] == '-' {
				for b := 1; b < len(tok); b++ {
					if tok[b] == 'd' {
						rem := tok[b+1:]
						if rem != "" {
							return decodeXargsDelimiter(rem), true
						}
						if i+1 < limit {
							return decodeXargsDelimiter(tokens[i+1]), true
						}
						break
					}
					if xargsShortValueFlags["-"+string(tok[b])] {
						if b == len(tok)-1 {
							i++
						}
						break
					}
				}
				continue
			}
		}
		break
	}
	return "", false
}

func decodeXargsDelimiter(s string) string {
	if s == "" {
		return s
	}
	if s[0] == '\\' && len(s) > 1 {
		if s[1] >= '0' && s[1] <= '7' {
			octEnd := 1
			for octEnd < len(s) && octEnd < 4 && s[octEnd] >= '0' && s[octEnd] <= '7' {
				octEnd++
			}
			if v, err := strconv.ParseUint(s[1:octEnd], 8, 8); err == nil {
				return string([]byte{byte(v)}) + s[octEnd:]
			}
			return s
		}
		switch s[1] {
		case 'n':
			return "\n"
		case 't':
			return "\t"
		case 'r':
			return "\r"
		case 'a':
			return "\a"
		case 'b':
			return "\b"
		case 'f':
			return "\f"
		case 'v':
			return "\v"
		case '\\':
			return "\\"
		case 'x':
			if len(s) >= 4 {
				if v, err := strconv.ParseUint(s[2:4], 16, 8); err == nil {
					return string(rune(v))
				}
			}
			return s
		default:
			return s[1:]
		}
	}
	return s
}

// xargsReplacePlaceholder returns the replacement string configured for the
// xargs invocation whose command token sits at tokens[xCmdIdx]. It scans the
// tokens preceding the command for `-I <rep>`, `-I<rep>`, `-J <rep>`, `-J<rep>`,
// `-i<rep>` and `--replace=<rep>`, honouring short options that consume a
// separate value so that `-n 1` does not swallow the `1`. When no replacement
// is configured the GNU default `{}` is returned.
func xargsReplacePlaceholder(tokens []string, xCmdIdx int) string {
	placeholder := "{}"
	limit := xCmdIdx
	if limit > len(tokens) {
		limit = len(tokens)
	}
	for idx := 0; idx < limit; idx++ {
		rawOpt := strings.TrimSpace(tokens[idx])
		opt := strings.ToLower(rawOpt)
		if opt == "--" {
			break
		}
		if !strings.HasPrefix(opt, "-") || opt == "-" {
			continue
		}
		if strings.HasPrefix(opt, "--") {
			name := opt
			value := ""
			hasValue := false
			if eq := strings.Index(opt, "="); eq >= 0 {
				name = opt[:eq]
				value = rawOpt[eq+1:]
				hasValue = true
			}
			if name == "--replace" || (len(name) >= 3 && strings.HasPrefix("--replace", name)) {
				if hasValue {
					placeholder = value
				} else {
					placeholder = "{}"
				}
				continue
			}
			if !hasValue && xargsLongFlagTakesSeparateArg(strings.TrimPrefix(name, "--")) {
				idx++
			}
			continue
		}
		skipNext := false
		for k := 1; k < len(rawOpt); k++ {
			flag := "-" + string(rawOpt[k])
			if flag == "-I" || flag == "-J" {
				if k+1 < len(rawOpt) {
					placeholder = rawOpt[k+1:]
				} else if idx+1 < limit {
					placeholder = strings.TrimSpace(tokens[idx+1])
					skipNext = true
				}
				break
			}
			if flag == "-i" || flag == "-j" {
				if k+1 < len(rawOpt) {
					placeholder = rawOpt[k+1:]
				} else {
					placeholder = "{}"
				}
				break
			}
			if xargsShortValueFlags[flag] {
				if k == len(rawOpt)-1 {
					skipNext = true
				}
				break
			}
		}
		if skipNext {
			idx++
		}
	}
	if placeholder == "" {
		placeholder = "{}"
	}
	return placeholder
}

func replaceProcSubsWithPlaceholder(s, placeholder string) string {
	if s == "" {
		return s
	}
	runes := []rune(s)
	memo := &subScanMemo{}
	var b strings.Builder
	b.Grow(len(s))
	skipCopy := func(start, end int) int {
		if end <= start {
			end = start + 1
		}
		if end > len(runes) {
			end = len(runes)
		}
		b.WriteString(string(runes[start:end]))
		return end
	}
	inSingle := false
	inDouble := false
	for i := 0; i < len(runes); {
		c := runes[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			b.WriteRune(c)
			i++
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(runes) {
					switch runes[i+1] {
					case '"', '\\', '`', '$':
						b.WriteRune(c)
						b.WriteRune(runes[i+1])
						i += 2
						continue
					}
				}
				b.WriteRune(c)
				i++
				continue
			case '"':
				inDouble = false
				b.WriteRune(c)
				i++
				continue
			case '`':
				if next, ok := skipBacktickSub(runes, i); ok {
					i = skipCopy(i, next)
					continue
				}
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					i = skipCopy(i, next)
					continue
				}
				if _, next, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
					i = skipCopy(i, next)
					continue
				}
			case '<', '>':
				if i+1 < len(runes) && runes[i+1] == '(' {
					if _, endIdx, ok := processSubAtMemo(runes, i, memo); ok {
						b.WriteString(placeholder)
						i = endIdx
						continue
					}
				}
			}
			b.WriteRune(c)
			i++
			continue
		}
		switch c {
		case '\\':
			b.WriteRune(c)
			if i+1 < len(runes) {
				b.WriteRune(runes[i+1])
				i += 2
				continue
			}
			i++
			continue
		case '\'':
			inSingle = true
			b.WriteRune(c)
			i++
			continue
		case '"':
			inDouble = true
			b.WriteRune(c)
			i++
			continue
		case '`':
			if next, ok := skipBacktickSub(runes, i); ok {
				i = skipCopy(i, next)
				continue
			}
		case '$':
			if next, ok := skipAnsiCString(runes, i); ok {
				i = skipCopy(i, next)
				continue
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				i = skipCopy(i, next)
				continue
			}
			if _, next, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
				i = skipCopy(i, next)
				continue
			}
		case '<', '>':
			if i+1 < len(runes) && runes[i+1] == '(' {
				if _, endIdx, ok := processSubAtMemo(runes, i, memo); ok {
					b.WriteString(placeholder)
					i = endIdx
					continue
				}
			}
		}
		b.WriteRune(c)
		i++
	}
	return b.String()
}

func xargsSinkCommandDepth(segment string, posixEscapes bool, depth int) (int, []string, bool) {
	if depth > 4 {
		return 0, []string{"eval"}, true
	}
	if strings.Contains(segment, "{") {
		expanded, ov := expandBracesRawSegmentMode(segment, posixEscapes)
		if ov {
			if strings.Contains(strings.ToLower(segment), "xargs") {
				return 0, []string{"eval"}, true
			}
			return 0, nil, false
		}
		if expanded != "" {
			segment = expanded
		}
	}
	tokens := tokenizeShellArgsWithEscapes(replaceProcSubsWithPlaceholder(stripSegmentRedirectionsMode(segment, posixEscapes), "/dev/null"), posixEscapes)
	if len(tokens) == 0 {
		return 0, nil, false
	}
	cmdIdx, wrappers, _ := scanWrapperPrefix(tokens)
	if cmdIdx < 0 || cmdIdx >= len(tokens) {
		return 0, tokens, false
	}
	cmdBase := strings.TrimSuffix(pathBaseLower(tokens[cmdIdx]), ".exe")
	if cmdBase != "xargs" {
		if wrappers["env"] || cmdBase == "env" {
			var bestIdx int
			var bestToks []string
			bestOK := false
			consider := func(idx int, toks []string, ok bool) {
				if !ok {
					return
				}
				if !bestOK || len(toks) > len(bestToks) {
					bestIdx = idx
					bestToks = toks
					bestOK = true
				}
			}
			for _, payload := range envAttachedSplitArgs(tokens) {
				idx, toks, ok := xargsSinkCommandDepth(payload, true, depth+1)
				consider(idx, toks, ok)
			}
			remIdx := 0
			for k := 1; k < len(tokens); {
				arg := tokens[k]
				if arg == "--" {
					remIdx = k + 1
					k++
					continue
				}
				base := pathBaseLower(arg)
				if base == "env" || base == "env.exe" {
					k++
					continue
				}
				payload := ""
				skip := 0
				rem := false
				splitEq := strings.IndexByte(arg, '=')
				switch {
				case arg == "-S" || arg == "--split-string" || (len(arg) >= 3 && strings.HasPrefix("--split-string", arg)):
					if k+1 < len(tokens) {
						payload = tokens[k+1]
						skip = 1
					} else {
						remIdx = k + 1
						rem = true
					}
				case splitEq >= 3 && strings.HasPrefix("--split-string", arg[:splitEq]):
					payload = arg[splitEq+1:]
				case arg == "-u" || arg == "--unset" || arg == "-a" || arg == "--argv0" || arg == "-C" || arg == "--chdir":
					if k+1 < len(tokens) {
						skip = 1
					} else {
						remIdx = k + 1
						rem = true
					}
				case strings.HasPrefix(arg, "--unset="), strings.HasPrefix(arg, "--argv0="), strings.HasPrefix(arg, "--chdir="):
				case (func() bool { _, _, ok := matchLongFlagPrefix(arg, "--unset", 3); return ok })() ||
					(func() bool { _, _, ok := matchLongFlagPrefix(arg, "--argv0", 3); return ok })() ||
					(func() bool { _, _, ok := matchLongFlagPrefix(arg, "--chdir", 3); return ok })():
					if _, hasEq, _ := matchLongFlagPrefix(arg, "--unset", 3); hasEq {
						break
					}
					if _, hasEq, _ := matchLongFlagPrefix(arg, "--argv0", 3); hasEq {
						break
					}
					if _, hasEq, _ := matchLongFlagPrefix(arg, "--chdir", 3); hasEq {
						break
					}
					if k+1 < len(tokens) {
						skip = 1
					} else {
						remIdx = k + 1
						rem = true
					}
				default:
					if strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") {
						k++
						continue
					}
					remIdx = k
					rem = true
				}
				if payload != "" {
					idx, toks, ok := xargsSinkCommandDepth(payload, true, depth+1)
					consider(idx, toks, ok)
				}
				if rem {
					break
				}
				k += skip + 1
			}
			if remIdx > 0 && remIdx < len(tokens) {
				idx, toks, ok := xargsSinkCommandDepth(joinShellQuotedPOSIX(tokens[remIdx:]), true, depth+1)
				consider(idx, toks, ok)
			}
			if bestOK {
				return bestIdx, bestToks, true
			}
		}
		return 0, tokens, false
	}
	targetIdx := xargsSkipFlags(tokens, cmdIdx+1)
	if targetIdx >= len(tokens) {
		return 0, tokens, false
	}
	subIdx, subWrappers, outerEnvChdirs := scanWrapperPrefix(tokens[targetIdx:])
	if subWrappers["env"] || (subIdx >= 0 && targetIdx+subIdx < len(tokens) && strings.TrimSuffix(pathBaseLower(tokens[targetIdx+subIdx]), ".exe") == "env") {
		if depth < 4 {
			var bestIdx int
			var bestToks []string
			bestOK := false
			for _, payload := range envAttachedSplitArgs(tokens[targetIdx:]) {
				pToks := tokenizeShellArgsWithEscapes(payload, true)
				pIdx, pWrap, _ := scanWrapperPrefix(pToks)
				if pIdx < 0 || pIdx >= len(pToks) {
					continue
				}
				merged := append([]string(nil), tokens[:targetIdx]...)
				if pWrap["env"] || strings.TrimSuffix(pathBaseLower(pToks[pIdx]), ".exe") == "env" {
					parts := []string{"xargs", "env"}
					for _, dir := range outerEnvChdirs {
						parts = append(parts, "-C", dir)
					}
					rest := payload
					if strings.HasPrefix(rest, "env ") {
						rest = strings.TrimSpace(rest[len("env "):])
					} else if rest == "env" {
						rest = ""
					}
					if rest != "" {
						parts = append(parts, rest)
					}
					if idx, toks, ok := xargsSinkCommandDepth(strings.Join(parts, " "), true, depth+1); ok && idx >= 1 && len(toks) > 1 {
						merged = append(merged, toks[1:]...)
						if !bestOK || len(merged) > len(bestToks) {
							bestIdx = targetIdx + (idx - 1)
							bestToks = merged
							bestOK = true
						}
					}
					continue
				}
				for _, dir := range outerEnvChdirs {
					merged = append(merged, "env", "-C", dir)
				}
				merged = append(merged, pToks...)
				if !bestOK || len(merged) > len(bestToks) {
					bestIdx = targetIdx + 3*len(outerEnvChdirs) + pIdx
					bestToks = merged
					bestOK = true
				}
			}
			if bestOK {
				return bestIdx, bestToks, true
			}
		}
	}
	if subIdx < 0 || targetIdx+subIdx >= len(tokens) {
		return targetIdx, tokens, true
	}
	return targetIdx + subIdx, tokens, true
}

type xargsSinkTarget struct {
	cmdIdx int
	tokens []string
}

type processSubSinkInfo struct {
	isExec       bool
	hasRuntime   bool
	hasPS        bool
	xIsPcapsule  bool
	xargsTargets []xargsSinkTarget
	chdirs       []string
}

func xargsSkipFlags(tokens []string, startIdx int) int {
	advanceBalancedProcSub := func(tokens []string, idx int, seed string) int {
		if !strings.Contains(seed, "<(") && !strings.Contains(seed, ">(") {
			return idx
		}
		depth := 0
		inSingle := false
		inDouble := false
		escaped := false
		scanBalanced := func(s string) {
			for i := 0; i < len(s); i++ {
				c := s[i]
				if escaped {
					escaped = false
					continue
				}
				switch {
				case c == '\\' && !inSingle:
					escaped = true
				case c == '\'' && !inDouble:
					inSingle = !inSingle
				case c == '"' && !inSingle:
					inDouble = !inDouble
				case c == '(' && !inSingle && !inDouble:
					depth++
				case c == ')' && !inSingle && !inDouble:
					depth--
				}
			}
		}
		scanBalanced(seed)
		for depth > 0 && idx+1 < len(tokens) {
			idx++
			scanBalanced(tokens[idx])
		}
		return idx
	}
	targetIdx := startIdx
	for targetIdx < len(tokens) {
		rawOpt := strings.TrimSpace(tokens[targetIdx])
		opt := strings.ToLower(rawOpt)
		if opt == "--" {
			targetIdx++
			break
		}
		if !strings.HasPrefix(opt, "-") || opt == "-" {
			break
		}
		if strings.HasPrefix(opt, "--") {
			if eq := strings.Index(opt, "="); eq >= 0 {
				targetIdx = advanceBalancedProcSub(tokens, targetIdx, opt[eq+1:])
			} else if xargsLongFlagTakesSeparateArg(strings.TrimPrefix(opt, "--")) {
				if targetIdx+1 < len(tokens) {
					targetIdx = advanceBalancedProcSub(tokens, targetIdx+1, tokens[targetIdx+1])
				}
			}
			targetIdx++
			continue
		}
		for idx := 1; idx < len(rawOpt); idx++ {
			flag := "-" + string(rawOpt[idx])
			if xargsShortValueFlags[flag] {
				if idx == len(rawOpt)-1 {
					if targetIdx+1 < len(tokens) {
						targetIdx = advanceBalancedProcSub(tokens, targetIdx+1, tokens[targetIdx+1])
					}
				} else {
					targetIdx = advanceBalancedProcSub(tokens, targetIdx, rawOpt[idx+1:])
				}
				break
			}
		}
		targetIdx++
	}
	return targetIdx
}

func scanDollarParenAt(s string, start int) (int, string, bool) {
	depth := 1
	j := start + 2
	quote := byte(0)
	for j < len(s) {
		ch := s[j]
		if quote != 0 {
			if ch == 92 && j+1 < len(s) {
				j += 2
				continue
			}
			if ch == quote {
				quote = 0
			}
			j++
			continue
		}
		if ch == 39 || ch == 34 {
			quote = ch
			j++
			continue
		}
		if ch == 92 && j+1 < len(s) {
			j += 2
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				return j + 1, s[start+2 : j], true
			}
		}
		j++
	}
	return 0, "", false
}

func scanBacktickAt(s string, start int) (int, string, bool) {
	j := start + 1
	for j < len(s) {
		if s[j] == 92 && j+1 < len(s) {
			j += 2
			continue
		}
		if s[j] == 96 {
			return j + 1, s[start+1 : j], true
		}
		j++
	}
	return 0, "", false
}

func isStdinCatCommand(toks []string) bool {
	if len(toks) == 0 {
		return false
	}
	for len(toks) > 1 && (toks[0] == "command" || toks[0] == "builtin" || toks[0] == "\\command" || toks[0] == "\\builtin") {
		toks = toks[1:]
		for len(toks) > 1 && strings.HasPrefix(toks[0], "-") {
			toks = toks[1:]
		}
	}
	if len(toks) > 1 && toks[0] == "--" {
		toks = toks[1:]
	}
	cmd := strings.ReplaceAll(toks[0], "\\", "")
	if cmd != "cat" && cmd != "head" && cmd != "tail" &&
		!strings.HasSuffix(cmd, "/cat") && !strings.HasSuffix(cmd, "/head") && !strings.HasSuffix(cmd, "/tail") {
		return false
	}
	for _, t := range toks[1:] {
		if t == "/dev/stdin" || t == "/dev/fd/0" {
			continue
		}
		if strings.HasPrefix(t, "-") {
			continue
		}
		digits := t != ""
		for k := 0; k < len(t); k++ {
			if t[k] < '0' || t[k] > '9' {
				digits = false
				break
			}
		}
		if !digits {
			return false
		}
	}
	return true
}

func isStdinCatInner(inner string) bool {
	inner = strings.TrimSpace(inner)
	if strings.HasPrefix(inner, "<") {
		rest := strings.TrimSpace(strings.TrimPrefix(inner, "<"))
		rest = strings.NewReplacer("\"", "", "'", "", "\\", "").Replace(rest)
		return rest == "/dev/stdin" || rest == "/dev/fd/0" || rest == "/proc/self/fd/0"
	}
	toks := tokenizeShellArgsWithEscapes(inner, true)
	if len(toks) == 0 {
		return false
	}
	if cmdIdx, _, _ := scanWrapperPrefix(toks); cmdIdx > 0 && cmdIdx < len(toks) {
		toks = toks[cmdIdx:]
	}
	for len(toks) > 1 && (toks[0] == "command" || toks[0] == "builtin" || toks[0] == "env" || toks[0] == "\\command" || toks[0] == "\\builtin" || toks[0] == "\\env") {
		toks = toks[1:]
		for len(toks) > 1 && (strings.HasPrefix(toks[0], "-") || isShellEnvAssign(toks[0])) {
			toks = toks[1:]
		}
	}
	if len(toks) > 1 && toks[0] == "--" {
		toks = toks[1:]
	}
	if len(toks) == 0 {
		return false
	}
	cmd := strings.ReplaceAll(toks[0], "\\", "")
	if cmd != "cat" && cmd != "head" && cmd != "tail" &&
		!strings.HasSuffix(cmd, "/cat") && !strings.HasSuffix(cmd, "/head") && !strings.HasSuffix(cmd, "/tail") {
		return false
	}
	for _, t := range toks[1:] {
		if t == "/dev/stdin" || t == "/dev/fd/0" || t == "/proc/self/fd/0" || t == "-" {
			continue
		}
		if strings.HasPrefix(t, "-") {
			continue
		}
		digits := t != ""
		for k := 0; k < len(t); k++ {
			if t[k] < '0' || t[k] > '9' {
				digits = false
				break
			}
		}
		if !digits {
			return false
		}
	}
	return true
}

func replaceCatSubstitutions(script, repl string) (string, bool) {
	var out strings.Builder
	matched := false
	inDouble := false
	for i := 0; i < len(script); {
		c := script[i]
		if c == 92 && i+1 < len(script) {
			out.WriteByte(c)
			out.WriteByte(script[i+1])
			i += 2
			continue
		}
		if c == 39 && !inDouble {
			out.WriteByte(c)
			i++
			continue
		}
		if c == 34 {
			inDouble = !inDouble
			out.WriteByte(c)
			i++
			continue
		}
		if c == '$' && i+1 < len(script) && script[i+1] == '(' {
			if end, inner, ok := scanDollarParenAt(script, i); ok && isStdinCatInner(inner) {
				out.WriteString(repl)
				matched = true
				i = end
				continue
			}
			out.WriteByte(c)
			i++
			continue
		}
		if c == 96 {
			if end, inner, ok := scanBacktickAt(script, i); ok && isStdinCatInner(inner) {
				out.WriteString(repl)
				matched = true
				i = end
				continue
			}
			out.WriteByte(c)
			i++
			continue
		}
		if c == '(' && !inDouble && (i == 0 || (script[i-1] != '$' && script[i-1] != '@' && script[i-1] != '<' && script[i-1] != '>')) {
			d := 1
			j := i + 1
			inSingle := false
			inDbl := false
			for ; j < len(script); j++ {
				ch := script[j]
				if ch == 92 && j+1 < len(script) {
					j++
					continue
				}
				if ch == 39 && !inDbl {
					inSingle = !inSingle
					continue
				}
				if ch == 34 && !inSingle {
					inDbl = !inDbl
					continue
				}
				if inSingle || inDbl {
					continue
				}
				if ch == '(' {
					d++
				} else if ch == ')' {
					d--
					if d == 0 {
						break
					}
				}
			}
			if j < len(script) && d == 0 && isStdinCatInner(script[i+1:j]) {
				out.WriteString(repl)
				matched = true
				i = j + 1
				continue
			}
		}
		out.WriteByte(c)
		i++
	}
	return out.String(), matched
}

// psStepParent applies `steps` PowerShell parent steps to a directory path.
// "." (or "") steps to ".."; otherwise it appends "/.." after trimming
// trailing separators, so ".." steps to "../..".
func psStepParent(dir string, steps int) string {
	cur := strings.TrimSpace(dir)
	for i := 0; i < steps; i++ {
		if cur == "" || cur == "." {
			cur = ".."
			continue
		}
		cur = strings.TrimRight(cur, "\\/") + "/.."
	}
	return cur
}

// consumePSPropSuffixChain greedily consumes chained PowerShell property
// suffixes starting at `pos` (case-insensitive, word-bounded). Parent-stepping
// suffixes (.parent, .psparentpath, .directoryname, .directory) increment
// parentSteps; non-stepping suffixes (.fullname, .path, .pspath,
// .providerpath, .basename, .name, .pschildname) leave parentSteps unchanged.
func consumePSPropSuffixChain(s string, pos int) (nextPos int, parentSteps int, matchedAny bool) {
	nextPos = pos
	for {
		rest := s[nextPos:]
		matched := false
		for _, suf := range []string{".psparentpath", ".directoryname", ".parent", ".directory"} {
			if len(rest) >= len(suf) && strings.EqualFold(rest[:len(suf)], suf) {
				after := nextPos + len(suf)
				if after >= len(s) || !isASCISScriptWordByte(s[after]) {
					parentSteps++
					nextPos = after
					matched = true
					matchedAny = true
					break
				}
			}
		}
		if matched {
			continue
		}
		for _, suf := range []string{".providerpath", ".pschildname", ".basename", ".fullname", ".pspath", ".path", ".name"} {
			if len(rest) >= len(suf) && strings.EqualFold(rest[:len(suf)], suf) {
				after := nextPos + len(suf)
				if after >= len(s) || !isASCISScriptWordByte(s[after]) {
					nextPos = after
					matched = true
					matchedAny = true
					break
				}
			}
		}
		if !matched {
			break
		}
	}
	return nextPos, parentSteps, matchedAny
}

// splitTopLevelPipes splits `s` on top-level (unquoted, unparenthesized) `|`
// characters, preserving quoting/escape state.
func splitTopLevelPipes(s string) []string {
	var parts []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c == '`' || c == '\\') && i+1 < len(s) {
			cur.WriteByte(c)
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '(':
			depth++
			cur.WriteByte(c)
		case ')':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(c)
		case '|':
			if depth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
			} else {
				cur.WriteByte(c)
			}
		default:
			cur.WriteByte(c)
		}
	}
	parts = append(parts, cur.String())
	return parts
}

func expandInlineCommandSubs(s string) (string, bool) {
	var out strings.Builder
	changed := false
	replacements := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); {
		c := s[i]
		if c == 92 && i+1 < len(s) && !inSingle {
			out.WriteByte(c)
			out.WriteByte(s[i+1])
			i += 2
			continue
		}
		if c == 39 && !inDouble {
			inSingle = !inSingle
			out.WriteByte(c)
			i++
			continue
		}
		if c == 34 && !inSingle {
			inDouble = !inDouble
			out.WriteByte(c)
			i++
			continue
		}
		if !inSingle && c == '$' && i+1 < len(s) && s[i+1] == '(' {
			if end, inner, ok := scanDollarParenAt(s, i); ok && replacements < 16 {
				if expanded, ok := expandInlineSubstitution(inner); ok {
					out.WriteString(expanded)
					changed = true
					replacements++
					i = end
					continue
				}
				out.WriteString(s[i:end])
				i = end
				continue
			}
		}
		if !inSingle && c == 96 {
			if end, inner, ok := scanBacktickAt(s, i); ok && replacements < 16 {
				if expanded, ok := expandInlineSubstitution(inner); ok {
					out.WriteString(expanded)
					changed = true
					replacements++
					i = end
					continue
				}
				out.WriteString(s[i:end])
				i = end
				continue
			}
		}
		if !inSingle && c == '(' && (i == 0 || (s[i-1] != '$' && s[i-1] != '@' && s[i-1] != '<' && s[i-1] != '>')) {
			closeIdx := -1
			depth := 0
			var sq, dq bool
			for j := i; j < len(s); j++ {
				ch := s[j]
				if sq {
					if ch == '\'' {
						sq = false
					}
					continue
				}
				if dq {
					if ch == '"' {
						dq = false
					} else if ch == '`' && j+1 < len(s) {
						j++
					}
					continue
				}
				switch ch {
				case '\'':
					sq = true
				case '"':
					dq = true
				case '(':
					depth++
				case ')':
					depth--
					if depth == 0 {
						closeIdx = j
					}
				}
				if closeIdx >= 0 {
					break
				}
			}
			if closeIdx > i {
				inner := s[i+1 : closeIdx]
				if strings.ContainsRune(inner, '|') {
					if resolved := cleanChdirDirTokenDepth(inner, 0); resolved != "" && normalizeCmdBase(resolved) != "" {
						out.WriteString(resolved)
						changed = true
						replacements++
						i = closeIdx + 1
						continue
					}
				} else if !strings.ContainsAny(inner, ";&\r\n") {
					trimmed := strings.TrimSpace(inner)
					firstTok := trimmed
					if sp := strings.IndexAny(firstTok, " \t"); sp >= 0 {
						firstTok = firstTok[:sp]
					}
					switch normalizeCmdBase(strings.TrimLeft(firstTok, "(")) {
					case "get-location", "gl", "pwd", "resolve-path", "rvpa", "convert-path", "cvpa", "split-path", "join-path", "get-item", "gi":
						nextPos, parentSteps, _ := consumePSPropSuffixChain(s, closeIdx+1)
						end := nextPos
						repl := ""
						if expanded, ok := expandInlineSubstitution(inner); ok {
							repl = expanded
						} else if cleaned := cleanChdirDirToken(s[i:end]); cleaned != "" && cleaned != strings.TrimSpace(s[i:end]) {
							repl = cleaned
						}
						if repl == "" {
							repl = cleanChdirDirTokenDepth(s[i:closeIdx+1], 0)
						}
						if parentSteps > 0 && repl != "" {
							repl = psStepParent(repl, parentSteps)
						}
						if repl != "" && normalizeCmdBase(repl) != "" {
							out.WriteString(repl)
							changed = true
							replacements++
							i = end
							continue
						}
					}
				}
			}
		}
		out.WriteByte(c)
		i++
	}
	return out.String(), changed
}

func expandInlineSubstitution(inner string) (string, bool) {
	if strings.Contains(inner, "<<<") {
		if hs := extractHereStringPayloadsMode(inner, true); len(hs) > 0 {
			if isStdinCatInner(stripSegmentRedirectionsMode(inner, true)) {
				return strings.TrimSpace(hs[0]), true
			}
		}
	}
	if strings.Contains(inner, "<<") {
		strippedHD, hdBodies := extractAndStripHereDocs(inner)
		if len(hdBodies) > 0 && isStdinCatInner(strippedHD) {
			return strings.TrimSpace(hdBodies[0].text), true
		}
	}
	toks := tokenizeShellArgsWithEscapes(inner, true)
	cmdIdx, _, _ := scanWrapperPrefix(toks)
	if cmdIdx >= len(toks) {
		return "", false
	}
	base := normalizeCmdBase(toks[cmdIdx])
	rest := toks[cmdIdx+1:]
	if base == "printf" {
		args := rest
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) >= 1 {
			if outStr, ov := expandPrintfStream(args[0], args[1:]); !ov && outStr != "" {
				return outStr, true
			}
		}
	}
	if base == "echo" {
		interpretEscapes := false
		for len(rest) > 0 {
			a := rest[0]
			if a == "--" {
				rest = rest[1:]
				break
			}
			if len(a) >= 2 && a[0] == '-' {
				flags := a[1:]
				allOK := true
				for j := 0; j < len(flags); j++ {
					if flags[j] != 'n' && flags[j] != 'e' && flags[j] != 'E' {
						allOK = false
						break
					}
				}
				if allOK {
					for j := 0; j < len(flags); j++ {
						if flags[j] == 'e' {
							interpretEscapes = true
						} else if flags[j] == 'E' {
							interpretEscapes = false
						}
					}
					rest = rest[1:]
					continue
				}
			}
			break
		}
		if len(rest) > 0 {
			if interpretEscapes {
				parts := make([]string, 0, len(rest))
				for _, a := range rest {
					if expanded, ov := expandPrintfStream("%b", []string{a}); !ov {
						parts = append(parts, expanded)
					} else {
						parts = append(parts, a)
					}
				}
				return strings.Join(parts, " "), true
			}
			return strings.Join(rest, " "), true
		}
	}
	switch base {
	case "pwd", "get-location", "gl":
		return ".", true
	case "split-path":
		if cleaned := cleanChdirDirToken(inner); cleaned != "" && cleaned != strings.TrimSpace(inner) {
			return cleaned, true
		}
	case "resolve-path", "rvpa", "convert-path", "cvpa", "get-item", "gi":
		for i := 0; i < len(rest); i++ {
			t := strings.TrimSpace(rest[i])
			if t == "" {
				continue
			}
			low := strings.ToLower(t)
			if sep := strings.IndexAny(low, ":="); sep >= 0 {
				fn := low[:sep]
				if (len(fn) >= 3 && (strings.HasPrefix("-path", fn) || strings.HasPrefix("-literalpath", fn))) || fn == "-lp" {
					if v := strings.TrimSpace(t[sep+1:]); v != "" {
						if cleaned := cleanChdirDirToken(v); cleaned != "" {
							return cleaned, true
						}
						return v, true
					}
				}
				continue
			}
			if low == "-path" || low == "-pa" || low == "-literalpath" || low == "-lit" || low == "-lp" {
				if dir, _ := extractPSDirExpr(rest, i+1); dir != "" && !strings.HasPrefix(dir, "(") {
					if base == "split-path" && dir != "." {
						if cleaned := cleanChdirDirToken(inner); cleaned != "" && cleaned != strings.TrimSpace(inner) {
							return cleaned, true
						}
					}
					return dir, true
				}
				if i+1 < len(rest) {
					if next := strings.TrimSpace(rest[i+1]); next != "" && !strings.HasPrefix(next, "(") {
						return next, true
					}
				}
				continue
			}
			if strings.HasPrefix(t, "(") {
				if dir, _ := extractPSDirExpr(rest, i); dir != "" {
					return dir, true
				}
			}
			if strings.HasPrefix(t, "-") {
				continue
			}
			return t, true
		}
		if base == "split-path" || base == "get-item" || base == "gi" {
			if cleaned := cleanChdirDirToken(inner); cleaned != "" && cleaned != strings.TrimSpace(inner) {
				return cleaned, true
			}
		}
		return ".", true
	}
	if strings.HasPrefix(strings.TrimSpace(inner), "(") {
		if cleaned := cleanChdirDirToken(inner); cleaned != "" && cleaned != strings.TrimSpace(inner) {
			return cleaned, true
		}
	}
	return "", false
}

func extractFishBundledScript(tok string) (string, bool, bool) {
	t := strings.TrimSpace(tok)
	if !strings.HasPrefix(t, "-") || strings.HasPrefix(t, "--") {
		return "", false, false
	}
	for i := 1; i < len(t); i++ {
		ch := t[i]
		if ch == 'd' || ch == 'D' || ch == 'p' || ch == 'f' || ch == 'o' {
			return "", false, false
		}
		if ch == 'c' || ch == 'C' {
			if i+1 < len(t) {
				return t[i+1:], ch == 'C', true
			}
			return "", ch == 'C', false
		}
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
			return "", false, false
		}
	}
	return "", false, false
}

func extractPOSIXBundledDashC(tok string) (string, bool, bool) {
	t := strings.TrimSpace(tok)
	if !strings.HasPrefix(t, "-") || strings.HasPrefix(t, "--") || t == "-" {
		return "", false, false
	}
	for i := 1; i < len(t); i++ {
		if t[i] == 'c' {
			rem := t[i+1:]
			if rem == "" {
				return "", true, false
			}
			allAlnum := true
			for j := 0; j < len(rem); j++ {
				c := rem[j]
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
					allAlnum = false
					break
				}
			}
			if allAlnum {
				return "", true, false
			}
			return rem, true, true
		}
		if t[i] == 'o' || !((t[i] >= 'a' && t[i] <= 'z') || (t[i] >= 'A' && t[i] <= 'Z')) {
			return "", false, false
		}
	}
	return "", false, false
}

// extractPositionalArgsAfterScript returns the tokens that follow a shell
// script payload passed with -c. For `sh -c 'rm -rf $1' foo bar` those tokens
// are ["foo", "bar"]: "foo" binds to $0 and "bar" binds to $1.

// fishBundledTakesNext reports whether rawOpt is a fish bundled short-flag
// cluster whose final byte is a value-taking boolean flag ('d', 'D', 'p', 'f',
// 'o'), e.g. "-Nf" or "-Nd", meaning the next token is that flag's value.
func fishBundledTakesNext(rawOpt string) bool {
	if len(rawOpt) < 2 || rawOpt[0] != '-' || rawOpt[1] == '-' {
		return false
	}
	for i := 1; i < len(rawOpt)-1; i++ {
		switch rawOpt[i] {
		case 'N', 'i', 'l', 'n', 'P', 'q':
		default:
			return false
		}
	}
	switch rawOpt[len(rawOpt)-1] {
	case 'd', 'D', 'p', 'f', 'o':
		return true
	}
	return false
}

// fishBundledInitCmd reports whether rawOpt is a fish bundled short-flag
// cluster whose final byte is 'C' (the --init-command value flag), e.g. "-C"
// or "-NC", meaning the next token is an init-command script.
func fishBundledInitCmd(rawOpt string) bool {
	if len(rawOpt) < 2 || rawOpt[0] != '-' || rawOpt[1] == '-' {
		return false
	}
	for i := 1; i < len(rawOpt)-1; i++ {
		switch rawOpt[i] {
		case 'N', 'i', 'l', 'n', 'P', 'q':
		default:
			return false
		}
	}
	return rawOpt[len(rawOpt)-1] == 'C'
}

// shortClusterHasS reports whether raw is a POSIX short-option cluster
// (e.g. -so, +so, -sO, -fso) that is purely alphanumeric, does not contain
// 'c', and contains at least one 's'. Such a cluster turns on the shell's
// read-from-stdin flag (-s) alongside other short options.
func shortClusterHasS(raw string) bool {
	if strings.HasPrefix(raw, "--") || len(raw) < 2 {
		return false
	}
	hasS := false
	for _, r := range raw[1:] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) || r == 'c' {
			return false
		}
		if r == 's' {
			hasS = true
		}
	}
	return hasS
}

// matchLongFlagPrefix matches a GNU getopt_long style unique prefix
// abbreviation of the long flag `full`. `minLen` is the shortest accepted
// abbreviation length (including the leading "--"). When the token carries an
// `=`, the text after it is returned as `val` with `hasEq` set.
func matchLongFlagPrefix(tok, full string, minLen int) (val string, hasEq bool, ok bool) {
	if !strings.HasPrefix(tok, "--") || len(tok) < minLen {
		return "", false, false
	}
	flag := tok
	if eq := strings.IndexByte(tok, '='); eq >= 0 {
		flag = tok[:eq]
		val = tok[eq+1:]
		hasEq = true
	}
	if len(flag) < minLen {
		return "", false, false
	}
	lowFlag := strings.ToLower(flag)
	lowFull := strings.ToLower(full)
	if len(lowFlag) > len(lowFull) || !strings.HasPrefix(lowFull, lowFlag) {
		return "", false, false
	}
	return val, hasEq, true
}

type longFlagPrefixSpec struct {
	full   string
	minLen int
}

func matchAnyLongFlagPrefix(tok string, specs []longFlagPrefixSpec) (hasEq bool, ok bool) {
	for _, sp := range specs {
		if _, eq, matched := matchLongFlagPrefix(tok, sp.full, sp.minLen); matched {
			return eq, true
		}
	}
	return false, false
}

// extractWrapperArgv0 scans the wrapper prefix tokens (the `env` / `exec`
// arguments that precede the inner command) and returns the last argv[0]
// override requested through `env --argv0`, `env -a`, or `exec -a`.
func extractWrapperArgv0(prefixTokens []string) string {
	arg0 := ""
	wrapper := ""
	for i := 0; i < len(prefixTokens); i++ {
		tok := prefixTokens[i]
		if tok == "" {
			continue
		}
		if wrapper == "" {
			switch normalizeCmdBase(tok) {
			case "env":
				wrapper = "env"
			case "exec":
				wrapper = "exec"
			default:
				continue
			}
			continue
		}
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "-") {
			if wrapper == "env" && strings.Contains(tok, "=") {
				continue
			}
			wrapper = ""
			continue
		}
		if wrapper == "env" {
			if v, hasEq, ok := matchLongFlagPrefix(tok, "--argv0", 3); ok {
				if hasEq {
					arg0 = v
				} else if i+1 < len(prefixTokens) {
					arg0 = prefixTokens[i+1]
					i++
				}
				continue
			}
			switch tok {
			case "-u", "-C", "-S":
				if i+1 < len(prefixTokens) {
					i++
				}
				continue
			}
			if _, hasEq, ok := matchLongFlagPrefix(tok, "--unset", 3); ok {
				if !hasEq && i+1 < len(prefixTokens) {
					i++
				}
				continue
			}
			if _, hasEq, ok := matchLongFlagPrefix(tok, "--chdir", 3); ok {
				if !hasEq && i+1 < len(prefixTokens) {
					i++
				}
				continue
			}
			if _, hasEq, ok := matchLongFlagPrefix(tok, "--split-string", 3); ok {
				if !hasEq && i+1 < len(prefixTokens) {
					i++
				}
				continue
			}
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
			for k := 1; k < len(tok); k++ {
				switch tok[k] {
				case 'u', 'C', 'S':
					if wrapper == "env" {
						if k+1 == len(tok) && i+1 < len(prefixTokens) {
							i++
						}
						k = len(tok)
					}
				case 'a':
					if k+1 < len(tok) {
						arg0 = tok[k+1:]
					} else if i+1 < len(prefixTokens) {
						arg0 = prefixTokens[i+1]
						i++
					}
					k = len(tok)
				}
			}
			continue
		}
	}
	return arg0
}

func xargsWrapperArgv0Prefix(xTokens []string, xCmdIdx int) string {
	if xCmdIdx <= 0 || xCmdIdx > len(xTokens) {
		return ""
	}
	wrapStart := 0
	for xi := xCmdIdx - 1; xi >= 0; xi-- {
		if normalizeCmdBase(xTokens[xi]) == "xargs" {
			if flagEnd := xargsSkipFlags(xTokens, xi+1); flagEnd <= xCmdIdx {
				wrapStart = flagEnd
			}
			break
		}
	}
	if wrapStart >= xCmdIdx {
		return ""
	}
	return extractWrapperArgv0(xTokens[wrapStart:xCmdIdx])
}

// extractPositionalArgsForShell locates the script payload in evalArgs and
// returns the token consumed as $0 (arg0) together with the trailing positional
// parameters (posArgs). When isFish is true the first token after the script
// payload binds directly to $argv[1], so no $0 is consumed. It returns
// ("", nil) when no script payload is found.
func extractPositionalArgsForShell(evalArgs, inScripts []string, isFish bool) (arg0 string, posArgs []string) {
	if isFish {
		var fishPos []string
		for i := 0; i < len(evalArgs); i++ {
			rawOpt := strings.TrimSpace(evalArgs[i])
			opt := strings.ToLower(strings.TrimSpace(rawOpt))
			if opt == "--" {
				fishPos = append(fishPos, evalArgs[i+1:]...)
				break
			}
			if kind, _, hasEq := matchFishLongFlag(rawOpt); kind != "" {
				if !hasEq {
					i++
				}
				continue
			}
			if rawOpt == "-c" || rawOpt == "-C" || opt == "--command" || opt == "--init-command" ||
				fishBundledTakesNext(rawOpt) || opt == "-o" || opt == "+o" ||
				opt == "--rcfile" || opt == "--init-file" || rawOpt == "-d" || opt == "--debug" ||
				rawOpt == "-D" || opt == "--debug-output" || rawOpt == "-p" || opt == "--profile" ||
				rawOpt == "-f" || opt == "--features" || opt == "--profile-startup" {
				i++
				continue
			}
			if _, isInit, ok := extractFishBundledScript(rawOpt); !ok && (isInit || (!strings.HasPrefix(rawOpt, "--") && strings.HasPrefix(rawOpt, "-") && strings.HasSuffix(rawOpt, "c"))) {
				i++
				continue
			}
			if strings.HasPrefix(opt, "-") || strings.HasPrefix(opt, "+") {
				if opt == "-" || opt == "+" {
					continue
				}
				if _, _, ok := extractFishBundledScript(rawOpt); ok {
					continue
				}
				if strings.Contains(opt, "=") {
					continue
				}
				continue
			}
			fishPos = append(fishPos, evalArgs[i])
		}
		return "", fishPos
	}
	isScriptToken := func(tok string) bool {
		trimmed := strings.TrimSpace(tok)
		matchesSc := func(s string) bool {
			for _, sc := range inScripts {
				if sc == "" {
					continue
				}
				if s == sc || tok == sc {
					return true
				}
			}
			return false
		}
		for _, sc := range inScripts {
			if sc == "" {
				continue
			}
			if trimmed == sc || tok == sc {
				return true
			}
		}
		if s, _, ok := extractPOSIXBundledDashC(trimmed); ok && matchesSc(s) {
			return true
		}
		if s, isInit, ok := extractFishBundledScript(trimmed); ok && !isInit && matchesSc(s) {
			return true
		}
		return false
	}
	for idx := 0; idx < len(evalArgs); idx++ {
		if idx > 0 && (evalArgs[idx-1] == "-C" || strings.EqualFold(evalArgs[idx-1], "--init-command") ||
			fishBundledInitCmd(evalArgs[idx-1]) || evalArgs[idx-1] == "-o" || evalArgs[idx-1] == "+o" ||
			strings.EqualFold(evalArgs[idx-1], "--rcfile") || strings.EqualFold(evalArgs[idx-1], "--init-file") ||
			evalArgs[idx-1] == "-f" || strings.ToLower(evalArgs[idx-1]) == "--features" ||
			evalArgs[idx-1] == "-d" || strings.ToLower(evalArgs[idx-1]) == "--debug" ||
			evalArgs[idx-1] == "-D" || strings.ToLower(evalArgs[idx-1]) == "--debug-output" ||
			evalArgs[idx-1] == "-p" || strings.ToLower(evalArgs[idx-1]) == "--profile" ||
			strings.ToLower(evalArgs[idx-1]) == "--profile-startup" ||
			fishBundledTakesNext(evalArgs[idx-1])) {
			continue
		}
		if !isScriptToken(evalArgs[idx]) {
			continue
		}
		if idx+1 < len(evalArgs) {
			if isFish {
				return "", evalArgs[fishSkipTrailingFlags(evalArgs, idx+1):]
			}
			return evalArgs[idx+1], evalArgs[idx+2:]
		}
		return "", nil
	}
	// The payload was attached to the -c flag (e.g. sh -c'rm -rf $1'), so the
	// positional parameters follow the interpreter token directly. Skip leading
	// options and any script payload tokens, then skip $0.
	pos := 0
	for pos < len(evalArgs) {
		tok := evalArgs[pos]
		if tok == "--" {
			pos++
			break
		}
		if isScriptToken(tok) {
			pos++
			continue
		}
		if tok == "-o" || tok == "+o" || tok == "--rcfile" || tok == "--init-file" ||
			tok == "-C" || strings.EqualFold(tok, "--init-command") || fishBundledInitCmd(tok) || fishBundledTakesNext(tok) ||
			tok == "-f" || strings.ToLower(tok) == "--features" || tok == "-d" ||
			strings.ToLower(tok) == "--debug" || tok == "-D" ||
			strings.ToLower(tok) == "--debug-output" || tok == "-p" ||
			strings.ToLower(tok) == "--profile" || strings.ToLower(tok) == "--profile-startup" {
			if pos+1 < len(evalArgs) {
				pos += 2
			} else {
				pos = len(evalArgs)
			}
			continue
		}
		if (strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+")) && len(tok) > 1 {
			pos++
			continue
		}
		break
	}
	if pos < len(evalArgs) {
		if isFish {
			return "", evalArgs[fishSkipTrailingFlags(evalArgs, pos):]
		}
		return evalArgs[pos], evalArgs[pos+1:]
	}
	return "", nil
}

// fishSkipTrailingFlags advances past fish option flags that may trail the
// script payload (e.g. `fish -c 'pcapsule $argv[1]' -- promote`) so the
// remaining tokens bind to $argv[1], $argv[2], ...
func fishSkipTrailingFlags(evalArgs []string, start int) int {
	pos := start
	for pos < len(evalArgs) {
		tok := evalArgs[pos]
		if tok == "--" {
			pos++
			break
		}
		if tok == "-C" || tok == "-c" || strings.EqualFold(tok, "--init-command") || strings.EqualFold(tok, "--command") ||
			tok == "-o" || tok == "+o" || strings.EqualFold(tok, "--rcfile") || strings.EqualFold(tok, "--init-file") ||
			fishBundledInitCmd(tok) || fishBundledTakesNext(tok) || tok == "-f" || strings.ToLower(tok) == "--features" ||
			tok == "-d" || strings.ToLower(tok) == "--debug" || tok == "-D" ||
			strings.ToLower(tok) == "--debug-output" || tok == "-p" ||
			strings.ToLower(tok) == "--profile" || strings.ToLower(tok) == "--profile-startup" {
			if pos+1 < len(evalArgs) {
				pos += 2
			} else {
				pos = len(evalArgs)
			}
			continue
		}
		if (strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+")) && len(tok) > 1 {
			pos++
			continue
		}
		break
	}
	return pos
}

// extractPositionalArgsWithZeroAfterScript locates the script payload in
// evalArgs and returns the token consumed as $0 (arg0) together with the
// trailing positional parameters (posArgs).
func extractPositionalArgsWithZeroAfterScript(evalArgs, inScripts []string) (arg0 string, posArgs []string) {
	return extractPositionalArgsForShell(evalArgs, inScripts, false)
}

func extractPositionalArgsAfterScript(evalArgs, inScripts []string) []string {
	_, posArgs := extractPositionalArgsWithZeroAfterScript(evalArgs, inScripts)
	return posArgs
}

// extractStdinShellPositionalArgsWithZero returns the token consumed as $0 by a
// wrapper prefix (e.g. `env -a name` / `exec -a name`) together with the
// trailing command-line tokens of a bare POSIX shell invocation that reads its
// script from stdin. Those tokens map to the shell positional parameters $1,
// $2, ... (no $0 is consumed). isFish reports whether the interpreter is fish,
// which binds the first trailing token directly to $argv[1]. It returns a nil
// posArgs when the segment is not a POSIX shell reading stdin, or when no `-s`
// flag was seen before the first non-option token.
func extractStdinShellPositionalArgsWithZero(seg string, posix bool) (arg0 string, posArgs []string, isFish bool) {
	return extractStdinShellPositionalArgsWithZeroDepth(seg, posix, 0)
}

func extractStdinShellPositionalArgsWithZeroDepth(seg string, posix bool, depth int) (arg0 string, posArgs []string, isFish bool) {
	if depth > 4 {
		return "", nil, false
	}
	toks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(seg, posix), posix)
	cmdIdx, _, _ := scanWrapperPrefix(toks)
	if cmdIdx < 0 || cmdIdx >= len(toks) {
		return "", nil, false
	}
	if !isShellInterpreter(toks[cmdIdx]) || isPowerShellInterpreter(toks[cmdIdx]) {
		if depth < 4 {
			for _, exp := range envAttachedSplitArgs(toks) {
				if exp != "" && exp != seg {
					if a0, pa, fh := extractStdinShellPositionalArgsWithZeroDepth(exp, posix, depth+1); a0 != "" || len(pa) > 0 {
						return a0, pa, fh
					}
				}
			}
		}
		return "", nil, false
	}
	isFish = pathBaseLower(toks[cmdIdx]) == "fish"
	if cmdIdx > 0 {
		arg0 = extractWrapperArgv0(toks[:cmdIdx])
	}
	sawDashS := false
	k := cmdIdx + 1
	for k < len(toks) {
		raw := strings.TrimSpace(toks[k])
		if raw == "--" || raw == "-" {
			k++
			break
		}
		if !strings.HasPrefix(raw, "-") && !strings.HasPrefix(raw, "+") {
			break
		}
		lower := strings.ToLower(raw)
		switch lower {
		case "-o", "+o", "--rcfile", "--init-file":
			k += 2
			continue
		}
		if isFish {
			if raw == "-d" || lower == "--debug" || raw == "-D" || lower == "--debug-output" ||
				raw == "-p" || lower == "--profile" || raw == "-f" || lower == "--features" ||
				lower == "--profile-startup" || raw == "-c" || raw == "-C" ||
				lower == "--init-command" || fishBundledInitCmd(raw) || fishBundledTakesNext(raw) {
				k += 2
				continue
			}
			if _, _, ok := extractFishBundledScript(raw); ok {
				k++
				continue
			}
		} else if info := parseShellOpt(lower, false); info.takesNext {
			if shortClusterHasS(raw) {
				sawDashS = true
			}
			k += 2
			continue
		}
		if raw == "-s" {
			sawDashS = true
			k++
			continue
		}
		if shortClusterHasS(raw) {
			sawDashS = true
		}
		k++
	}
	if sawDashS && k < len(toks) {
		return arg0, toks[k:], isFish
	}
	if arg0 != "" {
		return arg0, nil, isFish
	}
	return "", nil, isFish
}

// extractStdinShellPositionalArgs returns the trailing command-line tokens of a
// bare POSIX shell invocation that reads its script from stdin.
func extractStdinShellPositionalArgs(seg string, posix bool) []string {
	_, posArgs, _ := extractStdinShellPositionalArgsWithZero(seg, posix)
	return posArgs
}

// scanCommandSubst scans the balanced `$(...)` command substitution whose
// opening parenthesis sits at open. It returns the index just past the matching
// closing parenthesis together with the raw inner body.
func scanCommandSubst(sc string, open int, isFish bool) (next int, inner string, ok bool) {
	if isFish {
		return scanCommandSubstDepth(sc, open, true, 0)
	}
	if open < 0 || open >= len(sc) || sc[open] != '(' {
		return 0, "", false
	}
	var runes []rune
	runeByteOffsets := make([]int, 0, len(sc)+1)
	openRune := -1
	for pos, r := range sc {
		runes = append(runes, r)
		runeByteOffsets = append(runeByteOffsets, pos)
		if pos == open {
			openRune = len(runes) - 1
		}
	}
	runeByteOffsets = append(runeByteOffsets, len(sc))
	if openRune < 0 {
		return 0, "", false
	}
	inner, nextRune, ok := balancedSubshellAtMemoMode(runes, openRune, 0, false, &subScanMemo{}, true)
	if !ok || nextRune < 0 || nextRune >= len(runeByteOffsets) {
		return 0, "", false
	}
	return runeByteOffsets[nextRune], inner, true
}

// scanCommandSubstDepth is scanCommandSubst with a recursion cap. isFish
// controls whether backslash escapes are honoured inside single quotes (fish
// escapes them, POSIX does not) and whether nested `$(...)` / `$'...'` forms
// are scanned recursively.
func scanCommandSubstDepth(sc string, open int, isFish bool, depth int) (next int, inner string, ok bool) {
	if depth > 8 {
		return 0, "", false
	}
	nest := 0
	i := open
	for i < len(sc) {
		switch sc[i] {
		case '\'':
			i++
			for i < len(sc) {
				if isFish && sc[i] == '\\' && i+1 < len(sc) {
					i += 2
					continue
				}
				i++
				if sc[i-1] == '\'' {
					break
				}
			}
			continue
		case '"':
			i++
			for i < len(sc) {
				if sc[i] == '$' && i+1 < len(sc) && sc[i+1] == '(' {
					if subNext, _, subOk := scanCommandSubstDepth(sc, i+1, isFish, depth+1); subOk {
						i = subNext
						continue
					}
				}
				if sc[i] == '\\' && i+1 < len(sc) {
					i += 2
					continue
				}
				if sc[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		case '$':
			if !isFish && i+1 < len(sc) && sc[i+1] == '\'' {
				i += 2
				for i < len(sc) {
					if sc[i] == '\\' && i+1 < len(sc) {
						i += 2
						continue
					}
					i++
					if sc[i-1] == '\'' {
						break
					}
				}
				continue
			}
			i++
			continue
		case '#':
			if i == 0 || strings.IndexByte(" \t\n\r;|&(){}", sc[i-1]) >= 0 {
				for i < len(sc) && sc[i] != '\n' {
					i++
				}
				continue
			}
			i++
			continue
		case '(':
			nest++
			i++
			continue
		case ')':
			nest--
			if nest <= 0 {
				return i + 1, sc[open+1 : i], true
			}
			i++
			continue
		default:
			i++
		}
	}
	return 0, "", false
}

// expandPositionalArgsForShell substitutes the shell positional parameters
// ($0, $1..$9, ${N}, $@, $*) inside a script payload with the token consumed as
// $0 (arg0) and the tokens that follow it on the command line (posArgs), so
// `sh -c 'rm -rf $1' / x` is analyzed as `sh -c 'rm -rf x' / x`. When isFish is
// true the fish `$argv` family is expanded from posArgs as well. It reports
// whether anything changed.
func expandPositionalArgsForShell(sc, arg0 string, posArgs []string, isFish bool) (string, bool) {
	return expandPositionalArgsForShellDepth(sc, arg0, posArgs, isFish, 0)
}

func expandPositionalArgsForShellDepth(sc, arg0 string, posArgs []string, isFish bool, depth int) (string, bool) {
	if depth > 8 || (arg0 == "" && len(posArgs) == 0) || !strings.ContainsRune(sc, '$') {
		return sc, false
	}
	if !isFish && strings.Contains(sc, "<<") && strings.ContainsRune(sc, '\n') {
		if stripped, bodies := extractAndStripHereDocs(sc); len(bodies) > 0 && stripped != sc {
			expStr, chgStr := expandPositionalArgsForShellDepth(stripped, arg0, posArgs, isFish, depth+1)
			var changedBodies []string
			for _, b := range bodies {
				if strings.ContainsRune(b.text, '$') {
					if expB, chgB := expandPositionalArgsForShellDepth(b.text, arg0, posArgs, isFish, depth+1); chgB {
						changedBodies = append(changedBodies, expB)
					}
				}
			}
			if chgStr || len(changedBodies) > 0 {
				parts := []string{expStr}
				parts = append(parts, changedBodies...)
				return strings.Join(parts, "\n"), true
			}
		}
	}
	escapeDQ := func(s string) string {
		var b strings.Builder
		b.Grow(len(s) + 4)
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '\\', '"', '$', '`':
				b.WriteByte('\\')
			}
			b.WriteByte(s[i])
		}
		return b.String()
	}
	allJoined := joinShellQuotedPOSIX(posArgs)
	posixArg0 := arg0
	posixArgs := posArgs
	if isFish && arg0 == "" && len(posArgs) > 0 {
		posixArg0 = posArgs[0]
		posixArgs = posArgs[1:]
	}
	emit := func(vals []string, dq bool) string {
		if dq {
			return escapeDQ(strings.Join(vals, " "))
		}
		return joinShellQuotedPOSIX(vals)
	}
	// argvIndex maps a 1-based fish argv index (negative indexes count back from
	// the end) onto a posArgs offset.
	argvIndex := func(n int) (int, bool) {
		if len(posArgs) == 0 {
			return 0, false
		}
		if n < 0 {
			n = len(posArgs) + 1 + n
		}
		if n < 1 || n > len(posArgs) {
			return 0, false
		}
		return n - 1, true
	}
	argvAtoi := func(s string) (int, bool) {
		if s == "" || len(s) > 9 {
			return 0, false
		}
		v := 0
		for i := 0; i < len(s); i++ {
			v = v*10 + int(s[i]-'0')
		}
		return v, true
	}
	// parseArgvRef parses a fish argv reference starting at at (the index of the
	// 'a' in "argv"). braced reports whether the reference is wrapped in ${...};
	// dq reports whether the reference is expanded inside double quotes.
	parseArgvRef := func(at int, braced, dq bool) (string, int, bool) {
		if at+4 > len(sc) || sc[at:at+4] != "argv" {
			return "", at, false
		}
		p := at + 4
		if p < len(sc) {
			if c := sc[p]; (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
				return "", at, false
			}
		}
		if len(posArgs) == 0 {
			return "", at, false
		}
		var vals []string
		if p < len(sc) && sc[p] == '[' {
			q := p + 1
			lo, ok := func() (int, bool) {
				neg := q < len(sc) && sc[q] == '-'
				if neg {
					q++
				}
				start := q
				for q < len(sc) && sc[q] >= '0' && sc[q] <= '9' {
					q++
				}
				if q == start {
					return 0, false
				}
				v, ok := argvAtoi(sc[start:q])
				if !ok {
					return 0, false
				}
				if neg {
					v = -v
				}
				return v, true
			}()
			if !ok {
				return "", at, false
			}
			hi := lo
			hasHi := false
			hasDotDot := false
			if q+1 < len(sc) && sc[q] == '.' && sc[q+1] == '.' {
				hasDotDot = true
				q += 2
				start := q
				neg := q < len(sc) && sc[q] == '-'
				if neg {
					q++
				}
				for q < len(sc) && sc[q] >= '0' && sc[q] <= '9' {
					q++
				}
				if q > start {
					v, ok := argvAtoi(sc[start:q])
					if !ok {
						return "", at, false
					}
					if neg {
						v = -v
					}
					hi = v
					hasHi = true
				}
			}
			if q >= len(sc) || sc[q] != ']' {
				return "", at, false
			}
			q++
			if braced {
				if q >= len(sc) || sc[q] != '}' {
					return "", at, false
				}
				q++
			}
			p = q
			li, ok := argvIndex(lo)
			if !ok {
				return "", at, false
			}
			switch {
			case !hasDotDot:
				vals = []string{posArgs[li]}
			case !hasHi:
				vals = posArgs[li:]
			default:
				end := hi
				if end > len(posArgs) {
					end = len(posArgs)
				}
				hh, ok := argvIndex(end)
				if !ok || hh < li {
					return "", at, false
				}
				vals = posArgs[li : hh+1]
			}
		} else {
			if braced {
				if p >= len(sc) || sc[p] != '}' {
					return "", at, false
				}
				p++
			}
			vals = posArgs
		}
		return emit(vals, dq), p, true
	}
	expand := func(i int, dq bool) (string, int, bool) {
		if i+1 >= len(sc) {
			return "", i, false
		}
		n := sc[i+1]
		if isFish && strings.HasPrefix(sc[i+1:], "argv") {
			if rep, next, ok := parseArgvRef(i+1, false, dq); ok {
				return rep, next, true
			}
		}
		if n == '{' {
			j := i + 2
			start := j
			for j < len(sc) && sc[j] >= '0' && sc[j] <= '9' {
				j++
			}
			if j > start && j < len(sc) && sc[j] == '}' && j-start <= 9 {
				val := 0
				for k := start; k < j; k++ {
					val = val*10 + int(sc[k]-'0')
				}
				next := j + 1
				if val == 0 {
					if posixArg0 != "" {
						if dq {
							return escapeDQ(posixArg0), next, true
						}
						return joinShellQuotedPOSIX([]string{posixArg0}), next, true
					}
					return "", i, false
				}
				if val >= 1 && val <= len(posixArgs) {
					if dq {
						return escapeDQ(posixArgs[val-1]), next, true
					}
					return joinShellQuotedPOSIX([]string{posixArgs[val-1]}), next, true
				}
				return "", i, false
			}
			if j == start && i+3 < len(sc) && (sc[i+2] == '@' || sc[i+2] == '*') && sc[i+3] == '}' {
				if len(posArgs) > 0 {
					if dq {
						return escapeDQ(strings.Join(posArgs, " ")), i + 4, true
					}
					return allJoined, i + 4, true
				}
				return "", i, false
			}
			if isFish && j == start && j+4 <= len(sc) && sc[j:j+4] == "argv" {
				if rep, next, ok := parseArgvRef(j, true, dq); ok {
					return rep, next, true
				}
			}
			return "", i, false
		}
		if n == '@' || n == '*' {
			if len(posArgs) > 0 {
				if dq {
					return escapeDQ(strings.Join(posArgs, " ")), i + 2, true
				}
				return allJoined, i + 2, true
			}
			return "", i, false
		}
		if n >= '0' && n <= '9' {
			if i+2 < len(sc) && sc[i+2] >= '0' && sc[i+2] <= '9' {
				return "", i, false
			}
			val := int(n - '0')
			next := i + 2
			if val == 0 {
				if posixArg0 != "" {
					if dq {
						return escapeDQ(posixArg0), next, true
					}
					return joinShellQuotedPOSIX([]string{posixArg0}), next, true
				}
				return "", i, false
			}
			if val >= 1 && val <= len(posixArgs) {
				if dq {
					return escapeDQ(posixArgs[val-1]), next, true
				}
				return joinShellQuotedPOSIX([]string{posixArgs[val-1]}), next, true
			}
		}
		return "", i, false
	}
	var b strings.Builder
	b.Grow(len(sc) + 16)
	inSingle := false
	inDouble := false
	for i := 0; i < len(sc); {
		c := sc[i]
		if inSingle {
			if isFish && c == '\\' && i+1 < len(sc) {
				b.WriteByte(c)
				b.WriteByte(sc[i+1])
				i += 2
				continue
			}
			if c == '\'' {
				inSingle = false
			}
			b.WriteByte(c)
			i++
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				b.WriteByte(c)
				i++
				continue
			}
			if c == '\\' && i+1 < len(sc) {
				b.WriteByte(c)
				b.WriteByte(sc[i+1])
				i += 2
				continue
			}
			if c == '$' && i+1 < len(sc) && sc[i+1] == '(' {
				if next, inner, ok := scanCommandSubst(sc, i+1, isFish); ok {
					if expInner, changed := expandPositionalArgsForShellDepth(inner, arg0, posArgs, isFish, depth+1); changed {
						b.WriteString("$(" + expInner + ")")
					} else {
						b.WriteString("$(" + inner + ")")
					}
					i = next
					continue
				}
			}
			if c == '$' {
				if rep, next, ok := expand(i, true); ok {
					b.WriteString(rep)
					i = next
					continue
				}
			}
			b.WriteByte(c)
			i++
			continue
		}
		if c == '\\' && i+1 < len(sc) {
			b.WriteByte(c)
			b.WriteByte(sc[i+1])
			i += 2
			continue
		}
		if c == '#' && (i == 0 || strings.IndexByte(" \t\n\r;|&(){}", sc[i-1]) >= 0) {
			for i < len(sc) && sc[i] != '\n' {
				i++
			}
			if i < len(sc) {
				b.WriteByte('\n')
				i++
			}
			continue
		}
		if !isFish && c == '$' && i+1 < len(sc) && sc[i+1] == '\'' {
			j := i + 2
			for j < len(sc) {
				if sc[j] == '\\' && j+1 < len(sc) {
					j += 2
					continue
				}
				j++
				if sc[j-1] == '\'' {
					break
				}
			}
			if j > len(sc) {
				j = len(sc)
			}
			b.WriteString(sc[i:j])
			i = j
			continue
		}
		if c == '\'' {
			inSingle = true
			b.WriteByte(c)
			i++
			continue
		}
		if c == '"' {
			if len(posArgs) > 0 {
				if strings.HasPrefix(sc[i:], "\"$@\"") || strings.HasPrefix(sc[i:], "\"$*\"") {
					b.WriteString(allJoined)
					i += 4
					continue
				}
				if len(sc)-i >= 6 && (strings.HasPrefix(sc[i:], "\"${@}\"") || strings.HasPrefix(sc[i:], "\"${*}\"")) {
					b.WriteString(allJoined)
					i += 6
					continue
				}
			}
			inDouble = true
			b.WriteByte(c)
			i++
			continue
		}
		if c == '$' && i+1 < len(sc) && sc[i+1] == '(' {
			if next, inner, ok := scanCommandSubst(sc, i+1, isFish); ok {
				if expInner, changed := expandPositionalArgsForShellDepth(inner, arg0, posArgs, isFish, depth+1); changed {
					b.WriteString("$(" + expInner + ")")
				} else {
					b.WriteString("$(" + inner + ")")
				}
				i = next
				continue
			}
		}
		if c == '$' {
			if rep, next, ok := expand(i, false); ok {
				b.WriteString(rep)
				i = next
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	res := b.String()
	return res, res != sc
}

// expandPositionalArgsWithZeroInScript substitutes the shell positional
// parameters ($0, $1..$9, ${N}, $@, $*) inside a script payload.
func expandPositionalArgsWithZeroInScript(sc, arg0 string, posArgs []string) (string, bool) {
	return expandPositionalArgsForShell(sc, arg0, posArgs, false)
}

// expandPositionalArgsInScript substitutes the shell positional parameters
// ($1..$9, ${N}, $@, $*) inside a script payload with the tokens that follow
// it on the command line, so `sh -c 'rm -rf $1' / x` is analyzed as
// `sh -c 'rm -rf x' / x`. It reports whether anything changed.
func expandPositionalArgsInScript(sc string, posArgs []string) (string, bool) {
	return expandPositionalArgsWithZeroInScript(sc, "", posArgs)
}

func xargsBuildSynths(xTokens []string, xCmdIdx int, item string) (synths []string, isDestr, isFind, isExec, isRuntime bool, xChdirs []string) {
	if xCmdIdx < 0 || xCmdIdx >= len(xTokens) {
		return nil, false, false, false, false, nil
	}
	subIdx, _, xChdirs := scanWrapperPrefix(xTokens[xCmdIdx:])
	foundXargs := false
	for xi := xCmdIdx - 1; xi >= 0; xi-- {
		if normalizeCmdBase(xTokens[xi]) == "xargs" {
			foundXargs = true
			flagEnd := xargsSkipFlags(xTokens, xi+1)
			if flagEnd < xCmdIdx {
				_, _, preChdirs := scanWrapperPrefix(xTokens[flagEnd:])
				xChdirs = append(preChdirs, xChdirs...)
			}
			break
		}
	}
	if !foundXargs && xCmdIdx > 0 {
		_, _, preChdirs := scanWrapperPrefix(xTokens)
		xChdirs = append(preChdirs, xChdirs...)
	}
	delim, hasDelim := xargsCustomDelimiter(xTokens, xCmdIdx)
	var delimParts []string
	if hasDelim && delim != "" && strings.Contains(item, delim) {
		delimParts = strings.Split(item, delim)
		if strings.HasSuffix(item, delim) && len(delimParts) > 0 {
			delimParts = delimParts[:len(delimParts)-1]
		}
		filtered := make([]string, 0, len(delimParts))
		for _, p := range delimParts {
			if p != "" {
				filtered = append(filtered, p)
			}
		}
		delimParts = filtered
	}
	effIdx := xCmdIdx + subIdx
	if effIdx >= len(xTokens) {
		if subIdx > 0 {
			prefix := strings.TrimSpace(strings.Join(xTokens[xCmdIdx:], " "))
			synths = []string{item}
			if prefix != "" {
				synths = append([]string{prefix + " " + item}, synths...)
			}
			if len(delimParts) > 0 {
				joined := strings.Join(delimParts, " ")
				quoted := joinShellQuotedPOSIX(delimParts)
				if prefix != "" {
					synths = append([]string{prefix + " " + joined, prefix + " " + quoted}, synths...)
				}
				synths = append(synths, joined, quoted)
			}
			return synths, false, false, true, false, xChdirs
		}
		return nil, false, false, false, false, xChdirs
	}
	cmdTok := strings.TrimSpace(xTokens[effIdx])
	if cmdTok == "" {
		return nil, false, false, false, false, xChdirs
	}
	baseCmd := strings.TrimSpace(strings.Join(xTokens[xCmdIdx:], " "))
	base := strings.TrimSuffix(strings.TrimPrefix(pathBaseLower(cmdTok), "@"), ".exe")
	if _, isDel := deleteCommands[base]; isDel {
		isDestr = true
	}
	if _, isDestrCmd := destructiveCommands[base]; isDestrCmd {
		isDestr = true
	}
	if base == "unlink" || base == "shred" || base == "srm" || base == "wipe" {
		isDestr = true
	}
	if isShellInterpreter(cmdTok) || base == "eval" || isScriptRuntime(base) {
		isExec = true
	}
	if isScriptRuntime(base) {
		isRuntime = true
	}
	finalizeSynths := func(list []string) []string {
		xArg0 := xargsWrapperArgv0Prefix(xTokens, xCmdIdx)
		envPrefix := ""
		if xArg0 != "" {
			envPrefix = joinShellQuotedPOSIX([]string{"env", "-a", xArg0}) + " "
		}
		seen := map[string]bool{}
		uniq := make([]string, 0, len(list))
		for _, s := range list {
			if s == "" {
				continue
			}
			if !seen[s] {
				seen[s] = true
				uniq = append(uniq, s)
			}
			if envPrefix != "" && !strings.HasPrefix(s, envPrefix) && !seen[envPrefix+s] {
				seen[envPrefix+s] = true
				uniq = append(uniq, envPrefix+s)
			}
		}
		return uniq
	}
	placeholder := xargsReplacePlaceholder(xTokens, xCmdIdx)
	subToks := make([]string, len(xTokens[xCmdIdx:]))
	hasPlaceholder := false
	for i, t := range xTokens[xCmdIdx:] {
		if strings.Contains(t, placeholder) {
			hasPlaceholder = true
		}
		subToks[i] = strings.ReplaceAll(t, placeholder, item)
	}
	if base == "find" {
		isFind = true
		findToks := xTokens[effIdx:]
		isDestr = segmentHasRecursiveDelete(strings.Join(findToks, " "), findToks)
		wrapperPrefix := joinShellQuotedPOSIX(xTokens[xCmdIdx:effIdx])
		quotedItem := joinShellQuotedPOSIX([]string{item})
		rest := joinShellQuotedPOSIX(findToks[1:])
		cmdHead := cmdTok + " " + quotedItem
		if rest != "" {
			cmdHead += " " + rest
		}
		if wrapperPrefix != "" {
			cmdHead = wrapperPrefix + " " + cmdHead
		}
		synths = append(synths, cmdHead)
		if hasPlaceholder {
			synths = append(synths, joinShellQuotedPOSIX(subToks))
		}
		jointParts := delimParts
		if len(jointParts) == 0 {
			if strings.ContainsRune(item, '\x00') {
				for _, p := range strings.Split(item, "\x00") {
					p = strings.TrimSpace(p)
					if p == "" {
						continue
					}
					jointParts = append(jointParts, p)
					if len(jointParts) >= 64 {
						break
					}
				}
			} else if tokParts := tokenizeShellArgsWithEscapes(item, true); len(tokParts) > 1 {
				jointParts = append([]string(nil), tokParts...)
				if len(jointParts) > 64 {
					jointParts = jointParts[:64]
				}
			}
		}
		if len(jointParts) > 0 {
			limit := len(jointParts)
			if limit > 64 {
				limit = 64
			}
			jointToks := append([]string{cmdTok}, append(append([]string(nil), jointParts[:limit]...), findToks[1:]...)...)
			jointCmd := joinShellQuotedPOSIX(jointToks)
			if wrapperPrefix != "" {
				jointCmd = wrapperPrefix + " " + jointCmd
			}
			synths = append(synths, jointCmd)
			isDestr = isDestr || segmentHasRecursiveDelete(jointCmd, jointToks)
		}
		if len(delimParts) > 0 {
			limit := len(delimParts)
			if limit > 64 {
				limit = 64
			}
			for _, part := range delimParts[:limit] {
				synths = append(synths, joinShellQuotedPOSIX(subToks))
				delimCmdHead := cmdTok + " " + joinShellQuotedPOSIX([]string{part})
				delimRest := joinShellQuotedPOSIX(findToks[1:])
				if delimRest != "" {
					delimCmdHead += " " + delimRest
				}
				if wrapperPrefix != "" {
					delimCmdHead = wrapperPrefix + " " + delimCmdHead
				}
				synths = append(synths, delimCmdHead)
				if hasPlaceholder {
					pToks := append([]string(nil), xTokens[effIdx:]...)
					for i, pt := range pToks {
						if pt == placeholder {
							pToks[i] = part
						}
					}
					synths = append(synths, joinShellQuotedPOSIX(pToks))
				}
			}
		}
		return finalizeSynths(synths), isDestr, isFind, isExec, isRuntime, xChdirs
	}
	if hasPlaceholder {
		synths = append(synths, joinShellQuotedPOSIX(subToks))
		replaced := strings.ReplaceAll(baseCmd, placeholder, item)
		if replaced != baseCmd {
			synths = append(synths, replaced)
		}
		if !isExec {
			synths = append(synths, baseCmd+" "+item)
		}
		if len(delimParts) > 0 {
			n := len(delimParts)
			if n > 64 {
				n = 64
			}
			for _, part := range delimParts[:n] {
				sub := make([]string, 0, len(xTokens[xCmdIdx:]))
				for _, t := range xTokens[xCmdIdx:] {
					sub = append(sub, strings.ReplaceAll(t, placeholder, part))
				}
				synths = append(synths, joinShellQuotedPOSIX(sub))
				synths = append(synths, strings.ReplaceAll(baseCmd, placeholder, part))
			}
		}
		return finalizeSynths(synths), isDestr, isFind, isExec, isRuntime, xChdirs
	}
	synths = append(synths, joinShellQuotedPOSIX(append(append([]string(nil), xTokens[xCmdIdx:]...), item)))
	synths = append(synths, baseCmd+" "+item)
	if len(delimParts) > 0 {
		synths = append(synths, joinShellQuotedPOSIX(append(append([]string(nil), xTokens[xCmdIdx:]...), delimParts...)))
		synths = append(synths, baseCmd+" "+strings.Join(delimParts, " "))
		if base == "env" || isExec {
			isExec = true
			synths = append(synths, strings.Join(delimParts, " "), joinShellQuotedPOSIX(delimParts))
		}
		n := len(delimParts)
		if n > 64 {
			n = 64
		}
		for _, part := range delimParts[:n] {
			baseSliceCopy := append([]string(nil), xTokens[xCmdIdx:]...)
			synths = append(synths, joinShellQuotedPOSIX(append(baseSliceCopy, part)))
			synths = append(synths, baseCmd+" "+part)
		}
	}
	return finalizeSynths(synths), isDestr, isFind, isExec, isRuntime, xChdirs
}

func unquoteXargsInputs(text string) []string {
	if strings.ContainsRune(text, '\x00') {
		text = strings.ReplaceAll(text, "\x00", "\n")
	}
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		toks := tokenizeShellArgsWithEscapes(line, true)
		if len(toks) == 1 {
			add(toks[0])
			if toks[0] != line {
				add(line)
			}
			continue
		}
		for _, t := range toks {
			add(t)
		}
		add(line)
	}
	return out
}

func segmentTargetsPowerShell(seg string) bool {
	return segmentTargetsPowerShellDepth(seg, 0)
}

func segmentTargetsPowerShellDepth(seg string, depth int) bool {
	if depth > 4 {
		return false
	}
	tokens := tokenizeShellArgsWithEscapes(replaceProcSubsWithPlaceholder(stripSegmentRedirectionsMode(seg, false), "/dev/null"), false)
	if len(tokens) == 0 {
		return false
	}
	cmdIdx, wrappers, _ := scanWrapperPrefix(tokens)
	if cmdIdx < 0 || cmdIdx >= len(tokens) {
		return false
	}
	cmdTok := strings.TrimSuffix(pathBaseLower(tokens[cmdIdx]), ".exe")
	if isPowerShellInterpreter(cmdTok) || cmdTok == "start-process" || cmdTok == "saps" {
		return true
	}
	if wrappers["env"] || cmdTok == "env" {
		for _, payload := range envAttachedSplitArgs(tokens) {
			if segmentTargetsPowerShellDepth(payload, depth+1) {
				return true
			}
		}
	}
	if cmdTok == "xargs" {
		k := xargsSkipFlags(tokens, cmdIdx+1)
		if k < len(tokens) {
			return segmentTargetsPowerShellDepth(joinShellQuotedPOSIX(tokens[k:]), depth+1)
		}
	}
	return false
}

func outerTargetsPowerShell(stripped string) bool {
	outPS, outPSOv := extractOutputProcessSubPayloadsChecked(stripped)
	if outPSOv {
		return true
	}
	for _, sink := range outPS {
		if outerTargetsPowerShell(sink) {
			return true
		}
	}
	for _, seg := range splitCommandSegmentsWithEscapes(stripped, runtime.GOOS != "windows") {
		if segmentTargetsPowerShell(seg) {
			return true
		}
	}
	return false
}

// outerHasScriptRuntime reports whether a bare shell sink segment hands its
// payload to a script runtime, shell interpreter, eval, or exec.
func outerHasScriptRuntime(stripped string) bool {
	outPS, outPSOv := extractOutputProcessSubPayloadsChecked(stripped)
	if outPSOv {
		return true
	}
	for _, sink := range outPS {
		if outerHasScriptRuntime(sink) {
			return true
		}
	}
	for _, seg := range splitCommandSegmentsWithEscapes(stripped, runtime.GOOS != "windows") {
		tokens := tokenizeShellArgsWithEscapes(seg, segmentUsesPOSIX(seg, runtime.GOOS != "windows"))
		if len(tokens) == 0 {
			continue
		}
		cmdIdx, wrappers, _ := scanWrapperPrefix(tokens)
		if cmdIdx >= 0 && cmdIdx < len(tokens) {
			cmd := strings.TrimSuffix(pathBaseLower(tokens[cmdIdx]), ".exe")
			if isScriptRuntime(cmd) || isShellInterpreter(cmd) || cmd == "eval" || cmd == "exec" {
				return true
			}
		}
		if wrappers["env"] || (cmdIdx >= 0 && cmdIdx < len(tokens) && strings.TrimSuffix(pathBaseLower(tokens[cmdIdx]), ".exe") == "env") {
			for _, payload := range envAttachedSplitArgs(tokens) {
				if outerHasScriptRuntime(payload) {
					return true
				}
			}
		}
		if xCmdIdx, xTokens, xOk := xargsSinkCommand(seg, segmentUsesPOSIX(seg, runtime.GOOS != "windows")); xOk {
			if xCmdIdx >= 0 && xCmdIdx < len(xTokens) && isScriptRuntime(xTokens[xCmdIdx]) {
				return true
			}
		}
	}
	return false
}

func processSubIsSink(sink string) processSubSinkInfo {
	var info processSubSinkInfo
	for _, seg := range splitCommandSegmentsWithEscapes(sink, true) {
		segArgs := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(seg, true), true)
		if len(segArgs) == 0 {
			continue
		}
		_, _, chs := scanWrapperPrefix(segArgs)
		info.chdirs = append(info.chdirs, chs...)
		info.chdirs = append(info.chdirs, extractChdirDirsFromTokens(segArgs)...)
		info.chdirs = append(info.chdirs, extractShellSinkChdirs(seg, true)...)
		if runtime.GOOS == "windows" || strings.Contains(seg, ":\\") {
			segArgsNP := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(seg, false), false)
			if len(segArgsNP) > 0 {
				_, _, chsNP := scanWrapperPrefix(segArgsNP)
				info.chdirs = append(info.chdirs, chsNP...)
				info.chdirs = append(info.chdirs, extractChdirDirsFromTokens(segArgsNP)...)
			}
			info.chdirs = append(info.chdirs, extractShellSinkChdirs(seg, false)...)
		}
		if segmentTargetsPowerShell(seg) {
			info.hasPS = true
		}
		if bareShellSinkWithEscapes(seg, true) {
			info.isExec = true
		}
		if outerHasScriptRuntime(seg) {
			info.hasRuntime = true
		}
		xsinks := []inlineXargsSink{}
		if xi, xt, ok := xargsSinkCommand(seg, true); ok {
			xsinks = append(xsinks, inlineXargsSink{cmdIdx: xi, tokens: xt})
		}
		inlineSinks, _ := extractInlineXargsSinks(seg, true)
		xsinks = append(xsinks, inlineSinks...)
		for _, xs := range xsinks {
			info.xargsTargets = append(info.xargsTargets, xargsSinkTarget{cmdIdx: xs.cmdIdx, tokens: xs.tokens})
			if xs.cmdIdx >= 0 && xs.cmdIdx < len(xs.tokens) {
				xBase := strings.TrimSuffix(pathBaseLower(xs.tokens[xs.cmdIdx]), ".exe")
				if xBase == "pcapsule" {
					info.xIsPcapsule = true
				}
				if isShellInterpreter(xs.tokens[xs.cmdIdx]) || xBase == "eval" || isScriptRuntime(xBase) {
					info.isExec = true
				}
				if isScriptRuntime(xBase) {
					info.hasRuntime = true
				}
			}
		}
	}
	return info
}

func extractChdirDirsFromTokens(tokens []string) []string {
	var dirs []string
	for k := 0; k < len(tokens); k++ {
		tok := strings.TrimSpace(tokens[k])
		if tok == "" {
			continue
		}
		tok = strings.Trim(tok, " \t\r\n`\"'")
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)
		attached := strings.TrimLeft(lower, "@")
		rawNoAt := strings.TrimLeft(tok, "@")
		if attached == "cd/d" || attached == "chdir/d" {
			sawDoubleDash := false
			for idx := k + 1; idx < len(tokens); idx++ {
				t := strings.TrimSpace(tokens[idx])
				if t == "" {
					continue
				}
				l := strings.ToLower(t)
				if l == "--" {
					sawDoubleDash = true
					continue
				}
				if !sawDoubleDash && (strings.HasPrefix(l, "-") || t == "(") {
					continue
				}
				dirs = append(dirs, strings.Trim(t, " \t\r\n`\"'"))
				k = idx
				break
			}
			continue
		}
		if strings.HasPrefix(attached, "cd/d:") || strings.HasPrefix(attached, "chdir/d:") {
			if strings.HasPrefix(attached, "cd/d:") {
				if val := strings.Trim(strings.TrimSpace(attached[len("cd/d:"):]), " \t\r\n`\"'"); val != "" {
					dirs = append(dirs, val)
				}
			} else {
				if val := strings.Trim(strings.TrimSpace(attached[len("chdir/d:"):]), " \t\r\n`\"'"); val != "" {
					dirs = append(dirs, val)
				}
			}
			continue
		}
		if strings.HasPrefix(attached, "cd/d") || strings.HasPrefix(attached, "chdir/d") {
			var rest string
			if strings.HasPrefix(attached, "cd/d") {
				rest = attached[len("cd/d"):]
			} else {
				rest = attached[len("chdir/d"):]
			}
			if rest != "" {
				if val := strings.Trim(rest, " \t\r\n`\"'"); val != "" {
					dirs = append(dirs, val)
				}
			}
			continue
		}
		// H9: attached relative/root forms for `cd`, `chdir` and `pushd`
		// (`cd..`, `cd.\sub`, `cd../..`, `cd\dir`, `cd/dir`, `pushd\dir`, ...).
		// The `cd/d` and `chdir/d` spellings are handled above, so only the
		// separator forms are considered here.
		for _, prefix := range []string{"cd", "chdir", "pushd"} {
			if !strings.HasPrefix(attached, prefix) {
				continue
			}
			rest := rawNoAt[len(prefix):]
			if rest == "" {
				break
			}
			if rest[0] != '.' && rest[0] != '\\' && rest[0] != '/' {
				continue
			}
			if rest[0] == '.' {
				if len(rest) == 1 || rest[1] == '.' || rest[1] == '\\' || rest[1] == '/' {
					if val := strings.Trim(strings.TrimSpace(rest), " \t\r\n`\"'"); val != "" {
						dirs = append(dirs, val)
					}
				}
				break
			}
			if rest[0] == '/' && (strings.EqualFold(rest, "/d") || strings.HasPrefix(strings.ToLower(rest), "/d:") || strings.HasPrefix(strings.ToLower(rest), "/d=")) {
				continue
			}
			if val := strings.Trim(strings.TrimSpace(rest), " \t\r\n`\"'"); val != "" {
				dirs = append(dirs, val)
			}
			break
		}
		base := normalizeCmdBase(tok)
		if base != "cd" && base != "chdir" && base != "pushd" && base != "set-location" && base != "sl" && base != "push-location" {
			continue
		}
		sawDoubleDash := false
		hadDashS := false
		splitPathDepth := 0
		inParenArg := false
		for idx := k + 1; idx < len(tokens); idx++ {
			t := strings.TrimSpace(tokens[idx])
			if t == "" {
				continue
			}
			lowerArg := strings.ToLower(t)
			if sep := strings.IndexAny(lowerArg, ":="); sep >= 0 {
				flagName := lowerArg[:sep]
				if (len(flagName) >= 3 && (strings.HasPrefix("-path", flagName) ||
					strings.HasPrefix("-literalpath", flagName) ||
					strings.HasPrefix("-pspath", flagName))) || flagName == "-lp" {
					val := strings.Trim(strings.TrimSpace(t[sep+1:]), "\"'")
					if val != "" {
						dirs = append(dirs, val)
					}
					continue
				}
			}
			if (base == "push-location" || base == "set-location" || base == "sl") &&
				(lowerArg == "-sn" || (len(lowerArg) >= 2 && strings.HasPrefix("-stackname", lowerArg))) {
				idx++
				continue
			}
			if (base == "cd" || base == "chdir" || base == "pushd") &&
				(lowerArg == "-sn" || (len(lowerArg) >= 3 && strings.HasPrefix("-stackname", lowerArg))) {
				idx++
				continue
			}
			if (base == "cd" || base == "chdir" || base == "pushd") && lowerArg == "-s" {
				hadDashS = true
				continue
			}
			if !strings.ContainsAny(lowerArg, ":=") &&
				(lowerArg == "-ea" || lowerArg == "-ev" || lowerArg == "-wa" || lowerArg == "-wv" ||
					lowerArg == "-ia" || lowerArg == "-iv" || lowerArg == "-ov" || lowerArg == "-ob" ||
					lowerArg == "-pv" || lowerArg == "-prog" ||
					(len(lowerArg) >= 3 && (strings.HasPrefix("-erroraction", lowerArg) ||
						strings.HasPrefix("-errorvariable", lowerArg) ||
						strings.HasPrefix("-warningaction", lowerArg) ||
						strings.HasPrefix("-warningvariable", lowerArg) ||
						strings.HasPrefix("-informationaction", lowerArg) ||
						strings.HasPrefix("-informationvariable", lowerArg) ||
						strings.HasPrefix("-outvariable", lowerArg) ||
						strings.HasPrefix("-outbuffer", lowerArg) ||
						strings.HasPrefix("-pipelinevariable", lowerArg) ||
						strings.HasPrefix("-progressaction", lowerArg)))) {
				idx++
				continue
			}
			if lowerArg == "/d" {
				continue
			}
			if lowerArg == "--" {
				sawDoubleDash = true
				continue
			}
			if !sawDoubleDash && strings.HasPrefix(lowerArg, "-") {
				continue
			}
			if t == "(" {
				inParenArg = true
				continue
			}
			subCmd := normalizeCmdBase(strings.TrimLeft(t, "($@"))
			if subCmd == "join-path" {
				if expr, endIdx := extractPSDirExpr(tokens, idx); expr != "" {
					resolved := expr
					if splitPathDepth > 0 {
						if resolved == "." {
							resolved = strings.TrimRight(strings.Repeat("../", splitPathDepth), "/")
						} else {
							resolved = strings.TrimRight(resolved, "\\/") + "/" + strings.TrimRight(strings.Repeat("../", splitPathDepth), "/")
						}
					}
					dirs = append(dirs, resolved)
					idx = endIdx
					if (hadDashS && (base == "cd" || base == "chdir" || base == "pushd") && len(dirs) < 2) || inParenArg {
						continue
					}
					k = idx
					break
				}
			}
			if subCmd == "split-path" {
				splitPathDepth++
				continue
			}
			if inParenArg && (subCmd == "echo" || subCmd == "write-output") {
				continue
			}
			if t == "@(" || t == "$(" || t == "@" {
				continue
			}
			if isPSPathCmdletWrapper(t) {
				continue
			}
			for idx+1 < len(tokens) {
				nxt := strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				if !strings.HasPrefix(nxt, ".parent") && !strings.HasPrefix(nxt, ".psparentpath") {
					break
				}
				t += strings.TrimSpace(tokens[idx+1])
				idx++
			}
			cleaned := cleanChdirDirToken(t)
			if cleaned == "" {
				continue
			}
			locBase := normalizeCmdBase(strings.TrimLeft(t, "($@"))
			if locBase == "get-location" || locBase == "gl" || locBase == "pwd" {
				cleaned = "."
			}
			if splitPathDepth > 0 && cleaned != "" {
				if cleaned == "." {
					cleaned = strings.TrimRight(strings.Repeat("../", splitPathDepth), "/")
				} else {
					cleaned = strings.TrimRight(cleaned, "\\/") + "/" + strings.TrimRight(strings.Repeat("../", splitPathDepth), "/")
				}
			}
			dirs = append(dirs, cleaned)
			if (hadDashS && (base == "cd" || base == "chdir" || base == "pushd") && len(dirs) < 2) || inParenArg {
				continue
			}
			k = idx
			break
		}
	}
	return dirs
}

// isPSPathCmdletWrapper reports whether tok names a PowerShell path-resolving
// cmdlet, optionally wrapped in a subexpression opener such as `(`, `$(` or
// `@(`. Such wrappers never contribute a directory of their own.
func isPSPathCmdletWrapper(tok string) bool {
	s := strings.TrimSpace(tok)
	if strings.HasPrefix(s, "$(") || strings.HasPrefix(s, "@(") {
		s = s[2:]
	}
	s = strings.TrimLeft(s, "(")
	switch normalizeCmdBase(s) {
	case "resolve-path", "rvpa", "convert-path", "cvpa", "get-item", "gi":
		return true
	}
	return false
}

// cleanChdirDirToken strips subexpression and brace-block punctuation that can
// surround a directory token without changing the directory it names. It also
// folds PowerShell property chains such as `(Get-Location).parent` and simple
// cmdlet pipelines such as `Resolve-Path .` into the directory they name.
// Recursion is bounded so malformed input cannot loop forever.
func cleanChdirDirToken(tok string) string {
	return cleanChdirDirTokenDepth(tok, 0)
}

func cleanChdirDirTokenDepth(tok string, depth int) (res string) {
	s := strings.Trim(strings.TrimSpace(tok), " \t\r\n`\"'")
	if depth > 4 {
		return s
	}
	// Peel trailing PowerShell property suffixes after a closing paren,
	// e.g. `(Get-Item .).Parent.FullName`, tracking parent steps.
	outerParentSteps := 0
	if rIdx := strings.LastIndex(s, ")"); rIdx >= 0 && rIdx+1 < len(s) {
		if nextPos, outerSteps, matched := consumePSPropSuffixChain(s, rIdx+1); matched && strings.TrimSpace(s[nextPos:]) == "" {
			outerParentSteps = outerSteps
			s = strings.TrimSpace(s[:rIdx+1])
		}
	}
	if outerParentSteps > 0 {
		defer func() { res = psStepParent(res, outerParentSteps) }()
	}
	for {
		var openerLen int
		if strings.HasPrefix(s, "$(") || strings.HasPrefix(s, "@(") {
			openerLen = 2
		} else if strings.HasPrefix(s, "(") {
			openerLen = 1
		} else {
			break
		}
		depth := 0
		var inSingle, inDouble bool
		closedAt := -1
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case inSingle:
				if c == '\'' {
					inSingle = false
				}
			case inDouble:
				if c == '"' {
					inDouble = false
				}
			case c == '\'':
				inSingle = true
			case c == '"':
				inDouble = true
			case c == '(':
				depth++
			case c == ')':
				depth--
				if depth == 0 {
					closedAt = i
				}
			}
			if closedAt >= 0 {
				break
			}
		}
		if closedAt == len(s)-1 {
			s = strings.TrimSpace(s[openerLen : len(s)-1])
			continue
		}
		break
	}
	// Handle top-level pipelines, e.g. `(Get-Location | Split-Path)`.
	if strings.Contains(s, "|") {
		stages := splitTopLevelPipes(s)
		if len(stages) > 1 {
			stage0 := strings.TrimSpace(stages[0])
			cur := cleanChdirDirTokenDepth(stage0, depth+1)
			if cur == "" {
				if b := normalizeCmdBase(strings.Trim(stage0, "()")); b == "get-location" || b == "gl" || b == "pwd" {
					cur = "."
				}
			}
			for _, st := range stages[1:] {
				stTrim := strings.TrimSpace(st)
				stToks := tokenizeShellArgsWithEscapes(strings.Trim(stTrim, "()"), false)
				if len(stToks) == 0 {
					continue
				}
				base := normalizeCmdBase(stToks[0])
				switch base {
				case "split-path":
					leaf := false
					for _, ft := range stToks[1:] {
						f := strings.ToLower(strings.TrimSpace(ft))
						if idx := strings.IndexAny(f, ":="); idx >= 0 {
							f = f[:idx]
						}
						for _, lf := range []string{"-leaf", "-leafbase", "-extension", "-qualifier", "-isabsolute"} {
							if len(f) >= 3 && len(f) <= len(lf) && lf[:len(f)] == f {
								leaf = true
							}
						}
					}
					if !leaf {
						cur = psStepParent(cur, 1)
					}
				case "foreach-object", "foreach", "%", "select-object", "select":
					if next := extractPSPipeSourceInputs([]string{"Get-Item " + cur, stTrim}); len(next) > 0 && next[0] != "" {
						cur = next[0]
					} else if n := strings.Count(strings.ToLower(stTrim), ".parent") + strings.Count(strings.ToLower(stTrim), ".psparentpath"); n > 0 {
						cur = psStepParent(cur, n)
					}
				case "resolve-path", "rvpa", "convert-path", "cvpa":
					// keep cur
				}
			}
			return cur
		}
	}
	lower := strings.ToLower(s)
	parentCount := strings.Count(lower, ".parent") + strings.Count(lower, ".psparentpath")
	if parentCount > 0 {
		pIdx := len(s)
		if idx := strings.Index(lower, ".parent"); idx >= 0 && idx < pIdx {
			pIdx = idx
		}
		if idx := strings.Index(lower, ".psparentpath"); idx >= 0 && idx < pIdx {
			pIdx = idx
		}
		prefix := strings.TrimSpace(s[:pIdx])
		cleaned := strings.TrimRight(cleanChdirDirTokenDepth(prefix, depth+1), "}")
		cleaned = strings.TrimRight(cleaned, ")")
		if cleaned == "" || cleaned == "." {
			return strings.TrimRight(strings.Repeat("../", parentCount), "/")
		}
		return strings.TrimRight(cleaned, "\\/") + "/" + strings.TrimRight(strings.Repeat("../", parentCount), "/")
	}
	if !strings.Contains(s, "|") {
		lowerProp := strings.ToLower(s)
		propIdx := -1
		for _, prop := range []string{").path", ").pspath", ").providerpath", ").fullname"} {
			if idx := strings.Index(lowerProp, prop); idx >= 0 && (propIdx < 0 || idx < propIdx) {
				propIdx = idx
			}
		}
		if propIdx >= 0 {
			s = s[:propIdx]
		}
	}
	if !strings.ContainsRune(s, '{') {
		s = strings.TrimRight(s, "}")
	}
	if !strings.ContainsRune(s, '(') {
		s = strings.TrimRight(s, ")")
	}
	s = strings.Trim(strings.TrimSpace(s), " \t\r\n`\"'")
	if !strings.ContainsAny(s, " \t") {
		if base := normalizeCmdBase(strings.TrimRight(s, ")")); base == "get-location" || base == "gl" || base == "pwd" {
			return "."
		}
		return s
	}
	var out string
	splitPathDepth := 0
	inJoinPath := false
	var joinPathParts []string
	var joinChildParts []string
	var joinPosParts []string
	pendingJoinFlag := "" // "path", "child", or ""
	appendJoinPart := func(p string) {
		switch pendingJoinFlag {
		case "path":
			joinPathParts = append(joinPathParts, p)
		case "child":
			joinChildParts = append(joinChildParts, p)
		default:
			joinPosParts = append(joinPosParts, p)
		}
		pendingJoinFlag = ""
	}
	toks := tokenizeShellArgsWithEscapes(s, false)
	for ti, it := range toks {
		t := strings.TrimSpace(it)
		if inJoinPath {
			lowT := strings.ToLower(t)
			if strings.HasPrefix(lowT, "-") {
				if sep := strings.IndexAny(lowT, ":="); sep > 0 {
					flag := strings.TrimLeft(lowT[:sep], "-")
					val := strings.TrimSpace(t[sep+1:])
					if val != "" {
						if cleaned := cleanChdirDirTokenDepth(val, depth+1); cleaned != "" {
							if len(flag) >= 2 && strings.HasPrefix("path", flag) {
								joinPathParts = append(joinPathParts, cleaned)
							} else if len(flag) >= 2 && (strings.HasPrefix("childpath", flag) || strings.HasPrefix("additionalchildpath", flag)) {
								joinChildParts = append(joinChildParts, cleaned)
							}
						}
					}
					pendingJoinFlag = ""
					continue
				}
				flag := strings.TrimLeft(lowT, "-")
				if len(flag) >= 2 && strings.HasPrefix("path", flag) {
					pendingJoinFlag = "path"
				} else if len(flag) >= 2 && (strings.HasPrefix("childpath", flag) || strings.HasPrefix("additionalchildpath", flag)) {
					pendingJoinFlag = "child"
				} else {
					pendingJoinFlag = ""
				}
				continue
			}
			if t == "" {
				continue
			}
			if t == "(" || t == "@(" || t == "$(" || t == "@" {
				continue
			}
			innerCmd := normalizeCmdBase(strings.TrimRight(strings.TrimLeft(t, "($@"), ")"))
			switch innerCmd {
			case "resolve-path", "rvpa", "convert-path", "cvpa", "get-item", "gi", "echo", "write-output":
				continue
			case "split-path":
				splitPathDepth++
				continue
			case "get-location", "gl", "pwd":
				appendJoinPart(".")
				continue
			default:
				if cleaned := cleanChdirDirTokenDepth(t, depth+1); cleaned != "" {
					appendJoinPart(cleaned)
				}
				continue
			}
		}
		if t == "" || strings.HasPrefix(t, "-") {
			continue
		}
		if t == "(" || t == "@(" || t == "$(" || t == "@" {
			continue
		}
		cmdT := normalizeCmdBase(strings.TrimRight(strings.TrimLeft(t, "($@"), ")"))
		switch cmdT {
		case "resolve-path", "rvpa", "convert-path", "cvpa", "get-item", "gi":
			continue
		case "join-path":
			inJoinPath = true
			continue
		case "get-location", "gl", "pwd":
			if splitPathDepth > 0 {
				return strings.TrimRight(strings.Repeat("../", splitPathDepth), "/")
			}
			out = "."
			continue
		case "split-path":
			leaf := false
			for _, ft := range toks[ti+1:] {
				f := strings.ToLower(strings.TrimSpace(ft))
				if !strings.HasPrefix(f, "-") {
					break
				}
				if idx := strings.IndexAny(f, ":="); idx >= 0 {
					f = f[:idx]
				}
				for _, lf := range []string{"-leaf", "-leafbase", "-extension", "-qualifier", "-isabsolute"} {
					if len(f) >= 3 && len(f) <= len(lf) && lf[:len(f)] == f {
						leaf = true
					}
				}
			}
			if leaf {
				continue
			}
			if out != "" {
				out = psStepParent(out, 1)
			} else {
				splitPathDepth++
			}
			continue
		case "foreach-object", "foreach", "%", "select-object", "select":
			if out != "" {
				if next := extractPSPipeSourceInputs([]string{"Get-Item " + out, t}); len(next) > 0 && next[0] != "" {
					out = next[0]
				} else if n := strings.Count(strings.ToLower(t), ".parent") + strings.Count(strings.ToLower(t), ".psparentpath"); n > 0 {
					out = psStepParent(out, n)
				}
			}
			continue
		}
		if strings.HasPrefix(t, "{") {
			lowIt := strings.ToLower(t)
			if n := strings.Count(lowIt, ".parent") + strings.Count(lowIt, ".psparentpath"); n > 0 && out != "" {
				out = psStepParent(out, n)
				continue
			}
		}
		parentRepeat := strings.TrimRight(strings.Repeat("../", splitPathDepth), "/")
		cleaned := cleanChdirDirTokenDepth(t, depth+1)
		if splitPathDepth > 0 {
			if cleaned == "" || cleaned == "." {
				return parentRepeat
			}
			cleaned = cleaned + "/" + parentRepeat
		}
		if cleaned == "" {
			continue
		}
		out = cleaned
	}
	ordered := make([]string, 0, len(joinPathParts)+len(joinPosParts)+len(joinChildParts))
	ordered = append(ordered, joinPathParts...)
	ordered = append(ordered, joinPosParts...)
	ordered = append(ordered, joinChildParts...)
	if inJoinPath && len(ordered) > 0 {
		joined := filepath.ToSlash(filepath.Clean(strings.Join(ordered, "/")))
		if splitPathDepth > 0 {
			joined = psStepParent(joined, splitPathDepth)
		}
		if joined != "" {
			return joined
		}
	}
	if out != "" {
		return out
	}
	if splitPathDepth > 0 {
		return strings.TrimRight(strings.Repeat("../", splitPathDepth), "/")
	}
	return s
}

func extractPSDirExpr(tokens []string, start int) (string, int) {
	if start < 0 || start >= len(tokens) {
		return "", start - 1
	}
	first := strings.TrimSpace(tokens[start])
	end := start
	if strings.HasPrefix(first, "(") || strings.HasPrefix(first, "$(") || strings.HasPrefix(first, "@(") {
		balEnd := start
		depth := 0
		for i := 0; i < len(first); i++ {
			switch first[i] {
			case '(':
				depth++
			case ')':
				depth--
			}
		}
		for depth > 0 && balEnd < len(tokens)-1 {
			balEnd++
			for i := 0; i < len(tokens[balEnd]); i++ {
				switch tokens[balEnd][i] {
				case '(':
					depth++
				case ')':
					depth--
				}
			}
		}
		if depth == 0 {
			for balEnd+1 < len(tokens) {
				nxt := strings.ToLower(strings.TrimSpace(tokens[balEnd+1]))
				if strings.HasPrefix(nxt, ".parent") || strings.HasPrefix(nxt, ".psparentpath") || nxt == ".fullname" {
					balEnd++
					continue
				}
				break
			}
			if expr := cleanChdirDirToken(strings.Join(tokens[start:balEnd+1], " ")); expr != "" {
				return expr, balEnd
			}
		}
	}
	sawCmdlet := false
	gotValue := false
scan:
	for i := start; i < len(tokens); i++ {
		tok := strings.TrimSpace(tokens[i])
		if tok == "(" {
			end = i
			continue
		}
		cmdT := normalizeCmdBase(strings.TrimRight(strings.TrimLeft(tok, "($@"), ")"))
		switch cmdT {
		case "split-path", "resolve-path", "rvpa", "convert-path", "cvpa", "get-item", "gi", "join-path", "echo", "write-output", "get-location", "gl", "pwd", "foreach-object", "foreach", "%", "select-object", "select":
			sawCmdlet = true
			end = i
			continue
		}
		if strings.HasPrefix(tok, "{") {
			sawCmdlet = true
			braceDepth := 0
			for j := i; j < len(tokens); j++ {
				for _, c := range tokens[j] {
					if c == '{' {
						braceDepth++
					} else if c == '}' {
						braceDepth--
					}
				}
				end = j
				if braceDepth <= 0 {
					break
				}
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			flag := strings.ToLower(tok)
			hasAssign := strings.ContainsAny(flag, ":=")
			if idx := strings.IndexAny(flag, ":="); idx >= 0 {
				flag = flag[:idx]
			}
			if !sawCmdlet {
				break scan
			}
			switch flag {
			case "-parent", "-leaf", "-qualifier", "-noqualifier", "-resolve", "-path", "-literalpath", "-lp", "-pa", "-lit", "-childpath", "-force", "-expandproperty", "-expand", "-exp", "-property", "-prop":
				end = i
				switch flag {
				case "-expandproperty", "-expand", "-exp", "-property", "-prop":
					if !hasAssign && i+1 < len(tokens) {
						end = i + 1
						i++
					}
				}
				continue
			}
			break scan
		}
		end = i
		gotValue = true
		break scan
	}
	if gotValue || end >= start {
		for end+1 < len(tokens) {
			nxt := strings.ToLower(strings.TrimSpace(tokens[end+1]))
			if strings.HasPrefix(nxt, ".parent") || strings.HasPrefix(nxt, ".psparentpath") || nxt == ".fullname" {
				end++
				continue
			}
			break
		}
	}
	return cleanChdirDirToken(strings.Join(tokens[start:end+1], " ")), end
}

// extractUnclosedBraceTails returns the trailing payload of every `{` opened in
// segment but never closed, so CWD changes inside an unclosed brace block are
// still tracked when the block is split across `;`-separated segments.
func extractUnclosedBraceTails(segment string) []string {
	var tails []string
	var stack []int
	inSingle := false
	inDouble := false
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if c == '`' || (c == '\\' && i+1 < len(segment) &&
			(segment[i+1] == '\'' || segment[i+1] == '"' || segment[i+1] == '\\')) {
			i++
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '{':
			stack = append(stack, i)
		case '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	for _, openIdx := range stack {
		tails = append(tails, segment[openIdx+1:])
	}
	return tails
}

func extractShellSinkChdirs(segment string, posixEscapes bool) []string {
	return extractShellSinkChdirsDepth(segment, posixEscapes, 0)
}

// shellOptInfo describes a single interpreter option token.
type shellOptInfo struct {
	name        string
	attached    string
	hasAttached bool
	takesNext   bool
	workDir     bool
}

// parseShellOpt splits an (already lower-cased) interpreter option into its
// flag name plus any value attached with `:` or `=`, and reports whether the
// flag consumes the following token as its value. It covers the POSIX shell
// value-taking flags and the PowerShell value-taking parameters. isPS reports
// whether the interpreter is PowerShell, so PowerShell-only parameters are not
// mistaken for POSIX short options.
func parseShellOpt(opt string, isPS bool) shellOptInfo {
	info := shellOptInfo{name: opt}
	if i := strings.IndexAny(opt, ":="); i >= 0 {
		info.name = opt[:i]
		info.attached = opt[i+1:]
		info.hasAttached = true
	}
	switch info.name {
	case "-o", "+o", "--rcfile", "--init-file":
		info.takesNext = !info.hasAttached
	}
	if isPS {
		switch info.name {
		case "-executionpolicy", "-ep", "-windowstyle", "-w",
			"-configurationname", "-config", "-inputformat", "-if",
			"-outputformat", "-of", "-settingsfile", "-psconsolefile":
			info.takesNext = !info.hasAttached
		case "-workingdirectory", "-wd":
			info.takesNext = !info.hasAttached
			info.workDir = true
		case "-v", "-version", "-custompipename":
			info.takesNext = !info.hasAttached
		case "-nologo", "-nol", "-noexit", "-noe", "-noprofile", "-nop", "-noninteractive", "-noni", "-sta", "-mta", "-login", "-l":
			return info
		}
		if !info.hasAttached && !strings.HasPrefix(info.name, "--") {
			for _, long := range []string{"-nologo", "-noexit", "-noprofile"} {
				if len(info.name) >= 4 && len(info.name) < len(long) && strings.HasPrefix(long, info.name) {
					return info
				}
			}
			if len(info.name) >= 5 && len(info.name) < len("-noninteractive") && strings.HasPrefix("-noninteractive", info.name) {
				return info
			}
		}
	}
	if isPS && !info.takesNext && !info.hasAttached && len(info.name) >= 3 {
		for _, long := range []string{"-executionpolicy", "-windowstyle", "-workingdirectory",
			"-configurationname", "-inputformat", "-outputformat", "-settingsfile", "-command", "-version", "-custompipename", "-psconsolefile"} {
			if len(info.name) < len(long) && strings.HasPrefix(long, info.name) {
				info.takesNext = true
				info.workDir = long == "-workingdirectory"
				break
			}
		}
	}
	if !isPS && !info.takesNext && len(info.name) >= 2 && (strings.HasPrefix(info.name, "-") || strings.HasPrefix(info.name, "+")) &&
		(info.name[len(info.name)-1] == 'o' || info.name[len(info.name)-1] == 'O') {
		bundled := true
		for i := 1; i < len(info.name); i++ {
			if !strings.ContainsRune("abcdefghiklmnprstuvwxzyoO", rune(info.name[i])) {
				bundled = false
				break
			}
		}
		if bundled {
			info.takesNext = true
		}
	}
	if isPS && !info.takesNext && info.hasAttached && len(info.name) >= 3 {
		for _, long := range []string{"-workingdirectory", "-command"} {
			if len(info.name) < len(long) && strings.HasPrefix(long, info.name) {
				info.takesNext = true
				info.workDir = long == "-workingdirectory"
				break
			}
		}
	}
	return info
}

func normalizeFishSingleQuotes(s string) string {
	var b strings.Builder
	inSingle := false
	inDouble := false
	changed := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteString("  ")
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			if changed {
				b.WriteByte(ch)
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				if changed {
					b.WriteByte(ch)
					b.WriteByte(s[i+1])
				}
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			if changed {
				b.WriteByte(ch)
			}
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == ';' || s[i-1] == '&' || s[i-1] == '|' || s[i-1] == '(') {
			if changed {
				b.WriteByte(ch)
			}
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
				if changed {
					b.WriteByte(s[i])
				}
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
		} else if ch == '"' {
			inDouble = true
		} else if ch == '\\' && i+1 < len(s) {
			if changed {
				b.WriteByte(ch)
				b.WriteByte(s[i+1])
			}
			i++
			continue
		}
		if changed {
			b.WriteByte(ch)
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

func matchFishLongFlag(rawOpt string) (kind string, attached string, hasEq bool) {
	if val, eq, ok := matchLongFlagPrefix(rawOpt, "--command", 4); ok {
		return "command", val, eq
	}
	if val, eq, ok := matchLongFlagPrefix(rawOpt, "--init-command", 5); ok {
		return "init-command", val, eq
	}
	if eq, ok := matchAnyLongFlagPrefix(rawOpt, []longFlagPrefixSpec{{"--debug", 5}, {"--debug-output", 8}, {"--profile", 5}, {"--profile-startup", 10}, {"--features", 5}}); ok {
		return "value", "", eq
	}
	return "", "", false
}

func extractShellSinkChdirsDepth(segment string, posixEscapes bool, depth int) []string {
	if depth > 4 {
		return nil
	}
	if strings.Contains(segment, "{") {
		expanded, ov := expandBracesRawSegmentMode(segment, posixEscapes)
		if ov {
			return nil
		}
		if expanded != "" {
			segment = expanded
		}
	}
	var dirs []string
	stripped := stripSegmentRedirectionsMode(segment, posixEscapes)
	stripped = stripPSBlockWrapper(stripped, false)
	tokens, braceOverflow := expandSegmentArgsMode(tokenizeShellArgsWithEscapes(stripped, posixEscapes), hasUnquotedBraceMode(stripped, posixEscapes))
	if braceOverflow {
		return nil
	}
	cmdIdx, wrappers, wrapperChdirs := scanWrapperPrefix(tokens)
	if cmdIdx >= 0 && cmdIdx < len(tokens) && (isShellInterpreter(tokens[cmdIdx]) || len(wrappers) > 0) {
		dirs = append(dirs, wrapperChdirs...)
		dirs = append(dirs, extractChdirDirsFromTokens(tokens)...)
	}
	for _, payload := range envAttachedSplitArgs(tokens) {
		dirs = append(dirs, extractShellSinkChdirsDepth(payload, posixEscapes, depth+1)...)
	}
	if wrappers["sudo"] || wrappers["su"] || wrappers["doas"] {
		var sudoPayloads []string
		shellFlag, attached := extractSudoSuShellPayloads(tokens, len(tokens))
		sudoPayloads = append(sudoPayloads, attached...)
		if wrappers["sudo"] && shellFlag && cmdIdx >= 0 && cmdIdx < len(tokens) {
			sudoPayloads = append(sudoPayloads, strings.Join(tokens[cmdIdx:], " "))
		}
		for _, payload := range sudoPayloads {
			for _, subSeg := range splitCommandSegmentsWithEscapes(payload, true) {
				subToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, true), true)
				_, _, subChdirs := scanWrapperPrefix(subToks)
				dirs = append(dirs, subChdirs...)
				dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
				dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
			}
		}
	}
	if xIdx, xToks, xOk := xargsSinkCommand(segment, posixEscapes); xOk && xIdx >= 0 && xIdx < len(xToks) {
		dirs = append(dirs, extractShellSinkChdirsDepth(joinShellQuotedPOSIX(xToks[xIdx:]), true, depth+1)...)
	}
	if cmdIdx < 0 || cmdIdx >= len(tokens) {
		return dirs
	}
	interpIdx := -1
	if isShellInterpreter(tokens[cmdIdx]) {
		interpIdx = cmdIdx
	} else if len(wrappers) > 0 || hasWrapperPrefix(tokens, cmdIdx) {
		for k := cmdIdx; k < len(tokens); k++ {
			if isShellInterpreter(tokens[k]) {
				interpIdx = k
				break
			}
		}
	}
	if cmdIdx < len(tokens) && normalizeCmdBase(tokens[cmdIdx]) == "eval" {
		evalStart := cmdIdx + 1
		if evalStart < len(tokens) && strings.TrimSpace(tokens[evalStart]) == "--" {
			evalStart++
		}
		if script := strings.Join(tokens[evalStart:], " "); script != "" {
			for _, subSeg := range splitCommandSegmentsWithEscapes(script, true) {
				dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
				dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
			}
		}
		return dirs
	}
	if interpIdx < 0 {
		for _, payload := range append(extractFlockCommandPayloads(tokens), extractScriptCommandPayloads(tokens)...) {
			for _, subSeg := range splitCommandSegmentsWithEscapes(payload, true) {
				dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
				dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
			}
		}
		return dirs
	}
	isPS := isPowerShellInterpreter(tokens[interpIdx])
	interpBase := strings.TrimSuffix(pathBaseLower(tokens[interpIdx]), ".exe")
	sawPOSIXDashC := false
	scriptIdx := -1
	for k := interpIdx + 1; k < len(tokens); k++ {
		rawOpt := strings.TrimSpace(tokens[k])
		opt := strings.ToLower(rawOpt)
		if isPS && len(opt) >= 2 && opt[0] == '/' {
			opt = "-" + opt[1:]
		}
		if !isPS && interpBase == "fish" {
			collectFishChdirs := func(sc string) {
				sources := []string{sc}
				if norm := normalizeFishSingleQuotes(sc); norm != sc {
					sources = append(sources, norm)
				}
				for _, src := range sources {
					for _, subSeg := range splitCommandSegmentsWithEscapes(src, true) {
						dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
					}
				}
			}
			if kind, attached, hasEq := matchFishLongFlag(rawOpt); kind != "" {
				switch kind {
				case "command", "init-command":
					if hasEq {
						if attached != "" {
							collectFishChdirs(attached)
						}
						continue
					}
					if k+1 < len(tokens) {
						collectFishChdirs(tokens[k+1])
					}
					k++
					continue
				case "value":
					if hasEq {
						continue
					}
					k++
					continue
				}
			}
			if rawOpt == "-C" || rawOpt == "-c" {
				if k+1 < len(tokens) {
					collectFishChdirs(tokens[k+1])
				}
				k++
				continue
			}
			if strings.HasPrefix(rawOpt, "-C") && len(rawOpt) > 2 {
				if script := rawOpt[2:]; script != "" {
					collectFishChdirs(script)
				}
				continue
			}
			if script, _, ok := extractFishBundledScript(rawOpt); ok {
				collectFishChdirs(script)
				continue
			}
			if rawOpt == "-d" || rawOpt == "-D" || rawOpt == "-p" || rawOpt == "-f" || fishBundledTakesNext(rawOpt) {
				k++
				continue
			}
		}
		if opt == "--" {
			if !isPS && sawPOSIXDashC {
				if k+1 < len(tokens) {
					scriptIdx = k + 1
				}
				break
			}
			break
		}
		if (!strings.HasPrefix(opt, "-") && !strings.HasPrefix(opt, "+")) || opt == "-" || opt == "+" {
			if !isPS && sawPOSIXDashC {
				if opt == "-" || opt == "+" {
					break
				}
				scriptIdx = k
				break
			}
			if strings.HasPrefix(interpBase, "deno") && opt == "eval" {
				break
			}
			break
		}
		if opt == "-c" || opt == "--command" || (isPS && (opt == "-command" || (len(opt) >= 3 && strings.HasPrefix("-command", opt)))) {
			if !isPS {
				sawPOSIXDashC = true
				continue
			}
			if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) == "-" {
				continue
			}
			if k+1 < len(tokens) {
				script := strings.Join(tokens[k+1:], " ")
				for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
					subToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, posixEscapes), posixEscapes)
					_, _, subChdirs := scanWrapperPrefix(subToks)
					dirs = append(dirs, subChdirs...)
					dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
					dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, posixEscapes, depth+1)...)
				}
				if posixEscapes && (runtime.GOOS == "windows" || strings.Contains(script, ":\\")) {
					for _, subSeg := range splitCommandSegmentsWithEscapes(script, false) {
						subToks := tokenizeShellArgsWithEscapes(subSeg, false)
						_, _, subChdirs := scanWrapperPrefix(subToks)
						dirs = append(dirs, subChdirs...)
						dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, false, depth+1)...)
					}
				}
			}
			continue
		}
		if sep := strings.IndexAny(opt, ":="); sep > 0 {
			flag := opt[:sep]
			if flag == "-c" || flag == "--command" || (isPS && len(flag) >= 3 && strings.HasPrefix("-command", flag)) {
				script := tokens[k][sep+1:]
				if !isPS && interpBase == "fish" {
					collectFishChdirs := func(sc string) {
						sources := []string{sc}
						if norm := normalizeFishSingleQuotes(sc); norm != sc {
							sources = append(sources, norm)
						}
						for _, src := range sources {
							for _, subSeg := range splitCommandSegmentsWithEscapes(src, true) {
								dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
								dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
							}
						}
					}
					collectFishChdirs(script)
				}
				for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
					subToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, posixEscapes), posixEscapes)
					_, _, subChdirs := scanWrapperPrefix(subToks)
					dirs = append(dirs, subChdirs...)
					dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
					dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, posixEscapes, depth+1)...)
				}
				continue
			}
		}
		if isPS || interpBase != "fish" {
			if info := parseShellOpt(opt, isPS); info.takesNext || (info.hasAttached && info.workDir) {
				if info.workDir {
					if info.takesNext {
						dir, endIdx := extractPSDirExpr(tokens, k+1)
						if dir != "" {
							dirs = append(dirs, dir)
						}
						k = endIdx
						continue
					}
					if dir := cleanChdirDirToken(info.attached); dir != "" {
						dirs = append(dirs, dir)
					}
					continue
				}
				if info.takesNext {
					if !isPS && !strings.HasPrefix(opt, "--") && len(opt) >= 2 && strings.ContainsRune(opt, 'c') {
						sawPOSIXDashC = true
					}
					k++
				}
				continue
			}
		}
		switch opt {
		case "-o", "+o":
			k++
		}
		if !isPS && interpBase == "fish" {
			collectFishChdirs := func(sc string) {
				sources := []string{sc}
				if norm := normalizeFishSingleQuotes(sc); norm != sc {
					sources = append(sources, norm)
				}
				for _, src := range sources {
					for _, subSeg := range splitCommandSegmentsWithEscapes(src, true) {
						dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
					}
				}
			}
			if initScript, isInit, ok := extractFishBundledScript(rawOpt); isInit || ok || (strings.HasPrefix(rawOpt, "-") && !strings.HasPrefix(rawOpt, "--") && strings.HasSuffix(rawOpt, "c") && !fishBundledTakesNext(rawOpt)) {
				if !ok && k+1 < len(tokens) {
					initScript = tokens[k+1]
					k++
				}
				if initScript != "" {
					collectFishChdirs(initScript)
				}
				continue
			}
		}
		if !isPS && interpBase != "fish" {
			if script, hasC, ok := extractPOSIXBundledDashC(rawOpt); hasC {
				if !ok {
					sawPOSIXDashC = true
					continue
				}
				if strings.TrimSpace(script) != "-" {
					for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
						subToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, posixEscapes), posixEscapes)
						_, _, subChdirs := scanWrapperPrefix(subToks)
						dirs = append(dirs, subChdirs...)
						dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, posixEscapes, depth+1)...)
					}
					if posixEscapes && (runtime.GOOS == "windows" || strings.Contains(script, ":\\")) {
						for _, subSeg := range splitCommandSegmentsWithEscapes(script, false) {
							subToks := tokenizeShellArgsWithEscapes(subSeg, false)
							_, _, subChdirs := scanWrapperPrefix(subToks)
							dirs = append(dirs, subChdirs...)
							dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
							dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, false, depth+1)...)
						}
					}
				}
				break
			}
		}
		if !strings.HasPrefix(opt, "--") && len(opt) >= 2 && strings.ContainsRune(opt, 'c') {
			bundled := true
			for _, b := range opt[1:] {
				if !strings.ContainsRune("abcdefghijklmnoqprstuvwxzy0123456789", b) {
					bundled = false
					break
				}
			}
			if bundled {
				if !isPS {
					sawPOSIXDashC = true
					continue
				}
				if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) == "-" {
					continue
				}
				if k+1 < len(tokens) {
					script := tokens[k+1]
					for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
						subToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, posixEscapes), posixEscapes)
						_, _, subChdirs := scanWrapperPrefix(subToks)
						dirs = append(dirs, subChdirs...)
						dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, posixEscapes, depth+1)...)
					}
				}
				break
			}
		}
	}
	if !isPS && sawPOSIXDashC && scriptIdx >= 0 && scriptIdx < len(tokens) {
		script := tokens[scriptIdx]
		for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
			subToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, posixEscapes), posixEscapes)
			_, _, subChdirs := scanWrapperPrefix(subToks)
			dirs = append(dirs, subChdirs...)
			dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
			dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, posixEscapes, depth+1)...)
		}
		if posixEscapes && (runtime.GOOS == "windows" || strings.Contains(script, ":\\")) {
			for _, subSeg := range splitCommandSegmentsWithEscapes(script, false) {
				subToks := tokenizeShellArgsWithEscapes(subSeg, false)
				_, _, subChdirs := scanWrapperPrefix(subToks)
				dirs = append(dirs, subChdirs...)
				dirs = append(dirs, extractChdirDirsFromTokens(subToks)...)
				dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, false, depth+1)...)
			}
		}
	}
	if !isPS && interpBase == "fish" && scriptIdx >= 0 {
		for tc := scriptIdx + 1; tc < len(tokens); tc++ {
			rawOpt := strings.TrimSpace(tokens[tc])
			opt := strings.ToLower(rawOpt)
			if initScript, isInit, ok := extractFishBundledScript(rawOpt); isInit {
				if !ok && tc+1 < len(tokens) {
					initScript = tokens[tc+1]
					tc++
				}
				for _, subSeg := range splitCommandSegmentsWithEscapes(initScript, true) {
					dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
					dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
				}
				continue
			}
			if rawOpt == "-C" || opt == "--init-command" {
				if tc+1 < len(tokens) {
					for _, subSeg := range splitCommandSegmentsWithEscapes(tokens[tc+1], true) {
						dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
					}
					tc++
				}
				continue
			}
			if strings.HasPrefix(rawOpt, "-C") && len(rawOpt) > 2 {
				if initScript := rawOpt[2:]; initScript != "" {
					for _, subSeg := range splitCommandSegmentsWithEscapes(initScript, true) {
						dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
					}
				}
				continue
			}
			if strings.HasPrefix(opt, "--init-command=") {
				if script := rawOpt[len("--init-command="):]; script != "" {
					for _, subSeg := range splitCommandSegmentsWithEscapes(script, true) {
						dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
						dirs = append(dirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
					}
				}
			}
		}
	}
	if !posixEscapes && strings.ContainsRune(segment, '(') {
		dirs = append(dirs, extractPSParenChdirs(segment)...)
	}
	return dirs
}

// extractPSParenChdirs scans a PowerShell segment for unquoted `(` / `$(`
// groups and collects any directory targets produced by directory-changing
// cmdlets inside them. Nested groups are handled recursively, and the interior
// is split on `;`, `|`, `&`, and newlines so pipelines such as
// `Set-Location (Get-Location | Split-Path)` or `$null = (Set-Location sub)`
// contribute their targets.
func extractPSParenChdirs(segment string) []string {
	var dirs []string
	if segment == "" || !strings.ContainsRune(segment, '(') {
		return dirs
	}
	var stack []int
	inSingle := false
	inDouble := false
	for i := 0; i < len(segment); i++ {
		ch := segment[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '`' {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\'', '"':
			if ch == '\'' {
				inSingle = true
			} else {
				inDouble = true
			}
		case '(':
			stack = append(stack, i)
		case ')':
			if len(stack) == 0 {
				continue
			}
			open := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			inner := segment[open+1 : i]
			if inner == "" {
				continue
			}
			dirs = append(dirs, extractPSParenChdirs(inner)...)
			for _, subSeg := range splitCommandSegmentsWithEscapes(inner, false) {
				subSeg = strings.TrimSpace(subSeg)
				if subSeg == "" {
					continue
				}
				toks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, false), false)
				wIdx, _, wChdirs := scanWrapperPrefix(toks)
				dirs = append(dirs, wChdirs...)
				if wIdx < 0 || wIdx >= len(toks) {
					continue
				}
				base := strings.ToLower(strings.TrimSpace(toks[wIdx]))
				base = strings.TrimSuffix(base, ".exe")
				switch base {
				case "cd", "chdir", "pushd", "set-location", "push-location", "sl":
					dirs = append(dirs, extractChdirDirsFromTokens(toks)...)
				}
			}
		}
	}
	return dirs
}

func bareShellSinkDepth(segment string, posixEscapes bool, depth int) bool {
	if depth > 4 {
		return true
	}
	if strings.Contains(segment, "{") {
		expanded, ov := expandBracesRawSegmentMode(segment, posixEscapes)
		if ov {
			return true
		}
		if expanded != "" {
			segment = expanded
		}
	}
	stripped := stripSegmentRedirectionsMode(segment, posixEscapes)
	stripped = stripPSBlockWrapper(stripped, false)
	tokens, braceOverflow := expandSegmentArgsMode(tokenizeShellArgsWithEscapes(stripped, posixEscapes), hasUnquotedBraceMode(stripped, posixEscapes))
	if braceOverflow {
		return true
	}
	cmdIdx, wrappers, _ := scanWrapperPrefix(tokens)
	if wrappers["env"] {
		for k := 0; k < len(tokens); k++ {
			tok := strings.TrimSpace(tokens[k])
			lower := strings.ToLower(tok)
			attS, sepS, hasS := envShortFlagTakesS(tok)
			if tok == "-S" || lower == "--split-string" || sepS {
				if k+1 < len(tokens) && bareShellSinkDepth("env "+tokens[k+1], true, depth+1) {
					return true
				}
			} else if hasS {
				if bareShellSinkDepth("env "+attS, true, depth+1) {
					return true
				}
			} else if strings.HasPrefix(lower, "--split-string=") {
				if bareShellSinkDepth("env "+tok[len("--split-string="):], true, depth+1) {
					return true
				}
			}
		}
		for _, payload := range envAttachedSplitArgs(tokens) {
			if bareShellSinkDepth(payload, true, depth+1) {
				return true
			}
		}
	}
	shellFlag, attached := false, []string(nil)
	if wrappers["sudo"] || wrappers["su"] || wrappers["doas"] {
		shellFlag, attached = extractSudoSuShellPayloads(tokens, len(tokens))
		for _, ap := range attached {
			for _, subSeg := range splitCommandSegmentsWithEscapes(ap, true) {
				if bareShellSinkDepth(subSeg, true, depth+1) {
					return true
				}
				if _, _, xOk := xargsSinkCommandDepth(subSeg, true, depth+1); xOk {
					return true
				}
			}
		}
		if cmdIdx < 0 || cmdIdx >= len(tokens) {
			return shellFlag || (wrappers["su"] && len(attached) == 0)
		}
	}
	if cmdIdx < 0 || cmdIdx >= len(tokens) {
		return false
	}
	if (wrappers["su"] && len(attached) == 0) || shellFlag {
		if cmdIdx >= len(tokens)-1 && cmdIdx < len(tokens) &&
			!isDeleteCommand(tokens[cmdIdx]) && !isDestructiveCommand(tokens[cmdIdx]) &&
			!isPcapsuleBinary(tokens[cmdIdx]) && !isScriptRuntime(tokens[cmdIdx]) &&
			!isCommandWrapper(tokens[cmdIdx]) {
			return true
		}
	}
	interpIdx := -1
	if isShellInterpreter(tokens[cmdIdx]) {
		interpIdx = cmdIdx
	} else if len(wrappers) > 0 || hasWrapperPrefix(tokens, cmdIdx) {
		for k := cmdIdx; k < len(tokens); k++ {
			if isShellInterpreter(tokens[k]) {
				interpIdx = k
				break
			}
		}
	}
	if cmdIdx < len(tokens) {
		cb := normalizeCmdBase(tokens[cmdIdx])
		if cb == "%" || cb == "foreach-object" || cb == "foreach" {
			for _, blk := range extractUnquotedBraceBlockPayloadsMode(segment, false) {
				if bareShellSinkDepth(blk, false, depth+1) {
					return true
				}
				blkToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(blk, false), false)
				for _, t := range blkToks {
					if isPowerShellInterpreter(t) || isDeleteCommand(t) || isDestructiveCommand(t) || isScriptRuntime(t) || isPcapsuleBinary(t) || isCommandWrapper(t) {
						return true
					}
				}
			}
		}
	}
	if cmdIdx < len(tokens) && normalizeCmdBase(tokens[cmdIdx]) == "eval" {
		evalStart := cmdIdx + 1
		if evalStart < len(tokens) && strings.TrimSpace(tokens[evalStart]) == "--" {
			evalStart++
		}
		if evalScript := strings.Join(tokens[evalStart:], " "); evalScript != "" {
			for _, subSeg := range splitCommandSegmentsWithEscapes(evalScript, true) {
				if bareShellSinkDepth(subSeg, true, depth+1) {
					return true
				}
				if _, _, xOk := xargsSinkCommandDepth(subSeg, true, depth+1); xOk {
					return true
				}
			}
			if _, catMatched := replaceCatSubstitutions(evalScript, "x"); catMatched {
				return true
			}
			return false
		}
	}
	for _, fp := range extractFlockCommandPayloads(tokens) {
		for _, subSeg := range splitCommandSegmentsWithEscapes(fp, true) {
			if bareShellSinkDepth(subSeg, true, depth+1) {
				return true
			}
			if _, _, xOk := xargsSinkCommandDepth(subSeg, true, depth+1); xOk {
				return true
			}
		}
	}
	for _, sp := range extractScriptCommandPayloads(tokens) {
		for _, subSeg := range splitCommandSegmentsWithEscapes(sp, true) {
			if bareShellSinkDepth(subSeg, true, depth+1) {
				return true
			}
			if _, _, xOk := xargsSinkCommandDepth(subSeg, true, depth+1); xOk {
				return true
			}
		}
	}
	if interpIdx < 0 {
		return false
	}
	isPS := isPowerShellInterpreter(tokens[interpIdx])
	interpBase := strings.TrimSuffix(pathBaseLower(tokens[interpIdx]), ".exe")
	sawPOSIXDashC := false
	sawFishScript := false
	checkFishScript := func(sc string) bool {
		stripped := stripShellComments(sc, func(string) bool { return true })
		for _, cand := range []string{sc, stripped, normalizeFishSingleQuotes(sc), normalizeFishSingleQuotes(stripped)} {
			for _, subSeg := range splitCommandSegmentsWithEscapes(cand, true) {
				if bareShellSinkDepth(subSeg, true, depth+1) {
					return true
				}
				if _, _, xOk := xargsSinkCommandDepth(subSeg, true, depth+1); xOk {
					return true
				}
			}
		}
		return false
	}
	scriptIdx := -1
	for k := interpIdx + 1; k < len(tokens); k++ {
		rawOpt := strings.TrimSpace(tokens[k])
		opt := strings.ToLower(rawOpt)
		if isPS && len(opt) >= 2 && opt[0] == '/' {
			opt = "-" + opt[1:]
		}
		if !isPS && interpBase == "fish" {
			if kind, attached, hasEq := matchFishLongFlag(rawOpt); kind != "" {
				switch kind {
				case "command":
					sawFishScript = true
					if hasEq {
						if attached != "" && checkFishScript(attached) {
							return true
						}
					} else if k+1 < len(tokens) {
						if checkFishScript(tokens[k+1]) {
							return true
						}
						k++
					}
					continue
				case "init-command":
					if hasEq {
						if attached != "" && checkFishScript(attached) {
							return true
						}
					} else if k+1 < len(tokens) {
						if checkFishScript(tokens[k+1]) {
							return true
						}
						k++
					}
					continue
				case "value":
					if !hasEq {
						k++
					}
					continue
				}
			}
			if rawOpt == "-C" || rawOpt == "-c" || opt == "--init-command" || opt == "--command" || fishBundledInitCmd(rawOpt) {
				isInit := rawOpt == "-C" || opt == "--init-command" || fishBundledInitCmd(rawOpt)
				if !isInit {
					sawFishScript = true
				}
				if k+1 < len(tokens) && checkFishScript(tokens[k+1]) {
					return true
				}
				k++
				continue
			}
			if strings.HasPrefix(opt, "--init-command=") || strings.HasPrefix(opt, "--command=") || strings.HasPrefix(opt, "-c=") {
				if strings.HasPrefix(opt, "--command=") || strings.HasPrefix(opt, "-c=") {
					sawFishScript = true
				}
				if checkFishScript(rawOpt[strings.Index(rawOpt, "=")+1:]) {
					return true
				}
				continue
			}
			if strings.HasPrefix(rawOpt, "-C") && len(rawOpt) > 2 {
				if checkFishScript(rawOpt[2:]) {
					return true
				}
				continue
			}
			if strings.HasPrefix(opt, "--debug=") || strings.HasPrefix(opt, "--debug-output=") || strings.HasPrefix(opt, "--profile=") || strings.HasPrefix(opt, "--features=") || strings.HasPrefix(opt, "--profile-startup=") {
				continue
			}
			if rawOpt == "-d" || opt == "--debug" || rawOpt == "-D" || opt == "--debug-output" || rawOpt == "-p" || opt == "--profile" || rawOpt == "-f" || opt == "--features" || opt == "--profile-startup" || fishBundledTakesNext(rawOpt) {
				k++
				continue
			}
			if script, isInit, ok := extractFishBundledScript(rawOpt); isInit || ok || (strings.HasPrefix(rawOpt, "-") && !strings.HasPrefix(rawOpt, "--") && strings.HasSuffix(rawOpt, "c") && !fishBundledTakesNext(rawOpt)) {
				if !isInit {
					sawFishScript = true
				}
				if ok {
					if checkFishScript(script) {
						return true
					}
				} else if k+1 < len(tokens) {
					k++
					if checkFishScript(tokens[k]) {
						return true
					}
				}
				continue
			}
		}
		if opt == "--" {
			if !isPS && sawPOSIXDashC {
				if k+1 < len(tokens) {
					scriptIdx = k + 1
				}
				break
			}
			break
		}
		if (!strings.HasPrefix(opt, "-") && !strings.HasPrefix(opt, "+")) || opt == "-" || opt == "+" {
			if !isPS && sawPOSIXDashC {
				if opt == "-" || opt == "+" {
					break
				}
				scriptIdx = k
				break
			}
			if strings.HasPrefix(interpBase, "deno") && opt == "eval" {
				return false
			}
			break
		}
		if opt == "-c" || opt == "--command" || (isPS && (opt == "-command" || (len(opt) >= 3 && strings.HasPrefix("-command", opt)))) {
			if !isPS {
				sawPOSIXDashC = true
				continue
			}
			if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) == "-" {
				continue
			}
			if k+1 < len(tokens) {
				script := strings.Join(tokens[k+1:], " ")
				for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
					if bareShellSinkDepth(subSeg, posixEscapes, depth+1) {
						return true
					}
					if _, _, xOk := xargsSinkCommandDepth(subSeg, posixEscapes, depth+1); xOk {
						return true
					}
				}
			}
			return false
		}
		if sep := strings.IndexAny(opt, ":="); sep > 0 {
			flag := opt[:sep]
			if !isPS && (flag == "--eval" || flag == "--print") && (hasVersionedBase(interpBase, "node") || interpBase == "nodejs" || interpBase == "bun") && strings.TrimSpace(tokens[k][sep+1:]) != "-" {
				return false
			}
			if flag == "-c" || flag == "--command" || (isPS && len(flag) >= 3 && strings.HasPrefix("-command", flag)) {
				script := tokens[k][sep+1:]
				for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
					if bareShellSinkDepth(subSeg, posixEscapes, depth+1) {
						return true
					}
					if _, _, xOk := xargsSinkCommandDepth(subSeg, posixEscapes, depth+1); xOk {
						return true
					}
				}
				continue
			}
		}
		if !isPS && k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) != "-" {
			if (opt == "-e" || opt == "--eval" || opt == "-p" || opt == "--print") && (hasVersionedBase(interpBase, "node") || interpBase == "nodejs" || interpBase == "bun") {
				return false
			}
			if rawOpt == "-E" && hasVersionedBase(interpBase, "perl") {
				return false
			}
		}
		if isPS || interpBase != "fish" {
			if info := parseShellOpt(opt, isPS); info.takesNext {
				if !isPS && !strings.HasPrefix(opt, "--") && len(opt) >= 2 && strings.ContainsRune(opt, 'c') {
					sawPOSIXDashC = true
				}
				k++
				continue
			}
		}
		switch opt {
		case "-o", "+o":
			k++
		case "-e":
			if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) != "-" &&
				(hasVersionedBase(interpBase, "node") || interpBase == "nodejs" || hasVersionedBase(interpBase, "perl") || hasVersionedBase(interpBase, "ruby")) {
				return false
			}
		case "-r":
			if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) != "-" && hasVersionedBase(interpBase, "php") {
				return false
			}
		}
		if !isPS && interpBase == "fish" {
			if script, isInit, ok := extractFishBundledScript(rawOpt); isInit || ok {
				if ok && !isInit {
					for _, subSeg := range splitCommandSegmentsWithEscapes(script, true) {
						if bareShellSinkDepth(subSeg, true, depth+1) {
							return true
						}
						if _, _, xOk := xargsSinkCommandDepth(subSeg, true, depth+1); xOk {
							return true
						}
					}
					return false
				}
				if !ok && isInit && k+1 < len(tokens) {
					k++
				}
				continue
			}
		}
		if !isPS && interpBase != "fish" {
			if script, hasC, ok := extractPOSIXBundledDashC(rawOpt); hasC {
				if !ok {
					sawPOSIXDashC = true
					continue
				}
				for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
					if bareShellSinkDepth(subSeg, posixEscapes, depth+1) {
						return true
					}
					if _, _, xOk := xargsSinkCommandDepth(subSeg, posixEscapes, depth+1); xOk {
						return true
					}
				}
				return false
			}
		}
		if !strings.HasPrefix(opt, "--") && len(opt) >= 2 && strings.ContainsRune(opt, 'c') {
			bundled := true
			for _, b := range opt[1:] {
				if !strings.ContainsRune("abcdefghijklmnoqprstuvwxzy0123456789", b) {
					bundled = false
					break
				}
			}
			if bundled {
				if !isPS {
					sawPOSIXDashC = true
					continue
				}
				if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) == "-" {
					continue
				}
				if k+1 < len(tokens) {
					script := tokens[k+1]
					for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
						if bareShellSinkDepth(subSeg, posixEscapes, depth+1) {
							return true
						}
						if _, _, xOk := xargsSinkCommandDepth(subSeg, posixEscapes, depth+1); xOk {
							return true
						}
					}
				}
				return false
			}
		}
	}
	if !isPS && sawPOSIXDashC && scriptIdx >= 0 && scriptIdx < len(tokens) {
		script := tokens[scriptIdx]
		for _, subSeg := range splitCommandSegmentsWithEscapes(script, posixEscapes) {
			if bareShellSinkDepth(subSeg, posixEscapes, depth+1) {
				return true
			}
			if _, _, xOk := xargsSinkCommandDepth(subSeg, posixEscapes, depth+1); xOk {
				return true
			}
		}
		return false
	}
	if !isPS && interpBase == "fish" && sawFishScript {
		return false
	}
	return true
}

func extractInlineShellCScripts(segment string, posixEscapes bool) (scripts []string, chdirs []string, innerPOSIX bool) {
	return extractInlineShellCScriptsDepth(segment, posixEscapes, 0)
}

func extractInlineShellCScriptsDepth(segment string, posixEscapes bool, depth int) (scripts []string, chdirs []string, innerPOSIX bool) {
	if depth > 4 {
		return nil, nil, posixEscapes
	}
	if strings.Contains(segment, "{") {
		expanded, ov := expandBracesRawSegmentMode(segment, posixEscapes)
		if ov {
			return nil, nil, posixEscapes
		}
		if expanded != "" {
			segment = expanded
		}
	}
	stripped := stripSegmentRedirectionsMode(segment, posixEscapes)
	stripped = stripPSBlockWrapper(stripped, false)
	tokens, braceOverflow := expandSegmentArgsMode(tokenizeShellArgsWithEscapes(stripped, posixEscapes), hasUnquotedBraceMode(stripped, posixEscapes))
	if braceOverflow {
		return nil, nil, posixEscapes
	}
	cmdIdx, wrappers, wrapperChdirs := scanWrapperPrefix(tokens)
	if cmdIdx >= 0 && cmdIdx < len(tokens) && (isShellInterpreter(tokens[cmdIdx]) || len(wrappers) > 0) {
		chdirs = append(chdirs, wrapperChdirs...)
		chdirs = append(chdirs, extractChdirDirsFromTokens(tokens)...)
	}
	for _, payload := range envAttachedSplitArgs(tokens) {
		pScripts, pChdirs, _ := extractInlineShellCScriptsDepth(payload, posixEscapes, depth+1)
		scripts = append(scripts, pScripts...)
		chdirs = append(chdirs, pChdirs...)
	}
	if wrappers["sudo"] || wrappers["su"] || wrappers["doas"] {
		shellFlag, attached := extractSudoSuShellPayloads(tokens, len(tokens))
		var sudoPayloads []string
		sudoPayloads = append(sudoPayloads, attached...)
		if wrappers["sudo"] && shellFlag && cmdIdx >= 0 && cmdIdx < len(tokens) {
			sudoPayloads = append(sudoPayloads, strings.Join(tokens[cmdIdx:], " "))
		}
		for _, payload := range sudoPayloads {
			for _, subSeg := range splitCommandSegmentsWithEscapes(payload, true) {
				scripts = append(scripts, subSeg)
				subToks := tokenizeShellArgsWithEscapes(subSeg, true)
				subChdirs := extractChdirDirsFromTokens(subToks)
				chdirs = append(chdirs, subChdirs...)
				chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
			}
			innerPOSIX = true
		}
	}
	if cmdIdx < 0 || cmdIdx >= len(tokens) {
		return scripts, chdirs, true
	}
	interpIdx := -1
	if isShellInterpreter(tokens[cmdIdx]) {
		interpIdx = cmdIdx
	} else if len(wrappers) > 0 || hasWrapperPrefix(tokens, cmdIdx) {
		for k := cmdIdx; k < len(tokens); k++ {
			if isShellInterpreter(tokens[k]) {
				interpIdx = k
				break
			}
		}
	}
	if cmdIdx < len(tokens) && normalizeCmdBase(tokens[cmdIdx]) == "eval" {
		evalStart := cmdIdx + 1
		if evalStart < len(tokens) && strings.TrimSpace(tokens[evalStart]) == "--" {
			evalStart++
		}
		if evalScript := strings.Join(tokens[evalStart:], " "); evalScript != "" {
			for _, subSeg := range splitCommandSegmentsWithEscapes(evalScript, true) {
				scripts = append(scripts, subSeg)
				chdirs = append(chdirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
				chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
			}
		}
		return scripts, chdirs, true
	}
	if interpIdx < 0 {
		for _, fp := range append(extractFlockCommandPayloads(tokens), extractScriptCommandPayloads(tokens)...) {
			for _, subSeg := range splitCommandSegmentsWithEscapes(fp, true) {
				scripts = append(scripts, subSeg)
				chdirs = append(chdirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
				chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
			}
			innerPOSIX = true
		}
		return scripts, chdirs, true
	}
	isPS := isPowerShellInterpreter(tokens[interpIdx])
	innerPOSIX = !isPS
	interpBase := strings.TrimSuffix(pathBaseLower(tokens[interpIdx]), ".exe")
	sawPOSIXDashC := false
	scriptIdx := -1
	addFishScript := func(sc string) {
		sources := []string{sc}
		if norm := normalizeFishSingleQuotes(sc); norm != sc {
			sources = append(sources, norm)
		}
		for _, src := range sources {
			scripts = append(scripts, src)
			for _, subSeg := range splitCommandSegmentsWithEscapes(src, true) {
				chdirs = append(chdirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
				chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
			}
		}
	}
	for k := interpIdx + 1; k < len(tokens); k++ {
		rawOpt := strings.TrimSpace(tokens[k])
		opt := strings.ToLower(rawOpt)
		if isPS && len(opt) >= 2 && opt[0] == '/' {
			opt = "-" + opt[1:]
		}
		if !isPS && interpBase == "fish" {
			if kind, attached, hasEq := matchFishLongFlag(rawOpt); kind != "" {
				switch kind {
				case "command", "init-command":
					if hasEq {
						if attached != "" {
							addFishScript(attached)
						}
					} else if k+1 < len(tokens) {
						addFishScript(tokens[k+1])
						k++
					}
					continue
				case "value":
					if !hasEq {
						k++
					}
					continue
				}
			}
			if rawOpt == "-C" || opt == "--init-command" || opt == "-c" || opt == "--command" {
				if k+1 < len(tokens) {
					addFishScript(tokens[k+1])
				}
				k++
				continue
			}
			if strings.HasPrefix(opt, "--init-command=") {
				addFishScript(rawOpt[len("--init-command="):])
				continue
			}
			if strings.HasPrefix(rawOpt, "-C") && len(rawOpt) > 2 {
				addFishScript(rawOpt[2:])
				continue
			}
			if rawOpt == "-d" || opt == "--debug" || rawOpt == "-D" || opt == "--debug-output" || rawOpt == "-p" || opt == "--profile" || rawOpt == "-f" || opt == "--features" || opt == "--profile-startup" || fishBundledTakesNext(rawOpt) {
				k++
				continue
			}
			if strings.HasPrefix(opt, "--debug=") || strings.HasPrefix(opt, "--debug-output=") || strings.HasPrefix(opt, "--profile=") || strings.HasPrefix(opt, "--features=") || strings.HasPrefix(opt, "--profile-startup=") {
				continue
			}
		}
		if opt == "--" {
			if !isPS && sawPOSIXDashC {
				if k+1 < len(tokens) {
					scriptIdx = k + 1
				}
				break
			}
			break
		}
		if (!strings.HasPrefix(opt, "-") && !strings.HasPrefix(opt, "+")) || opt == "-" || opt == "+" {
			if !isPS && sawPOSIXDashC {
				if opt == "-" || opt == "+" {
					break
				}
				scriptIdx = k
				break
			}
			if strings.HasPrefix(interpBase, "deno") && opt == "eval" {
				break
			}
			break
		}
		if opt == "-c" || opt == "--command" || (isPS && (opt == "-command" || (len(opt) >= 3 && strings.HasPrefix("-command", opt)))) {
			if !isPS {
				sawPOSIXDashC = true
				continue
			}
			if k+1 < len(tokens) {
				scripts = append(scripts, strings.Join(tokens[k+1:], " "))
			}
			return scripts, chdirs, innerPOSIX
		}
		if sep := strings.IndexAny(opt, ":="); sep > 0 {
			flag := opt[:sep]
			if flag == "-c" || flag == "--command" || (isPS && len(flag) >= 3 && strings.HasPrefix("-command", flag)) {
				if !isPS && interpBase == "fish" {
					addFishScript(tokens[k][sep+1:])
				} else {
					scripts = append(scripts, tokens[k][sep+1:])
				}
				continue
			}
		}
		if isPS || interpBase != "fish" {
			if info := parseShellOpt(opt, isPS); info.takesNext || (info.hasAttached && info.workDir) {
				if info.workDir {
					if info.takesNext {
						dir, endIdx := extractPSDirExpr(tokens, k+1)
						if dir != "" {
							chdirs = append(chdirs, dir)
						}
						k = endIdx
						continue
					}
					if dir := cleanChdirDirToken(info.attached); dir != "" {
						chdirs = append(chdirs, dir)
					}
					continue
				}
				if !isPS && info.takesNext && !strings.HasPrefix(opt, "--") && len(opt) >= 2 && strings.ContainsRune(opt, 'c') {
					sawPOSIXDashC = true
				}
				if info.takesNext {
					k++
				}
				continue
			}
		}
		if !isPS && interpBase == "fish" {
			if initScript, isInit, ok := extractFishBundledScript(rawOpt); isInit || ok || (strings.HasPrefix(rawOpt, "-") && !strings.HasPrefix(rawOpt, "--") && strings.HasSuffix(rawOpt, "c") && !fishBundledTakesNext(rawOpt)) {
				if !ok && k+1 < len(tokens) {
					initScript = tokens[k+1]
					k++
				}
				if initScript != "" {
					addFishScript(initScript)
				}
				continue
			}
		}
		if !isPS && interpBase != "fish" {
			if script, hasC, ok := extractPOSIXBundledDashC(rawOpt); hasC {
				if !ok {
					sawPOSIXDashC = true
					continue
				}
				if strings.TrimSpace(script) != "-" {
					scripts = append(scripts, script)
				}
				break
			}
		}
		if !strings.HasPrefix(opt, "--") && len(opt) >= 2 && strings.ContainsRune(opt, 'c') {
			bundled := true
			for _, b := range opt[1:] {
				if !strings.ContainsRune("abcdefghijklmnoqprstuvwxzy0123456789", b) {
					bundled = false
					break
				}
			}
			if bundled {
				if !isPS {
					sawPOSIXDashC = true
					continue
				}
				if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) != "-" {
					scripts = append(scripts, tokens[k+1])
				}
				break
			}
		}
	}
	if !isPS && sawPOSIXDashC && scriptIdx >= 0 && scriptIdx < len(tokens) {
		if strings.TrimSpace(tokens[scriptIdx]) != "-" {
			scripts = append(scripts, tokens[scriptIdx])
		}
	}
	if !isPS && interpBase == "fish" && scriptIdx >= 0 {
		for tc := scriptIdx + 1; tc < len(tokens); tc++ {
			tcRaw := strings.TrimSpace(tokens[tc])
			tcOpt := strings.ToLower(tcRaw)
			if initScript, isInit, ok := extractFishBundledScript(tcRaw); isInit {
				if !ok && tc+1 < len(tokens) {
					initScript = tokens[tc+1]
					tc++
				}
				scripts = append(scripts, initScript)
				for _, subSeg := range splitCommandSegmentsWithEscapes(initScript, true) {
					chdirs = append(chdirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
					chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
				}
				continue
			}
			if tcRaw == "-C" || tcOpt == "--init-command" {
				if tc+1 < len(tokens) {
					initScript := tokens[tc+1]
					scripts = append(scripts, initScript)
					for _, subSeg := range splitCommandSegmentsWithEscapes(initScript, true) {
						chdirs = append(chdirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
						chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
					}
					tc++
				}
				continue
			}
			if strings.HasPrefix(tcRaw, "-C") && len(tcRaw) > 2 {
				initScript := tcRaw[2:]
				scripts = append(scripts, initScript)
				for _, subSeg := range splitCommandSegmentsWithEscapes(initScript, true) {
					chdirs = append(chdirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
					chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
				}
				continue
			}
			if strings.HasPrefix(tcOpt, "--init-command=") {
				initScript := tcRaw[len("--init-command="):]
				scripts = append(scripts, initScript)
				for _, subSeg := range splitCommandSegmentsWithEscapes(initScript, true) {
					chdirs = append(chdirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
					chdirs = append(chdirs, extractShellSinkChdirsDepth(subSeg, true, depth+1)...)
				}
			}
		}
	}
	return scripts, chdirs, innerPOSIX
}

type inlineXargsSink struct {
	cmdIdx int
	tokens []string
	posix  bool
}

func extractInlineXargsSinks(segment string, posixEscapes bool) ([]inlineXargsSink, []string) {
	scripts, chdirs, inPOSIX := extractInlineShellCScripts(segment, posixEscapes)
	var sinks []inlineXargsSink
	var appendFromSeg func(s string, posix bool, d int)
	appendFromSeg = func(s string, posix bool, d int) {
		if d > 3 {
			return
		}
		if xi, xt, xOk := xargsSinkCommandDepth(s, segmentUsesPOSIX(s, posix), 1); xOk && xi >= 0 && xi < len(xt) {
			sinks = append(sinks, inlineXargsSink{cmdIdx: xi, tokens: xt, posix: segmentUsesPOSIX(s, posix) && !isPowerShellInterpreter(xt[xi])})
		}
		chdirs = append(chdirs, extractShellSinkChdirs(s, posix)...)
		if subScripts, subChdirs, subPOSIX := extractInlineShellCScripts(s, posix); len(subScripts) > 0 || len(subChdirs) > 0 {
			chdirs = append(chdirs, subChdirs...)
			for _, sc := range subScripts {
				for _, subSeg := range splitCommandSegmentsWithEscapes(sc, subPOSIX) {
					appendFromSeg(subSeg, subPOSIX, d+1)
				}
			}
		}
	}
	for _, sc := range scripts {
		for _, subSeg := range splitCommandSegmentsWithEscapes(sc, inPOSIX) {
			appendFromSeg(subSeg, inPOSIX, 1)
		}
	}
	return sinks, chdirs
}

func replacePSPipelineVars(script, repl string) (string, bool) {
	var out strings.Builder
	changed := false
	lower := strings.ToLower(script)
	for i := 0; i < len(script); {
		if i+1 < len(script) && script[i] == '$' && (i == 0 || script[i-1] != '`') {
			if i+2 < len(script) && script[i+1] == '{' {
				if end := strings.IndexByte(script[i+2:], '}'); end >= 0 {
					name := strings.ToLower(strings.TrimSpace(script[i+2 : i+2+end]))
					if name == "_" || name == "psitem" {
						nextPos, parentSteps, _ := consumePSPropSuffixChain(script, i+2+end+1)
						val := repl
						if repl != "" && parentSteps > 0 {
							val = psStepParent(repl, parentSteps)
						}
						out.WriteString(val)
						changed = true
						i = nextPos
						continue
					}
				}
			}
			if lower[i+1] == '_' {
				if i+2 >= len(script) || !((lower[i+2] >= 'A' && lower[i+2] <= 'Z') || (lower[i+2] >= 'a' && lower[i+2] <= 'z') || (lower[i+2] >= '0' && lower[i+2] <= '9') || lower[i+2] == '_') {
					nextPos, parentSteps, _ := consumePSPropSuffixChain(script, i+2)
					val := repl
					if repl != "" && parentSteps > 0 {
						val = psStepParent(repl, parentSteps)
					}
					out.WriteString(val)
					changed = true
					i = nextPos
					continue
				}
			} else if strings.HasPrefix(lower[i+1:], "psitem") {
				j := i + 7
				if j >= len(script) || !((lower[j] >= 'A' && lower[j] <= 'Z') || (lower[j] >= 'a' && lower[j] <= 'z') || (lower[j] >= '0' && lower[j] <= '9') || lower[j] == '_') {
					nextPos, parentSteps, _ := consumePSPropSuffixChain(script, j)
					val := repl
					if repl != "" && parentSteps > 0 {
						val = psStepParent(repl, parentSteps)
					}
					out.WriteString(val)
					changed = true
					i = nextPos
					continue
				}
			}
		}
		out.WriteByte(script[i])
		i++
	}
	return out.String(), changed
}

func advancePSArrayValueTokens(tokens []string, idx int) int {
	if idx < 0 || idx >= len(tokens) {
		return idx
	}
	sep := strings.IndexAny(tokens[idx], ":=")
	attached := ""
	if sep >= 0 {
		attached = strings.TrimSpace(tokens[idx][sep+1:])
	}
	parenDepth := 0
	updateParenDepth := func(s string) {
		inSingle := false
		inDouble := false
		for _, r := range s {
			switch {
			case r == '\'' && !inDouble:
				inSingle = !inSingle
			case r == '"' && !inSingle:
				inDouble = !inDouble
			case r == '(' && !inSingle && !inDouble:
				parenDepth++
			case r == ')' && !inSingle && !inDouble:
				parenDepth--
				if parenDepth < 0 {
					parenDepth = 0
				}
			}
		}
	}
	if attached != "" {
		updateParenDepth(attached)
	} else {
		if idx+1 >= len(tokens) {
			return idx
		}
		idx++
		for idx < len(tokens) && (tokens[idx] == "(" || tokens[idx] == "@(" || tokens[idx] == "@") {
			if tokens[idx] == "(" || tokens[idx] == "@(" {
				parenDepth++
			}
			idx++
		}
		if idx >= len(tokens) {
			return len(tokens) - 1
		}
		updateParenDepth(tokens[idx])
	}
	for idx+1 < len(tokens) {
		if parenDepth > 0 {
			idx++
			updateParenDepth(tokens[idx])
			continue
		}
		if strings.HasSuffix(tokens[idx], ",") {
			idx++
			updateParenDepth(tokens[idx])
			continue
		}
		if tokens[idx+1] == "," {
			idx++
			if idx+1 < len(tokens) {
				idx++
				updateParenDepth(tokens[idx])
			}
			continue
		}
		if strings.HasPrefix(tokens[idx+1], ",") {
			idx++
			updateParenDepth(tokens[idx])
			continue
		}
		break
	}
	return idx
}

func stripSegmentRedirectionsMode(seg string, posix bool) string {
	if posix {
		return stripSegmentRedirectionsWithEscapes(seg, true)
	}
	return stripSegmentRedirections(seg)
}

func segmentUsesPOSIX(seg string, posixCtx bool) bool {
	if posixCtx || hasPOSIXShellPrefix(seg) || hasPOSIXShellPrefixBehindWrapper(seg) {
		return true
	}
	if strings.Contains(seg, "<<<") && !segmentTargetsPowerShell(seg) {
		return true
	}
	stripped := stripSegmentRedirections(seg)
	return hasPOSIXShellPrefix(stripped) || hasPOSIXShellPrefixBehindWrapper(stripped)
}

// extractUpstreamScriptPayloads inspects upstream pipe/subshell segments (or
// segments inside <(...)) and returns candidate combined scripts that could be
// fed into a bare shell sink. For each segment it strips leading wrapping
// `{` / `(` and trailing `}` / `)`, then collects echo/printf payloads or all
// remaining args, emitting each chunk individually plus newline-, space-, and
// empty-joined variants.
func extractUpstreamScriptPayloads(segments []string) ([]string, bool) {
	return extractUpstreamScriptPayloadsWithEscapes(segments, false)
}

func extractUpstreamScriptPayloadsWithEscapes(segments []string, posixEscapes bool) ([]string, bool) {
	return extractUpstreamScriptPayloadsDepth(segments, posixEscapes, 0)
}

func extractPSHereStringBodies(s string) []string {
	runes := []rune(s)
	var out []string
	for i := 0; i < len(runes); {
		if _, bodyStart, bodyEnd, endIdx, ok := psHereStringAt(runes, i); ok {
			body := strings.TrimSpace(string(runes[bodyStart:bodyEnd]))
			if body != "" {
				out = append(out, body)
			}
			i = endIdx
			continue
		}
		i++
	}
	return out
}

func extractUpstreamScriptPayloadsDepth(segments []string, posixEscapes bool, depth int) ([]string, bool) {
	if depth > 4 {
		return nil, true
	}
	var out []string
	var allChunks []string
	var stream strings.Builder
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		for _, hb := range extractPSHereStringBodies(seg) {
			out = append(out, hb)
			stream.WriteString(hb)
			stream.WriteString("\n")
		}
		for _, h := range extractHereStringPayloadsMode(seg, posixEscapes) {
			ht := strings.TrimSpace(h)
			if ht != "" {
				out = append(out, ht)
				stream.WriteString(ht)
				stream.WriteString("\n")
			}
		}
		if seg == "" {
			continue
		}
		inPS, inPSOv := extractInputProcessSubPayloadsChecked(seg)
		if inPSOv {
			return nil, true
		}
		for _, inP := range inPS {
			for _, sub := range splitCommandSegmentsWithEscapes(inP, true) {
				subCandidates, subOv := extractUpstreamScriptPayloadsDepth([]string{sub}, true, depth+1)
				if subOv {
					return nil, true
				}
				out = append(out, subCandidates...)
				stream.WriteString(strings.Join(subCandidates, "\n"))
				stream.WriteString("\n")
			}
		}
		segPOSIX := posixEscapes || segmentUsesPOSIX(seg, false)
		if strings.Contains(seg, "{") && hasUnquotedBraceMode(seg, segPOSIX) {
			expanded, ov := expandBracesRawSegmentMode(seg, segPOSIX)
			if ov {
				return nil, true
			}
			if expanded != "" {
				seg = expanded
			}
		}
		seg = strings.TrimPrefix(seg, "{")
		seg = strings.TrimPrefix(seg, "(")
		seg = strings.TrimSuffix(seg, "}")
		seg = strings.TrimSuffix(seg, ")")
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		segPOSIX = posixEscapes || segmentUsesPOSIX(seg, false)
		args := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(seg, segPOSIX), segPOSIX)
		if len(args) == 0 {
			continue
		}
		cmdIdx := skipCommandPrefix(args)
		if cmdIdx >= len(args) {
			continue
		}
		base := pathBaseLower(args[cmdIdx])
		rest := args[cmdIdx+1:]
		var chunks []string
		switch base {
		case "echo":
			suppressNL := false
			interpretEscapes := false
			for len(rest) > 0 && isEchoShortOption(rest[0]) {
				for _, b := range strings.TrimSpace(rest[0])[1:] {
					switch b {
					case 'n':
						suppressNL = true
					case 'e':
						interpretEscapes = true
					case 'E':
						interpretEscapes = false
					}
				}
				rest = rest[1:]
			}
			chunks = rest
			payload := strings.Join(rest, " ")
			if interpretEscapes {
				var stopped bool
				payload, stopped = interpretBackslashEscapes(payload)
				if stopped {
					suppressNL = true
				}
			}
			stream.WriteString(payload)
			if !suppressNL {
				stream.WriteString("\n")
			}
		case "printf":
			if len(rest) > 1 && rest[0] == "--" {
				rest = rest[1:]
			}
			if len(rest) > 0 {
				expanded, overflow := expandPrintfStream(rest[0], rest[1:])
				if overflow {
					return nil, true
				}
				stream.WriteString(expanded)
				rest = rest[1:]
			}
			chunks = rest
		default:
			chunks = rest
			stream.WriteString(strings.Join(rest, " "))
			stream.WriteString("\n")
		}
		for _, c := range chunks {
			out = append(out, c)
		}
		if len(chunks) > 0 {
			out = append(out, strings.Join(chunks, "\n"))
			out = append(out, strings.Join(chunks, " "))
			out = append(out, strings.Join(chunks, ""))
		}
		allChunks = append(allChunks, chunks...)
	}
	if len(allChunks) > 0 {
		out = append(out, strings.Join(allChunks, "\n"))
		out = append(out, strings.Join(allChunks, " "))
		out = append(out, strings.Join(allChunks, ""))
	}
	if stream.Len() > 0 {
		s := stream.String()
		if strings.ContainsRune(s, '\x00') {
			parts := strings.Split(s, "\x00")
			var nonEmpty []string
			for _, p := range parts {
				if p != "" {
					nonEmpty = append(nonEmpty, p)
				}
			}
			for _, p := range nonEmpty {
				out = append(out, p)
			}
			if len(nonEmpty) > 0 {
				out = append(out, strings.Join(nonEmpty, "\n"))
				out = append(out, strings.Join(nonEmpty, " "))
			}
		} else {
			out = append(out, s)
		}
	}
	return out, false
}

// decodeBackslashEscape decodes a single ANSI/POSIX backslash escape at
// runes[i], returning the decoded byte, the index just past the escape, and
// whether an escape matched. When echoOctal is true (echo -e / printf %b),
// `\0NNN` consumes `\0` plus up to three octal digits.
func decodeBackslashEscape(runes []rune, i int, echoOctal bool) (rune, bool, int, bool) {
	if i+1 >= len(runes) || runes[i] != '\\' {
		return 0, false, i, false
	}
	next := runes[i+1]
	switch next {
	case 'n':
		return '\n', true, i + 2, true
	case 'r':
		return '\r', true, i + 2, true
	case 't':
		return '\t', true, i + 2, true
	case '\\':
		return '\\', true, i + 2, true
	case 'a':
		return '\a', true, i + 2, true
	case 'b':
		return '\b', true, i + 2, true
	case 'f':
		return '\f', true, i + 2, true
	case 'v':
		return '\v', true, i + 2, true
	case 'c':
		return rune(-1), true, i + 2, true
	case 'e', 'E':
		return 0x1b, true, i + 2, true
	case 'x':
		val := 0
		k := i + 2
		for k < len(runes) && k < i+4 {
			h := runes[k]
			switch {
			case h >= '0' && h <= '9':
				val = val*16 + int(h-'0')
			case h >= 'a' && h <= 'f':
				val = val*16 + int(h-'a'+10)
			case h >= 'A' && h <= 'F':
				val = val*16 + int(h-'A'+10)
			default:
				if k > i+2 {
					return rune(val), true, k, true
				}
				return 0, false, i, false
			}
			k++
		}
		if k > i+2 {
			return rune(val), true, k, true
		}
		return 0, false, i, false
	case 'u':
		val := 0
		k := i + 2
		hexDigits := 0
		for k < len(runes) && hexDigits < 4 {
			h := runes[k]
			switch {
			case h >= '0' && h <= '9':
				val = val*16 + int(h-'0')
			case h >= 'a' && h <= 'f':
				val = val*16 + int(h-'a'+10)
			case h >= 'A' && h <= 'F':
				val = val*16 + int(h-'A'+10)
			default:
				if hexDigits > 0 {
					return rune(val), false, k, true
				}
				return 0, false, i, false
			}
			k++
			hexDigits++
		}
		if hexDigits > 0 {
			return rune(val), false, k, true
		}
		return 0, false, i, false
	case 'U':
		val := 0
		k := i + 2
		hexDigits := 0
		for k < len(runes) && hexDigits < 8 {
			h := runes[k]
			switch {
			case h >= '0' && h <= '9':
				val = val*16 + int(h-'0')
			case h >= 'a' && h <= 'f':
				val = val*16 + int(h-'a'+10)
			case h >= 'A' && h <= 'F':
				val = val*16 + int(h-'A'+10)
			default:
				if hexDigits > 0 {
					return rune(val), false, k, true
				}
				return 0, false, i, false
			}
			k++
			hexDigits++
		}
		if hexDigits > 0 {
			return rune(val), false, k, true
		}
		return 0, false, i, false
	case '0', '1', '2', '3', '4', '5', '6', '7':
		k := i + 1
		if echoOctal && next == '0' {
			k++
		}
		val := 0
		digits := 0
		for k < len(runes) && digits < 3 && runes[k] >= '0' && runes[k] <= '7' {
			val = val*8 + int(runes[k]-'0')
			k++
			digits++
		}
		if digits > 0 || (echoOctal && next == '0') {
			return rune(val & 0xff), true, k, true
		}
	}
	return 0, false, i, false
}

// interpretBackslashEscapes decodes echo -e / printf %b backslash escape sequences in s.
// It returns the decoded string and whether output was stopped early by a `\c`
// escape (in which case the returned bool is true).
func interpretBackslashEscapes(s string) (string, bool) {
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); {
		if r, rawByte, next, ok := decodeBackslashEscape(runes, i, true); ok {
			if r < 0 {
				return b.String(), true
			}
			if rawByte {
				b.WriteByte(byte(r))
			} else {
				b.WriteRune(r)
			}
			i = next
			continue
		}
		b.WriteRune(runes[i])
		i++
	}
	return b.String(), false
}

// shouldSpaceJoinInterpArgs reports whether tok names an interpreter whose
// arguments should be re-analysed as a space-joined payload.
func shouldSpaceJoinInterpArgs(tok string) bool {
	switch normalizeCmdBase(tok) {
	case "eval", "invoke-expression", "iex", "powershell", "pwsh", "cmd", "fish":
		return true
	}
	return false
}

// hasVersionedBase reports whether base is a versioned variant of prefix, such
// as python3.11, node20, or ruby3.0.
func hasVersionedBase(base, prefix string) bool {
	if base == prefix {
		return true
	}
	if !strings.HasPrefix(base, prefix) || len(base) == len(prefix) {
		return false
	}
	for idx, r := range base[len(prefix):] {
		if (r < '0' || r > '9') && r != '.' && !(idx == 0 && r == '-') {
			return false
		}
	}
	return true
}

// isScriptRuntime reports whether token names a scripting runtime interpreter,
// including versioned binaries such as python3.11, node20, or ruby3.0.
func isScriptRuntime(token string) bool {
	base := strings.TrimSuffix(pathBaseLower(token), ".exe")
	switch base {
	case "pwsh", "powershell", "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "cmd":
		return true
	}
	for _, prefix := range []string{"python", "py", "node", "nodejs", "deno", "bun", "ruby", "perl", "php"} {
		if hasVersionedBase(base, prefix) {
			return true
		}
	}
	return false
}

// skipCmdRedirection skips a leading cmd.exe redirection (e.g. `1>NUL `, `2>&1 `,
// `>NUL `, `<foo `) starting at i and returns the index after the redirection
// plus any trailing whitespace, reporting whether a redirection was consumed.
func skipCmdRedirection(seg string, i int) (int, bool) {
	j := i
	for j < len(seg) && seg[j] >= '0' && seg[j] <= '9' {
		j++
	}
	if j >= len(seg) || (seg[j] != '>' && seg[j] != '<') {
		return i, false
	}
	j++
	if j < len(seg) && seg[j] == '>' {
		j++
	}
	if j < len(seg) && seg[j] == '&' {
		j++
		if j < len(seg) && seg[j] >= '0' && seg[j] <= '9' {
			j++
		}
	}
	for j < len(seg) && (seg[j] == ' ' || seg[j] == '\t') {
		j++
	}
	if j >= len(seg) || seg[j] == '\r' || seg[j] == '\n' {
		return i, false
	}
	for j < len(seg) && seg[j] != ' ' && seg[j] != '\t' && seg[j] != '\r' && seg[j] != '\n' &&
		seg[j] != '&' && seg[j] != '|' && seg[j] != ';' && seg[j] != '<' && seg[j] != '>' &&
		seg[j] != '(' && seg[j] != ')' {
		j++
	}
	for j < len(seg) && (seg[j] == ' ' || seg[j] == '\t') {
		j++
	}
	return j, true
}

// normalizeCmdExePayload normalizes an explicit cmd.exe /c, /k, or /r payload by
// replacing unquoted `;` and `,` separators with spaces and recursively
// normalizing each `&`- or `|`-separated command piece.
func stripCmdUnquotedSingleQuotes(s string) string {
	var b strings.Builder
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inDouble = !inDouble
			b.WriteByte(ch)
			continue
		}
		if ch == '\'' && !inDouble {
			b.WriteString("' '")
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func normalizeCmdExePayload(payload string) string {
	var b strings.Builder
	inDouble := false
	parenDepth := 0
	start := 0
	flush := func(end int) {
		if end > start {
			b.WriteString(normalizeCmdInternalSegment(payload[start:end]))
		}
	}
	for i := 0; i < len(payload); i++ {
		ch := payload[i]
		if ch == '"' {
			inDouble = !inDouble
			continue
		}
		if inDouble {
			continue
		}
		if ch == '^' && i+1 < len(payload) {
			i++
			continue
		}
		switch ch {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ';':
			flush(i)
			b.WriteByte(' ')
			start = i + 1
		case ',':
			if parenDepth > 0 {
				continue
			}
			flush(i)
			b.WriteByte(' ')
			start = i + 1
		case '&', '|':
			if parenDepth > 0 {
				continue
			}
			flush(i)
			b.WriteByte(ch)
			start = i + 1
		}
	}
	flush(len(payload))
	return b.String()
}

// parseStartSwitchToken parses a bundled cmd.exe `start` switch token such as
// `/b`, `/d`, `/dsub`, `/b/dsub/deep`, `/wait/d"sub dir"` or `/node:0`. It
// reports the directories embedded in the token, whether the switch consumes
// the following token as a directory, whether it consumes the following token
// as an unrelated value, and whether the token was a switch at all.
func parseStartSwitchToken(tok string) (dirs []string, takesNextDir, takesNextOther, isSwitch bool) {
	if !strings.HasPrefix(tok, "/") {
		return nil, false, false, false
	}
	valueless := []string{"/abovenormal", "/belownormal", "/separate", "/realtime", "/shared",
		"/normal", "/wait", "/high", "/low", "/min", "/max", "/b", "/w", "/i"}
	p := 0
	for p < len(tok) {
		if tok[p] != '/' {
			return nil, false, false, false
		}
		lowRem := strings.ToLower(tok[p:])
		matched := false
		for _, sw := range valueless {
			if strings.HasPrefix(lowRem, sw) && (len(lowRem) == len(sw) || lowRem[len(sw)] == '/') {
				p += len(sw)
				isSwitch = true
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		for _, sw := range []string{"/node", "/affinity"} {
			if !strings.HasPrefix(lowRem, sw) {
				continue
			}
			if len(lowRem) == len(sw) {
				return dirs, false, true, true
			}
			if lowRem[len(sw)] == ':' || lowRem[len(sw)] == '=' {
				p += len(sw) + 1
				for p < len(tok) && tok[p] != '/' {
					p++
				}
				isSwitch = true
				matched = true
				break
			}
			if lowRem[len(sw)] == '/' {
				p += len(sw)
				isSwitch = true
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if strings.HasPrefix(lowRem, "/d") {
			isSwitch = true
			if len(lowRem) == 2 {
				return dirs, true, false, true
			}
			rest := tok[p+2:]
			if len(rest) > 0 && (rest[0] == ':' || rest[0] == '=') {
				rest = rest[1:]
			}
			rest = strings.Trim(rest, " \t\"")
			if rest != "" {
				dirs = append(dirs, rest)
			}
			return dirs, false, false, true
		}
		return nil, false, false, false
	}
	return dirs, false, false, isSwitch
}

// normalizeCmdInternalSegment rewrites cmd.exe internal-command invocations
// that glue the verb to its operands (`del/f build`, `rd,s build`, `cd"a b"`,
// `pushd=a,b`) into the whitespace-separated form the POSIX-oriented scanners
// expect. Only the leading internal-command verb is recognized; anything else
// is returned unchanged.
func extractCmdStartDirs(seg string) []string {
	dirs := []string{}
	cmdStart := 0
	for cmdStart < len(seg) {
		ch := seg[cmdStart]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '@' || ch == '(' {
			cmdStart++
			continue
		}
		next, ok := skipCmdRedirection(seg, cmdStart)
		if ok {
			cmdStart = next
			continue
		}
		break
	}
	if cmdStart >= len(seg) {
		return dirs
	}
	rest := seg[cmdStart:]
	for {
		skipped := false
		if len(rest) >= 4 && strings.EqualFold(rest[:4], "call") && (len(rest) == 4 || rest[4] == ' ' || rest[4] == '\t' || rest[4] == '/' || rest[4] == ',' || rest[4] == '=' || rest[4] == ';') {
			rest = rest[4:]
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '/' || rest[0] == ',' || rest[0] == '=' || rest[0] == ';') {
				rest = rest[1:]
			}
			skipped = true
		}
		if !skipped && len(rest) >= 5 && strings.EqualFold(rest[:5], "start") && len(rest) > 5 && (rest[5] == ' ' || rest[5] == '\t' || rest[5] == '/' || rest[5] == ',' || rest[5] == '=' || rest[5] == ';') {
			after := rest[5:]
			for len(after) > 0 && (after[0] == ' ' || after[0] == '\t' || after[0] == ',' || after[0] == '=' || after[0] == ';') {
				after = after[1:]
			}
			swEnd := 0
			skippedTitle := false
			for swEnd < len(after) {
				prevEnd := swEnd
				if after[swEnd] == '/' {
					swStart := swEnd
					swEnd++
					inQ := false
					for swEnd < len(after) && (inQ || (after[swEnd] != ' ' && after[swEnd] != '\t')) {
						if after[swEnd] == '"' {
							inQ = !inQ
						}
						swEnd++
					}
					swEndRaw := swEnd
					swDirs, nextDir, nextOther, _ := parseStartSwitchToken(after[swStart:swEndRaw])
					dirs = append(dirs, swDirs...)
					for swEnd < len(after) && (after[swEnd] == ' ' || after[swEnd] == '\t') {
						swEnd++
					}
					if nextDir || nextOther {
						valStart := swEnd
						if swEnd < len(after) && after[swEnd] == '"' {
							swEnd++
							for swEnd < len(after) && after[swEnd] != '"' {
								swEnd++
							}
							if swEnd < len(after) {
								swEnd++
							}
						} else {
							for swEnd < len(after) && after[swEnd] != ' ' && after[swEnd] != '\t' {
								swEnd++
							}
						}
						for swEnd < len(after) && (after[swEnd] == ' ' || after[swEnd] == '\t') {
							swEnd++
						}
						if nextDir {
							dir := strings.Trim(after[valStart:swEnd], " \t\"")
							if dir != "" {
								dirs = append(dirs, dir)
							}
						}
					}
				} else if !skippedTitle && after[swEnd] == '"' {
					swEnd++
					for swEnd < len(after) && after[swEnd] != '"' {
						swEnd++
					}
					if swEnd < len(after) {
						swEnd++
					}
					nextPos := swEnd
					for nextPos < len(after) && (after[nextPos] == ' ' || after[nextPos] == '\t') {
						nextPos++
					}
					if nextPos < len(after) {
						skippedTitle = true
						swEnd = nextPos
					} else {
						swEnd = prevEnd
					}
				}
				if swEnd == prevEnd {
					break
				}
			}
			return dirs
		}
		if !skipped {
			if afterIf, wasIf, ifOK := stripCmdIfPrefix(rest); wasIf && ifOK {
				rest = afterIf
				skipped = true
			}
		}
		if skipped {
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '@' || rest[0] == '(') {
				rest = rest[1:]
			}
			for len(rest) > 0 {
				next, ok := skipCmdRedirection(rest, 0)
				if !ok {
					break
				}
				rest = rest[next:]
			}
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '@' || rest[0] == '(') {
				rest = rest[1:]
			}
		}
		if !skipped {
			break
		}
	}
	return dirs
}

func normalizeCmdInternalSegment(seg string) string {
	cmdStart := 0
	for cmdStart < len(seg) {
		ch := seg[cmdStart]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '@' || ch == '(' {
			cmdStart++
			continue
		}
		next, ok := skipCmdRedirection(seg, cmdStart)
		if ok {
			cmdStart = next
			continue
		}
		break
	}
	if cmdStart >= len(seg) {
		return seg
	}
	rest := seg[cmdStart:]
	strippedIf := false
	for {
		skipped := false
		if len(rest) >= 4 && strings.EqualFold(rest[:4], "call") && (len(rest) == 4 || rest[4] == ' ' || rest[4] == '\t' || rest[4] == '/' || rest[4] == ',' || rest[4] == '=' || rest[4] == ';') {
			rest = rest[4:]
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '/' || rest[0] == ',' || rest[0] == '=' || rest[0] == ';') {
				rest = rest[1:]
			}
			skipped = true
		}
		if !skipped && len(rest) >= 5 && strings.EqualFold(rest[:5], "start") && len(rest) > 5 && (rest[5] == ' ' || rest[5] == '\t' || rest[5] == '/' || rest[5] == ',' || rest[5] == '=' || rest[5] == ';') {
			glued := rest[5] == '/' || rest[5] == ',' || rest[5] == '=' || rest[5] == ';'
			after := rest[5:]
			for len(after) > 0 && (after[0] == ' ' || after[0] == '\t' || after[0] == ',' || after[0] == '=' || after[0] == ';') {
				after = after[1:]
			}
			swEnd := 0
			skippedTitle := false
			for swEnd < len(after) {
				prevEnd := swEnd
				if after[swEnd] == '/' {
					swStart := swEnd
					swEnd++
					inQ := false
					for swEnd < len(after) && (inQ || (after[swEnd] != ' ' && after[swEnd] != '\t')) {
						if after[swEnd] == '"' {
							inQ = !inQ
						}
						swEnd++
					}
					_, nextDir, nextOther, _ := parseStartSwitchToken(after[swStart:swEnd])
					for swEnd < len(after) && (after[swEnd] == ' ' || after[swEnd] == '\t') {
						swEnd++
					}
					if nextDir || nextOther {
						if swEnd < len(after) && after[swEnd] == '"' {
							swEnd++
							for swEnd < len(after) && after[swEnd] != '"' {
								swEnd++
							}
							if swEnd < len(after) {
								swEnd++
							}
						} else {
							for swEnd < len(after) && after[swEnd] != ' ' && after[swEnd] != '\t' {
								swEnd++
							}
						}
						for swEnd < len(after) && (after[swEnd] == ' ' || after[swEnd] == '\t') {
							swEnd++
						}
					}
				} else if !skippedTitle && after[swEnd] == '"' {
					swEnd++
					for swEnd < len(after) && after[swEnd] != '"' {
						swEnd++
					}
					if swEnd < len(after) {
						swEnd++
					}
					nextPos := swEnd
					for nextPos < len(after) && (after[nextPos] == ' ' || after[nextPos] == '\t') {
						nextPos++
					}
					if nextPos < len(after) {
						skippedTitle = true
						swEnd = nextPos
					} else {
						swEnd = prevEnd
					}
				}
				if swEnd == prevEnd {
					break
				}
			}
			if glued {
				return seg[:cmdStart] + "start " + after[:swEnd] + normalizeCmdInternalSegment(after[swEnd:])
			}
			rest = after[swEnd:]
			skipped = true
		}
		if !skipped && len(rest) >= 3 && strings.EqualFold(rest[:3], "for") && len(rest) > 3 && (rest[3] == ' ' || rest[3] == '\t' || rest[3] == '/' || rest[3] == '=' || rest[3] == ',' || rest[3] == ';' || rest[3] == ':') {
			forArg := rest
			if rest[3] == '=' || rest[3] == ',' || rest[3] == ';' || rest[3] == ':' {
				forArg = "for " + rest[4:]
			}
			if expanded, ok, _ := expandCmdForSegment(seg, cmdStart, forArg); ok {
				return expanded
			}
		}
		if !skipped {
			if afterIf, wasIf, ifOK := stripCmdIfPrefix(rest); wasIf {
				strippedIf = true
				rest = afterIf
				skipped = ifOK
			}
		}
		if skipped {
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '@') {
				rest = rest[1:]
			}
			for len(rest) > 0 {
				next, ok := skipCmdRedirection(rest, 0)
				if !ok {
					break
				}
				rest = rest[next:]
			}
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
				rest = rest[1:]
			}
		}
		if !skipped {
			break
		}
	}
	if len(rest) == 0 {
		return seg
	}
	if rest[0] == '(' {
		depth := 1
		closeIdx := -1
		inDouble := false
		for i := 1; i < len(rest); i++ {
			if rest[i] == '"' {
				inDouble = !inDouble
				continue
			}
			if inDouble {
				continue
			}
			if rest[i] == '(' {
				depth++
			} else if rest[i] == ')' {
				depth--
				if depth == 0 {
					closeIdx = i
					break
				}
			}
		}
		if closeIdx > 0 {
			thenPart := rest[1:closeIdx]
			afterParen := rest[closeIdx+1:]
			for len(afterParen) > 0 && (afterParen[0] == ' ' || afterParen[0] == '\t') {
				afterParen = afterParen[1:]
			}
			if len(afterParen) >= 4 && strings.EqualFold(afterParen[:4], "else") && (len(afterParen) == 4 || afterParen[4] == ' ' || afterParen[4] == '\t' || afterParen[4] == '=' || afterParen[4] == ',' || afterParen[4] == ';') {
				elsePart := strings.TrimLeft(afterParen[4:], " \t=,;")
				for len(elsePart) > 0 && (elsePart[0] == ' ' || elsePart[0] == '\t') {
					elsePart = elsePart[1:]
				}
				if len(elsePart) > 0 && elsePart[0] == '(' {
					depth2 := 1
					closeIdx2 := -1
					inDouble2 := false
					for i := 1; i < len(elsePart); i++ {
						if elsePart[i] == '"' {
							inDouble2 = !inDouble2
							continue
						}
						if inDouble2 {
							continue
						}
						if elsePart[i] == '(' {
							depth2++
						} else if elsePart[i] == ')' {
							depth2--
							if depth2 == 0 {
								closeIdx2 = i
								break
							}
						}
					}
					if closeIdx2 > 0 {
						elsePart = elsePart[1:closeIdx2]
					}
				}
				return seg[:cmdStart] + normalizeCmdExePayload(thenPart) + " & " + normalizeCmdExePayload(elsePart)
			}
			return seg[:cmdStart] + normalizeCmdExePayload(thenPart)
		}
	}
	if strippedIf && len(rest) > 0 {
		trimmedRest := strings.TrimLeft(rest, " \t@(")
		if trimmedRest != "" {
			return seg[:cmdStart] + normalizeCmdExePayload(trimmedRest)
		}
	}
	if len(rest) == 0 {
		return seg
	}
	cmdStart = len(seg) - len(rest)
	boundary := func(b byte) bool {
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
			return false
		case b == '_' || b == '-':
			return false
		}
		return true
	}
	// A quoted executable path ("C:\Windows\System32\cmd.exe"=/c, "cmd.exe"=/c)
	// may glue the switch delimiter directly after the closing quote.
	if len(rest) > 0 && rest[0] == '"' {
		closeQ := strings.IndexByte(rest[1:], '"')
		if closeQ > 0 {
			inner := rest[1 : 1+closeQ]
			if slash := strings.LastIndexAny(inner, `/\`); slash >= 0 {
				inner = inner[slash+1:]
			}
			switch strings.ToLower(inner) {
			case "cmd", "cmd.exe", "pwsh", "pwsh.exe", "powershell", "powershell.exe", "start", "start.exe":
				delimIdx := cmdStart + 1 + closeQ + 1
				if delimIdx < len(seg) {
					delim := seg[delimIdx]
					if delim == '=' || delim == ',' || delim == ';' {
						return seg[:delimIdx] + " " + normalizeCmdExePayload(seg[delimIdx+1:])
					}
					if delim == '/' {
						return seg[:delimIdx] + " " + seg[delimIdx:]
					}
				}
			}
		}
	}
	// headEnd marks the end of the executable token, which may be path-qualified
	// (C:\Windows\System32\cmd.exe=/c, /usr/bin/pwsh=-c). A switch glued to the
	// executable name (cmd.exe/c) also terminates the head.
	headEnd := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == ' ' || rest[i] == '\t' || rest[i] == '=' || rest[i] == ',' || rest[i] == ';' {
			headEnd = i
			break
		}
	}
	cmdVerbs := []string{"powershell", "pwsh", "cmd", "start"}
	for i := 1; i < headEnd; i++ {
		if rest[i] != '/' && rest[i] != '\\' {
			continue
		}
		before := strings.ToLower(rest[:i])
		glued := strings.HasSuffix(before, ".exe")
		for _, cand := range cmdVerbs {
			if strings.HasSuffix(before, cand) {
				glued = true
			}
		}
		if glued {
			headEnd = i
			break
		}
	}
	// prefixLen keeps any directory prefix of a path-qualified executable so the
	// normalized tail survives while the delimiter is rewritten.
	prefixLen := 0
	for i := 0; i < headEnd; i++ {
		if rest[i] != '/' && rest[i] != '\\' {
			continue
		}
		tail := rest[i+1:]
		for _, cand := range cmdVerbs {
			if len(tail) >= len(cand) && strings.EqualFold(tail[:len(cand)], cand) {
				prefixLen = i + 1
				break
			}
		}
	}
	candRest := rest[prefixLen:]
	verb := ""
	for _, cand := range []string{"rmdir", "erase", "chdir", "pushd", "pcapsule", "rename", "move", "ren", "rd", "del", "cd", "cmd", "start", "pwsh", "powershell"} {
		if len(candRest) < len(cand) || !strings.EqualFold(candRest[:len(cand)], cand) {
			continue
		}
		if len(candRest) > len(cand) && !boundary(candRest[len(cand)]) {
			continue
		}
		if len(verb) < len(cand) {
			verb = cand
		}
	}
	if verb == "" {
		return seg
	}
	verbEnd := cmdStart + prefixLen + len(verb)
	if len(seg) >= verbEnd+4 && strings.EqualFold(seg[verbEnd:verbEnd+4], ".exe") {
		verbEnd = verbEnd + 4
	}
	if verbEnd >= len(seg) {
		return seg
	}
	delim := seg[verbEnd]
	isDelVerb := verb == "rd" || verb == "rmdir" || verb == "del" || verb == "erase"
	isCdVerb := verb == "cd" || verb == "chdir" || verb == "pushd"
	isCmdArgSepVerb := verb == "rename" || verb == "ren" || verb == "move" || verb == "pcapsule"
	isCmdVerb := verb == "cmd" || verb == "start" || verb == "pwsh" || verb == "powershell"
	if isDelVerb {
		if delim != '/' && delim != '"' && delim != ',' && delim != '=' && delim != ';' {
			return seg
		}
	} else if isCmdVerb {
		if delim != '/' && delim != '=' && delim != ';' && delim != ',' {
			return seg
		}
	} else if isCdVerb {
		if delim != '"' && delim != ',' && delim != '=' && delim != ';' {
			return seg
		}
	} else if isCmdArgSepVerb {
		if delim != '"' && delim != ',' && delim != '=' && delim != ';' {
			return seg
		}
	} else {
		return seg
	}
	subst := !isCmdVerb && (isDelVerb || isCdVerb || delim == ',' || delim == '=' || delim == ';' || (isCmdArgSepVerb && delim == ';'))
	if isCmdVerb && (delim == '=' || delim == ';' || delim == ',') {
		subst = true
	}
	out := make([]byte, 0, len(seg)+8)
	for i := 0; i < cmdStart; i++ {
		if seg[i] == '(' {
			out = append(out, ' ')
		} else {
			out = append(out, seg[i])
		}
	}
	out = append(out, seg[cmdStart:verbEnd]...)
	out = append(out, ' ')
	inDouble := false
	atTokenStart := true
	inSlashToken := false
	for i := verbEnd; i < len(seg); i++ {
		ch := seg[i]
		if i == verbEnd && (ch == ',' || ch == '=' || ch == ';') {
			// The delimiter is dropped; the operands follow the verb directly.
			if isCmdVerb && i+1 < len(seg) {
				sub := normalizeCmdInternalSegment(seg[i+1:])
				out = append(out, sub...)
				return string(out)
			}
			continue
		}
		if ch == '"' {
			inDouble = !inDouble
			atTokenStart = false
			out = append(out, ch)
			continue
		}
		if !inDouble {
			switch {
			case ch == ';':
				if isCmdArgSepVerb {
					out = append(out, ' ')
					atTokenStart = true
					inSlashToken = false
					continue
				}
			case ch == ',' || ch == '=':
				if subst {
					out = append(out, ' ')
					atTokenStart = true
					inSlashToken = false
					continue
				}
			case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
				out = append(out, ch)
				atTokenStart = true
				inSlashToken = false
				continue
			case isDelVerb && ch == '/':
				if inSlashToken {
					out = append(out, ' ', '/')
					continue
				}
				if atTokenStart {
					inSlashToken = true
					out = append(out, ch)
					continue
				}
			}
		}
		out = append(out, ch)
		atTokenStart = false
	}
	return string(out)
}

// findHasExplicitStartPath reports whether a find invocation names an explicit
// starting path instead of relying on find's implicit current-directory walk.
func findHasExplicitStartPath(tokens []string) bool {
	for i := 1; i < len(tokens); i++ {
		tok := strings.TrimSpace(tokens[i])
		if tok == "" {
			continue
		}
		switch tok {
		case "-H", "-L", "-P":
			continue
		case "-D":
			i++
			continue
		}
		if strings.HasPrefix(tok, "-O") {
			continue
		}
		if tok == "-f" {
			return true
		}
		if strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "!") || tok == "(" || tok == ")" {
			return false
		}
		return true
	}
	return false
}

// segmentHasRecursiveDelete reports whether the segment performs a recursive
// delete, either through find's action verbs or through a script/shell runtime
// payload that removes directory trees.
func segmentHasRecursiveDelete(segment string, tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	if !segmentUsesPOSIX(segment, runtime.GOOS != "windows") {
		segment = normalizeCmdInternalSegment(segment)
	}
	if psTextHasDeleteMethod(strings.ToLower(segment)) {
		return true
	}
	cmdBase := strings.TrimSuffix(pathBaseLower(tokens[0]), ".exe")
	effTokens := tokens
	if wCmdIdx, _, _ := scanWrapperPrefix(tokens); wCmdIdx > 0 && wCmdIdx < len(tokens) {
		effTokens = tokens[wCmdIdx:]
	}
	effBase := strings.TrimSuffix(pathBaseLower(effTokens[0]), ".exe")
	if effBase == "find" {
		for k := 1; k < len(effTokens); k++ {
			lt := strings.ToLower(strings.TrimSpace(effTokens[k]))
			if lt == "-delete" {
				return true
			}
			if (lt == "-exec" || lt == "-execdir" || lt == "-ok" || lt == "-okdir") && k+1 < len(effTokens) {
				execTokens := effTokens[k+1:]
				execCmdIdx, execWrappers, _ := scanWrapperPrefix(execTokens)
				if execCmdIdx >= 0 && execCmdIdx < len(execTokens) {
					execBase := strings.TrimSuffix(pathBaseLower(execTokens[execCmdIdx]), ".exe")
					_, isDel := deleteCommands[execBase]
					_, isDestr := destructiveCommands[execBase]
					if isDel || isDestr || isShellInterpreter(execTokens[execCmdIdx]) || isScriptRuntime(execTokens[execCmdIdx]) ||
						execBase == "unlink" || execBase == "shred" || execBase == "srm" || execBase == "wipe" {
						return true
					}
					if execWrappers["env"] || execBase == "env" {
						checkExecPayload := func(payload string) bool {
							if payload == "" {
								return false
							}
							payloadTokens := tokenizeShellArgsWithEscapes(payload, segmentUsesPOSIX(payload, false))
							if len(payloadTokens) == 0 {
								return false
							}
							if outerHasScriptRuntime(payload) {
								return true
							}
							payloadCmdIdx, _, _ := scanWrapperPrefix(payloadTokens)
							if payloadCmdIdx < 0 || payloadCmdIdx >= len(payloadTokens) {
								return false
							}
							payloadBase := strings.TrimSuffix(pathBaseLower(payloadTokens[payloadCmdIdx]), ".exe")
							_, pDel := deleteCommands[payloadBase]
							_, pDestr := destructiveCommands[payloadBase]
							return pDel || pDestr || isShellInterpreter(payloadTokens[payloadCmdIdx]) || isScriptRuntime(payloadTokens[payloadCmdIdx]) ||
								payloadBase == "unlink" || payloadBase == "shred" || payloadBase == "srm" || payloadBase == "wipe"
						}
						for _, payload := range envAttachedSplitArgs(execTokens) {
							if checkExecPayload(payload) {
								return true
							}
						}
						for ek := 1; ek < len(execTokens); ek++ {
							arg := execTokens[ek]
							if arg == "--" {
								break
							}
							var payload string
							switch {
							case arg == "-S" || arg == "--split-string":
								if ek+1 >= len(execTokens) {
									continue
								}
								payload = execTokens[ek+1]
							case strings.HasPrefix(arg, "--split-string="):
								payload = strings.TrimPrefix(arg, "--split-string=")
							default:
								continue
							}
							if checkExecPayload(payload) {
								return true
							}
						}
					}
				}
			}
		}
		return false
	}
	if cmdBase == "env" && textHasScriptDeleteAPI(segment) {
		checkPayload := func(payload string) bool {
			if payload == "" {
				return false
			}
			payloadTokens := tokenizeShellArgsWithEscapes(payload, segmentUsesPOSIX(payload, false))
			if len(payloadTokens) == 0 {
				return false
			}
			payloadCmdIdx, _, _ := scanWrapperPrefix(payloadTokens)
			if payloadCmdIdx < 0 || payloadCmdIdx >= len(payloadTokens) {
				return false
			}
			payloadCmd := strings.TrimSuffix(pathBaseLower(payloadTokens[payloadCmdIdx]), ".exe")
			return isScriptRuntime(payloadCmd) || isShellInterpreter(payloadCmd) || outerHasScriptRuntime(payload)
		}
		for _, payload := range envAttachedSplitArgs(tokens) {
			if checkPayload(payload) {
				return true
			}
		}
		for k := 1; k < len(tokens); k++ {
			arg := tokens[k]
			if arg == "--" {
				break
			}
			var payload string
			switch {
			case arg == "-S" || arg == "--split-string":
				if k+1 >= len(tokens) {
					continue
				}
				payload = tokens[k+1]
			case strings.HasPrefix(arg, "--split-string="):
				payload = strings.TrimPrefix(arg, "--split-string=")
			default:
				continue
			}
			if checkPayload(payload) {
				return true
			}
		}
	}
	if isScriptRuntime(tokens[0]) {
		return textHasScriptDeleteAPI(segment)
	}
	if isScriptRuntime(effTokens[0]) {
		return textHasScriptDeleteAPI(segment)
	}
	lowerSeg := strings.ToLower(segment)
	if (strings.Contains(lowerSeg, "directory") || (strings.Contains(lowerSeg, "file") && strings.Contains(segment, "::"))) && strings.Contains(lowerSeg, "delete") {
		return textHasScriptDeleteAPI(segment)
	}
	return false
}

// extractScriptChdirDirs returns the literal directory arguments passed to
// chdir calls found inside a script payload.
// isRubyBarePercentDelim reports whether s[pctIdx] is a bare % that opens a
// Ruby/Perl delimited literal (for example %q(...), %w[...], %i{...}). A %
// preceded by an identifier byte or by a closing bracket is an operator or a
// format verb rather than a quote introducer, and %q/%w style keywords are
// handled by the caller.
func isRubyBarePercentDelim(s string, pctIdx int) bool {
	if pctIdx+1 >= len(s) {
		return false
	}
	if pctIdx != 0 && (isIdentByte(s[pctIdx-1]) || s[pctIdx-1] == ')' || s[pctIdx-1] == ']') {
		return false
	}
	d := s[pctIdx+1]
	return d > ' ' && d < 0x7f && !isIdentByte(d) && d != '=' && d != '%'
}

func extractScriptChdirDirs(s string) []string {
	var dirs []string
	lower := strings.ToLower(s)
	for i := 0; i < len(lower); i++ {
		kwLen := 0
		kws := []string{"chdir", "fileutils.cd", "fileutils::cd"}
		if strings.Contains(lower, "fileutils") {
			kws = append(kws, "cd")
		}
		for _, kw := range kws {
			if strings.HasPrefix(lower[i:], kw) {
				kwLen = len(kw)
				break
			}
		}
		if kwLen == 0 {
			continue
		}
		if !((i == 0 || !isIdentByte(lower[i-1])) && (i+kwLen >= len(lower) || !isIdentByte(lower[i+kwLen]))) {
			continue
		}
		j := i + kwLen
		skipOpenParens := func() {
			for j < len(lower) && (lower[j] == '(' || isASCIISpace(rune(lower[j]))) {
				j++
			}
		}
		skipOpenParens()
		if j+4 <= len(lower) && lower[j:j+4] == "path" {
			p := j + 4
			for p < len(lower) && isASCIISpace(rune(lower[p])) {
				p++
			}
			if p < len(lower) && lower[p] == '=' {
				j = p + 1
				skipOpenParens()
			}
		}
		for {
			if j >= len(lower) {
				break
			}
			matched := false
			for _, w := range []string{"pathlib.path(", "pathlib.purepath(", "pathlib.posixpath(", "pathlib.windowspath(", "os.fspath(", "purepath(", "posixpath(", "windowspath(", "path(", "str(", "bytes("} {
				if strings.HasPrefix(lower[j:], w) {
					j += len(w)
					skipOpenParens()
					matched = true
					break
				}
			}
			if !matched && lower[j] == '(' {
				j++
				skipOpenParens()
				matched = true
			}
			if !matched {
				break
			}
		}
		if j >= len(lower) {
			continue
		}
		if j+2 < len(lower) {
			a, b := lower[j], lower[j+1]
			if (a == 'r' || a == 'b' || a == 'u' || a == 'f') && (b == 'r' || b == 'b' || b == 'u' || b == 'f') && (lower[j+2] == '\'' || lower[j+2] == '"') {
				j += 2
			}
		}
		if j < len(lower) && (lower[j] == 'r' || lower[j] == 'b' || lower[j] == 'u' || lower[j] == 'f') && j+1 < len(lower) && (lower[j+1] == '\'' || lower[j+1] == '"') {
			j++
		}
		if j >= len(lower) {
			continue
		}
		if j+1 < len(s) && s[j] == '<' && s[j+1] == '<' {
			hp := j + 2
			allowIndent := false
			if hp < len(s) && (s[hp] == '-' || s[hp] == '~') {
				allowIndent = true
				hp++
			}
			hq := byte(0)
			if hp < len(s) && (s[hp] == '\'' || s[hp] == '"' || s[hp] == '`') {
				hq = s[hp]
				hp++
			}
			delimStart := hp
			for hp < len(s) && isIdentByte(lower[hp]) {
				hp++
			}
			delim := s[delimStart:hp]
			if len(delim) > 0 {
				if hq != 0 && hp < len(s) && s[hp] == hq {
					hp++
				}
				if nlRel := strings.IndexByte(s[hp:], '\n'); nlRel >= 0 {
					lineStart := hp + nlRel + 1
					var body []string
					closed := false
					for lineStart <= len(s) {
						nl := strings.IndexByte(s[lineStart:], '\n')
						lineEnd := len(s)
						if nl >= 0 {
							lineEnd = lineStart + nl
						}
						line := strings.TrimRight(s[lineStart:lineEnd], "\r")
						check := line
						if allowIndent {
							check = strings.TrimLeft(check, " \t")
						}
						if strings.TrimRight(check, " \t") == delim {
							closed = true
							break
						}
						body = append(body, line)
						if nl < 0 {
							break
						}
						lineStart = lineEnd + 1
					}
					if closed {
						if text := strings.TrimSpace(strings.Join(body, "\n")); text != "" {
							dirs = append(dirs, text)
						}
						i = hp - 1
					}
					continue
				}
			}
		}
		if j+2 < len(lower) && lower[j] == lower[j+1] && lower[j+1] == lower[j+2] && (lower[j] == '"' || lower[j] == '\'') {
			qc := lower[j]
			k := j + 3
			var sb strings.Builder
			closed := false
			for k < len(s) {
				if k+2 < len(s) && s[k] == qc && s[k+1] == qc && s[k+2] == qc {
					closed = true
					k += 3
					break
				}
				c := s[k]
				if c == '\\' && k+1 < len(s) {
					sb.WriteByte(s[k+1])
					k += 2
					continue
				}
				sb.WriteByte(c)
				k++
			}
			if !closed {
				continue
			}
			if dir := strings.TrimSpace(sb.String()); dir != "" {
				dirs = append(dirs, dir)
			}
			i = k
			continue
		}
		q := lower[j]
		if q != '"' && q != '\'' && q != '`' {
			p := -1
			isPlainQ := false
			if q == '%' && (j == 0 || !isIdentByte(lower[j-1])) {
				if j+2 < len(lower) && lower[j+1] == 'q' {
					p = j + 2
				} else if j+1 < len(lower) && isRubyBarePercentDelim(lower, j) {
					p = j + 1
				}
			} else if q == 'q' && (j == 0 || !isIdentByte(lower[j-1])) {
				n := 1
				if j+1 < len(lower) && lower[j+1] == 'q' {
					n = 2
				} else {
					isPlainQ = true
				}
				p = j + n
				for p < len(lower) && isASCIISpace(rune(lower[p])) {
					p++
				}
			}
			if p >= 0 && p < len(lower) {
				delim := lower[p]
				valid := delim == '(' || delim == '[' || delim == '{' || delim == '<'
				if !valid && delim > ' ' && delim < 0x7f && !isIdentByte(delim) && (!isPlainQ || (delim != '=' && delim != ';' && delim != ')' && delim != ']' && delim != '}' && delim != ',')) {
					valid = true
				}
				if valid {
					closer := delim
					switch delim {
					case '(':
						closer = ')'
					case '[':
						closer = ']'
					case '{':
						closer = '}'
					case '<':
						closer = '>'
					}
					paired := delim == '(' || delim == '[' || delim == '{' || delim == '<'
					var sb strings.Builder
					kk := p + 1
					depth := 0
					closed := false
					for kk < len(s) {
						c := s[kk]
						lc := lower[kk]
						if c == '\\' && kk+1 < len(s) {
							sb.WriteByte(s[kk+1])
							kk += 2
							continue
						}
						if paired {
							if lc == delim {
								depth++
								kk++
								continue
							}
							if lc == closer {
								if depth == 0 {
									closed = true
									kk++
									break
								}
								depth--
								kk++
								continue
							}
						} else if lc == closer {
							closed = true
							kk++
							break
						}
						sb.WriteByte(c)
						kk++
					}
					if !closed {
						continue
					}
					if dir := strings.TrimSpace(sb.String()); dir != "" {
						dirs = append(dirs, dir)
					}
					i = kk - 1
					continue
				}
			}
			continue
		}
		var sb strings.Builder
		k := j + 1
		closed := false
		for k < len(s) {
			c := s[k]
			if c == '\\' && k+1 < len(s) {
				sb.WriteByte(s[k+1])
				k += 2
				continue
			}
			if c == q {
				closed = true
				break
			}
			sb.WriteByte(c)
			k++
		}
		if !closed {
			continue
		}
		if dir := strings.TrimSpace(sb.String()); dir != "" {
			dirs = append(dirs, dir)
		}
		i = k
	}
	return dirs
}

// scriptPayloadTouchesProtected reports whether a script/shell payload both
// contains a recursive-delete API and resolves to a path that touches a
// protected location.
func scriptPayloadTouchesProtected(payload string, activeCWDs []string, repoDir string, state *mount.MountState, protected []string, evalCache *protEvalCache) bool {
	if !textHasScriptDeleteAPI(payload) {
		return false
	}
	effCWDs := append([]string(nil), activeCWDs...)
	for _, d := range extractScriptChdirDirs(payload) {
		updated, overflow := appendResolvedCWDs(effCWDs, d, repoDir)
		if overflow {
			return true
		}
		effCWDs = updated
	}
	seen := make(map[string]bool)
	var candidates []string
	addCandidate := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		candidates = append(candidates, s)
	}
	for _, posixEscapes := range []bool{false, true} {
		toks := tokenizeCommandLineWithEscapes(payload, posixEscapes)
		for _, tok := range toks {
			addCandidate(tok)
			for _, piece := range strings.FieldsFunc(tok, func(r rune) bool {
				return strings.ContainsRune(",(){}'\"[];=@!|", r)
			}) {
				addCandidate(piece)
			}
		}
	}
	for _, piece := range strings.FieldsFunc(payload, func(r rune) bool {
		return strings.ContainsRune(" \t\r\n'\"`;(){}[],;=@!|", r)
	}) {
		addCandidate(piece)
	}
	for _, nested := range extractNestedQuotedStrings(payload) {
		addCandidate(nested)
		for _, piece := range strings.FieldsFunc(nested, func(r rune) bool {
			return strings.ContainsRune(" \t\r\n'\"`;(){}[],;=@!|", r)
		}) {
			addCandidate(piece)
		}
	}
	for _, piece := range candidates {
		if unwrapped, ok := stripFlagValuePrefix(piece); ok {
			piece = unwrapped
		}
		for _, base := range effCWDs {
			resolved, ok := evalCache.resolveBareOrPathToken(piece, base, repoDir)
			if !ok {
				continue
			}
			if evalCache.pathTouchesProtected(resolved, repoDir, state, protected, true, true) {
				return true
			}
		}
	}
	return false
}

func stdinDataTouchesProtectedForDeleteScript(cand string, cwds []string, repoDir string, state *mount.MountState, protected []string, depth int, visited map[string]struct{}, evalCache *protEvalCache) bool {
	seen := make(map[string]struct{})
	var items []string
	addItem := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		items = append(items, s)
	}
	addItem(cand)
	for _, u := range unquoteXargsInputs(cand) {
		addItem(u)
	}
	for _, ln := range strings.Split(cand, "\n") {
		addItem(ln)
		for _, u := range unquoteXargsInputs(ln) {
			addItem(u)
		}
	}
	for _, item := range items {
		synth := "rm -rf " + joinShellQuotedPOSIX([]string{item})
		for _, wd := range cwds {
			if commandTouchesProtectedMode(synth, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
				return true
			}
			if strings.Contains(item, ":\\") && commandTouchesProtectedMode(synth, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
				return true
			}
		}
	}
	return false
}

// normalizeScriptDeleteText lowercases s, strips /* ... */ block comments
// (replacing each with a space), and collapses optional ASCII whitespace around
// `.` and `?.` into `.` so that spaced or commented delete-API calls normalize
// to their canonical dotted form.
func normalizeScriptDeleteText(s string) string {
	return normalizeScriptDeleteTextMode(s, true)
}

// normalizeScriptDeleteTextMode is normalizeScriptDeleteText with control over
// whether `//` line comments and `/.../` regex literals are stripped. When
// stripSlashComments is false, `//` is preserved verbatim (so Python `4//2`,
// Perl `$x=0//1`, and Ruby `//;` never truncate the rest of the line) while
// block comments and quote/line-continuation normalization still apply.
func normalizeScriptDeleteTextMode(s string, stripSlashComments bool) string {
	lower := strings.ToLower(s)
	var b strings.Builder
	inBlock := false
	quote := byte(0)
	for i := 0; i < len(lower); i++ {
		ch := lower[i]
		if !inBlock {
			if quote != 0 {
				if ch == '\\' && i+1 < len(lower) {
					b.WriteString(lower[i : i+2])
					i++
					continue
				}
				if ch == quote {
					quote = 0
				} else {
					b.WriteByte(ch)
					continue
				}
			} else {
				if (ch == '"' || ch == '\'') && i+2 < len(lower) && lower[i+1] == ch && lower[i+2] == ch {
					k := i + 3
					closed := false
					for k < len(lower) {
						if lower[k] == '\\' && k+1 < len(lower) {
							k += 2
							continue
						}
						if k+2 < len(lower) && lower[k] == ch && lower[k+1] == ch && lower[k+2] == ch {
							k += 3
							closed = true
							break
						}
						k++
					}
					if closed {
						b.WriteString(lower[i:k])
						i = k - 1
						continue
					}
					b.WriteString(lower[i:])
					break
				}
				if !stripSlashComments && ch == '%' {
					delimIdx := -1
					if i+1 < len(lower) {
						c := lower[i+1]
						if (c == 'q' || c == 'Q' || c == 'w' || c == 'W' || c == 'x' || c == 'r' || c == 'i' || c == 's') && i+2 < len(lower) {
							d := lower[i+2]
							if d > ' ' && d < 0x7f && !isIdentByte(d) {
								delimIdx = i + 2
							}
						}
					}
					if delimIdx < 0 && isRubyBarePercentDelim(lower, i) {
						delimIdx = i + 1
					}
					if delimIdx >= 0 {
						delim := lower[delimIdx]
						closer := delim
						paired := false
						switch delim {
						case '(':
							closer = ')'
							paired = true
						case '[':
							closer = ']'
							paired = true
						case '{':
							closer = '}'
							paired = true
						case '<':
							closer = '>'
							paired = true
						}
						k := delimIdx + 1
						depth := 0
						found := false
						for k < len(lower) {
							if lower[k] == '\\' && k+1 < len(lower) {
								k += 2
								continue
							}
							if paired {
								if lower[k] == delim {
									depth++
									k++
									continue
								}
								if lower[k] == closer {
									if depth == 0 {
										found = true
										break
									}
									depth--
									k++
									continue
								}
								k++
								continue
							}
							if lower[k] == closer {
								found = true
								break
							}
							k++
						}
						if found {
							b.WriteString(lower[i : k+1])
							i = k
							continue
						}
					}
				}
				if !stripSlashComments && ch == 'q' && (i == 0 || !isIdentByte(lower[i-1])) {
					kwLen := 0
					if i+2 < len(lower) && (lower[i+1] == 'q' || lower[i+1] == 'w' || lower[i+1] == 'x') && !isIdentByte(lower[i+2]) {
						kwLen = 2
					} else if i+1 < len(lower) && !isIdentByte(lower[i+1]) {
						kwLen = 1
					}
					if kwLen > 0 {
						delimIdx := i + kwLen
						if kwLen == 2 {
							for delimIdx < len(lower) && isASCIISpace(rune(lower[delimIdx])) {
								delimIdx++
							}
						}
						if delimIdx < len(lower) {
							d := lower[delimIdx]
							accept := d > ' ' && d < 0x7f && !isIdentByte(d)
							if accept && kwLen == 1 && strings.IndexByte("=;)]},?:+-*/%&|!.^", d) >= 0 {
								accept = false
							}
							if accept {
								delim := d
								closer := delim
								paired := false
								switch delim {
								case '(':
									closer = ')'
									paired = true
								case '[':
									closer = ']'
									paired = true
								case '{':
									closer = '}'
									paired = true
								case '<':
									closer = '>'
									paired = true
								}
								k := delimIdx + 1
								depth := 0
								found := false
								for k < len(lower) {
									if lower[k] == '\\' && k+1 < len(lower) {
										k += 2
										continue
									}
									if paired {
										if lower[k] == delim {
											depth++
											k++
											continue
										}
										if lower[k] == closer {
											if depth == 0 {
												found = true
												break
											}
											depth--
											k++
											continue
										}
										k++
										continue
									}
									if lower[k] == closer {
										found = true
										break
									}
									k++
								}
								if found {
									b.WriteString(lower[i : k+1])
									i = k
									continue
								}
							}
						}
					}
				}
				if ch == '\'' || ch == '"' || ch == '`' {
					quote = ch
					b.WriteByte(ch)
					continue
				}
			}
		}
		if stripSlashComments && !inBlock && ch == '/' && i+1 < len(lower) && lower[i+1] == '/' && (i == 0 || lower[i-1] != ':') {
			for i < len(lower) && lower[i] != '\n' {
				i++
			}
			if i < len(lower) {
				b.WriteByte('\n')
			}
			continue
		}
		if stripSlashComments && !inBlock && quote == 0 && ch == '/' && i+1 < len(lower) && lower[i+1] != '/' && lower[i+1] != '*' {
			prevNS := byte(0)
			cur := b.String()
			for j := len(cur) - 1; j >= 0; j-- {
				if !isASCIISpace(rune(cur[j])) {
					prevNS = cur[j]
					break
				}
			}
			curTrimmed := strings.TrimRight(cur, " \t")
			regexKeyword := false
			for _, kw := range []string{"return", "case", "throw", "typeof", "in", "do", "else"} {
				if strings.HasSuffix(curTrimmed, kw) {
					pos := len(curTrimmed) - len(kw)
					if pos == 0 || (!isIdentByte(curTrimmed[pos-1]) && curTrimmed[pos-1] != '.') {
						regexKeyword = true
						break
					}
				}
			}
			postfixOp := (prevNS == '+' && strings.HasSuffix(curTrimmed, "++")) || (prevNS == '-' && strings.HasSuffix(curTrimmed, "--"))
			if (prevNS == 0 || strings.IndexByte("=(,:;!&|?{[+-*%><~^\n", prevNS) >= 0 || regexKeyword) && !postfixOp {
				inClass := false
				closePos := -1
				for j := i + 1; j < len(lower); j++ {
					c := lower[j]
					if c == '\n' {
						break
					}
					if c == '\\' {
						j++
						continue
					}
					if inClass {
						if c == ']' {
							inClass = false
						}
						continue
					}
					if c == '[' {
						inClass = true
						continue
					}
					if c == '/' {
						closePos = j
						break
					}
				}
				if closePos >= 0 {
					b.WriteByte(' ')
					i = closePos
					continue
				}
			}
		}
		if !inBlock && ch == ':' && i+1 < len(lower) && lower[i+1] == ':' {
			b.WriteByte('.')
			i++
			continue
		}
		if !stripSlashComments && !inBlock && ch == '#' && !(strings.Contains(lower, "class") && i+1 < len(lower) && (isIdentByte(lower[i+1]) || lower[i+1] == '$')) && (i == 0 || isASCIISpace(rune(lower[i-1])) || lower[i-1] == ';' || lower[i-1] == '(' || lower[i-1] == ')' || lower[i-1] == ',') {
			for i < len(lower) && lower[i] != '\n' {
				i++
			}
			if i < len(lower) {
				b.WriteByte('\n')
			}
			continue
		}
		if !inBlock && ch == '[' {
			bracketEnd := i + 1
			for bracketEnd < len(lower) && isASCIISpace(rune(lower[bracketEnd])) {
				bracketEnd++
			}
			if bracketEnd < len(lower) && (lower[bracketEnd] == '\'' || lower[bracketEnd] == '"' || lower[bracketEnd] == '`') {
				quote := lower[bracketEnd]
				j := bracketEnd + 1
				for j < len(lower) && lower[j] != quote {
					j++
				}
				if j < len(lower) {
					closeBracket := j + 1
					for closeBracket < len(lower) && isASCIISpace(rune(lower[closeBracket])) {
						closeBracket++
					}
					if closeBracket < len(lower) && lower[closeBracket] == ']' {
						ident := lower[bracketEnd+1 : j]
						valid := ident != ""
						for k := 0; k < len(ident) && valid; k++ {
							c := ident[k]
							valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
						}
						if valid {
							b.WriteByte('.')
							b.WriteString(ident)
							i = closeBracket
							continue
						}
					}
				}
			}
		}
		if stripSlashComments && !inBlock && ch == '/' && i+1 < len(lower) && lower[i+1] == '*' {
			inBlock = true
			i++
			b.WriteByte(' ')
			continue
		}
		if inBlock {
			if ch == '*' && i+1 < len(lower) && lower[i+1] == '/' {
				inBlock = false
				i++
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteByte(ch)
	}
	if inBlock {
		b.WriteByte(' ')
	}
	runes := []rune(b.String())
	var out []rune
	for i := 0; i < len(runes); i++ {
		if isASCIISpace(runes[i]) {
			for i+1 < len(runes) && isASCIISpace(runes[i+1]) {
				i++
			}
			if i+1 < len(runes) && (runes[i+1] == '.' || (runes[i+1] == '?' && i+2 < len(runes) && runes[i+2] == '.')) {
				continue
			}
			out = append(out, runes[i])
			continue
		}
		if runes[i] == '.' {
			for len(out) > 0 && isASCIISpace(out[len(out)-1]) {
				out = out[:len(out)-1]
			}
			for i+1 < len(runes) && isASCIISpace(runes[i+1]) {
				i++
			}
			out = append(out, '.')
			continue
		}
		if runes[i] == '?' && i+1 < len(runes) && runes[i+1] == '.' {
			for len(out) > 0 && isASCIISpace(out[len(out)-1]) {
				out = out[:len(out)-1]
			}
			i++
			j := i + 1
			for j < len(runes) && isASCIISpace(runes[j]) {
				j++
			}
			if j < len(runes) && runes[j] == '(' {
				out = append(out, '?', '.')
				i = j - 1
				continue
			}
			i = j - 1
			out = append(out, '.')
			continue
		}
		out = append(out, runes[i])
	}
	return string(out)
}

func expandCmdForSegment(seg string, cmdStart int, rest string) (string, bool, bool) {
	rest = rest[3:]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '=' || rest[0] == ',' || rest[0] == ';' || rest[0] == ':') {
		rest = rest[1:]
	}
	rDir := ""
	for len(rest) > 0 && rest[0] == '/' {
		rest = rest[1:]
		swEnd := 0
		for swEnd < len(rest) && rest[swEnd] != ' ' && rest[swEnd] != '\t' && rest[swEnd] != '=' && rest[swEnd] != ',' && rest[swEnd] != ';' {
			swEnd++
		}
		sw := strings.ToLower(rest[:swEnd])
		rest = rest[swEnd:]
		for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			rest = rest[1:]
		}
		if sw == "r" && len(rest) > 0 && rest[0] != '%' && rest[0] != '/' {
			tok := ""
			if rest[0] == '"' {
				end := 1
				for end < len(rest) && rest[end] != '"' {
					end++
				}
				if end < len(rest) {
					tok = rest[1:end]
					end++
				} else {
					tok = rest[1:]
				}
				rest = rest[end:]
			} else {
				end := 0
				for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' {
					end++
				}
				tok = rest[:end]
				rest = rest[end:]
			}
			rDir = strings.Trim(tok, "\"")
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
				rest = rest[1:]
			}
		}
	}
	if len(rest) >= 2 && rest[0] == '"' {
		rest = rest[1:]
		for len(rest) > 0 && rest[0] != '"' {
			rest = rest[1:]
		}
		if len(rest) > 0 {
			rest = rest[1:]
		}
		for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			rest = rest[1:]
		}
	}
	if len(rest) < 2 || rest[0] != '%' {
		return "", false, false
	}
	if len(rest) >= 2 && rest[1] == '%' {
		rest = rest[1:]
	}
	varEnd := 1
	for varEnd < len(rest) {
		c := rest[varEnd]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			break
		}
		varEnd++
	}
	if varEnd == 1 {
		return "", false, false
	}
	varName := rest[1:varEnd]
	rest = rest[varEnd:]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		rest = rest[1:]
	}
	if len(rest) < 2 || !strings.EqualFold(rest[:2], "in") || len(rest) > 2 && rest[2] != ' ' && rest[2] != '\t' && rest[2] != '(' {
		return "", false, false
	}
	rest = rest[2:]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		rest = rest[1:]
	}
	if len(rest) == 0 || rest[0] != '(' {
		return "", false, false
	}
	rest = rest[1:]
	depth := 1
	itemEnd := -1
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				itemEnd = i
			}
		}
		if itemEnd >= 0 {
			break
		}
	}
	if itemEnd < 0 {
		return "", false, false
	}
	items := strings.FieldsFunc(rest[:itemEnd], func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '=' || r == ';'
	})
	if len(items) == 0 {
		return "", false, false
	}
	if len(items) > maxBraceExpansions {
		return "", false, true
	}
	rest = rest[itemEnd+1:]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '=' || rest[0] == ',' || rest[0] == ';') {
		rest = rest[1:]
	}
	if len(rest) < 2 || !strings.EqualFold(rest[:2], "do") || len(rest) > 2 && rest[2] != ' ' && rest[2] != '\t' && rest[2] != '=' && rest[2] != ',' && rest[2] != ';' {
		return "", false, false
	}
	body := rest[2:]
	for len(body) > 0 && (body[0] == ' ' || body[0] == '\t' || body[0] == '=' || body[0] == ',' || body[0] == ';') {
		body = body[1:]
	}
	if body == "" {
		return "", false, false
	}
	if body != "" && body[0] == '(' {
		depth := 1
		closeIdx := -1
		for i := 1; i < len(body); i++ {
			if body[i] == '(' {
				depth++
			} else if body[i] == ')' {
				depth--
				if depth == 0 {
					closeIdx = i
					break
				}
			}
		}
		if closeIdx == len(body)-1 {
			body = body[1:closeIdx]
		}
	}
	var bodies []string
	for _, item := range items {
		expanded := strings.ReplaceAll(body, "%%"+varName, item)
		expanded = strings.ReplaceAll(expanded, "%"+varName, item)
		for _, mod := range []string{"~f", "~d", "~p", "~n", "~x", "~s", "~a", "~t", "~z", "~"} {
			expanded = strings.ReplaceAll(expanded, "%%"+mod+varName, item)
			expanded = strings.ReplaceAll(expanded, "%"+mod+varName, item)
		}
		bodies = append(bodies, normalizeCmdInternalSegment(expanded))
		if rDir != "" {
			rd := strings.Trim(rDir, "\"")
			var rep string
			if item == "." || item == "./" || item == ".\\" {
				rep = strings.TrimRight(rd, "\\/")
			} else {
				rep = strings.TrimRight(rd, "\\/") + "/" + item
			}
			expanded := strings.ReplaceAll(body, "%%"+varName, rep)
			expanded = strings.ReplaceAll(expanded, "%"+varName, rep)
			for _, mod := range []string{"~f", "~d", "~p", "~n", "~x", "~s", "~a", "~t", "~z", "~"} {
				expanded = strings.ReplaceAll(expanded, "%%"+mod+varName, rep)
				expanded = strings.ReplaceAll(expanded, "%"+mod+varName, rep)
			}
			bodies = append(bodies, normalizeCmdInternalSegment(expanded))
		}
	}
	return seg[:cmdStart] + strings.Join(bodies, " & "), true, false
}

// stripCmdIfPrefix strips a leading `if` condition (including `not`, `/i` and
// the errorlevel / exist / defined / cmdextversion / comparison forms) off a
// command segment. It returns the remaining text, whether an `if` prefix was
// present at all, and whether a full condition was consumed successfully.
func stripCmdIfPrefix(rest string) (after string, wasIf bool, ok bool) {
	if len(rest) < 3 || !strings.EqualFold(rest[:2], "if") ||
		(rest[2] != ' ' && rest[2] != '\t' && rest[2] != '/' && rest[2] != ',' && rest[2] != ';' && rest[2] != '=') {
		return rest, false, false
	}
	isCmdSep := func(b byte) bool { return b == ' ' || b == '\t' || b == '=' || b == ',' || b == ';' }
	rest = rest[2:]
	for len(rest) > 0 && isCmdSep(rest[0]) {
		rest = rest[1:]
	}
	for {
		handled := false
		if len(rest) >= 3 && strings.EqualFold(rest[:3], "not") && len(rest) > 3 && isCmdSep(rest[3]) {
			rest = rest[3:]
			for len(rest) > 0 && isCmdSep(rest[0]) {
				rest = rest[1:]
			}
			handled = true
		}
		if len(rest) >= 2 && strings.EqualFold(rest[:2], "/i") && (len(rest) == 2 || isCmdSep(rest[2])) {
			rest = rest[2:]
			for len(rest) > 0 && isCmdSep(rest[0]) {
				rest = rest[1:]
			}
			handled = true
		}
		if !handled {
			break
		}
	}
	if len(rest) >= 10 && strings.EqualFold(rest[:10], "errorlevel") && (len(rest) == 10 || isCmdSep(rest[10])) {
		rest = rest[10:]
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		for len(rest) > 0 && !isCmdSep(rest[0]) && rest[0] != '(' {
			if rest[0] == '"' {
				rest = rest[1:]
				for len(rest) > 0 && rest[0] != '"' {
					rest = rest[1:]
				}
				if len(rest) > 0 {
					rest = rest[1:]
				}
				continue
			}
			rest = rest[1:]
		}
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		return rest, true, true
	} else if len(rest) >= 5 && strings.EqualFold(rest[:5], "exist") && (len(rest) == 5 || isCmdSep(rest[5])) {
		rest = rest[5:]
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		for len(rest) > 0 && !isCmdSep(rest[0]) && rest[0] != '(' {
			if rest[0] == '"' {
				rest = rest[1:]
				for len(rest) > 0 && rest[0] != '"' {
					rest = rest[1:]
				}
				if len(rest) > 0 {
					rest = rest[1:]
				}
				continue
			}
			rest = rest[1:]
		}
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		return rest, true, true
	} else if len(rest) >= 7 && strings.EqualFold(rest[:7], "defined") && (len(rest) == 7 || isCmdSep(rest[7])) {
		rest = rest[7:]
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		for len(rest) > 0 && !isCmdSep(rest[0]) && rest[0] != '(' {
			if rest[0] == '"' {
				rest = rest[1:]
				for len(rest) > 0 && rest[0] != '"' {
					rest = rest[1:]
				}
				if len(rest) > 0 {
					rest = rest[1:]
				}
				continue
			}
			rest = rest[1:]
		}
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		return rest, true, true
	} else if len(rest) >= 13 && strings.EqualFold(rest[:13], "cmdextversion") && (len(rest) == 13 || isCmdSep(rest[13])) {
		rest = rest[13:]
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		for len(rest) > 0 && !isCmdSep(rest[0]) && rest[0] != '(' {
			if rest[0] == '"' {
				rest = rest[1:]
				for len(rest) > 0 && rest[0] != '"' {
					rest = rest[1:]
				}
				if len(rest) > 0 {
					rest = rest[1:]
				}
				continue
			}
			rest = rest[1:]
		}
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		return rest, true, true
	} else {
		consumeParenOperand := func() bool {
			if len(rest) == 0 || rest[0] != '(' {
				return false
			}
			depth := 0
			inQuote := false
			next := 0
			for next < len(rest) {
				ch := rest[next]
				if ch == '"' {
					inQuote = !inQuote
				} else if !inQuote {
					if ch == '(' {
						depth++
					} else if ch == ')' {
						depth--
						if depth == 0 {
							rest = rest[next+1:]
							return true
						}
					}
				}
				next++
			}
			return false
		}
		if !consumeParenOperand() {
			for len(rest) > 0 && !(len(rest) >= 2 && rest[0] == '=' && rest[1] == '=') && !isCmdSep(rest[0]) && rest[0] != '(' {
				if rest[0] == '"' {
					rest = rest[1:]
					for len(rest) > 0 && rest[0] != '"' {
						rest = rest[1:]
					}
					if len(rest) > 0 {
						rest = rest[1:]
					}
					continue
				}
				rest = rest[1:]
			}
		}
		for len(rest) > 0 && isCmdSep(rest[0]) && !(len(rest) >= 2 && rest[0] == '=' && rest[1] == '=') {
			rest = rest[1:]
		}
		if len(rest) >= 2 && rest[0] == '=' && rest[1] == '=' {
			rest = rest[2:]
		} else if len(rest) >= 3 && (strings.EqualFold(rest[:3], "equ") || strings.EqualFold(rest[:3], "neq") || strings.EqualFold(rest[:3], "lss") || strings.EqualFold(rest[:3], "leq") || strings.EqualFold(rest[:3], "gtr") || strings.EqualFold(rest[:3], "geq")) && (len(rest) == 3 || isCmdSep(rest[3])) {
			rest = rest[3:]
		} else {
			return rest, true, false
		}
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		if !consumeParenOperand() {
			for len(rest) > 0 && !isCmdSep(rest[0]) && rest[0] != '(' {
				if rest[0] == '"' {
					rest = rest[1:]
					for len(rest) > 0 && rest[0] != '"' {
						rest = rest[1:]
					}
					if len(rest) > 0 {
						rest = rest[1:]
					}
					continue
				}
				rest = rest[1:]
			}
		}
		for len(rest) > 0 && isCmdSep(rest[0]) {
			rest = rest[1:]
		}
		return rest, true, true
	}
}

func expandCmdForAll(cmd string) (string, bool, bool) {
	changed := false
	result := cmd
	for {
		idx := -1
		forParenDepth := 0
		inDouble := false
		parenDepth := 0
		atSegmentStart := true
		afterCloseParen := false
		for i := 0; i < len(result); i++ {
			ch := result[i]
			if ch == '"' {
				inDouble = !inDouble
				atSegmentStart = false
				afterCloseParen = false
				continue
			}
			if inDouble {
				continue
			}
			if ch == '(' {
				parenDepth++
				atSegmentStart = true
				afterCloseParen = false
				continue
			}
			if ch == ')' {
				if parenDepth > 0 {
					parenDepth--
				}
				atSegmentStart = false
				afterCloseParen = true
				continue
			}
			if ch == '&' || ch == '|' || ch == ';' || ch == ',' || ch == '\n' || ch == '\r' {
				atSegmentStart = true
				afterCloseParen = false
				continue
			}
			if ch == ' ' || ch == '\t' {
				continue
			}
			wasAfterCloseParen := afterCloseParen
			afterCloseParen = false
			if atSegmentStart && ch == '@' {
				continue
			}
			if atSegmentStart && i+2 < len(result) && strings.EqualFold(result[i:i+2], "if") &&
				(result[i+2] == ' ' || result[i+2] == '\t' || result[i+2] == '/' || result[i+2] == ',' || result[i+2] == '=' || result[i+2] == ';') {
				if afterIf, _, ok := stripCmdIfPrefix(result[i:]); ok && len(afterIf) < len(result[i:]) {
					i = len(result) - len(afterIf) - 1
					atSegmentStart = true
					continue
				}
			}
			if wasAfterCloseParen && i+4 <= len(result) && strings.EqualFold(result[i:i+4], "else") &&
				(i+4 == len(result) || result[i+4] == ' ' || result[i+4] == '\t' || result[i+4] == '(' || result[i+4] == '@' || result[i+4] == '\n' || result[i+4] == '\r') {
				i += 3
				atSegmentStart = true
				continue
			}
			if atSegmentStart && i+3 <= len(result) && strings.EqualFold(result[i:i+3], "for") && (i+3 == len(result) || result[i+3] == ' ' || result[i+3] == '\t' || result[i+3] == '/' || result[i+3] == ',' || result[i+3] == '=' || result[i+3] == ';' || result[i+3] == ':') {
				idx = i
				forParenDepth = parenDepth
				break
			}
			atSegmentStart = false
		}
		if idx < 0 {
			break
		}
		rest := result[idx:]
		if forParenDepth > 0 {
			groupEnd := len(result)
			d := forParenDepth
			inDouble = false
			for p := idx; p < len(result); p++ {
				ch := result[p]
				if ch == '"' {
					inDouble = !inDouble
					continue
				}
				if inDouble {
					continue
				}
				if ch == '(' {
					d++
					continue
				}
				if ch == ')' {
					d--
					if d == 0 {
						groupEnd = p
						break
					}
				}
			}
			expanded, ok, ov := expandCmdForSegment(result[idx:groupEnd], 0, result[idx:groupEnd])
			if ov {
				return "", false, true
			}
			if !ok {
				result = result[:idx] + "x" + result[idx+1:]
				continue
			}
			if expanded != result[idx:groupEnd] {
				result = result[:idx] + expanded + result[groupEnd:]
				changed = true
			}
			continue
		}
		expanded, ok, ov := expandCmdForSegment(result, idx, rest)
		if ov {
			return "", false, true
		}
		if !ok {
			result = result[:idx] + "x" + result[idx+1:]
			continue
		}
		if expanded != result {
			result = expanded
			changed = true
		}
	}
	return result, changed, false
}

func isASCIISpace(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', '\f', '\v':
		return true
	}
	return false
}

// hasCallWithOptionalSpace reports whether needle appears in lower followed by
// an optional run of whitespace and then '(' (optionally preceded by '?.'), or,
// for unambiguous delete verbs, by at least one whitespace character followed by
// a quote, percent, dollar, slash, or dot (paren-less Ruby/Perl calls).
func hasCallWithOptionalSpace(normLower, needle string) bool {
	start := 0
	for {
		idx := strings.Index(normLower[start:], needle)
		if idx < 0 {
			return false
		}
		origEnd := start + idx + len(needle)
		pos := origEnd
		for pos < len(normLower) && (isASCIISpace(rune(normLower[pos])) || normLower[pos] == ')') {
			pos++
		}
		if pos < len(normLower) {
			if normLower[pos] == '(' {
				return true
			}
			if pos+1 < len(normLower) && normLower[pos] == '?' && normLower[pos+1] == '.' && pos+2 < len(normLower) && normLower[pos+2] == '(' {
				return true
			}
		}
		switch needle {
		case "fileutils.rm_rf", "fileutils.rm_r", "fileutils.rm", "fileutils.rm_f", "fileutils.remove_dir", "fileutils.remove_entry", "fileutils.remove_entry_secure", "fileutils.remove_file", "fileutils.rmtree", "remove_tree", "dir.rmdir", "dir.unlink", "dir.rename", "file.unlink", "file.delete", "rmtree", "shutil.rmtree", "os.removedirs", "os.removeall", "rimraf", "rm_rf", "rm_r", "rm_f", "system", "exec", "fileutils.mv", "fileutils.move", "file.rename", ".rename", "dir.delete", "core.rename", "core.unlink", "core.rmdir", "mv", "move", "rename", "remove_dir", "remove_entry", "remove_entry_secure", "remove_file":
			if pos > origEnd && pos < len(normLower) {
				switch normLower[pos] {
				case '\'', '"', '%', '$', '/', '.', '[':
					return true
				}
				switch needle {
				case "dir.delete", "dir.rmdir", "dir.unlink", "dir.rename", "file.delete", "file.unlink", "file.rename", ".rename", "fileutils.rm_rf", "fileutils.rm_r", "fileutils.rm", "fileutils.rm_f", "fileutils.mv", "fileutils.move", "fileutils.remove_dir", "fileutils.remove_entry", "fileutils.remove_entry_secure", "fileutils.remove_file", "core.rename", "core.unlink", "core.rmdir":
					if isIdentByte(normLower[pos]) || normLower[pos] == '@' {
						return true
					}
				}
				if needle == "system" || needle == "exec" {
					if normLower[pos] == '{' {
						return true
					}
				}
				rest := normLower[pos:]
				for _, pfx := range []string{"qw", "qq", "q"} {
					if !strings.HasPrefix(rest, pfx) {
						continue
					}
					nb := pos + len(pfx)
					for nb < len(normLower) && isASCIISpace(rune(normLower[nb])) {
						nb++
					}
					if nb >= len(normLower) {
						continue
					}
					c := normLower[nb]
					if c > ' ' && c < 0x7f && !isIdentByte(c) {
						return true
					}
				}
			}
		}
		start += idx + len(needle)
	}
}

// textHasScriptDeleteAPI reports whether s contains a script/shell runtime
// delete API that removes files or directory trees.
func hasWordBoundedCall(normLower, needle string) bool {
	start := 0
	for {
		idx := strings.Index(normLower[start:], needle)
		if idx < 0 {
			return false
		}
		matchStart := start + idx
		if matchStart == 0 || !isASCISScriptWordByte(normLower[matchStart-1]) {
			if hasCallWithOptionalSpace(normLower[matchStart:], needle) {
				return true
			}
		}
		start = matchStart + len(needle)
	}
}

func isASCISScriptWordByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_'
}

func textHasScriptDeleteAPI(s string) bool {
	if textHasScriptDeleteAPISingle(s) {
		return true
	}
	if strings.ContainsAny(s, "\"'`") {
		for _, quoted := range []bool{true, false} {
			for _, tok := range tokenizeShellArgsWithEscapes(s, quoted) {
				if tok != "" && tok != s && textHasScriptDeleteAPISingle(tok) {
					return true
				}
			}
		}
	}
	return false
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
}

func hasWordBoundedIdent(text, needle string) bool {
	start := 0
	for {
		idx := strings.Index(text[start:], needle)
		if idx < 0 {
			return false
		}
		idx += start
		end := idx + len(needle)
		leftOK := idx == 0 || !isIdentByte(text[idx-1])
		rightOK := end >= len(text) || !isIdentByte(text[end])
		if leftOK && rightOK {
			return true
		}
		start = idx + 1
	}
}

func hasQuotedDeleteCmdLiteral(lowerSeg string) bool {
	deleteCmds := map[string]bool{
		"rm":          true,
		"rmdir":       true,
		"del":         true,
		"rd":          true,
		"remove-item": true,
		"unlink":      true,
		"shred":       true,
		"mv":          true,
		"erase":       true,
	}
	checkLit := func(lit string) bool {
		if lit == "" {
			return false
		}
		base := strings.TrimSuffix(pathBaseLower(lit), ".exe")
		if deleteCmds[base] {
			return true
		}
		if base == "find" && (strings.Contains(lowerSeg, "-delete") || strings.Contains(lowerSeg, "-exec")) {
			return true
		}
		if strings.ContainsAny(lit, " \t\r\n;|&") {
			for _, lSeg := range splitCommandSegmentsWithEscapes(lit, true) {
				lToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(lSeg, true), true)
				if len(lToks) == 0 {
					continue
				}
				lb := normalizeCmdBase(lToks[0])
				_, isDestr := destructiveCommands[lb]
				if deleteCmds[lb] || isDestr {
					return true
				}
				if lb == "find" && segmentHasRecursiveDelete(lSeg, lToks) {
					return true
				}
			}
		}
		return false
	}
	scanDelimLit := func(start int) (string, int, bool) {
		delim := lowerSeg[start]
		closer := delim
		switch delim {
		case '(':
			closer = ')'
		case '[':
			closer = ']'
		case '{':
			closer = '}'
		case '<':
			closer = '>'
		}
		paired := delim == '(' || delim == '[' || delim == '{' || delim == '<'
		var sb strings.Builder
		j := start + 1
		depth := 0
		for j < len(lowerSeg) {
			c := lowerSeg[j]
			if c == '\\' && j+1 < len(lowerSeg) {
				sb.WriteByte(lowerSeg[j+1])
				j += 2
				continue
			}
			if paired {
				if c == delim {
					depth++
					j++
					continue
				}
				if c == closer {
					if depth == 0 {
						return sb.String(), j, true
					}
					depth--
					j++
					continue
				}
			} else if c == closer {
				return sb.String(), j, true
			}
			sb.WriteByte(c)
			j++
		}
		return "", j, false
	}
	for i := 0; i < len(lowerSeg); i++ {
		// Python triple-quoted strings ("""...""" and '''...''') must be
		// consumed as a single payload before the single/double quote scan
		// below can desynchronize on the inner quote characters.
		if tq := lowerSeg[i]; tq == '"' || tq == '\'' {
			if i+2 < len(lowerSeg) && lowerSeg[i+1] == tq && lowerSeg[i+2] == tq {
				var tsb strings.Builder
				tj := i + 3
				tclosed := false
				for tj < len(lowerSeg) {
					if lowerSeg[tj] == '\\' && tj+1 < len(lowerSeg) {
						tsb.WriteByte(lowerSeg[tj+1])
						tj += 2
						continue
					}
					if lowerSeg[tj] == tq && tj+2 < len(lowerSeg) && lowerSeg[tj+1] == tq && lowerSeg[tj+2] == tq {
						tclosed = true
						tj += 3
						break
					}
					tsb.WriteByte(lowerSeg[tj])
					tj++
				}
				if !tclosed {
					break
				}
				if checkLit(tsb.String()) {
					return true
				}
				i = tj - 1
				continue
			}
		}
		q := lowerSeg[i]
		if q != '\'' && q != '"' && q != '`' {
			delimIdx := -1
			if i+2 < len(lowerSeg) && q == '%' && (lowerSeg[i+1] == 'q' || lowerSeg[i+1] == 'w' || lowerSeg[i+1] == 'x') && lowerSeg[i+2] > ' ' && lowerSeg[i+2] < 0x7f && !isIdentByte(lowerSeg[i+2]) {
				delimIdx = i + 2
			} else if q == '%' && isRubyBarePercentDelim(lowerSeg, i) {
				delimIdx = i + 1
			} else if (i == 0 || !isIdentByte(lowerSeg[i-1])) && q == 'q' {
				n := 1
				isPlainQ := false
				if i+1 < len(lowerSeg) && (lowerSeg[i+1] == 'w' || lowerSeg[i+1] == 'q') {
					n = 2
				} else {
					isPlainQ = true
				}
				for i+n < len(lowerSeg) && isASCIISpace(rune(lowerSeg[i+n])) {
					n++
				}
				if i+n < len(lowerSeg) {
					c := lowerSeg[i+n]
					if c > ' ' && c < 0x7f && !isIdentByte(c) {
						if !isPlainQ || (c != '=' && c != ';' && c != ')' && c != ']' && c != '}' && c != ',') {
							delimIdx = i + n
						}
					}
				}
			}
			if delimIdx >= 0 {
				lit, j, ok := scanDelimLit(delimIdx)
				if ok {
					if checkLit(lit) {
						return true
					}
					i = j
				}
			}
			continue
		}
		var sb strings.Builder
		j := i + 1
		closed := false
		for j < len(lowerSeg) {
			c := lowerSeg[j]
			if c == '\\' && j+1 < len(lowerSeg) {
				sb.WriteByte(lowerSeg[j+1])
				j += 2
				continue
			}
			if c == q {
				closed = true
				break
			}
			sb.WriteByte(c)
			j++
		}
		if !closed {
			break
		}
		if checkLit(sb.String()) {
			return true
		}
		i = j
	}
	return false
}

func implicitDotFromUpstreamArgs(prevArgs []string) bool {
	cmdIdx, _, _ := scanWrapperPrefix(prevArgs)
	if cmdIdx < 0 || cmdIdx >= len(prevArgs) {
		return false
	}
	base := strings.TrimSuffix(pathBaseLower(prevArgs[cmdIdx]), ".exe")
	if base == "find" && !findHasExplicitStartPath(prevArgs[cmdIdx:]) {
		return true
	}
	if base == "ls" || base == "dir" || base == "gci" || base == "get-childitem" || base == "get-location" || base == "gl" || base == "pwd" {
		sawLSPath := false
		afterDashDash := false
		for li := cmdIdx + 1; li < len(prevArgs); li++ {
			ltok := strings.TrimSpace(prevArgs[li])
			if ltok == "" {
				continue
			}
			if !afterDashDash && ltok == "--" {
				afterDashDash = true
				continue
			}
			if !afterDashDash && strings.HasPrefix(ltok, "-") {
				low := strings.ToLower(ltok)
				if isPSNonPathValueFlag(low) && psFlagTakesValueForListing(base, low) {
					li = advancePSArrayValueTokens(prevArgs, li)
					continue
				}
				if !strings.ContainsAny(low, ":=") && (ltok == "-I" || ltok == "-T" || ltok == "-w" || low == "--ignore" || low == "--hide" || low == "--sort" || low == "--time" || low == "--time-style" || low == "--format" || low == "--quoting-style" || low == "--color" || low == "--block-size" || low == "--indicator-style") {
					li++
				}
				continue
			}
			sawLSPath = true
			break
		}
		if !sawLSPath {
			return true
		}
	}
	return false
}

// psFlagTakesValueForListing reports whether a PowerShell flag should be
// treated as consuming the following token while scanning a listing command.
// Short aliases are ambiguous with GNU-style listing flags (for example
// `ls -fi safe_dir` must not swallow `safe_dir`), so they only count for
// gci/dir or when the flag is unambiguously PowerShell-only.
func psFlagTakesValueForListing(base, low string) bool {
	switch base {
	case "gci", "get-childitem", "dir":
		return true
	}
	if strings.ContainsAny(low, ":=") {
		return true
	}
	flag := strings.TrimPrefix(low, "-")
	if len(flag) >= 3 {
		return true
	}
	switch flag {
	case "ea", "wa", "ia", "iv", "ov", "ev", "wv", "ob", "pv":
		return true
	}
	return false
}

func isPSNonPathValueFlag(low string) bool {
	if !strings.HasPrefix(low, "-") {
		return false
	}
	if sep := strings.IndexAny(low, ":="); sep >= 0 {
		low = low[:sep]
	}
	flag := strings.TrimPrefix(low, "-")
	switch flag {
	case "ea", "wa", "ia", "ov", "ev", "wv", "ob", "pv", "prog", "att", "attr", "infa", "iv", "cred",
		"pr", "pro", "pi", "cr", "ex", "st", "fi", "at", "de":
		return true
	}
	if len(flag) >= 3 {
		for _, name := range []string{"attributes", "filter", "include", "exclude", "depth", "stream", "credential", "pipelinevariable", "progressaction"} {
			if strings.HasPrefix(name, flag) {
				return true
			}
		}
	}
	if len(flag) >= 4 {
		for _, name := range []string{"erroraction", "warningaction", "informationaction", "outvariable", "errorvariable", "warningvariable", "outbuffer", "pipelinevariable", "progressaction", "informationvariable"} {
			if strings.HasPrefix(name, flag) {
				return true
			}
		}
	}
	return false
}

// psBraceDepthOutsideQuotes returns the net unquoted brace depth of seg,
// honoring '...' and "..." quoting (with ` escapes and doubled quotes inside
// double quotes), here-strings (@'...'@ / @"..."@), and # comments.
func psBraceDepthOutsideQuotes(seg string) int {
	depth, _ := psBraceDepthOutsideQuotesState(seg, false)
	return depth
}

// psBraceDepthOutsideQuotesState returns the net unquoted brace depth of seg
// and whether a <# ... #> block comment is still open at the end of seg.
func psBraceDepthOutsideQuotesState(seg string, inBlockComment bool) (int, bool) {
	depth := 0
	runes := []rune(seg)
	var quote rune
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if inBlockComment {
			if c == '#' && i+1 < len(runes) && runes[i+1] == '>' {
				inBlockComment = false
				i++
				continue
			}
			continue
		}
		if quote != 0 {
			if quote == '"' && c == '`' && i+1 < len(runes) {
				i++
				continue
			}
			if c == quote && i+1 < len(runes) && runes[i+1] == quote {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '<' && i+1 < len(runes) && runes[i+1] == '#' {
			inBlockComment = true
			i++
			continue
		}
		if c == '@' {
			if nextIdx, ok := skipPSHereString(runes, i); ok {
				i = nextIdx - 1
				continue
			}
		}
		if c == '#' {
			for i+1 < len(runes) && runes[i+1] != '\n' {
				i++
			}
			continue
		}
		switch c {
		case '\'':
			quote = c
		case '"':
			quote = c
		case '`':
			if i+1 < len(runes) {
				i++
			}
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return depth, inBlockComment
}

// coalesceOpenBracePrevSegs joins consecutive segments while an unquoted `{`
// is still open so multi-line scriptblocks are analyzed as one command.
func coalesceOpenBracePrevSegs(prevSegs []string) []string {
	coalesced := []string(nil)
	buf := ""
	depth := 0
	inBlockComment := false
	flush := func() {
		if strings.TrimSpace(buf) != "" {
			coalesced = append(coalesced, buf)
		}
		buf = ""
		depth = 0
		inBlockComment = false
	}
	for _, seg := range prevSegs {
		if depth > 0 || inBlockComment {
			buf += "; " + seg
		} else {
			buf = seg
		}
		d, nextBC := psBraceDepthOutsideQuotesState(seg, inBlockComment)
		depth += d
		inBlockComment = nextBC
		if depth <= 0 && !inBlockComment {
			flush()
		}
	}
	flush()
	return coalesced
}

func isPSPathFlag(flag string) bool {
	return (len(flag) >= 2 && strings.HasPrefix("path", flag)) ||
		(len(flag) >= 3 && strings.HasPrefix("literalpath", flag)) ||
		flag == "lp"
}

func psSubstitutePSVars(s string, varMap map[string]string) string {
	if len(varMap) == 0 {
		return s
	}
	isIdent := func(c byte) bool {
		return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) {
			if isIdent(s[i+1]) {
				j := i + 1
				for j < len(s) && isIdent(s[j]) {
					j++
				}
				name := strings.ToLower(s[i+1 : j])
				if val, ok := varMap[name]; ok && (j >= len(s) || !isIdent(s[j])) {
					nextPos, parentSteps, _ := consumePSPropSuffixChain(s, j)
					if parentSteps > 0 {
						b.WriteString(psStepParent(val, parentSteps))
					} else {
						b.WriteString(val)
					}
					i = nextPos - 1
					continue
				}
			} else if s[i+1] == '{' && i+2 < len(s) {
				j := i + 2
				for j < len(s) && isIdent(s[j]) {
					j++
				}
				if j > i+2 && j < len(s) && s[j] == '}' {
					name := strings.ToLower(s[i+2 : j])
					if val, ok := varMap[name]; ok {
						nextPos, parentSteps, _ := consumePSPropSuffixChain(s, j+1)
						if parentSteps > 0 {
							b.WriteString(psStepParent(val, parentSteps))
						} else {
							b.WriteString(val)
						}
						i = nextPos - 1
						continue
					}
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// expandPSLocalVarAssignments rewrites simple `$var = <path>` assignments in
// blk into their resolved values so downstream analysis sees concrete paths.
func expandPSLocalVarAssignments(blk string) (string, bool) {
	stmts := splitCommandSegmentsWithEscapes(blk, false)
	varMap := map[string]string{}
	var out []string
	for _, stmt := range stmts {
		trimmed := strings.TrimSpace(stmt)
		if eq := strings.Index(trimmed, "="); eq > 0 &&
			trimmed[eq-1] != '!' && trimmed[eq-1] != '<' && trimmed[eq-1] != '>' && trimmed[eq-1] != '=' &&
			(eq+1 >= len(trimmed) || trimmed[eq+1] != '=') &&
			!strings.Contains(strings.ToLower(trimmed), "-eq") {
			lhs := strings.TrimSpace(trimmed[:eq])
			rhs := strings.TrimSpace(trimmed[eq+1:])
			varName := ""
			if strings.HasPrefix(lhs, "${") && strings.HasSuffix(lhs, "}") && len(lhs) > 3 {
				varName = lhs[2 : len(lhs)-1]
			} else if strings.HasPrefix(lhs, "$") && len(lhs) > 1 {
				varName = lhs[1:]
			}
			if varName != "" {
				valid := true
				for k := 0; k < len(varName); k++ {
					c := varName[k]
					if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
						valid = false
						break
					}
				}
				if valid {
					subRhs := strings.TrimSpace(psSubstitutePSVars(rhs, varMap))
					if subRhs != "" {
						if val := cleanChdirDirToken(subRhs); val != "" && !strings.Contains(val, "$") {
							varMap[strings.ToLower(varName)] = val
							continue
						}
					}
				}
			}
		}
		out = append(out, psSubstitutePSVars(stmt, varMap))
	}
	res := strings.Join(out, "; ")
	return res, res != blk && len(varMap) > 0 && len(out) > 0
}

func psExtractItemVarAssign(stmt string) (name, rhs string, ok bool) {
	s := strings.TrimSpace(stmt)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	s = strings.TrimSpace(s)
	eq := strings.Index(s, "=")
	if eq < 0 {
		return "", "", false
	}
	left := strings.TrimSpace(s[:eq])
	rhs = strings.TrimSpace(s[eq+1:])
	if rhs == "" {
		return "", "", false
	}
	var varName string
	if strings.HasPrefix(left, "${") && strings.HasSuffix(left, "}") {
		varName = strings.TrimSpace(left[2 : len(left)-1])
	} else if strings.HasPrefix(left, "$") {
		varName = strings.TrimSpace(left[1:])
	} else {
		return "", "", false
	}
	if varName == "" {
		return "", "", false
	}
	lowRhs := strings.ToLower(rhs)
	if strings.Contains(lowRhs, "get-item") ||
		strings.Contains(lowRhs, "get-childitem") ||
		strings.Contains(lowRhs, "directoryinfo") ||
		strings.Contains(lowRhs, "fileinfo") ||
		hasWordBoundedIdent(lowRhs, "gi") ||
		hasWordBoundedIdent(lowRhs, "gci") ||
		hasWordBoundedIdent(lowRhs, "dir") ||
		hasWordBoundedIdent(lowRhs, "ls") {
		return strings.ToLower(varName), rhs, true
	}
	return "", "", false
}

func psSubstituteItemVars(s string, itemVars map[string]string) string {
	if len(itemVars) == 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '$' {
			if i+1 < len(s) && s[i+1] == '{' {
				if end := strings.IndexByte(s[i+1:], '}'); end > 0 {
					ident := s[i+2 : i+1+end]
					if val, ok := itemVars[strings.ToLower(ident)]; ok {
						b.WriteString("$(" + val + ")")
						i += end + 2
						continue
					}
				}
			} else {
				j := i + 1
				for j < len(s) {
					ch := s[j]
					if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' {
						j++
					} else {
						break
					}
				}
				if j > i+1 {
					ident := s[i+1 : j]
					if val, ok := itemVars[strings.ToLower(ident)]; ok {
						b.WriteString("$(" + val + ")")
						i = j
						continue
					}
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// psJoinSkipNewlineIndent skips an optional CR, one LF and any horizontal
// spaces that follow it. It reports whether a newline was consumed.
func psJoinSkipNewlineIndent(cmd string, pos int) (int, bool) {
	i := pos
	if i < len(cmd) && cmd[i] == '\r' {
		i++
	}
	if i >= len(cmd) || cmd[i] != '\n' {
		return pos, false
	}
	i++
	for i < len(cmd) && (cmd[i] == ' ' || cmd[i] == '\t') {
		i++
	}
	return i, true
}

func psJoinIsTargetByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '\'' || c == '"' || c == '(' || c == '_'
}

// joinPSLineContinuations collapses PowerShell line continuations that sit
// directly after a member-access dot or the :: operator, so that text such as
// "$item.\n    Delete()" is read back as "$item.Delete()".
func joinPSLineContinuations(cmd string) string {
	if !strings.Contains(cmd, "\n") {
		return cmd
	}
	var b strings.Builder
	b.Grow(len(cmd))
	for i := 0; i < len(cmd); {
		c := cmd[i]
		if c == '.' && i > 0 && cmd[i-1] != '.' && (cmd[i-1] == ')' || cmd[i-1] == ']' || cmd[i-1] == '\'' || cmd[i-1] == '"' || psJoinIsTargetByte(cmd[i-1])) {
			b.WriteByte(c)
			if next, ok := psJoinSkipNewlineIndent(cmd, i+1); ok && next < len(cmd) && psJoinIsTargetByte(cmd[next]) {
				i = next
				continue
			}
			i++
			continue
		}
		if c == ':' && i+1 < len(cmd) && cmd[i+1] == ':' {
			b.WriteString("::")
			if next, ok := psJoinSkipNewlineIndent(cmd, i+2); ok && next < len(cmd) && psJoinIsTargetByte(cmd[next]) {
				i = next
				continue
			}
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// extractPSPipelineItemVars splits a PowerShell command on unquoted ';' and
// newline separators (tracking single/double quotes and ()/{} nesting) and
// records every item variable assignment it finds.
func extractPSPipelineItemVars(cmd string) map[string]string {
	vars := make(map[string]string)
	if strings.TrimSpace(cmd) == "" {
		return vars
	}
	var stmts []string
	start := 0
	depth := 0
	quote := byte(0)
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			if c == '`' && quote == '"' {
				i++
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(cmd) && cmd[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(', '{':
			depth++
		case ')', '}':
			if depth > 0 {
				depth--
			}
		case ';', '\n':
			if depth == 0 {
				stmts = append(stmts, cmd[start:i])
				start = i + 1
			}
		}
	}
	stmts = append(stmts, cmd[start:])
	for _, stmt := range stmts {
		if name, rhs, ok := psExtractItemVarAssign(stmt); ok {
			vars[name] = rhs
		}
	}
	return vars
}

func extractPSPipeSourceInputs(prevSegs []string) []string {
	pipeInputs := []string(nil)
	coalescedPrevSegs := coalesceOpenBracePrevSegs(prevSegs)
	for _, prev := range coalescedPrevSegs {
		cleanPrev := strings.TrimSpace(prev)
		for (strings.HasPrefix(cleanPrev, "$(") || strings.HasPrefix(cleanPrev, "@(") || strings.HasPrefix(cleanPrev, "(")) && strings.HasSuffix(cleanPrev, ")") {
			inner := cleanPrev
			if strings.HasPrefix(inner, "$(") || strings.HasPrefix(inner, "@(") {
				inner = inner[2:]
			} else {
				inner = inner[1:]
			}
			inner = strings.TrimSpace(strings.TrimSuffix(inner, ")"))
			if inner == cleanPrev {
				break
			}
			cleanPrev = inner
		}
		if strings.Contains(cleanPrev, "(") {
			if exp, ok := expandInlineCommandSubs(cleanPrev); ok {
				cleanPrev = exp
			}
		}
		pToks := tokenizeShellArgsWithEscapes(cleanPrev, false)
		pIdx, _, _ := scanWrapperPrefix(pToks)
		if pIdx < 0 || pIdx >= len(pToks) {
			continue
		}
		pb := strings.TrimSuffix(pathBaseLower(pToks[pIdx]), ".exe")
		if pb == "get-childitem" || pb == "gci" || pb == "ls" || pb == "dir" || pb == "get-item" || pb == "gi" {
			collected := false
			for j := pIdx + 1; j < len(pToks); j++ {
				arg := pToks[j]
				if strings.HasPrefix(arg, "-") {
					low := strings.ToLower(arg)
					flag := strings.TrimPrefix(low, "-")
					if sep := strings.IndexAny(flag, ":="); sep >= 0 {
						if isPSPathFlag(flag[:sep]) {
							if v := strings.TrimSpace(flag[sep+1:]); v != "" {
								pipeInputs = append(pipeInputs, v)
								collected = true
							}
						}
					} else if isPSPathFlag(flag) && j+1 < len(pToks) {
						j++
						if v := strings.TrimSpace(pToks[j]); v != "" {
							pipeInputs = append(pipeInputs, v)
							collected = true
						}
					}
					if isPSNonPathValueFlag(low) {
						j = advancePSArrayValueTokens(pToks, j)
					}
					continue
				}
				pipeInputs = append(pipeInputs, arg)
				collected = true
			}
			if !collected {
				pipeInputs = append(pipeInputs, ".")
			}
		} else if pb == "get-location" || pb == "gl" || pb == "pwd" {
			pipeInputs = append(pipeInputs, ".")
		} else if pb == "split-path" {
			hasExplicitOperand := false
			for j := pIdx + 1; j < len(pToks); j++ {
				arg := pToks[j]
				low := strings.ToLower(arg)
				if strings.HasPrefix(arg, "-") {
					flag := strings.TrimPrefix(low, "-")
					if sep := strings.IndexAny(flag, ":="); sep >= 0 {
						if isPSPathFlag(flag[:sep]) && strings.TrimSpace(flag[sep+1:]) != "" {
							hasExplicitOperand = true
						}
					} else if isPSPathFlag(flag) && j+1 < len(pToks) {
						hasExplicitOperand = true
						j++
					}
					continue
				}
				hasExplicitOperand = true
				break
			}
			if !hasExplicitOperand {
				if len(pipeInputs) > 0 {
					for i, p := range pipeInputs {
						if p == "." {
							pipeInputs[i] = ".."
						} else {
							pipeInputs[i] = strings.TrimRight(p, "\\/") + "/.."
						}
					}
				} else {
					pipeInputs = []string{".."}
				}
				continue
			}
			if resolved := cleanChdirDirToken(cleanPrev); resolved != "" {
				pipeInputs = append(pipeInputs, resolved)
			}
		} else if pb == "resolve-path" || pb == "rvpa" || pb == "convert-path" || pb == "cvpa" || pb == "join-path" {
			if resolved := cleanChdirDirToken(cleanPrev); resolved != "" {
				pipeInputs = append(pipeInputs, resolved)
			}
		} else if pb == "select-object" || pb == "select" {
			prop := ""
			for j := pIdx + 1; j < len(pToks); j++ {
				arg := pToks[j]
				low := strings.ToLower(arg)
				if strings.HasPrefix(arg, "-") {
					flag := strings.TrimPrefix(low, "-")
					if sep := strings.IndexAny(flag, ":="); sep >= 0 {
						name := flag[:sep]
						if (len(name) >= 3 && strings.HasPrefix("expandproperty", name)) || (len(name) >= 3 && strings.HasPrefix("property", name)) {
							prop = strings.Trim(strings.TrimSpace(flag[sep+1:]), "\"'")
						}
						continue
					}
					if (len(flag) >= 3 && strings.HasPrefix("expandproperty", flag)) || (len(flag) >= 3 && strings.HasPrefix("property", flag)) {
						if j+1 < len(pToks) {
							prop = strings.ToLower(strings.Trim(strings.TrimSpace(pToks[j+1]), "\"'"))
							j++
						}
					}
					continue
				}
				if prop == "" {
					prop = strings.ToLower(strings.Trim(arg, "\"'"))
				}
			}
			switch prop {
			case "parent", "psparentpath", "directory", "directoryname":
				if len(pipeInputs) == 0 {
					pipeInputs = []string{".."}
				} else {
					for i, p := range pipeInputs {
						pipeInputs[i] = psStepParent(p, 1)
					}
				}
			}
		} else if pb == "foreach-object" || pb == "foreach" || pb == "%" {
			member := ""
			bares := []string(nil)
			for j := pIdx + 1; j < len(pToks); j++ {
				arg := pToks[j]
				low := strings.ToLower(arg)
				if strings.HasPrefix(arg, "-") {
					flag := strings.TrimPrefix(low, "-")
					if idx := strings.IndexAny(flag, ":="); idx > 0 {
						if flag[:idx] == "membername" || flag[:idx] == "mem" {
							member = strings.Trim(strings.TrimSpace(flag[idx+1:]), "\"'")
						}
						continue
					}
					if flag == "membername" || flag == "mem" || (len(flag) >= 3 && strings.HasPrefix("-membername", low)) {
						if j+1 < len(pToks) {
							member = strings.ToLower(strings.Trim(strings.TrimSpace(pToks[j+1]), "\"'"))
							j++
						}
					}
					continue
				}
				if !strings.Contains(arg, "{") {
					bares = append(bares, strings.Trim(strings.ToLower(arg), "\"'"))
				}
			}
			if member == "" && len(bares) == 1 {
				member = bares[0]
			}
			switch member {
			case "parent", "psparentpath", "directory", "directoryname":
				if len(pipeInputs) == 0 {
					pipeInputs = []string{".."}
				} else {
					for i, p := range pipeInputs {
						pipeInputs[i] = psStepParent(p, 1)
					}
				}
				continue
			case "fullname", "pspath", "path":
				continue
			}
			srcs := pipeInputs
			if len(srcs) == 0 {
				srcs = []string{"."}
			}
			nextInputs := []string(nil)
			for _, blk := range extractUnquotedBraceBlockPayloadsMode(cleanPrev, false) {
				stmts := splitCommandSegmentsWithEscapes(blk, false)
				if len(stmts) == 0 {
					stmts = []string{blk}
				}
				for _, src := range srcs {
					varMap := map[string]string{}
					for _, stmt := range stmts {
						trimmed := strings.TrimSpace(stmt)
						isAssign := false
						varName := ""
						rhs := ""
						if strings.HasPrefix(trimmed, "$") {
							if eq := strings.Index(trimmed, "="); eq > 0 {
								if eq+1 < len(trimmed) && trimmed[eq+1] == '=' {
									// comparison, not assignment
								} else if eq > 0 && trimmed[eq-1] == '=' {
									// comparison, not assignment
								} else {
									name := strings.TrimSpace(trimmed[:eq])
									valid := len(name) > 1
									for _, r := range name[1:] {
										if !(r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
											valid = false
											break
										}
									}
									if valid {
										isAssign = true
										varName = strings.ToLower(name[1:])
										rhs = strings.TrimSpace(trimmed[eq+1:])
									}
								}
							}
						}
						if isAssign {
							val := psSubstitutePSVars(rhs, varMap)
							if exp, ok := replacePSPipelineVars(val, src); ok {
								val = exp
							}
							val = strings.TrimSpace(val)
							if resolved := cleanChdirDirToken(val); resolved != "" {
								val = resolved
							}
							varMap[varName] = val
							continue
						}
						exp := psSubstitutePSVars(trimmed, varMap)
						if e, ok := replacePSPipelineVars(exp, src); ok {
							exp = e
						}
						exp = strings.TrimSpace(exp)
						if exp == "" {
							continue
						}
						if resolved := cleanChdirDirToken(exp); resolved != "" {
							nextInputs = append(nextInputs, resolved)
						} else if !strings.ContainsAny(exp, ";|\r\n") {
							nextInputs = append(nextInputs, exp)
						}
					}
				}
			}
			if len(nextInputs) > 0 {
				pipeInputs = nextInputs
			}
		} else if len(pToks) == 1 && !strings.HasPrefix(pToks[0], "-") {
			pipeInputs = append(pipeInputs, pToks[0])
		}
	}
	return pipeInputs
}

// psNormSkipSpace advances past spaces, tabs and newlines.
func psNormSkipSpace(s string, pos int) int {
	i := pos
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func psNormIsIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// psNormReadQuotedString reads a single- or double-quoted PowerShell string
// starting at s[pos], honoring ” / "" doubling and ` escapes inside double
// quotes. It returns the unquoted contents and the index just past the closing
// quote.
func psNormReadQuotedString(s string, pos int) (string, int, bool) {
	if pos >= len(s) {
		return "", pos, false
	}
	q := s[pos]
	var sb strings.Builder
	i := pos + 1
	for i < len(s) {
		c := s[i]
		if c == q {
			if i+1 < len(s) && s[i+1] == q {
				sb.WriteByte(q)
				i += 2
				continue
			}
			return sb.String(), i + 1, true
		}
		if q == '"' && c == '`' && i+1 < len(s) {
			sb.WriteByte(s[i+1])
			i += 2
			continue
		}
		sb.WriteByte(c)
		i++
	}
	return "", pos, false
}

// psNormReadMethodName reads a PowerShell method name that may be padded with
// whitespace/newlines and wrapped in quotes or parentheses. It returns the
// bare name and the index just past the consumed text.
func psNormReadMethodName(s string, pos int) (string, int, bool) {
	i := psNormSkipSpace(s, pos)
	if i >= len(s) {
		return "", pos, false
	}
	var name string
	switch c := s[i]; {
	case c == '"' || c == '\'':
		quoted, next, ok := psNormReadQuotedString(s, i)
		if !ok {
			return "", pos, false
		}
		name = quoted
		i = next
	case c == '(':
		j := psNormSkipSpace(s, i+1)
		if j >= len(s) || (s[j] != '"' && s[j] != '\'') {
			return "", pos, false
		}
		quoted, next, ok := psNormReadQuotedString(s, j)
		if !ok {
			return "", pos, false
		}
		name = quoted
		k := psNormSkipSpace(s, next)
		if k >= len(s) || s[k] != ')' {
			return "", pos, false
		}
		i = k + 1
	default:
		start := i
		for i < len(s) && psNormIsIdentByte(s[i]) {
			i++
		}
		if i == start {
			return "", pos, false
		}
		name = s[start:i]
	}
	if name == "" {
		return "", pos, false
	}
	for b := 0; b < len(name); b++ {
		if !psNormIsIdentByte(name[b]) {
			return "", pos, false
		}
	}
	k := psNormSkipSpace(s, i)
	if k >= len(s) || (s[k] != '(' && s[k] != '.') {
		return "", pos, false
	}
	if s[k] == '(' {
		i = k
	}
	return name, i, true
}

// normalizePSMethodCalls rewrites PowerShell member access that has been split
// apart by quoting or padding, e.g. `$x. "Delete" ()` or `[io.file] :: 'Delete'
// ( )`, back into the plain `.Delete` / `::Delete` form.
func normalizePSMethodCalls(s string) string {
	if !strings.ContainsAny(s, ".:") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); {
		c := s[i]
		if inSingle {
			b.WriteByte(c)
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte('\'')
					i += 2
				} else {
					inSingle = false
					i++
				}
			} else {
				i++
			}
			continue
		}
		if inDouble {
			b.WriteByte(c)
			if c == '`' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			if c == '"' {
				if i+1 < len(s) && s[i+1] == '"' {
					b.WriteByte('"')
					i += 2
					continue
				}
				inDouble = false
			}
			i++
			continue
		}
		if c == '\'' {
			inSingle = true
			b.WriteByte(c)
			i++
			continue
		}
		if c == '"' {
			inDouble = true
			b.WriteByte(c)
			i++
			continue
		}
		if c == '.' || (c == ':' && i+1 < len(s) && s[i+1] == ':') {
			op := "."
			step := 1
			if c == ':' {
				op = "::"
				step = 2
			}
			if name, next, ok := psNormReadMethodName(s, i+step); ok {
				b.WriteString(op)
				b.WriteString(name)
				i = next
				continue
			}
			b.WriteString(op)
			i += step
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func psTextHasDeleteMethod(lowerSeg string) bool {
	norm := normalizePSMethodCalls(lowerSeg)
	hasMethod := strings.Contains(norm, ".delete(") || strings.Contains(norm, ".delete.invoke(") || strings.Contains(norm, ".moveto(") || strings.Contains(norm, ".moveto.invoke(")
	hasStaticMethod := strings.Contains(norm, "::delete(") || strings.Contains(norm, "::delete.invoke(") || strings.Contains(norm, "::move(") || strings.Contains(norm, "::move.invoke(")
	hasItemCmd := strings.Contains(norm, "get-item") || strings.Contains(norm, "get-childitem") || strings.Contains(norm, "directory") || strings.Contains(norm, "directoryinfo") || strings.Contains(norm, "fileinfo") || hasWordBoundedIdent(norm, "gi") || hasWordBoundedIdent(norm, "gci") || hasWordBoundedIdent(norm, "dir") || hasWordBoundedIdent(norm, "ls")
	hasStaticType := strings.Contains(norm, "directory") || strings.Contains(norm, "directoryinfo") || strings.Contains(norm, "fileinfo") || strings.Contains(norm, "[io.file]") || strings.Contains(norm, "system.io.file") || strings.Contains(norm, "[io.fileinfo]") || strings.Contains(norm, "system.io.fileinfo")
	return (hasMethod && hasItemCmd) || (hasStaticMethod && hasStaticType)
}

func scriptHasExecAPI(payload string) bool {
	for _, strip := range []bool{true, false} {
		if scriptHasExecAPIMode(normalizeScriptDeleteTextMode(payload, strip)) {
			return true
		}
	}
	return false
}

func scriptHasExecAPIMode(lower string) bool {
	return strings.Contains(lower, "subprocess") || strings.Contains(lower, "os.system") || strings.Contains(lower, "os.popen") || strings.Contains(lower, "os.exec") || strings.Contains(lower, "os.spawn") || strings.Contains(lower, "child_process") || strings.Contains(lower, "execsync") || strings.Contains(lower, "execfilesync") || strings.Contains(lower, "spawnsync") || hasWordBoundedCall(lower, "spawn") || strings.Contains(lower, "system(") || strings.Contains(lower, "open3.") || strings.Contains(lower, "execvp") || strings.Contains(lower, "execvpe") || strings.Contains(lower, "execve") || strings.Contains(lower, "execl") || strings.Contains(lower, "execlp") || strings.Contains(lower, "posix_spawn") || strings.Contains(lower, "pcntl_exec") || strings.Contains(lower, "proc_open") || hasWordBoundedCall(lower, "popen") || strings.Contains(lower, "shell_exec") || strings.Contains(lower, "passthru") || strings.Contains(lower, "deno.command") || strings.Contains(lower, "bun.spawn") || strings.Contains(lower, "io.popen") || strings.Contains(lower, "os.execute") || hasWordBoundedCall(lower, "exec") || hasWordBoundedCall(lower, "system") || hasWordBoundedIdent(lower, "qx") || strings.Contains(lower, "%x") || strings.Contains(lower, "`")
}

func scriptRuntimePayloadHasLifecycle(payload string) bool {
	for _, strip := range []bool{true, false} {
		lower := normalizeScriptDeleteTextMode(payload, strip)
		if !hasWordBoundedIdent(lower, "pcapsule") {
			continue
		}
		if !hasWordBoundedIdent(lower, "promote") && !hasWordBoundedIdent(lower, "mount") && !hasWordBoundedIdent(lower, "unmount") && !hasWordBoundedIdent(lower, "init") {
			continue
		}
		if scriptHasExecAPI(payload) {
			return true
		}
	}
	return false
}

func textHasScriptDeleteAPISingle(s string) bool {
	for _, strip := range []bool{true, false} {
		if textHasScriptDeleteAPISingleMode(s, normalizeScriptDeleteTextMode(s, strip)) {
			return true
		}
	}
	return false
}

func collapseHorizWS(s string) string {
	if !strings.ContainsAny(s, "\t\f") && !strings.Contains(s, "  ") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	spaceRun := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\t' || c == '\f' {
			c = ' '
		}
		if c == ' ' {
			if spaceRun {
				continue
			}
			spaceRun = true
		} else {
			spaceRun = false
		}
		b.WriteByte(c)
	}
	return b.String()
}

func hasDunderImport(norm, mod string) bool {
	for idx := 0; ; {
		pos := strings.Index(norm[idx:], "__import__(")
		if pos < 0 {
			break
		}
		pos += idx
		p := pos + len("__import__(")
		for p < len(norm) && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\f') {
			p++
		}
		if p < len(norm) && isIdentByte(norm[p]) {
			identStart := p
			for p < len(norm) && isIdentByte(norm[p]) {
				p++
			}
			q := p
			for q < len(norm) && (norm[q] == ' ' || norm[q] == '\t' || norm[q] == '\f') {
				q++
			}
			if q < len(norm) && norm[q] == '=' {
				p = q + 1
				for p < len(norm) && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\f') {
					p++
				}
			} else {
				p = identStart
			}
		}
		if p >= len(norm) || (norm[p] != '\'' && norm[p] != '"') {
			idx = pos + 1
			continue
		}
		quote := norm[p]
		p++
		end := strings.IndexByte(norm[p:], quote)
		if end < 0 || norm[p:p+end] != mod {
			idx = pos + 1
			continue
		}
		p += end + 1
		for p < len(norm) && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\f') {
			p++
		}
		if p < len(norm) && (norm[p] == ')' || norm[p] == ',') {
			return true
		}
		idx = pos + 1
	}
	return false
}

func hasPythonImportModule(s, mod string) bool {
	norm := collapseHorizWS(s)
	if strings.Contains(norm, "import "+mod) || strings.Contains(norm, "from "+mod) || hasDunderImport(norm, mod) {
		return true
	}
	for _, stmt := range strings.FieldsFunc(norm, func(r rune) bool { return r == ';' || r == '\n' }) {
		if !strings.Contains(stmt, "import ") {
			continue
		}
		start := 0
		for {
			idx := strings.Index(stmt[start:], mod)
			if idx < 0 {
				break
			}
			idx += start
			leftOK := idx == 0 || !isIdentByte(stmt[idx-1])
			rightOK := idx+len(mod) >= len(stmt) || !isIdentByte(stmt[idx+len(mod)])
			if leftOK && rightOK {
				return true
			}
			start = idx + 1
		}
	}
	return false
}

func extractPythonModuleAliases(s, mod string) []string {
	aliases := []string{}
	norm := collapseHorizWS(s)
	for idx := 0; ; {
		pos := strings.Index(norm[idx:], mod+" as ")
		if pos < 0 {
			break
		}
		pos += idx
		if pos > 0 && isIdentByte(norm[pos-1]) {
			idx = pos + 1
			continue
		}
		p := pos + len(mod) + len(" as ")
		for p < len(norm) && (norm[p] == ' ' || norm[p] == '\t') {
			p++
		}
		aliasStart := p
		for p < len(norm) && ((norm[p] >= 'a' && norm[p] <= 'z') || (norm[p] >= '0' && norm[p] <= '9') || norm[p] == '_') {
			p++
		}
		if p > aliasStart {
			aliases = append(aliases, norm[aliasStart:p])
		}
		idx = pos + 1
	}
	for idx := 0; ; {
		pos := strings.Index(norm[idx:], "__import__(")
		if pos < 0 {
			break
		}
		pos += idx
		p := pos + len("__import__(")
		for p < len(norm) && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\f') {
			p++
		}
		if p < len(norm) && isIdentByte(norm[p]) {
			identStart := p
			for p < len(norm) && isIdentByte(norm[p]) {
				p++
			}
			q := p
			for q < len(norm) && (norm[q] == ' ' || norm[q] == '\t' || norm[q] == '\f') {
				q++
			}
			if q < len(norm) && norm[q] == '=' {
				p = q + 1
				for p < len(norm) && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\f') {
					p++
				}
			} else {
				p = identStart
			}
		}
		if p >= len(norm) || (norm[p] != '\'' && norm[p] != '"') {
			idx = pos + 1
			continue
		}
		quote := norm[p]
		p++
		end := strings.IndexByte(norm[p:], quote)
		if end < 0 || norm[p:p+end] != mod {
			idx = pos + 1
			continue
		}
		p += end + 1
		for p < len(norm) && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\f') {
			p++
		}
		if p >= len(norm) || (norm[p] != ')' && norm[p] != ',') {
			idx = pos + 1
			continue
		}
		q := pos
		for q > 0 && (norm[q-1] == ' ' || norm[q-1] == '(') {
			q--
		}
		if q > 0 && norm[q-1] == '=' {
			q--
			for q > 0 && (norm[q-1] == ' ' || norm[q-1] == '(') {
				q--
			}
			aliasEnd := q
			for q > 0 && isIdentByte(norm[q-1]) {
				q--
			}
			if q < aliasEnd && (q == 0 || !isIdentByte(norm[q-1])) {
				aliases = append(aliases, norm[q:aliasEnd])
			}
		}
		idx = pos + 1
	}
	return aliases
}

func textHasScriptDeleteAPISingleMode(s, lowerSeg string) bool {
	if idx := strings.Index(lowerSeg, ".rmtree"); idx >= 0 {
		end := idx + len(".rmtree")
		if end >= len(lowerSeg) || !((lowerSeg[end] >= 'a' && lowerSeg[end] <= 'z') || (lowerSeg[end] >= '0' && lowerSeg[end] <= '9') || lowerSeg[end] == '_') {
			return true
		}
	}
	for matchStart := 0; ; {
		idx := strings.Index(lowerSeg[matchStart:], "rename")
		if idx < 0 {
			break
		}
		matchStart += idx
		if matchStart == 0 || (!isIdentByte(lowerSeg[matchStart-1]) && lowerSeg[matchStart-1] != '.') {
			if hasCallWithOptionalSpace(lowerSeg[matchStart:], "rename") {
				return true
			}
		}
		matchStart++
	}
	if strings.Contains(lowerSeg, "pathname") && hasCallWithOptionalSpace(lowerSeg, ".rename") {
		return true
	}
	if psTextHasDeleteMethod(lowerSeg) || hasWordBoundedCall(lowerSeg, "rmdir") {
		return true
	}
	if (strings.Contains(lowerSeg, "subprocess") || strings.Contains(lowerSeg, "os.system") || strings.Contains(lowerSeg, "os.popen") || strings.Contains(lowerSeg, "os.exec") || strings.Contains(lowerSeg, "os.spawn") || strings.Contains(lowerSeg, "child_process") || strings.Contains(lowerSeg, "execsync") || strings.Contains(lowerSeg, "execfilesync") || strings.Contains(lowerSeg, "spawnsync") || hasWordBoundedCall(lowerSeg, "spawn") || strings.Contains(lowerSeg, "system(") || strings.Contains(lowerSeg, "open3.") || strings.Contains(lowerSeg, "execvp") || strings.Contains(lowerSeg, "execvpe") || strings.Contains(lowerSeg, "execve") || strings.Contains(lowerSeg, "execl") || strings.Contains(lowerSeg, "execlp") || strings.Contains(lowerSeg, "posix_spawn") || strings.Contains(lowerSeg, "pcntl_exec") || strings.Contains(lowerSeg, "proc_open") || hasWordBoundedCall(lowerSeg, "popen") || strings.Contains(lowerSeg, "shell_exec") || strings.Contains(lowerSeg, "passthru") || hasWordBoundedCall(lowerSeg, "exec") || strings.Contains(lowerSeg, "deno.command") || hasWordBoundedCall(lowerSeg, "system")) &&
		hasQuotedDeleteCmdLiteral(lowerSeg) {
		return true
	}
	for _, needle := range []string{
		"shutil.rmtree",
		"os.removedirs",
		"os.removeall",
		"fileutils.rm_rf",
		"fileutils.rm_r",
		"dir.rmdir",
		"dir.unlink",
		"file.unlink",
		"file.delete",
		"file].delete",
		"directory.delete",
		"directory].delete",
		"dir.delete",
		"directoryinfo].delete",
		"fs.rmsync",
		".rmsync",
		".rmdirsync",
		".unlinksync",
		"os.rmdir",
		"os.remove",
		"os.unlink",
		"fs.rm",
		"fs.rmdir",
		"fs.unlink",
		"fspromises.rm",
		"fspromises.rmdir",
		"rimraf",
		".rm",
		".rmdir",
		".unlink",
		"fileutils.rm",
		"fileutils.rm_f",
		"fileutils.remove_dir",
		"fileutils.remove_entry",
		"fileutils.remove_entry_secure",
		"fileutils.remove_file",
		"fileutils.rmtree",
		"remove_tree",
		".promises.rm",
		".promises.rmdir",
		".promises.unlink",
		"rmsync",
		"rmdirsync",
		"unlinksync",
		"rmtree",
		"deno.removesync",
		"deno.remove",
		".removesync",
		"shutil.move",
		"os.rename",
		"os.replace",
		"os.renames",
		"fileutils.mv",
		"fileutils.move",
		"file.rename",
		"dir.rename",
		"fs.renamesync",
		"fs.rename",
		".renamesync",
		"fspromises.rename",
		".promises.rename",
		"deno.renamesync",
		"deno.rename",
		"core.rename",
		"core.unlink",
		"core.rmdir",
	} {
		if hasCallWithOptionalSpace(lowerSeg, needle) {
			return true
		}
	}
	if strings.Contains(lowerSeg, "(") {
		for _, id := range []string{"rmsync", "rmdirsync", "unlinksync", "rmtree", "rm_rf", "rm_r", "removedirs", "removeall", "removesync", "renamesync"} {
			if hasWordBoundedIdent(lowerSeg, id) {
				return true
			}
		}
	}
	if strings.Contains(lowerSeg, "`") {
		stripped := strings.ReplaceAll(lowerSeg, "`", "")
		for _, id := range []string{"rmsync", "rmdirsync", "unlinksync", "rmtree", "rm_rf", "rm_r", "removedirs", "removeall", "removesync", "renamesync"} {
			if hasWordBoundedIdent(stripped, id) {
				return true
			}
		}
	}
	var importSegBuilder strings.Builder
	importSegBuilder.Grow(len(lowerSeg))
	for i := 0; i < len(lowerSeg); {
		kw := ""
		switch {
		case strings.HasPrefix(lowerSeg[i:], "require("):
			kw = "require("
		case strings.HasPrefix(lowerSeg[i:], "import("):
			kw = "import("
		case strings.HasPrefix(lowerSeg[i:], "getbuiltinmodule("):
			kw = "getbuiltinmodule("
		case strings.HasPrefix(lowerSeg[i:], "__import__("):
			kw = "__import__("
		}
		if kw == "" {
			importSegBuilder.WriteByte(lowerSeg[i])
			i++
			continue
		}
		importSegBuilder.WriteString(kw)
		i += len(kw)
		for i < len(lowerSeg) && (lowerSeg[i] == ' ' || lowerSeg[i] == '\t') {
			i++
		}
	}
	importSeg := importSegBuilder.String()
	if strings.Contains(importSeg, "require('fs'") || strings.Contains(importSeg, `require("fs"`) || strings.Contains(importSeg, "from 'fs") || strings.Contains(importSeg, `from "fs`) || strings.Contains(importSeg, "require(`fs`") || strings.Contains(importSeg, "from `fs") || strings.Contains(importSeg, "require('fs/") || strings.Contains(importSeg, "require(\"fs/") || strings.Contains(importSeg, "require(`fs/") || strings.Contains(importSeg, "import('fs") || strings.Contains(importSeg, "import(\"fs") || strings.Contains(importSeg, "import(`fs") || strings.Contains(importSeg, "from 'fs/") || strings.Contains(importSeg, "from \"fs/") || strings.Contains(importSeg, "from `fs/") || strings.Contains(importSeg, "node:fs") || strings.Contains(importSeg, "import os") || strings.Contains(importSeg, "from os") || strings.Contains(importSeg, "import shutil") || strings.Contains(importSeg, "from shutil") || strings.Contains(importSeg, "fileutils") || strings.Contains(importSeg, "file.path") || strings.Contains(importSeg, "pathlib") || strings.Contains(importSeg, "getbuiltinmodule('fs") || strings.Contains(importSeg, `getbuiltinmodule("fs`) || strings.Contains(importSeg, "getbuiltinmodule(`fs") || strings.Contains(importSeg, "getbuiltinmodule('node:fs") || strings.Contains(importSeg, `getbuiltinmodule("node:fs`) || strings.Contains(importSeg, "getbuiltinmodule(`node:fs") || hasPythonImportModule(importSeg, "os") || hasPythonImportModule(importSeg, "shutil") {
		hasPyOS := hasPythonImportModule(importSeg, "os")
		hasPyShutil := hasPythonImportModule(importSeg, "shutil")
		hasFromOS := strings.Contains(collapseHorizWS(importSeg), "from os ")
		var osAliases []string
		if strings.Contains(importSeg, "pathlib") {
			if hasCallWithOptionalSpace(lowerSeg, ").replace") {
				return true
			}
			for _, stmt := range strings.FieldsFunc(lowerSeg, func(r rune) bool { return r == ';' || r == '\n' }) {
				eq := strings.Index(stmt, "=")
				if eq <= 0 {
					continue
				}
				if eq+1 < len(stmt) && stmt[eq+1] == '=' {
					continue
				}
				if prev := stmt[eq-1]; prev == '!' || prev == '<' || prev == '>' || prev == '=' {
					continue
				}
				rhs := stmt[eq+1:]
				if !strings.Contains(rhs, "path(") && !strings.Contains(rhs, "pathlib.") {
					continue
				}
				vEnd := eq
				for vEnd > 0 && (stmt[vEnd-1] == ' ' || stmt[vEnd-1] == '\t' || stmt[vEnd-1] == '\f') {
					vEnd--
				}
				if vEnd == 0 {
					continue
				}
				vStart := vEnd
				for vStart > 0 && isIdentByte(stmt[vStart-1]) {
					vStart--
				}
				v := stmt[vStart:vEnd]
				if v == "" {
					continue
				}
				if vStart > 0 && isIdentByte(stmt[vStart-1]) {
					continue
				}
				if hasCallWithOptionalSpace(lowerSeg, v+".replace") {
					return true
				}
			}
		}
		if hasPyOS {
			osAliases = extractPythonModuleAliases(lowerSeg, "os")
			importAliases := extractPythonModuleAliases(importSeg, "os")
			for _, alias := range importAliases {
				dup := false
				for _, existing := range osAliases {
					if existing == alias {
						dup = true
						break
					}
				}
				if !dup {
					osAliases = append(osAliases, alias)
				}
			}
			for _, alias := range osAliases {
				for _, fn := range []string{"replace", "remove", "unlink", "rmdir", "removedirs", "rename", "renames"} {
					if hasCallWithOptionalSpace(lowerSeg, alias+"."+fn) {
						return true
					}
				}
			}
			if strings.Contains(importSeg, "__import__('os'") || strings.Contains(importSeg, "__import__(\"os\"") || hasDunderImport(collapseHorizWS(importSeg), "os") {
				for _, fn := range []string{"replace", "remove", "unlink", "rmdir", "removedirs", "rename", "renames"} {
					if hasCallWithOptionalSpace(lowerSeg, ")."+fn) {
						return true
					}
				}
			}
		}
		if hasPyShutil {
			shutilAliases := extractPythonModuleAliases(lowerSeg, "shutil")
			importAliases := extractPythonModuleAliases(importSeg, "shutil")
			for _, alias := range importAliases {
				dup := false
				for _, existing := range shutilAliases {
					if existing == alias {
						dup = true
						break
					}
				}
				if !dup {
					shutilAliases = append(shutilAliases, alias)
				}
			}
			for _, alias := range shutilAliases {
				for _, fn := range []string{"rmtree", "move"} {
					if hasCallWithOptionalSpace(lowerSeg, alias+"."+fn) {
						return true
					}
				}
			}
			if strings.Contains(importSeg, "__import__('shutil'") || strings.Contains(importSeg, "__import__(\"shutil\"") || hasDunderImport(collapseHorizWS(importSeg), "shutil") {
				for _, fn := range []string{"rmtree", "move"} {
					if hasCallWithOptionalSpace(lowerSeg, ")."+fn) {
						return true
					}
				}
			}
		}
		if hasFromOS && hasWordBoundedIdent(lowerSeg, "replace") {
			for matchStart := 0; ; {
				idx := strings.Index(lowerSeg[matchStart:], "replace")
				if idx < 0 {
					break
				}
				matchStart += idx
				prevOK := matchStart == 0 || (!isASCISScriptWordByte(lowerSeg[matchStart-1]) && lowerSeg[matchStart-1] != '.')
				if prevOK && hasCallWithOptionalSpace(lowerSeg[matchStart:], "replace") {
					return true
				}
				matchStart++
			}
		}
		if strings.Contains(lowerSeg, "fileutils") && (hasWordBoundedCall(lowerSeg, "rm_rf") || hasWordBoundedCall(lowerSeg, "rm_r") || hasWordBoundedCall(lowerSeg, "rm_f") || hasWordBoundedCall(lowerSeg, "remove_dir") || hasWordBoundedCall(lowerSeg, "remove_entry") || hasWordBoundedCall(lowerSeg, "remove_entry_secure") || hasWordBoundedCall(lowerSeg, "remove_file") || hasWordBoundedCall(lowerSeg, "mv") || hasWordBoundedCall(lowerSeg, "move")) {
			return true
		}
		for _, needle := range []string{"rm", "rmdir", "removedirs", "remove", "unlink", "move", "rename", "renames", "renamesync"} {
			if hasWordBoundedCall(lowerSeg, needle) {
				return true
			}
		}
		aliasAPIs := []string{"rmsync", "rmdirsync", "unlinksync", "rmtree", "removedirs", "rm_rf", "rm_r", "rm_f", "remove_dir", "remove_entry", "remove_file", "remove_tree", "rm", "rmdir", "remove", "unlink", "move", "rename", "renames", "renamesync"}
		if hasFromOS {
			aliasAPIs = append(aliasAPIs, "replace")
		}
		for _, api := range aliasAPIs {
			start := 0
			for {
				idx := strings.Index(lowerSeg[start:], api)
				if idx < 0 {
					break
				}
				idx += start
				leftOK := idx == 0 || !isIdentByte(lowerSeg[idx-1])
				rightOK := idx+len(api) >= len(lowerSeg) || !isIdentByte(lowerSeg[idx+len(api)])
				if leftOK && rightOK {
					p := idx + len(api)
					for p < len(lowerSeg) && (lowerSeg[p] == ' ' || lowerSeg[p] == '\t') {
						p++
					}
					matchedSep := false
					if p < len(lowerSeg) && lowerSeg[p] == ':' {
						p++
						matchedSep = true
					} else if p > idx+len(api) && strings.HasPrefix(lowerSeg[p:], "as") {
						afterAs := p + 2
						if afterAs < len(lowerSeg) && (lowerSeg[afterAs] == ' ' || lowerSeg[afterAs] == '\t') {
							p = afterAs
							matchedSep = true
						}
					}
					if matchedSep {
						for p < len(lowerSeg) && (lowerSeg[p] == ' ' || lowerSeg[p] == '\t') {
							p++
						}
						aliasStart := p
						for p < len(lowerSeg) && ((lowerSeg[p] >= 'a' && lowerSeg[p] <= 'z') || (lowerSeg[p] >= '0' && lowerSeg[p] <= '9') || lowerSeg[p] == '_') {
							p++
						}
						if p > aliasStart {
							alias := lowerSeg[aliasStart:p]
							if hasWordBoundedCall(lowerSeg, alias) {
								return true
							}
						}
					}
				}
				start = idx + 1
			}
		}
		attrAPIs := []string{"rmsync", "rmdirsync", "unlinksync", "rmtree", "removedirs", "rm_rf", "rm_r", "rm_f", "remove_dir", "remove_entry", "remove_file", "remove_tree", "rm", "rmdir", "remove", "unlink", "move", "rename", "renames", "renamesync"}
		if hasPyOS {
			attrAPIs = append(attrAPIs, "replace")
		}
		for _, api := range attrAPIs {
			start := 0
			for {
				idx := strings.Index(lowerSeg[start:], api)
				if idx < 0 {
					break
				}
				idx += start
				if idx > 0 && lowerSeg[idx-1] == '.' && (idx+len(api) >= len(lowerSeg) || !isIdentByte(lowerSeg[idx+len(api)])) {
					if api == "replace" {
						ownerEnd := idx - 1
						ownerStart := ownerEnd
						for ownerStart > 0 && isIdentByte(lowerSeg[ownerStart-1]) {
							ownerStart--
						}
						owner := lowerSeg[ownerStart:ownerEnd]
						ownerOK := owner == "os"
						for _, alias := range osAliases {
							if owner == alias {
								ownerOK = true
								break
							}
						}
						if !ownerOK {
							start = idx + 1
							continue
						}
					}
					p := idx + len(api)
					for p < len(lowerSeg) && (lowerSeg[p] == ' ' || lowerSeg[p] == '\t') {
						p++
					}
					if p >= len(lowerSeg) || lowerSeg[p] != '(' {
						q := idx - 1
						for q > 0 {
							if lowerSeg[q] == ')' {
								pDepth := 1
								q--
								for q > 0 && pDepth > 0 {
									if lowerSeg[q] == ')' {
										pDepth++
									} else if lowerSeg[q] == '(' {
										pDepth--
									}
									q--
								}
								continue
							}
							if (lowerSeg[q] >= 'a' && lowerSeg[q] <= 'z') || (lowerSeg[q] >= '0' && lowerSeg[q] <= '9') || lowerSeg[q] == '_' || lowerSeg[q] == '.' {
								q--
								continue
							}
							break
						}
						for q > 0 && (lowerSeg[q] == ' ' || lowerSeg[q] == '\t') {
							q--
						}
						if q > 0 && lowerSeg[q] == '=' && lowerSeg[q-1] != '=' && lowerSeg[q-1] != '!' && lowerSeg[q-1] != '<' && lowerSeg[q-1] != '>' {
							r := q - 1
							for r >= 0 && (lowerSeg[r] == ' ' || lowerSeg[r] == '\t') {
								r--
							}
							if r >= 0 {
								end := r + 1
								l := end
								for l > 0 && isIdentByte(lowerSeg[l-1]) {
									l--
								}
								if end > l && (l == 0 || !isIdentByte(lowerSeg[l-1])) {
									alias := lowerSeg[l:end]
									if alias != "const" && alias != "let" && alias != "var" && alias != "return" {
										if hasWordBoundedCall(lowerSeg, alias) {
											return true
										}
									}
								}
							}
						}
					}
				}
				start = idx + 1
			}
		}
	}
	if strings.Contains(lowerSeg, "qx") || strings.Contains(lowerSeg, "%x") {
		for _, qp := range extractQxExecPayloads(s) {
			for _, qSeg := range splitCommandSegmentsWithEscapes(qp, true) {
				qToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(qSeg, true), true)
				if segmentHasRecursiveDelete(qSeg, qToks) || tokensHasCommand(qToks, destructiveCommands) || tokensHasCommand(qToks, deleteCommands) {
					return true
				}
			}
		}
	}
	return false
}

// extractQxExecPayloads returns the payloads of qx// and %x// style exec
// operators found in s. Word-bounded `qx` may be followed by optional ASCII
// spaces before its delimiter, while `%x` takes its delimiter immediately.
// Paired delimiters () {} [] <> support nesting, and symmetric punctuation
// delimiters ! / | # ~ @ % ^ * - + = ' " ` are matched literally with
// backslash escapes honored.
func extractQxExecPayloads(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		wordBounded := false
		switch s[i] {
		case 'q':
			if i+1 >= len(s) || s[i+1] != 'x' {
				continue
			}
			if i > 0 && isASCISScriptWordByte(s[i-1]) {
				continue
			}
			wordBounded = true
		case '%':
			if i+1 >= len(s) || s[i+1] != 'x' {
				continue
			}
		default:
			continue
		}
		j := i + 2
		if wordBounded {
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
		}
		if j >= len(s) {
			continue
		}
		delim := s[j]
		var closeDelim byte
		nested := false
		switch delim {
		case '(':
			closeDelim = ')'
			nested = true
		case '{':
			closeDelim = '}'
			nested = true
		case '[':
			closeDelim = ']'
			nested = true
		case '<':
			closeDelim = '>'
			nested = true
		case '!', '/', '|', '#', '~', '@', '%', '^', '*', '-', '+', '=', '\'', '"', '`', ':', ',', ';', '?', '&', '$', '.':
			closeDelim = delim
		default:
			continue
		}
		var payload strings.Builder
		k := j + 1
		depth := 0
		closed := false
		for k < len(s) {
			ch := s[k]
			if ch == '\\' && k+1 < len(s) {
				payload.WriteByte(ch)
				payload.WriteByte(s[k+1])
				k += 2
				continue
			}
			if nested {
				if ch == delim {
					depth++
				} else if ch == closeDelim {
					if depth == 0 {
						closed = true
						break
					}
					depth--
				}
				payload.WriteByte(ch)
				k++
				continue
			}
			if ch == delim {
				closed = true
				break
			}
			payload.WriteByte(ch)
			k++
		}
		if !closed {
			continue
		}
		out = append(out, payload.String())
		i = k
	}
	return out
}

// expandPrintfStream interprets backslash escapes and POSIX `%[flags][width][.precision][s|b]`
// verbs inside fmtStr over args (repeating format passes until all args are
// consumed or the substitution cap is reached).
func expandPrintfStream(fmtStr string, args []string) (string, bool) {
	var b strings.Builder
	runes := []rune(fmtStr)
	argIdx := 0
	totalSpecs := 0
	for {
		passConsumed := 0
		for i := 0; i < len(runes); {
			if r, rawByte, next, ok := decodeBackslashEscape(runes, i, false); ok {
				if r < 0 {
					return b.String(), false
				}
				if rawByte {
					b.WriteByte(byte(r))
				} else {
					b.WriteRune(r)
				}
				i = next
				continue
			}
			if runes[i] == '%' {
				if i+1 < len(runes) && runes[i+1] == '%' {
					b.WriteByte('%')
					i += 2
					continue
				}
				k := i + 1
				// Parse flags
				var leftAlign, plusSign, spaceSign, altForm, zeroPad bool
				for k < len(runes) {
					matched := true
					switch runes[k] {
					case '-':
						leftAlign = true
					case '+':
						plusSign = true
					case ' ':
						spaceSign = true
					case '#':
						altForm = true
					case '0':
						zeroPad = true
					default:
						matched = false
					}
					if !matched {
						break
					}
					k++
				}
				// Parse field width
				width := 0
				if k < len(runes) && runes[k] == '*' {
					if argIdx < len(args) {
						w, _ := strconv.Atoi(args[argIdx])
						argIdx++
						passConsumed++
						if w < 0 {
							leftAlign = true
							width = -w
						} else {
							width = w
						}
					}
					k++
				} else {
					widthStart := k
					for k < len(runes) && runes[k] >= '0' && runes[k] <= '9' {
						k++
					}
					if k > widthStart {
						width, _ = strconv.Atoi(string(runes[widthStart:k]))
					}
				}
				if width > 256 {
					width = 256
				}
				// Parse precision
				var hasPrec bool
				var prec int
				if k < len(runes) && runes[k] == '.' {
					k++
					if k < len(runes) && runes[k] == '*' {
						if argIdx < len(args) {
							prec, _ = strconv.Atoi(args[argIdx])
							argIdx++
							passConsumed++
						}
						hasPrec = true
						k++
					} else {
						precStart := k
						for k < len(runes) && runes[k] >= '0' && runes[k] <= '9' {
							k++
						}
						hasPrec = true
						if k > precStart {
							prec, _ = strconv.Atoi(string(runes[precStart:k]))
						} else {
							prec = 0
						}
					}
				}
				if prec > 256 {
					prec = 256
				}
				// Skip optional C length modifiers
				for k < len(runes) && (runes[k] == 'l' || runes[k] == 'h' || runes[k] == 'j' || runes[k] == 't' || runes[k] == 'z') {
					k++
				}
				// Check conversion specifier
				if k < len(runes) && (runes[k] == 's' || runes[k] == 'b' || runes[k] == 'c' || runes[k] == 'q' ||
					runes[k] == 'd' || runes[k] == 'i' || runes[k] == 'u' || runes[k] == 'o' || runes[k] == 'x' || runes[k] == 'X') {
					if totalSpecs >= 64 {
						return "", true
					}
					totalSpecs++
					var arg string
					if argIdx < len(args) {
						arg = args[argIdx]
						argIdx++
						passConsumed++
					} else {
						arg = ""
					}
					spec := runes[k]
					var sval string
					isNumeric := false
					numPrefixLen := 0
					stopAfterWrite := false
					switch spec {
					case 's', 'b', 'c', 'q':
						if spec == 'b' {
							var stopped bool
							arg, stopped = interpretBackslashEscapes(arg)
							if stopped {
								stopAfterWrite = true
							}
						}
						if spec == 'c' && len(arg) > 1 {
							arg = arg[:1]
						}
						if spec == 'q' {
							arg = strconv.Quote(arg)
						}
						if hasPrec && prec >= 0 && spec != 'c' {
							if prec <= 0 {
								arg = ""
							} else if prec < len(arg) {
								arg = arg[:prec]
							}
						}
						sval = arg
						if stopAfterWrite {
							b.WriteString(sval)
							return b.String(), false
						}
					case 'd', 'i', 'u', 'o', 'x', 'X':
						isNumeric = true
						n := parsePrintfInt(arg)
						var prefixStr string
						var bodyStr string
						switch spec {
						case 'd', 'i':
							if n < 0 {
								bodyStr = strconv.FormatUint(uint64(-n), 10)
							} else {
								bodyStr = strconv.FormatInt(n, 10)
							}
						case 'u':
							bodyStr = strconv.FormatUint(uint64(n), 10)
						case 'o':
							bodyStr = strconv.FormatUint(uint64(n), 8)
							if altForm && n != 0 {
								prefixStr = "0"
							}
						case 'x':
							bodyStr = strconv.FormatUint(uint64(n), 16)
							if altForm && n != 0 {
								prefixStr = "0x"
							}
						case 'X':
							bodyStr = strings.ToUpper(strconv.FormatUint(uint64(n), 16))
							if altForm && n != 0 {
								prefixStr = "0X"
							}
						}
						if hasPrec && prec == 0 && n == 0 && !(spec == 'o' && altForm) {
							bodyStr = ""
						}
						var signStr string
						if n < 0 && (spec == 'd' || spec == 'i') {
							signStr = "-"
						} else if plusSign {
							signStr = "+"
						} else if spaceSign {
							signStr = " "
						}
						if hasPrec && prec > len(bodyStr) {
							bodyStr = strings.Repeat("0", prec-len(bodyStr)) + bodyStr
						}
						sval = signStr + prefixStr + bodyStr
						numPrefixLen = len(signStr) + len(prefixStr)
					}
					// Pad to width
					if width > 0 && len(sval) < width {
						padLen := width - len(sval)
						if isNumeric && zeroPad && !leftAlign && !hasPrec {
							sval = sval[:numPrefixLen] + strings.Repeat("0", padLen) + sval[numPrefixLen:]
						} else if leftAlign {
							sval = sval + strings.Repeat(" ", padLen)
						} else {
							sval = strings.Repeat(" ", padLen) + sval
						}
					}
					b.WriteString(sval)
					i = k + 1
					continue
				}
			}
			b.WriteRune(runes[i])
			i++
		}
		if passConsumed == 0 || len(args) == 0 || argIdx >= len(args) {
			break
		}
	}
	return b.String(), false
}

// parsePrintfInt parses a string argument as an integer for printf formatting.
// Supports decimal, 0x/0X hex, leading-0 octal, and 'c/"c character constants.
func parsePrintfInt(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	// Handle character constants like 'a' or "a"
	if r := []rune(s); len(r) >= 2 && (r[0] == '\'' || r[0] == '"') {
		return int64(r[1])
	}
	neg := false
	if s[0] == '-' {
		neg = true
		s = s[1:]
	} else if s[0] == '+' {
		s = s[1:]
	}
	base := 10
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		base = 16
		s = s[2:]
	} else if len(s) > 1 && s[0] == '0' {
		base = 8
		s = s[1:]
	}
	if neg {
		u, err := strconv.ParseUint(s, base, 64)
		if err != nil || u > 1<<63 {
			return 0
		}
		return -int64(u)
	}
	n, err := strconv.ParseInt(s, base, 64)
	if err != nil {
		return 0
	}
	return n
}

// isEchoShortOption reports whether tok is a short echo option.
// Matches any trimmed token starting with '-' of length >= 2
// whose remaining bytes are strictly 'n', 'e', or 'E' (-n, -e, -E, -ne, -en, etc.).
func isEchoShortOption(tok string) bool {
	tok = strings.TrimSpace(tok)
	if len(tok) < 2 || tok[0] != '-' {
		return false
	}
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		if c != 'n' && c != 'e' && c != 'E' {
			return false
		}
	}
	return true
}

// hasUnquotedBrace reports whether seg contains a `{` outside of single-quoted,
// double-quoted, and backslash-escaped regions (including `$'...'` payloads).
func hasUnquotedBrace(seg string) bool {
	return hasUnquotedBraceMode(seg, runtime.GOOS != "windows")
}

// hasUnquotedBraceMode reports whether seg contains a `{` outside of quoted
// regions. When posixEscapes is true, backslash escapes are honored outside
// quotes and inside double quotes; inside single quotes a backslash is always
// literal.
func hasUnquotedBraceMode(seg string, posixEscapes bool) bool {
	runes := []rune(seg)
	memo := &subScanMemo{}
	var quote rune
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && posixEscapes {
				i++
				continue
			}
			if !posixEscapes && quote == '"' && c == '`' && i+1 < len(runes) {
				i++
				continue
			}
			if !posixEscapes && c == quote && i+1 < len(runes) && runes[i+1] == quote {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			if quote == '"' {
				if c == '$' && i+1 < len(runes) {
					if runes[i+1] == '{' {
						if ni, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
							i = ni - 1
							continue
						}
					}
					if runes[i+1] == '(' {
						if _, ni, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
							i = ni - 1
							continue
						}
					}
				}
				if posixEscapes && c == '`' {
					if ni, ok := skipBacktickSub(runes, i); ok {
						i = ni - 1
						continue
					}
				}
			}
			continue
		}
		if c == '\\' && posixEscapes {
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '$' && i+1 < len(runes) {
			if runes[i+1] == '{' {
				if ni, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
					i = ni - 1
					continue
				}
			}
			if runes[i+1] == '(' {
				if _, ni, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					i = ni - 1
					continue
				}
			}
			if posixEscapes && runes[i+1] == '\'' {
				if ni, ok := skipAnsiCString(runes, i); ok {
					i = ni - 1
					continue
				}
			}
		}
		if posixEscapes && c == '`' {
			if ni, ok := skipBacktickSub(runes, i); ok {
				i = ni - 1
				continue
			}
		}
		if !posixEscapes && c == '`' {
			if i+1 < len(runes) {
				i++
			}
			continue
		}
		if c == '{' {
			return true
		}
	}
	return false
}

// expandSegmentArgsMode expands brace payloads in each token when allowBraces is
// set, returning the flattened token list. It reports overflow when brace
// expansion exceeds the safety cap.
func expandSegmentArgsMode(tokens []string, allowBraces bool) ([]string, bool) {
	if !allowBraces {
		return tokens, false
	}
	var out []string
	for _, tok := range tokens {
		if strings.ContainsAny(tok, " \t\r\n><|;&()") {
			out = append(out, tok)
			continue
		}
		expanded, overflow := expandBracesChecked(tok)
		if overflow {
			return nil, true
		}
		out = append(out, expanded...)
	}
	return out, false
}

// expandSegmentArgs expands brace payloads in each token, returning the flattened
// token list. It reports overflow when brace expansion exceeds the safety cap.
func expandSegmentArgs(tokens []string) ([]string, bool) {
	return expandSegmentArgsMode(tokens, true)
}

// envAttachedSplitArgs returns the payloads of attached GNU `env -S...` arguments
// found in tokens. Each `-S`/`-S=` argument is stripped of its prefix so that
// `env -Spcapsule promote` is inspected as a command.
func envAttachedSplitArgs(tokens []string) []string {
	var out []string
	for i, tok := range tokens {
		base := pathBaseLower(tok)
		if base != "env" && base != "env.exe" {
			continue
		}
		var arg0 string
	flagOuter:
		for j := i + 1; j < len(tokens); j++ {
			arg := tokens[j]
			var payload string
			restStart := j + 1
			if arg == "--" {
				break
			}
			if v, hasEq, ok := matchLongFlagPrefix(arg, "--argv0", 3); ok {
				if hasEq {
					arg0 = v
				} else if j+1 < len(tokens) {
					arg0 = tokens[j+1]
					j++
				}
				continue
			}
			if _, hasEq, ok := matchLongFlagPrefix(arg, "--unset", 3); ok {
				if !hasEq && j+1 < len(tokens) {
					j++
				}
				continue
			}
			if _, hasEq, ok := matchLongFlagPrefix(arg, "--chdir", 3); ok {
				if !hasEq && j+1 < len(tokens) {
					j++
				}
				continue
			}
			splitEq := strings.IndexByte(arg, '=')
			switch {
			case arg == "--split-string" || (len(arg) >= 3 && strings.HasPrefix("--split-string", arg)):
				if j+1 < len(tokens) {
					payload = tokens[j+1]
				}
				restStart = j + 2
				j++
			case splitEq >= 3 && strings.HasPrefix("--split-string", arg[:splitEq]):
				payload = arg[splitEq+1:]
				restStart = j + 1
			case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--"):
				matched := false
			flagScan:
				for k := 1; k < len(arg); k++ {
					switch arg[k] {
					case 'a':
						if k+1 < len(arg) {
							arg0 = arg[k+1:]
						} else if j+1 < len(tokens) {
							arg0 = tokens[j+1]
							j++
						}
						continue flagOuter
					case 'u', 'C':
						if k+1 >= len(arg) {
							j++
						}
						matched = true
						break flagScan
					case 'S':
						if k+1 < len(arg) {
							payload = strings.TrimPrefix(arg[k+1:], "=")
							restStart = j + 1
						} else if j+1 < len(tokens) {
							// `-S` without an attached payload: the payload is the
							// following separate token.
							payload = tokens[j+1]
							restStart = j + 2
							j++
						}
						matched = true
						break flagScan
					}
				}
				if !matched {
					continue
				}
			default:
				continue
			}
			if payload == "" {
				continue
			}
			prefix := "env "
			if arg0 != "" {
				prefix = "env -a " + joinShellQuotedPOSIX([]string{arg0}) + " "
			}
			if restStart < len(tokens) {
				out = append(out, prefix+payload+" "+joinShellQuotedPOSIX(tokens[restStart:]))
			}
			out = append(out, prefix+payload)
		}
	}
	return out
}

// extractFlockCommandPayloads returns the command payloads passed to GNU
// `flock -c/--command` arguments found in tokens. Bundled short flags such as
// `-sc` or `-sccommand` are unwrapped using the set of flock short options that
// may legally precede `c`.
func extractFlockCommandPayloads(tokens []string) []string {
	var out []string
	for i, tok := range tokens {
		base := pathBaseLower(tok)
		if base != "flock" && base != "flock.exe" {
			continue
		}
		for j := i + 1; j < len(tokens); j++ {
			arg := tokens[j]
			if arg == "--" {
				break
			}
			if val, hasEq, ok := matchLongFlagPrefix(arg, "--command", 5); ok {
				if hasEq {
					out = append(out, val)
				} else if j+1 < len(tokens) {
					out = append(out, tokens[j+1])
					j++
				}
				continue
			}
			if hasEq, ok := matchAnyLongFlagPrefix(arg, []longFlagPrefixSpec{{"--timeout", 3}, {"--wait", 3}, {"--conflict-exit-code", 5}}); ok {
				if !hasEq {
					j++
				}
				continue
			}
			switch {
			case arg == "-c":
				if j+1 < len(tokens) {
					out = append(out, tokens[j+1])
					j++
				}
			case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--"):
				for k := 1; k < len(arg); k++ {
					ch := arg[k]
					if ch == 'c' {
						if k+1 < len(arg) {
							out = append(out, arg[k+1:])
						} else if j+1 < len(tokens) {
							out = append(out, tokens[j+1])
							j++
						}
						break
					}
					if !strings.ContainsRune("sxuneoFwE", rune(ch)) {
						break
					}
				}
			}
		}
	}
	return out
}

// extractScriptCommandPayloads returns the command payloads passed to
// `script -c/--command` arguments found in tokens. Bundled short flags such as
// `-qc` or `-qccommand` are unwrapped using the set of script short options
// that may legally precede `c`.
func extractScriptCommandPayloads(tokens []string) []string {
	var out []string
	for i, tok := range tokens {
		base := pathBaseLower(tok)
		if base != "script" && base != "script.exe" {
			continue
		}
		for j := i + 1; j < len(tokens); j++ {
			arg := tokens[j]
			if arg == "--" {
				break
			}
			if val, hasEq, ok := matchLongFlagPrefix(arg, "--command", 4); ok {
				if hasEq {
					out = append(out, val)
				} else if j+1 < len(tokens) {
					out = append(out, tokens[j+1])
					j++
				}
				continue
			}
			if hasEq, ok := matchAnyLongFlagPrefix(arg, []longFlagPrefixSpec{{"--log-in", 7}, {"--log-out", 7}, {"--log-io", 7}, {"--log-timing", 7}, {"--output-limit", 3}, {"--echo", 3}}); ok {
				if !hasEq {
					j++
				}
				continue
			}
			switch {
			case arg == "-c":
				if j+1 < len(tokens) {
					out = append(out, tokens[j+1])
					j++
				}
			case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--"):
				for k := 1; k < len(arg); k++ {
					ch := arg[k]
					if ch == 'c' {
						if k+1 < len(arg) {
							out = append(out, arg[k+1:])
						} else if j+1 < len(tokens) {
							out = append(out, tokens[j+1])
							j++
						}
						break
					}
					if k+1 == len(arg) && strings.ContainsRune("TBIOo", rune(ch)) && j+1 < len(tokens) {
						j++
						break
					}
					if !strings.ContainsRune("aefoqrt", rune(ch)) {
						break
					}
				}
			}
		}
	}
	return out
}

// stripPowerShellInterpFlags walks the leading PowerShell CLI flags of args and
// returns the remaining command arguments together with any working-directory
// values discovered via -WorkingDirectory/-wd.
func stripPowerShellInterpFlags(args []string) (cmdArgs []string, wdDirs []string) {
	trimWD := func(s string) string {
		return cleanChdirDirToken(s)
	}
	// matchFlag reports whether lname (lowercased, leading dash included) is an
	// exact match for full or an unambiguous prefix of it of length >= 3.
	matchFlag := func(lname, full string) bool {
		if lname == full {
			return true
		}
		return len(lname) >= 3 && strings.HasPrefix(full, lname)
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(arg) < 2 || (arg[0] != '-' && arg[0] != '/') {
			return args[i:], wdDirs
		}
		if arg[0] == '/' {
			arg = "-" + arg[1:]
		}
		name := arg
		val := ""
		hasVal := false
		for k := 1; k < len(arg); k++ {
			if arg[k] == ':' || arg[k] == '=' {
				name = arg[:k]
				val = arg[k+1:]
				hasVal = true
				break
			}
		}
		lname := strings.ToLower(name)
		switch {
		case lname == "--":
			continue
		case matchFlag(lname, "-workingdirectory") || lname == "-wd":
			if hasVal && strings.TrimSpace(val) != "" {
				if trimmed := trimWD(val); trimmed != "" {
					wdDirs = append(wdDirs, trimmed)
				}
			} else if dir, endIdx := extractPSDirExpr(args, i+1); true {
				if dir != "" {
					wdDirs = append(wdDirs, dir)
				}
				if endIdx > i {
					i = endIdx
				}
			}
		case matchFlag(lname, "-command") || lname == "-c":
			if hasVal {
				trimmedVal := strings.Trim(strings.TrimSpace(val), "\"'`")
				cmdArgs = append([]string{trimmedVal}, args[i+1:]...)
			} else if i+1 < len(args) {
				cmdArgs = args[i+1:]
			}
			return cmdArgs, wdDirs
		case matchFlag(lname, "-executionpolicy") || lname == "-ep" || lname == "-ex",
			matchFlag(lname, "-windowstyle") || lname == "-w",
			matchFlag(lname, "-inputformat") || lname == "-if",
			matchFlag(lname, "-outputformat") || lname == "-of",
			matchFlag(lname, "-configurationname") || lname == "-config",
			matchFlag(lname, "-settingsfile"),
			matchFlag(lname, "-custompipename"),
			matchFlag(lname, "-psconsolefile"),
			matchFlag(lname, "-version") || lname == "-v":
			if !hasVal && i+1 < len(args) {
				i++
			}
		case matchFlag(lname, "-noprofile") || lname == "-nop",
			matchFlag(lname, "-noninteractive") || lname == "-noni",
			matchFlag(lname, "-nologo") || lname == "-nol",
			lname == "-sta",
			lname == "-mta",
			matchFlag(lname, "-login") || lname == "-l",
			matchFlag(lname, "-noexit") || lname == "-noe":
			continue
		case matchFlag(lname, "-file") || lname == "-f",
			matchFlag(lname, "-encodedcommand") || lname == "-ec":
			return args[i:], wdDirs
		default:
			return args[i:], wdDirs
		}
	}
	return args, wdDirs
}

// stripCmdAttachedSwitch strips an attached cmd.exe switch payload such as
// `cmd /c"payload"` or `/k:payload`, reporting whether one was present.
func stripCmdAttachedSwitch(arg string) (string, bool) {
	payload, _, attached := stripCmdAttachedSwitchOrBare(arg)
	return payload, attached
}

// stripCmdAttachedSwitchOrBare walks a leading chain of cmd.exe switches
// (case-insensitive), tolerating non-exec switches such as `/q`, `/d`, `/a`,
// `/u`, `/s`, `/x`, `/y`, `/e:on`, `/e:off`, `/v:on`, `/v:off`, `/f:on`,
// `/f:off` and `/t:<hex>`, and requires the terminal switch to be `/c` or
// `/k`. It returns the attached payload (if any), whether a `/c` or `/k`
// switch was present, and whether a non-empty payload was attached directly
// to that switch.
func stripCmdAttachedSwitchOrBare(arg string) (payload string, hadSwitch, attached bool) {
	trimmed := strings.TrimSpace(arg)
	for {
		lower := strings.ToLower(trimmed)
		consumed := 0
		for _, n := range []int{6, 5, 4, 2} {
			if len(lower) >= n && isCmdNonExecSwitch(lower[:n]) {
				consumed = n
				break
			}
		}
		if consumed == 0 {
			break
		}
		trimmed = strings.TrimSpace(trimmed[consumed:])
	}
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "/c") && !strings.HasPrefix(lower, "/k") && !strings.HasPrefix(lower, "/r") {
		return "", false, false
	}
	hadSwitch = true
	rest := trimmed[2:]
	if strings.TrimSpace(rest) == "" {
		return "", true, false
	}
	val := strings.TrimLeft(strings.TrimSpace(rest), ":= ")
	val = strings.Trim(val, "\"' ")
	if val == "" {
		return "", true, false
	}
	return val, true, true
}

// isCmdNonExecSwitch reports whether s is a non-exec cmd.exe switch such as
// `/q`, `/d`, `/a`, `/u`, `/s`, `/x`, `/y`, `/e:on`, `/e:off`, `/v:on`,
// `/v:off`, `/f:on`, `/f:off` or `/t:<hex>` (1-2 hex digits).
func isCmdNonExecSwitch(s string) bool {
	switch s {
	case "/q", "/d", "/a", "/u", "/s", "/x", "/y":
		return true
	case "/e:on", "/e:off", "/v:on", "/v:off", "/f:on", "/f:off":
		return true
	}
	if strings.HasPrefix(s, "/t:") {
		hex := s[3:]
		if len(hex) == 0 || len(hex) > 2 {
			return false
		}
		for i := 0; i < len(hex); i++ {
			b := hex[i]
			if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
				return false
			}
		}
		return true
	}
	return false
}

// cmdExecRawIsSpace reports whether b separates cmd.exe tokens.
func cmdExecRawIsSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '\v', '\f':
		return true
	}
	return false
}

// cmdExecRawTokenBase strips a matching pair of surrounding quotes.
func cmdExecRawTokenBase(tok string) string {
	if len(tok) >= 2 && (tok[0] == '"' || tok[0] == '\'') && tok[len(tok)-1] == tok[0] {
		return tok[1 : len(tok)-1]
	}
	return tok
}

// cmdExecRawIsWrapper reports whether name is a simple wrapper that may precede
// the cmd.exe binary at the command position.
func cmdExecRawIsWrapper(name string) bool {
	switch name {
	case "command", "builtin", "nohup", "time", "exec", "setsid", "sudo", "env":
		return true
	}
	return false
}

// cmdExecRawWrapperFlagTakesValue reports whether the wrapper flag consumes the
// following token as its value.
func cmdExecRawWrapperFlagTakesValue(wrapper, flag string) bool {
	if strings.ContainsAny(flag, "=:") {
		return false
	}
	if strings.HasPrefix(flag, "--") {
		low := strings.ToLower(flag)
		switch wrapper {
		case "sudo":
			_, ok := matchAnyLongFlagPrefix(low, []longFlagPrefixSpec{{"--chdir", 4}, {"--prompt", 3}, {"--user", 3}, {"--group", 3}, {"--host", 3}, {"--role", 3}, {"--type", 3}, {"--close-from", 4}, {"--command-timeout", 4}, {"--other-user", 3}, {"--chroot", 4}, {"--close-from", 4}})
			return ok
		case "env":
			_, ok := matchAnyLongFlagPrefix(low, []longFlagPrefixSpec{{"--unset", 3}, {"--argv0", 3}, {"--chdir", 3}, {"--split-string", 3}})
			return ok
		case "time":
			_, ok := matchAnyLongFlagPrefix(low, []longFlagPrefixSpec{{"--format", 3}, {"--output", 3}})
			return ok
		case "nohup":
			_, _, ok := matchLongFlagPrefix(low, "--pid", 3)
			return ok
		}
		return false
	}
	if len(flag) >= 2 && flag[0] == '-' {
		switch wrapper {
		case "sudo":
			return bundledShortFlagTakesValue(flag, "pughrtCTUcRD")
		case "env":
			return bundledShortFlagTakesValue(flag, "uaCS")
		case "time":
			return bundledShortFlagTakesValue(flag, "fo")
		case "exec":
			return bundledShortFlagTakesValue(flag, "a")
		case "nohup":
			return bundledShortFlagTakesValue(flag, "p")
		}
	}
	return false
}

// cmdExecRawSwitchIsRun reports whether a cmd.exe switch token selects run mode
// (/c or /k), including glued and bundled forms such as /c:..., /c=..., /c"..."
// and /q/c.
func cmdExecRawSwitchIsRun(tok string) bool {
	if len(tok) < 2 {
		return false
	}
	body := strings.ToLower(tok[1:])
	if sep := strings.IndexAny(body, ":=\"'"); sep >= 0 {
		body = body[:sep]
	}
	parts := strings.FieldsFunc(body, func(r rune) bool { return r == '/' || r == '-' })
	if len(parts) == 0 {
		return false
	}
	last := parts[len(parts)-1]
	return last == "c" || last == "k" || last == "r"
}

// extractRawCmdExecPayloads returns candidate payloads for cmd.exe invocations
// found at the command position of raw. The verbatim tail is preserved alongside
// normalized and quote-unwrapped variants so callers can retry payloads whose
// quoting a single lossy normalization would otherwise discard.
func extractRawCmdExecPayloads(raw string) []string {
	seen := make(map[string]struct{}, 12)
	out := make([]string, 0, 12)
	add := func(payloads []string) {
		for _, p := range payloads {
			if p == "" {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	add(extractRawCmdExecPayloadsClause(raw))
	start := 0
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '`' && !inSingle && !inDouble {
			escaped = true
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		if c == '"' {
			inDouble = true
			continue
		}
		if c == ';' || c == '\n' {
			clause := raw[start:i]
			if strings.TrimSpace(clause) != "" {
				add(extractRawCmdExecPayloadsClause(clause))
			}
			start = i + 1
		}
	}
	if start < len(raw) && strings.TrimSpace(raw[start:]) != "" {
		add(extractRawCmdExecPayloadsClause(raw[start:]))
	}
	return out
}

func extractRawCmdExecPayloadsClause(raw string) []string {
	if !strings.Contains(strings.ToLower(raw), "cmd") {
		return nil
	}
	pos := 0
	skipWS := func() {
		for pos < len(raw) && cmdExecRawIsSpace(raw[pos]) {
			pos++
		}
	}
	readToken := func() (string, bool) {
		skipWS()
		if pos >= len(raw) {
			return "", false
		}
		start := pos
		if raw[pos] == '"' || raw[pos] == '\'' {
			quote := raw[pos]
			pos++
			for pos < len(raw) && raw[pos] != quote {
				pos++
			}
			if pos >= len(raw) {
				return "", false
			}
			pos++
			return raw[start:pos], true
		}
		for pos < len(raw) && !cmdExecRawIsSpace(raw[pos]) && raw[pos] != ';' && raw[pos] != '&' && raw[pos] != '|' {
			pos++
		}
		if pos == start {
			return "", false
		}
		return raw[start:pos], true
	}
	for {
		skipWS()
		for pos < len(raw) && raw[pos] == '@' {
			pos++
		}
		tokStart := pos
		tok, ok := readToken()
		if !ok {
			return nil
		}
		headEnd := len(tok)
		rewindTo := -1
		for i := 0; i < headEnd; i++ {
			if tok[i] == '=' || tok[i] == ',' || tok[i] == ';' {
				headEnd = i
				rewindTo = i + 1
				for rewindTo < len(tok) && (tok[rewindTo] == '=' || tok[rewindTo] == ',' || tok[rewindTo] == ';' || tok[rewindTo] == '"') {
					rewindTo++
				}
				break
			}
		}
		for i := 1; i < headEnd; i++ {
			if tok[i] != '/' {
				continue
			}
			lowPrefix := strings.ToLower(strings.TrimLeft(tok[:i], `"'`))
			if lowPrefix == "cmd" || lowPrefix == "cmd.exe" ||
				strings.HasSuffix(lowPrefix, `\cmd`) || strings.HasSuffix(lowPrefix, `/cmd`) ||
				strings.HasSuffix(lowPrefix, `\cmd.exe`) || strings.HasSuffix(lowPrefix, `/cmd.exe`) {
				headEnd = i
				rewindTo = i
				break
			}
		}
		base := strings.ToLower(cmdExecRawTokenBase(tok[:headEnd]))
		if slash := strings.LastIndexAny(base, `/\`); slash >= 0 {
			base = base[slash+1:]
		}
		if base == "cmd" || base == "cmd.exe" {
			// A glued delimiter/switch (=/c, ,/c, ;/c, cmd.exe/c) must stay available
			// to the switch loop: rewind pos so it points directly at the switch.
			if rewindTo >= 0 && tokStart+rewindTo < len(raw) {
				pos = tokStart + rewindTo
			}
			break
		}
		if !cmdExecRawIsWrapper(base) {
			return nil
		}
		for {
			skipWS()
			for pos < len(raw) && raw[pos] == '@' {
				pos++
			}
			if pos >= len(raw) {
				return nil
			}
			if raw[pos] == '-' || raw[pos] == '/' {
				flagStart := pos
				pos++
				for pos < len(raw) && !cmdExecRawIsSpace(raw[pos]) && raw[pos] != ';' && raw[pos] != '&' && raw[pos] != '|' {
					pos++
				}
				flagStr := raw[flagStart:pos]
				if cmdExecRawWrapperFlagTakesValue(base, flagStr) {
					skipWS()
					_, _ = readToken()
				}
				continue
			}
			mark := pos
			next, ok := readToken()
			if !ok {
				return nil
			}
			if strings.Contains(next, "=") && !strings.HasPrefix(next, "-") && !strings.HasPrefix(next, "/") {
				continue
			}
			pos = mark
			break
		}
	}
	tailStart := -1
	for {
		skipWS()
		for pos < len(raw) && raw[pos] == '@' {
			pos++
		}
		if pos >= len(raw) {
			return nil
		}
		if strings.HasPrefix(strings.ToLower(raw[pos:]), "--%") {
			pos += 3
			continue
		}
		for pos < len(raw) && (raw[pos] == '=' || raw[pos] == ',' || raw[pos] == ';') {
			pos++
		}
		skipWS()
		for pos < len(raw) && raw[pos] == '@' {
			pos++
		}
		if pos >= len(raw) {
			return nil
		}
		if raw[pos] != '/' && raw[pos] != '-' {
			return nil
		}
		rest := raw[pos+1:]
		if len(rest) >= 1 && (rest[0] == 'c' || rest[0] == 'C' || rest[0] == 'k' || rest[0] == 'K' || rest[0] == 'r' || rest[0] == 'R') {
			boundary := len(rest) == 1 || cmdExecRawIsSpace(rest[1]) || rest[1] == ';' || rest[1] == '&' || rest[1] == '|' || rest[1] == ':' || rest[1] == '=' || rest[1] == '"' || rest[1] == '\''
			if boundary {
				if len(rest) >= 2 && (rest[1] == ':' || rest[1] == '=') {
					pos += 3
				} else {
					pos += 2
				}
				tailStart = pos
				break
			}
		}
		start := pos
		pos++
		for pos < len(raw) && !cmdExecRawIsSpace(raw[pos]) && raw[pos] != ';' && raw[pos] != '&' && raw[pos] != '|' {
			pos++
		}
		if cmdExecRawSwitchIsRun(raw[start:pos]) {
			tailStart = pos
			break
		}
	}
	if tailStart < 0 || tailStart > len(raw) {
		return nil
	}
	tail := strings.TrimSpace(raw[tailStart:])
	if tail == "" {
		return nil
	}
	seen := make(map[string]struct{}, 6)
	out := make([]string, 0, 6)
	add := func(payload string) {
		if payload == "" {
			return
		}
		if _, ok := seen[payload]; ok {
			return
		}
		seen[payload] = struct{}{}
		out = append(out, payload)
	}
	add(tail)
	add(normalizeCmdExePayload(tail))
	if len(tail) >= 2 && tail[0] == '"' && tail[len(tail)-1] == '"' {
		unwrapped := tail[1 : len(tail)-1]
		add(unwrapped)
		add(normalizeCmdExePayload(unwrapped))
		sq := stripCmdUnquotedSingleQuotes(unwrapped)
		add(sq)
		add(normalizeCmdExePayload(sq))
	}
	return out
}

// checkSpaceJoinedInterpArgs inspects space-joined interpreter invocations such
// as `eval ...`, `powershell ...` or `pwsh ...`. recurse evaluates the joined
// payload and addWDs records any working directories discovered on PowerShell.
func checkSpaceJoinedInterpArgs(tok string, args []string, recurse func(string) bool, addWDs func([]string) bool) bool {
	if !shouldSpaceJoinInterpArgs(tok) {
		return false
	}
	b := normalizeCmdBase(tok)
	if b == "eval" {
		return len(args) >= 2 && (recurse(strings.Join(args, " ")) || recurse(strings.Join(args, "\n")))
	}
	if b == "invoke-expression" || b == "iex" {
		cmdArgs, _ := stripPowerShellInterpFlags(args)
		joined := strings.Join(cmdArgs, " ")
		if joined != "" {
			return recurse(joined)
		}
		return false
	}
	if b == "cmd" {
		recurseUnpaired := func(joined string) bool {
			if strings.Count(joined, "\"")%2 != 1 {
				return false
			}
			unpairedFixed := strings.ReplaceAll(joined, "\"", " ")
			if unpairedFixed != "" && recurse(unpairedFixed) {
				return true
			}
			if fixed := normalizeCmdExePayload(unpairedFixed); fixed != "" && recurse(fixed) {
				return true
			}
			return false
		}
		for k, arg := range args {
			if arg == "--%" {
				continue
			}
			val, hadSwitch, attached := stripCmdAttachedSwitchOrBare(arg)
			if !hadSwitch {
				continue
			}
			if attached {
				if recurse(val) {
					return true
				}
				if sq := stripCmdUnquotedSingleQuotes(val); sq != val {
					if recurse(sq) {
						return true
					}
					if norm := normalizeCmdExePayload(sq); norm != sq && recurse(norm) {
						return true
					}
				}
				if norm := normalizeCmdExePayload(val); norm != val && recurse(norm) {
					return true
				}
				if k+1 < len(args) {
					joined := val + " " + strings.Join(args[k+1:], " ")
					if recurse(joined) {
						return true
					}
					if recurseUnpaired(joined) {
						return true
					}
					if sq := stripCmdUnquotedSingleQuotes(joined); sq != joined {
						if recurse(sq) {
							return true
						}
						if norm := normalizeCmdExePayload(sq); norm != sq && recurse(norm) {
							return true
						}
					}
					if norm := normalizeCmdExePayload(joined); norm != joined && recurse(norm) {
						return true
					}
				}
				continue
			}
			if k+1 < len(args) {
				joined := strings.Join(args[k+1:], " ")
				if joined != "" && recurse(joined) {
					return true
				}
				if recurseUnpaired(joined) {
					return true
				}
				if joined != "" {
					if sq := stripCmdUnquotedSingleQuotes(joined); sq != joined {
						if recurse(sq) {
							return true
						}
						if norm := normalizeCmdExePayload(sq); norm != sq && recurse(norm) {
							return true
						}
					}
					if norm := normalizeCmdExePayload(joined); norm != joined && recurse(norm) {
						return true
					}
				}
			}
		}
		return false
	}
	if b == "fish" {
		var scripts []string
		for i := 0; i < len(args); i++ {
			rawOpt := strings.TrimSpace(args[i])
			opt := strings.ToLower(rawOpt)
			if rawOpt == "--" {
				break
			}
			if kind, attached, hasEq := matchFishLongFlag(rawOpt); kind != "" {
				switch kind {
				case "command", "init-command":
					if hasEq {
						if attached != "" {
							scripts = append(scripts, attached)
						}
					} else if i+1 < len(args) {
						scripts = append(scripts, args[i+1])
						i++
					}
					continue
				case "value":
					if !hasEq {
						i++
					}
					continue
				}
			}
			if rawOpt == "-c" || rawOpt == "-C" || opt == "--command" || opt == "--init-command" {
				if i+1 < len(args) {
					scripts = append(scripts, args[i+1])
					i++
				}
				continue
			}
			if strings.HasPrefix(opt, "--command=") {
				scripts = append(scripts, rawOpt[len("--command="):])
				continue
			}
			if strings.HasPrefix(opt, "--init-command=") {
				scripts = append(scripts, rawOpt[len("--init-command="):])
				continue
			}
			if fishBundledTakesNext(rawOpt) || rawOpt == "-d" || opt == "--debug" || rawOpt == "-D" || opt == "--debug-output" || rawOpt == "-p" || opt == "--profile" || rawOpt == "-f" || opt == "--features" || opt == "--profile-startup" || opt == "-o" || opt == "+o" || opt == "--rcfile" || opt == "--init-file" {
				i++
				continue
			}
			sc, isInit, ok := extractFishBundledScript(rawOpt)
			if ok {
				scripts = append(scripts, sc)
				continue
			}
			if isInit || (!strings.HasPrefix(rawOpt, "--") && strings.HasPrefix(rawOpt, "-") && strings.HasSuffix(rawOpt, "c") && !fishBundledTakesNext(rawOpt)) {
				if i+1 < len(args) {
					scripts = append(scripts, args[i+1])
					i++
				}
			}
		}
		_, posArgs := extractPositionalArgsForShell(args, scripts, true)
		for _, sc := range scripts {
			cands := []string{sc}
			if norm := normalizeFishSingleQuotes(sc); norm != sc {
				cands = append(cands, norm)
			}
			if stripped := stripShellComments(sc, func(string) bool { return true }); stripped != sc {
				for _, cand := range []string{stripped, normalizeFishSingleQuotes(stripped)} {
					if cand == "" {
						continue
					}
					dup := false
					for _, existing := range cands {
						if existing == cand {
							dup = true
							break
						}
					}
					if !dup {
						cands = append(cands, cand)
					}
				}
			}
			for _, cand := range cands {
				if addWDs != nil {
					var dirs []string
					for _, subSeg := range splitCommandSegmentsWithEscapes(cand, true) {
						dirs = append(dirs, extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, true))...)
						dirs = append(dirs, extractShellSinkChdirs(subSeg, true)...)
					}
					if len(dirs) > 0 && addWDs(dirs) {
						return true
					}
				}
				if recurse(cand) {
					return true
				}
				if expanded, ok := expandPositionalArgsForShell(cand, "", posArgs, true); ok && recurse(expanded) {
					return true
				}
			}
		}
		return false
	}
	if b == "powershell" || b == "pwsh" {
		cmdArgs, wdDirs := stripPowerShellInterpFlags(args)
		if addWDs != nil && len(wdDirs) > 0 && addWDs(wdDirs) {
			return true
		}
		differsFromArgs := len(cmdArgs) != len(args)
		if !differsFromArgs {
			for idx := range cmdArgs {
				if cmdArgs[idx] != args[idx] {
					differsFromArgs = true
					break
				}
			}
		}
		return len(cmdArgs) >= 1 && (len(cmdArgs) >= 2 || len(wdDirs) > 0 || differsFromArgs || len(cmdArgs) == 1) && recurse(strings.Join(cmdArgs, " "))
	}
	return false
}

// checkBracePayloadLifecycle expands brace payloads in arg and recurses into
// each variant, failing closed when the expansion overflows the safety cap.
func checkBracePayloadLifecycle(arg string, recurse func(string) bool) bool {
	expanded, overflow := expandBracesChecked(arg)
	if overflow {
		return true
	}
	for _, variant := range expanded {
		if variant == arg {
			continue
		}
		if recurse(variant) {
			return true
		}
	}
	if len(expanded) > 1 && recurse(strings.Join(expanded, " ")) {
		return true
	}
	return false
}

// extractNestedQuotedStrings extracts '...' and "..." quoted payloads.
func extractNestedQuotedStrings(s string) []string {
	var payloads []string
	payloads = append(payloads, extractPSHereStringBodies(s)...)
	isIdentRune := func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
	}
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		// Perl/Ruby delimited quote literals: %q/%Q/%w/%W/%x and q/qq/qw/qx.
		delimIdx := -1
		if ch == '%' && i+2 < len(runes) &&
			(runes[i+1] == 'q' || runes[i+1] == 'Q' || runes[i+1] == 'w' || runes[i+1] == 'W' || runes[i+1] == 'x') &&
			runes[i+2] > ' ' && runes[i+2] < 0x7f && !isIdentRune(runes[i+2]) {
			delimIdx = i + 2
		} else if (i == 0 || (!isIdentRune(runes[i-1]) && runes[i-1] != ')' && runes[i-1] != ']')) && ch == '%' && i+1 < len(runes) &&
			func() bool {
				d := runes[i+1]
				return d > ' ' && d < 0x7f && !isIdentRune(d) && d != '=' && d != '%'
			}() {
			delimIdx = i + 1
		} else if (i == 0 || !isIdentRune(runes[i-1])) && (ch == 'q' || ch == 'Q') {
			kwLen := 1
			if i+1 < len(runes) &&
				(runes[i+1] == 'q' || runes[i+1] == 'Q' || runes[i+1] == 'w' || runes[i+1] == 'W' || runes[i+1] == 'x' || runes[i+1] == 'X') {
				kwLen = 2
			}
			p := i + kwLen
			for p < len(runes) && (runes[p] == ' ' || runes[p] == '\t' || runes[p] == '\r' || runes[p] == '\n') {
				p++
			}
			if p < len(runes) {
				c := runes[p]
				ok := c > ' ' && c < 0x7f && !isIdentRune(c)
				if ok && kwLen == 1 && (c == '=' || c == ';' || c == ')' || c == ']' || c == '}' || c == ',') {
					ok = false
				}
				if ok {
					delimIdx = p
				}
			}
		}
		if delimIdx >= 0 {
			delim := runes[delimIdx]
			var closer rune
			switch delim {
			case '(':
				closer = ')'
			case '[':
				closer = ']'
			case '{':
				closer = '}'
			case '<':
				closer = '>'
			default:
				closer = delim
			}
			paired := closer != delim
			depth := 0
			end := delimIdx + 1
			for end < len(runes) {
				r := runes[end]
				if r == '\\' && end+1 < len(runes) {
					end += 2
					continue
				}
				if paired {
					if r == delim {
						depth++
						end++
						continue
					}
					if r == closer {
						if depth == 0 {
							break
						}
						depth--
						end++
						continue
					}
					end++
					continue
				}
				if r == closer {
					break
				}
				end++
			}
			if end < len(runes) {
				if strings.TrimSpace(string(runes[delimIdx+1:end])) != "" {
					payloads = append(payloads, string(runes[delimIdx+1:end]))
				}
				i = end
				continue
			}
		}
		if ch != '\'' && ch != '"' {
			continue
		}
		// Python triple-quoted strings ("""...""" and '''...''') are consumed
		// as one payload so the inner quote characters cannot desynchronize
		// the single/double quote scan below.
		if i+2 < len(runes) && runes[i+1] == ch && runes[i+2] == ch {
			tend := i + 3
			var tsb strings.Builder
			tclosed := false
			for tend < len(runes) {
				tr := runes[tend]
				if tr == '\\' && tend+1 < len(runes) {
					tsb.WriteRune(runes[tend+1])
					tend += 2
					continue
				}
				if tr == ch && tend+2 < len(runes) && runes[tend+1] == ch && runes[tend+2] == ch {
					tclosed = true
					tend += 3
					break
				}
				tsb.WriteRune(tr)
				tend++
			}
			if !tclosed {
				break
			}
			if strings.TrimSpace(tsb.String()) != "" {
				payloads = append(payloads, tsb.String())
			}
			i = tend - 1
			continue
		}
		quote := ch
		start := i + 1
		end := start
		for end < len(runes) {
			r := runes[end]
			// PowerShell backtick escapes inside double quotes: a backtick
			// followed by a double quote or by another backtick is a literal
			// and must not desynchronize the scan.
			if quote == '"' && r == '`' && end+1 < len(runes) &&
				(runes[end+1] == '"' || runes[end+1] == '`') {
				end += 2
				continue
			}
			// PowerShell doubled quotes (two single quotes inside a single
			// quoted string, two double quotes inside a double quoted string)
			// are literal quotes and must not terminate the string. An empty
			// quoted string is still closed cleanly because the lookahead runs
			// off the end of the input.
			if r == quote && end+1 < len(runes) && runes[end+1] == quote {
				end += 2
				continue
			}
			if r == quote {
				break
			}
			end++
		}
		if end < len(runes) {
			payloads = append(payloads, string(runes[start:end]))
			i = end
		}
	}
	return payloads
}

// hasPOSIXShellPrefix reports whether cmd invokes a POSIX shell or another
// backslash-escape-aware interpreter (python/node), including when the real
// command sits behind a wrapper such as `timeout 10 sh -c ...`.
func hasPOSIXShellPrefix(cmd string) bool {
	if hasPOSIXShellPrefixBehindWrapper(cmd) {
		return true
	}
	tokens := tokenizeShellArgsWithEscapes(cmd, false)
	if len(tokens) == 0 {
		return false
	}
	idx := skipCommandPrefix(tokens)
	if idx >= len(tokens) {
		return false
	}
	if isCommandWrapper(tokens[idx]) {
		for _, tok := range tokens[idx:] {
			base := strings.TrimSuffix(pathBaseLower(tok), ".exe")
			switch base {
			case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh", "rbash",
				"python", "py", "node", "nodejs", "ruby", "perl", "php", "eval":
				return true
			}
			if hasVersionedBase(base, "python") || hasVersionedBase(base, "py") ||
				hasVersionedBase(base, "node") || hasVersionedBase(base, "nodejs") ||
				hasVersionedBase(base, "ruby") || hasVersionedBase(base, "perl") || hasVersionedBase(base, "php") {
				return true
			}
		}
		return false
	}
	base := strings.TrimSuffix(pathBaseLower(tokens[idx]), ".exe")
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh", "rbash",
		"python", "py", "node", "nodejs", "ruby", "perl", "php", "eval":
		return true
	}
	if hasVersionedBase(base, "python") || hasVersionedBase(base, "py") ||
		hasVersionedBase(base, "node") || hasVersionedBase(base, "nodejs") ||
		hasVersionedBase(base, "ruby") || hasVersionedBase(base, "perl") || hasVersionedBase(base, "php") {
		return true
	}
	return false
}

// skipCommandPrefix advances past leading inline environment assignments and
// command-wrapper prefixes so the real command name is inspected.
func skipCommandPrefix(tokens []string) int {
	cmdIdx, _, _ := scanWrapperPrefix(tokens)
	return cmdIdx
}

// checkBracePayloadProtected expands brace payloads in arg and recurses into each
// expanded variant as well as their space-joined command form, failing closed
// when brace expansion overflows the safety cap.
func checkBracePayloadProtected(arg string, recurse func(string) bool) bool {
	expanded, overflow := expandBracesChecked(arg)
	if overflow {
		return true
	}
	for _, variant := range expanded {
		if variant == arg {
			continue
		}
		if recurse(variant) {
			return true
		}
	}
	if len(expanded) > 1 && recurse(strings.Join(expanded, " ")) {
		return true
	}
	return false
}

// pcapsuleLifecycleInTokens reports whether a token list contains a pcapsule
// invocation carrying a state-changing subcommand.
func pcapsuleLifecycleInTokens(tokens []string) bool {
	return pcapsuleLifecycleInTokensMode(tokens, true)
}

// pcapsuleLifecycleInTokensMode reports whether a token list contains a pcapsule
// invocation carrying a state-changing subcommand. When allowBraces is false,
// brace expansion is skipped to avoid false positives from brace-like tokens.
func pcapsuleLifecycleInTokensMode(tokens []string, allowBraces bool) bool {
	for i, tok := range tokens {
		matched := false
		var expandedTok []string
		if allowBraces {
			var overflow bool
			expandedTok, overflow = expandBracesChecked(tok)
			if overflow {
				return true
			}
		} else {
			expandedTok = []string{tok}
		}
		for _, expanded := range expandedTok {
			if isPcapsuleBinary(expanded) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		skipNext := false
		sawRepoParen := false
		rest := tokens[i+1:]
		for j, next := range rest {
			n := strings.TrimSpace(next)
			lower := strings.ToLower(n)
			if skipNext {
				skipNext = false
				if lower == "(" || lower == "@" || strings.Contains(lower, "(") {
					sawRepoParen = true
				}
				continue
			}
			if lower == "(" {
				continue
			}
			if strings.HasPrefix(lower, "--repo=") || strings.HasPrefix(lower, "-repo=") {
				if strings.Contains(lower, "(") || lower == "--repo=@" || lower == "-repo=@" ||
					((lower == "--repo=" || lower == "-repo=") && j+1 < len(rest) &&
						(strings.TrimSpace(rest[j+1]) == "(" || strings.TrimSpace(rest[j+1]) == "@")) {
					sawRepoParen = true
				}
				continue
			}
			if lower == "--repo" || lower == "-repo" {
				skipNext = true
				continue
			}
			if strings.HasPrefix(lower, "-") {
				continue
			}
			var expandedAlt []string
			if allowBraces {
				var overflow bool
				expandedAlt, overflow = expandBracesChecked(lower)
				if overflow {
					return true
				}
			} else {
				expandedAlt = []string{lower}
			}
			for _, alt := range expandedAlt {
				if _, ok := lifecycleSubcommands[alt]; ok {
					return true
				}
			}
			if !sawRepoParen {
				break
			}
		}
	}
	return false
}

// isShellInterpreter reports whether token names a shell or script runner whose
// quoted argument may execute nested commands.
func isShellInterpreter(token string) bool {
	b := normalizeCmdBase(token)
	switch b {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh", "rbash",
		"cmd", "powershell", "pwsh", "invoke-expression", "iex",
		"env", "eval", "source", ".",
		"nodejs", "deno", "bun":
		return true
	}
	return hasVersionedBase(b, "python") || hasVersionedBase(b, "py") ||
		hasVersionedBase(b, "node") || hasVersionedBase(b, "nodejs") ||
		hasVersionedBase(b, "ruby") || hasVersionedBase(b, "perl") || hasVersionedBase(b, "php")
}

// isPowerShellInterpreter reports whether token names a PowerShell-family
// interpreter whose quoted argument may execute nested commands.
func isPowerShellInterpreter(token string) bool {
	b := strings.TrimSuffix(pathBaseLower(token), ".exe")
	switch b {
	case "powershell", "pwsh", "invoke-expression", "iex":
		return true
	}
	return false
}

// splitCommandSegments splits a command line into shell segments on unquoted
// ;, &&, ||, |, and newline so each segment can be inspected independently.
// Quotes and backslashes are preserved verbatim inside each segment so
// downstream argument tokenizers keep quoting boundaries intact.
func splitCommandSegments(command string) []string {
	return splitCommandSegmentsWithEscapes(command, runtime.GOOS != "windows")
}

func splitCommandSegmentsWithEscapes(command string, posixEscapes bool) []string {
	var segments []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	doublePOSIX := posixEscapes
	var caseStack []int
	inCasePattern := false
	casePatternStarted := false
	afterTime := false
	afterCoproc := false
	afterFunc := false
	atCmdPos := true
	var word strings.Builder
	hasToken := false
	wordQuoted := false
	resetWord := func() {
		word.Reset()
		hasToken = false
		wordQuoted = false
	}
	flushWord := func() {
		if !hasToken {
			return
		}
		w := ""
		if !wordQuoted {
			w = word.String()
		}
		resetWord()
		if inCasePattern {
			if w == "esac" && len(caseStack) > 0 && atCmdPos && !casePatternStarted {
				caseStack = caseStack[:len(caseStack)-1]
				inCasePattern = false
				atCmdPos = false
			} else {
				casePatternStarted = true
				atCmdPos = false
			}
			return
		}
		if afterFunc {
			afterFunc = false
			atCmdPos = true
			return
		}
		if afterCoproc {
			afterCoproc = false
			if w != "case" && w != "if" && w != "while" && w != "until" && w != "for" && w != "select" && w != "{" {
				atCmdPos = true
				return
			}
			atCmdPos = true
		}
		if afterTime {
			if strings.HasPrefix(w, "-") {
				atCmdPos = true
				return
			}
			afterTime = false
		}
		if len(caseStack) > 0 && caseStack[len(caseStack)-1] == 0 {
			caseStack[len(caseStack)-1] = 1
			atCmdPos = false
			return
		}
		if len(caseStack) > 0 && caseStack[len(caseStack)-1] == 1 {
			if w == "in" {
				caseStack[len(caseStack)-1] = 2
				inCasePattern = true
				casePatternStarted = false
				atCmdPos = true
				return
			}
			caseStack = caseStack[:len(caseStack)-1]
		}
		switch w {
		case "case":
			if atCmdPos {
				caseStack = append(caseStack, 0)
			}
			atCmdPos = false
		case "esac":
			if atCmdPos && len(caseStack) > 0 {
				caseStack = caseStack[:len(caseStack)-1]
				inCasePattern = false
			}
			atCmdPos = false
		case "then", "do", "else", "elif", "{", "!", "if", "while", "until", "for", "select":
			if !atCmdPos {
				atCmdPos = false
			}
		case "time":
			if atCmdPos {
				afterTime = true
			}
		case "coproc":
			if atCmdPos {
				afterCoproc = true
			}
		case "function":
			if atCmdPos {
				afterFunc = true
			}
		default:
			atCmdPos = false
		}
	}
	runes := []rune(command)
	memo := &subScanMemo{}
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		switch {
		case inDouble:
			if ch == '\\' && i+1 < len(runes) && doublePOSIX && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
				cur.WriteRune(ch)
				i++
				cur.WriteRune(runes[i])
				continue
			}
			if ch == '$' {
				if endIdx, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					cur.WriteString(string(runes[i:endIdx]))
					i = endIdx - 1
					continue
				}
				if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, doublePOSIX); ok {
					cur.WriteString(string(runes[i:endIdx]))
					i = endIdx - 1
					continue
				}
			}
			if !doublePOSIX && ch == '`' && i+1 < len(runes) {
				cur.WriteRune(ch)
				i++
				cur.WriteRune(runes[i])
				continue
			}
			if ch == '`' {
				if doublePOSIX {
					if next, ok := skipBacktickSub(runes, i); ok {
						cur.WriteString(string(runes[i:next]))
						i = next - 1
						continue
					}
				}
			}
			cur.WriteRune(ch)
			if ch == '"' {
				if !doublePOSIX && i+1 < len(runes) && runes[i+1] == '"' {
					i++
					cur.WriteRune(runes[i])
					continue
				}
				inDouble = false
				hasToken = true
				wordQuoted = true
			}
		case inSingle:
			cur.WriteRune(ch)
			if ch == '\'' {
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
					i++
					cur.WriteRune(runes[i])
					continue
				}
				inSingle = false
				hasToken = true
				wordQuoted = true
			}
		case ch == '@':
			if i+1 < len(runes) && runes[i+1] == '(' {
				if _, endIdx, ok := balancedSubshellAtMemoMode(runes, i+1, 0, false, memo, posixEscapes); ok {
					cur.WriteString(string(runes[i:endIdx]))
					hasToken = true
					atCmdPos = false
					i = endIdx - 1
					continue
				}
			}
			if !posixEscapes {
				if nextIdx, ok := skipPSHereString(runes, i); ok {
					cur.WriteString(string(runes[i:nextIdx]))
					hasToken = true
					atCmdPos = false
					i = nextIdx - 1
					continue
				}
			}
			cur.WriteRune(ch)
		case ch == '"':
			hasToken = true
			wordQuoted = true
			atCmdPos = false
			inDouble = true
			curStr := cur.String()
			strippedCur := stripSegmentRedirectionsMode(curStr, false)
			doublePOSIX = posixEscapes || hasPOSIXShellPrefix(curStr) || hasPOSIXShellPrefix(strippedCur) || hasPOSIXShellPrefixBehindWrapper(strippedCur)
			cur.WriteRune(ch)
		case ch == '\'':
			hasToken = true
			wordQuoted = true
			atCmdPos = false
			inSingle = true
			cur.WriteRune(ch)
		case ch == '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, i); ok {
					s := string(runes[i:next])
					cur.WriteString(s)
					word.WriteString(s)
					hasToken = true
					atCmdPos = false
					i = next - 1
					continue
				}
			} else if i+1 < len(runes) {
				cur.WriteRune(ch)
				i++
				cur.WriteRune(runes[i])
				word.WriteRune(runes[i])
				hasToken = true
				atCmdPos = false
				continue
			}
			cur.WriteRune(ch)
		case (posixEscapes || hasPOSIXShellPrefix(cur.String())) && ch == '\\':
			hasToken = true
			wordQuoted = true
			atCmdPos = false
			cur.WriteRune(ch)
			if i+1 < len(runes) {
				i++
				cur.WriteRune(runes[i])
			}
		case ch == '$':
			hasToken = true
			wordQuoted = true
			atCmdPos = false
			if posixEscapes {
				if endIdx, ok := skipAnsiCString(runes, i); ok {
					cur.WriteString(string(runes[i:endIdx]))
					i = endIdx - 1
					continue
				}
			}
			if endIdx, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				cur.WriteString(string(runes[i:endIdx]))
				i = endIdx - 1
				continue
			}
			if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
				cur.WriteString(string(runes[i:endIdx]))
				i = endIdx - 1
				continue
			}
			cur.WriteRune(ch)
		case ch == '(':
			inCasePat := len(caseStack) > 0 && inCasePattern && !casePatternStarted
			keepParen := !inCasePat && (i > 0 && runes[i-1] == '=')
			if !keepParen && !inCasePat && !atCmdPos {
				trimCur := strings.ToLower(strings.TrimSpace(cur.String()))
				if !strings.HasPrefix(trimCur, "if ") && !strings.HasPrefix(trimCur, "if/") &&
					!strings.HasPrefix(trimCur, "for ") && !strings.HasPrefix(trimCur, "for/") {
					isKwEnd := false
					for _, kw := range []string{"do", "else", "then", "elif"} {
						if trimCur == kw || (strings.HasSuffix(trimCur, kw) && len(trimCur) > len(kw) && isASCIISpace(rune(trimCur[len(trimCur)-len(kw)-1]))) {
							isKwEnd = true
							break
						}
					}
					keepParen = !isKwEnd
				}
			}
			if keepParen {
				if _, endIdx, ok := balancedSubshellAtMemoMode(runes, i, 0, false, memo, posixEscapes); ok {
					cur.WriteString(string(runes[i:endIdx]))
					hasToken = true
					atCmdPos = false
					i = endIdx - 1
					continue
				}
			}
			flushWord()
			if len(caseStack) > 0 && inCasePattern && !casePatternStarted {
				casePatternStarted = true
				atCmdPos = false
				cur.WriteRune(ch)
				continue
			}
			if i+1 < len(runes) && runes[i+1] == ')' {
				cur.WriteString("()")
				i++
				atCmdPos = true
				continue
			}
			cur.WriteRune(ch)
		case ch == '>' && i+1 < len(runes) && runes[i+1] == '|':
			cur.WriteRune(ch)
			cur.WriteRune(runes[i+1])
			i++
			continue
		case ch == '<' || ch == '>':
			if _, endIdx, ok := processSubAtMemo(runes, i, memo); ok {
				cur.WriteString(string(runes[i:endIdx]))
				i = endIdx - 1
				continue
			}
			cur.WriteRune(ch)
		case ch == '\n' || ch == ';':
			flushWord()
			atCmdPos = true
			if ch == ';' && i+1 < len(runes) && (runes[i+1] == ';' || runes[i+1] == '&' || runes[i+1] == '|') {
				second := runes[i+1]
				i++
				if second == ';' && i+1 < len(runes) && runes[i+1] == '&' {
					i++
				}
				if len(caseStack) > 0 {
					inCasePattern = true
					casePatternStarted = false
				}
			}
			segments = append(segments, cur.String())
			cur.Reset()
		case ch == '&' && i+1 < len(runes) && runes[i+1] == '&':
			flushWord()
			atCmdPos = true
			segments = append(segments, cur.String())
			cur.Reset()
			i++
		case ch == '&':
			if (i+1 < len(runes) && runes[i+1] == '>') || (i > 0 && (runes[i-1] == '>' || runes[i-1] == '<')) {
				cur.WriteRune(ch)
				continue
			}
			flushWord()
			atCmdPos = true
			segments = append(segments, cur.String())
			cur.Reset()
		case ch == '|' && i+1 < len(runes) && runes[i+1] == '|':
			flushWord()
			atCmdPos = true
			segments = append(segments, cur.String())
			cur.Reset()
			i++
		case ch == '|':
			flushWord()
			atCmdPos = true
			segments = append(segments, cur.String())
			cur.Reset()
		case ch == ')' && len(caseStack) > 0 && inCasePattern:
			flushWord()
			inCasePattern = false
			casePatternStarted = false
			atCmdPos = true
			segments = append(segments, cur.String())
			cur.Reset()
		case ch == ' ' || ch == '\t':
			flushWord()
			cur.WriteRune(ch)
		default:
			cur.WriteRune(ch)
			if ch >= 0x20 && ch < 0x7f {
				word.WriteRune(ch)
				hasToken = true
			}
		}
	}
	flushWord()
	segments = append(segments, cur.String())
	return segments
}

// normalizeCmdBase normalizes a command token to a lowercase basename,
// trimming surrounding whitespace and quotes, stripping a single leading `@`
// (as in `@pcapsule` or `@C:\path\pcapsule.exe`), and removing a trailing
// `.exe` suffix.
func normalizeCmdBase(token string) string {
	trimmed := strings.Trim(strings.TrimSpace(token), " \t\r\n`\"'")
	trimmed = strings.TrimLeft(trimmed, "@")
	b := pathBaseLower(trimmed)
	b = strings.TrimLeft(b, "@")
	b = strings.TrimSuffix(b, ".exe")
	return b
}

func isPcapsuleBinary(token string) bool {
	return normalizeCmdBase(token) == "pcapsule"
}

// pathBaseLower normalizes a command-line token to a lowercase basename using
// forward-slash semantics so Windows and POSIX paths behave identically.
func pathBaseLower(token string) string {
	t := strings.Trim(strings.TrimSpace(token), "\"'`")
	t = strings.ReplaceAll(t, "\\", "/")
	t = strings.TrimSuffix(t, "/")
	if idx := strings.LastIndex(t, "/"); idx >= 0 {
		t = t[idx+1:]
	}
	return strings.ToLower(t)
}

// commandTouchesProtected reports whether a command line references any
// protected path, either through a resolvable path token or a raw substring.
// Destructive commands (rm, rmdir, mv, del, rd, erase, remove-item) also trigger
// ancestor protection against strict parents of protected targets. Each segment
// is evaluated independently so a destructive command in one segment does not
// affect path resolution in another.
func commandTouchesProtected(command, cwd, repoDir string, state *mount.MountState, protected []string) bool {
	return commandTouchesProtectedDepth(command, cwd, repoDir, state, protected, 0)
}

func commandTouchesProtectedDepth(command, cwd, repoDir string, state *mount.MountState, protected []string, depth int) bool {
	return commandTouchesProtectedMode(command, cwd, repoDir, state, protected, depth, runtime.GOOS != "windows", nil, nil)
}

func commandTouchesProtectedMode(command, cwd, repoDir string, state *mount.MountState, protected []string, depth int, posixCtx bool, visited map[string]struct{}, evalCache *protEvalCache) bool {
	if strings.TrimSpace(command) == "" {
		return false
	}
	if depth > 8 {
		return true
	}
	if visited == nil {
		visited = make(map[string]struct{})
	}
	if evalCache == nil {
		evalCache = newProtEvalCache(repoDir, state)
	}
	basePOSIX := posixCtx
	visitKey := cwd + "\x000\x00" + command
	if basePOSIX {
		visitKey = cwd + "\x001\x00" + command
	}
	if _, seen := visited[visitKey]; seen {
		return false
	}
	if len(visited) >= 512 {
		return true
	}
	visited[visitKey] = struct{}{}
	// activeCWDs is monotonic: entries are only ever appended, never replaced or
	// removed, so `cd /nonexistent`, `pushd /tmp && popd`, `cd -`, `|`, `||` and
	// `(cd /tmp)` subshells cannot drop an earlier working directory from the
	// protected-path check.
	activeCWDs := newCWDSet(cwd, repoDir)
	recurseMode := func(payload string, childPOSIX bool) bool {
		for _, base := range activeCWDs {
			if commandTouchesProtectedMode(payload, base, repoDir, state, protected, depth+1, childPOSIX, visited, evalCache) {
				return true
			}
		}
		return false
	}
	recursePOSIX := func(payload string) bool {
		return recurseMode(payload, true)
	}
	for _, cand := range extractRawCmdExecPayloads(command) {
		if commandTouchesProtectedMode(cand, cwd, repoDir, state, protected, depth+1, false, visited, evalCache) {
			return true
		}
	}
	if elided, subOv := stripCommandSubstitutionsCheckedMode(command, basePOSIX); subOv {
		return true
	} else if elided != command && recurseMode(elided, basePOSIX) {
		return true
	}
	if depth == 0 && !basePOSIX && (strings.Contains(command, "$'") || strings.ContainsRune(command, '`')) {
		if recurseMode(command, true) {
			return true
		}
	}
	if strings.ContainsAny(command, ";,=") {
		lowerCmd := strings.ToLower(command)
		if strings.Contains(lowerCmd, "cmd") || strings.Contains(lowerCmd, "start") {
			if norm := normalizeCmdExePayload(command); norm != command && recurseMode(norm, false) {
				return true
			}
		}
	}
	if fExp, ok, fOv := expandCmdForAll(command); fOv {
		return true
	} else if ok && fExp != command {
		if recurseMode(fExp, basePOSIX) {
			return true
		}
	}
	if (strings.Contains(command, "qx") || strings.Contains(command, "%x")) && outerHasScriptRuntime(command) {
		for _, qp := range extractQxExecPayloads(command) {
			if recurseMode(qp, true) {
				return true
			}
		}
	}
	if !basePOSIX && strings.Contains(command, `\"`) && (segmentUsesPOSIX(command, false) || commandMentionsPOSIXInterpreter(command)) {
		if recurseMode(command, true) {
			return true
		}
	}
	if uncont := stripPOSIXLineContinuations(command); uncont != command && recurseMode(uncont, basePOSIX) {
		return true
	}
	if sc := stripShellComments(command, func(p string) bool { return basePOSIX || hasPOSIXShellPrefix(p) }); sc != command && recurseMode(sc, basePOSIX) {
		return true
	}
	if expSub, ok := expandInlineCommandSubs(command); ok && expSub != command {
		if recurseMode(expSub, basePOSIX) {
			return true
		}
	}
	strippedHD, bodies := extractAndStripHereDocs(command)
	outerRuntime := outerHasScriptRuntime(strippedHD)
	isOuterShell := outerMentionsShellInterpreter(command)
	outerPOSIXShell := basePOSIX || commandMentionsPOSIXInterpreter(command)
	outerPS := outerTargetsPowerShell(strippedHD)
	outPSHD, outPSHDOv := extractOutputProcessSubPayloadsChecked(strippedHD)
	if outPSHDOv {
		return true
	}
	var hdChdirs []string
	for _, sink := range outPSHD {
		info := processSubIsSink(sink)
		hdChdirs = append(hdChdirs, info.chdirs...)
		if info.hasPS {
			outerPS = true
		}
	}
	heredocCWDs := func(baseCWDs []string) ([]string, bool) {
		out := append([]string(nil), baseCWDs...)
		for _, ch := range hdChdirs {
			var ov bool
			out, ov = appendResolvedCWDs(out, ch, repoDir)
			if ov {
				return nil, true
			}
		}
		for _, seg := range splitCommandSegmentsWithEscapes(strippedHD, basePOSIX) {
			segPOSIX := segmentUsesPOSIX(seg, basePOSIX)
			for _, d := range extractShellSinkChdirs(seg, segPOSIX) {
				var ov bool
				out, ov = appendResolvedCWDs(out, d, repoDir)
				if ov {
					return nil, true
				}
			}
			scripts, inChdirs, inPOSIX := extractInlineShellCScripts(seg, segPOSIX)
			for _, d := range inChdirs {
				var ov bool
				out, ov = appendResolvedCWDs(out, d, repoDir)
				if ov {
					return nil, true
				}
			}
			for _, sc := range scripts {
				for _, inSeg := range splitCommandSegmentsWithEscapes(sc, inPOSIX) {
					for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(inSeg, inPOSIX), inPOSIX)) {
						var ov bool
						out, ov = appendResolvedCWDs(out, d, repoDir)
						if ov {
							return nil, true
						}
					}
				}
			}
		}
		return out, false
	}
	type hdXargsSink struct {
		full           []string
		cmdIdx         int
		tail           []string
		tailStr        string
		isDestr        bool
		isFind         bool
		isShell        bool
		isRuntime      bool
		hasPlaceholder bool
		hasChdir       bool
		extraChdirs    []string
		forcePOSIX     *bool
	}
	var hdXargs []hdXargsSink
	for _, seg := range splitCommandSegmentsWithEscapes(strippedHD, basePOSIX) {
		xCmdIdx, xTokens, xOk := xargsSinkCommand(seg, segmentUsesPOSIX(seg, basePOSIX))
		if xOk {
			xCmd := strings.TrimSuffix(pathBaseLower(xTokens[xCmdIdx]), ".exe")
			isFind := xCmd == "find"
			isDestr := false
			if _, ok := deleteCommands[xCmd]; ok {
				isDestr = true
			}
			if _, ok := destructiveCommands[xCmd]; ok {
				isDestr = true
			}
			if xCmd == "unlink" || xCmd == "shred" || xCmd == "srm" || xCmd == "wipe" {
				isDestr = true
			}
			if isFind && segmentHasRecursiveDelete(seg, xTokens[xCmdIdx:]) {
				isDestr = true
			}
			isShell := isShellInterpreter(xTokens[xCmdIdx]) || xCmd == "eval"
			isRuntime := isScriptRuntime(xTokens[xCmdIdx])
			_, _, xChs := scanWrapperPrefix(xTokens[xCmdIdx:])
			placeholder := xargsReplacePlaceholder(xTokens, xCmdIdx)
			hasPlaceholder := strings.Contains(seg, "{}") || strings.Contains(seg, placeholder)
			hasChdir := len(xTokens) > 0 && len(xChs) > 0
			if isDestr || isFind || isShell || isRuntime || hasPlaceholder || hasChdir {
				hdXargs = append(hdXargs, hdXargsSink{
					full:           xTokens,
					cmdIdx:         xCmdIdx,
					tail:           xTokens[xCmdIdx:],
					tailStr:        strings.Join(xTokens[xCmdIdx:], " "),
					isDestr:        isDestr,
					isFind:         isFind,
					isShell:        isShell,
					isRuntime:      isRuntime,
					hasPlaceholder: hasPlaceholder,
					hasChdir:       hasChdir,
				})
			}
		}
		hdInlineSinks, hdInlineChdirs := extractInlineXargsSinks(seg, segmentUsesPOSIX(seg, basePOSIX))
		if len(hdInlineSinks) > 0 {
			hdSegPOSIX := segmentUsesPOSIX(seg, basePOSIX)
			hdSinkChdirs := append(append([]string(nil), hdInlineChdirs...), extractShellSinkChdirs(seg, hdSegPOSIX)...)
			hdSeenInline := make(map[string]struct{})
			if _, hdPrimToks, hdPrimOK := xargsSinkCommand(seg, hdSegPOSIX); hdPrimOK {
				hdSeenInline[strings.Join(hdPrimToks, " ")] = struct{}{}
			}
			for _, s := range hdInlineSinks {
				if len(s.tokens) == 0 || s.cmdIdx < 0 || s.cmdIdx >= len(s.tokens) {
					continue
				}
				sKey := strings.Join(s.tokens, " ")
				if _, dup := hdSeenInline[sKey]; dup {
					continue
				}
				hdSeenInline[sKey] = struct{}{}
				sCmd := strings.TrimSuffix(pathBaseLower(s.tokens[s.cmdIdx]), ".exe")
				sIsFind := sCmd == "find"
				sIsDestr := false
				if _, ok := deleteCommands[sCmd]; ok {
					sIsDestr = true
				}
				if _, ok := destructiveCommands[sCmd]; ok {
					sIsDestr = true
				}
				if sCmd == "unlink" || sCmd == "shred" || sCmd == "srm" || sCmd == "wipe" {
					sIsDestr = true
				}
				if sIsFind && segmentHasRecursiveDelete(seg, s.tokens[s.cmdIdx:]) {
					sIsDestr = true
				}
				sIsShell := isShellInterpreter(s.tokens[s.cmdIdx]) || sCmd == "eval"
				sIsRuntime := isScriptRuntime(s.tokens[s.cmdIdx])
				_, _, sChs := scanWrapperPrefix(s.tokens[s.cmdIdx:])
				sPlaceholder := xargsReplacePlaceholder(s.tokens, s.cmdIdx)
				sHasPlaceholder := strings.Contains(seg, "{}") || strings.Contains(seg, sPlaceholder)
				sHasChdir := len(s.tokens) > 0 && len(sChs) > 0
				if !(sIsDestr || sIsFind || sIsShell || sIsRuntime || sHasPlaceholder || sHasChdir) {
					continue
				}
				hdXargs = append(hdXargs, hdXargsSink{
					full:           s.tokens,
					cmdIdx:         s.cmdIdx,
					tail:           s.tokens[s.cmdIdx:],
					tailStr:        strings.Join(s.tokens[s.cmdIdx:], " "),
					isDestr:        sIsDestr,
					isFind:         sIsFind,
					isShell:        sIsShell,
					isRuntime:      sIsRuntime,
					hasPlaceholder: sHasPlaceholder,
					hasChdir:       sHasChdir,
					extraChdirs:    hdSinkChdirs,
					forcePOSIX:     &hdSegPOSIX,
				})
			}
		}
		if scripts, inChdirs, inPOSIX := extractInlineShellCScripts(seg, segmentUsesPOSIX(seg, basePOSIX)); len(scripts) > 0 {
			for _, script := range scripts {
				innerChdirs := append([]string(nil), inChdirs...)
				for _, inSeg := range splitCommandSegmentsWithEscapes(script, inPOSIX) {
					inToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(inSeg, inPOSIX), inPOSIX)
					innerChdirs = append(innerChdirs, extractChdirDirsFromTokens(inToks)...)
					if inXIdx, inXToks, inXOk := xargsSinkCommand(inSeg, segmentUsesPOSIX(inSeg, inPOSIX)); inXOk {
						inCmd := strings.TrimSuffix(pathBaseLower(inXToks[inXIdx]), ".exe")
						inIsFind := inCmd == "find"
						inIsDestr := false
						if _, ok := deleteCommands[inCmd]; ok {
							inIsDestr = true
						}
						if _, ok := destructiveCommands[inCmd]; ok {
							inIsDestr = true
						}
						if inCmd == "unlink" || inCmd == "shred" || inCmd == "srm" || inCmd == "wipe" {
							inIsDestr = true
						}
						if inIsFind && segmentHasRecursiveDelete(inSeg, inXToks[inXIdx:]) {
							inIsDestr = true
						}
						inIsShell := isShellInterpreter(inXToks[inXIdx]) || inCmd == "eval"
						inIsRuntime := isScriptRuntime(inXToks[inXIdx])
						_, _, inXChs := scanWrapperPrefix(inXToks[inXIdx:])
						inPlaceholder := xargsReplacePlaceholder(inXToks, inXIdx)
						inHasPlaceholder := strings.Contains(inSeg, "{}") || strings.Contains(inSeg, inPlaceholder)
						inHasChdir := len(inXToks) > 0 && len(inXChs) > 0
						if inIsDestr || inIsFind || inIsShell || inIsRuntime || inHasPlaceholder || inHasChdir {
							hdXargs = append(hdXargs, hdXargsSink{
								full:           inXToks,
								cmdIdx:         inXIdx,
								tail:           inXToks[inXIdx:],
								tailStr:        strings.Join(inXToks[inXIdx:], " "),
								isDestr:        inIsDestr,
								isFind:         inIsFind,
								isShell:        inIsShell,
								isRuntime:      inIsRuntime,
								hasPlaceholder: inHasPlaceholder,
								hasChdir:       inHasChdir,
								extraChdirs:    innerChdirs,
								forcePOSIX:     &inPOSIX,
							})
						}
					}
				}
			}
		}
	}
	hdXargsChecked := make(map[string]struct{})
	checkHeredocXargs := func(cwds []string) bool {
		for _, b := range bodies {
			key := b.text + "\x00" + strings.Join(cwds, "\x01")
			if _, seen := hdXargsChecked[key]; seen {
				continue
			}
			hdXargsChecked[key] = struct{}{}
			for _, hx := range hdXargs {
				hxPOSIX := true
				if len(hx.tail) > 0 && isPowerShellInterpreter(hx.tail[0]) {
					hxPOSIX = false
				}
				if hx.forcePOSIX != nil {
					hxPOSIX = *hx.forcePOSIX
				}
				if hx.isRuntime {
					if scriptPayloadTouchesProtected(b.text, cwds, repoDir, state, protected, evalCache) {
						return true
					}
				}
				if hx.isShell {
					for _, u := range unquoteXargsInputs(b.text) {
						for _, dir := range cwds {
							if commandTouchesProtectedMode(u, dir, repoDir, state, protected, depth+1, hxPOSIX, visited, evalCache) {
								return true
							}
						}
					}
				}
				for _, line := range strings.Split(b.text, "\n") {
					trimmed := strings.TrimSpace(line)
					if trimmed == "" {
						continue
					}
					if !(hx.isDestr || hx.isFind || hx.isShell || hx.isRuntime || hx.hasPlaceholder || hx.hasChdir) {
						continue
					}
					hxSynths, _, _, _, _, hxChdirs := xargsBuildSynths(hx.full, hx.cmdIdx, trimmed)
					hxCWDs := append([]string(nil), cwds...)
					for _, d := range hx.extraChdirs {
						resolved, ov := appendResolvedCWDs(hxCWDs, d, repoDir)
						if ov {
							return true
						}
						hxCWDs = resolved
					}
					for _, d := range hxChdirs {
						resolved, ov := appendResolvedCWDs(hxCWDs, d, repoDir)
						if ov {
							return true
						}
						hxCWDs = resolved
					}
					synthetics := append([]string(nil), hxSynths...)
					if hx.isFind {
						tailArgs := ""
						if len(hx.tail) > 1 {
							tailArgs = strings.Join(hx.tail[1:], " ")
						}
						synthetics = append(synthetics, "find "+trimmed+" "+tailArgs)
						for _, sub := range extractFindExecSubcommands(hx.tail) {
							execSynth := joinShellQuotedPOSIX(sub.tokens)
							synthetics = append(synthetics, execSynth)
							if strings.Contains(execSynth, "{}") {
								synthetics = append(synthetics, strings.ReplaceAll(execSynth, "{}", trimmed))
							}
							if sub.execDir {
								synthetics = append(synthetics, execSynth+" "+trimmed)
							}
						}
					}
					seenSynth := make(map[string]struct{})
					for _, synth := range synthetics {
						if _, dup := seenSynth[synth]; dup {
							continue
						}
						seenSynth[synth] = struct{}{}
						for _, dir := range hxCWDs {
							if commandTouchesProtectedMode(synth, dir, repoDir, state, protected, depth+1, hxPOSIX && !segmentTargetsPowerShell(synth), visited, evalCache) {
								return true
							}
						}
					}
				}
			}
		}
		return false
	}
	hdChecked := make(map[string]struct{})
	recheckHeredocs := func(cwds []string) bool {
		hdCWDs, hdOv := heredocCWDs(cwds)
		if hdOv {
			return true
		}
		if checkHeredocXargs(hdCWDs) {
			return true
		}
		for _, seg := range splitCommandSegmentsWithEscapes(strippedHD, basePOSIX) {
			if arg0, posArgs, isFish := extractStdinShellPositionalArgsWithZero(seg, segmentUsesPOSIX(seg, basePOSIX)); arg0 != "" || len(posArgs) > 0 {
				for _, b := range bodies {
					if exp, ok := expandPositionalArgsForShell(b.text, arg0, posArgs, isFish); ok {
						for _, wd := range hdCWDs {
							if commandTouchesProtectedMode(exp, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
								return true
							}
						}
					}
				}
			}
		}
		checkPSPipelineHeredocs := func(target string, targetPOSIX bool) bool {
			if strings.TrimSpace(target) == "" {
				return false
			}
			hdTargets := []string{target}
			for _, hdSeg := range splitCommandSegmentsWithEscapes(target, targetPOSIX) {
				hdTargets = append(hdTargets, hdSeg)
				if hdScripts, _, _ := extractInlineShellCScripts(hdSeg, segmentUsesPOSIX(hdSeg, targetPOSIX)); len(hdScripts) > 0 {
					hdTargets = append(hdTargets, hdScripts...)
				}
			}
			for _, hdTarget := range hdTargets {
				if strings.TrimSpace(hdTarget) == "" {
					continue
				}
				for _, b := range bodies {
					raw := strings.TrimSpace(b.text)
					if raw == "" {
						continue
					}
					for _, line := range strings.Split(raw, "\n") {
						trimmed := strings.TrimSpace(line)
						if trimmed == "" {
							continue
						}
						for _, cand := range []string{raw, trimmed, "'" + strings.ReplaceAll(trimmed, "'", "''") + "'"} {
							replaced, ok := replacePSPipelineVars(hdTarget, cand)
							if !ok {
								continue
							}
							for _, wd := range hdCWDs {
								if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
									return true
								}
							}
							for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
								for _, wd := range hdCWDs {
									if commandTouchesProtectedMode(blk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
										return true
									}
								}
							}
						}
					}
				}
			}
			return false
		}
		if checkPSPipelineHeredocs(command, outerPOSIXShell) {
			return true
		}
		for _, b := range bodies {
			for _, dir := range hdCWDs {
				key := b.text + "\x00" + dir
				if _, seen := hdChecked[key]; seen {
					continue
				}
				hdChecked[key] = struct{}{}
				if outerRuntime {
					bodyCWDs := []string{dir}
					for _, sd := range extractScriptChdirDirs(b.text) {
						var sdOv bool
						bodyCWDs, sdOv = appendResolvedCWDs(bodyCWDs, sd, repoDir)
						if sdOv {
							return true
						}
					}
					if scriptPayloadTouchesProtected(b.text, bodyCWDs, repoDir, state, protected, evalCache) {
						return true
					}
					if textHasScriptDeleteAPI(strippedHD) && stdinDataTouchesProtectedForDeleteScript(b.text, bodyCWDs, repoDir, state, protected, depth, visited, evalCache) {
						return true
					}
					for _, bd := range bodyCWDs {
						if commandTouchesProtectedMode(b.text, bd, repoDir, state, protected, depth+1, outerPOSIXShell, visited, evalCache) {
							return true
						}
					}
				}
				if commandTouchesProtectedMode(b.text, dir, repoDir, state, protected, depth+1, outerPOSIXShell, visited, evalCache) {
					return true
				}
				for _, seg := range splitCommandSegmentsWithEscapes(strippedHD, basePOSIX) {
					if scripts, inChdirs, inPOSIX := extractInlineShellCScripts(seg, segmentUsesPOSIX(seg, basePOSIX)); len(scripts) > 0 {
						for _, script := range scripts {
							if _, ok := replaceCatSubstitutions(script, ""); ok {
								innerChdirs := append([]string(nil), inChdirs...)
								for _, inSeg := range splitCommandSegmentsWithEscapes(script, inPOSIX) {
									inToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(inSeg, inPOSIX), inPOSIX)
									innerChdirs = append(innerChdirs, extractChdirDirsFromTokens(inToks)...)
								}
								rawBody := strings.TrimSpace(b.text)
								ifsBody := strings.Join(strings.Fields(b.text), " ")
								quotedRaw := joinShellQuotedPOSIX([]string{rawBody})
								for _, cand := range []string{rawBody, ifsBody, quotedRaw} {
									if replaced, ok := replaceCatSubstitutions(script, cand); ok {
										for _, innerDir := range innerChdirs {
											resolved, ov := appendResolvedCWDs([]string{dir}, innerDir, repoDir)
											if ov {
												return true
											}
											for _, rdir := range resolved {
												if commandTouchesProtectedMode(replaced, rdir, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
													return true
												}
											}
										}
										if commandTouchesProtectedMode(replaced, dir, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
											return true
										}
									}
								}
								for _, hdLine := range strings.Split(b.text, "\n") {
									if trimmed := strings.TrimSpace(hdLine); trimmed != "" {
										quoted := joinShellQuotedPOSIX([]string{trimmed})
										for _, cand := range []string{trimmed, quoted} {
											if replaced, ok := replaceCatSubstitutions(script, cand); ok {
												for _, innerDir := range innerChdirs {
													resolved, ov := appendResolvedCWDs([]string{dir}, innerDir, repoDir)
													if ov {
														return true
													}
													for _, rdir := range resolved {
														if commandTouchesProtectedMode(replaced, rdir, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
															return true
														}
													}
												}
												if commandTouchesProtectedMode(replaced, dir, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
													return true
												}
											}
										}
									}
								}
							}
						}
					}
				}
				if outerPS {
					if commandTouchesProtectedMode(b.text, dir, repoDir, state, protected, depth+1, false, visited, evalCache) {
						return true
					}
				}
			}
		}
		return false
	}
	if (len(hdXargs) > 0 && checkHeredocXargs(activeCWDs)) || (len(bodies) > 0 && recheckHeredocs(activeCWDs)) {
		return true
	}
	if outerRuntime && len(activeCWDs) > 0 {
		for _, b := range bodies {
			bodyCWDs := append([]string(nil), activeCWDs...)
			for _, sd := range extractScriptChdirDirs(b.text) {
				var sdOv bool
				bodyCWDs, sdOv = appendResolvedCWDs(bodyCWDs, sd, repoDir)
				if sdOv {
					return true
				}
			}
			if scriptPayloadTouchesProtected(b.text, bodyCWDs, repoDir, state, protected, evalCache) {
				return true
			}
			if textHasScriptDeleteAPI(strippedHD) && stdinDataTouchesProtectedForDeleteScript(b.text, bodyCWDs, repoDir, state, protected, depth, visited, evalCache) {
				return true
			}
		}
	}
	hdCWDs, hdOv := heredocCWDs(activeCWDs)
	if hdOv {
		return true
	}
	for _, b := range bodies {
		for _, dir := range hdCWDs {
			if commandTouchesProtectedMode(b.text, dir, repoDir, state, protected, depth+1, outerPOSIXShell, visited, evalCache) {
				return true
			}
			if outerPS {
				if commandTouchesProtectedMode(b.text, dir, repoDir, state, protected, depth+1, false, visited, evalCache) {
					return true
				}
			}
		}
		if isOuterShell {
			if recurseMode(b.text, outerPOSIXShell) {
				return true
			}
		} else if !b.quoted {
			for _, payload := range extractDollarParenPayloadsUnquotedMode(b.text, outerPOSIXShell) {
				if recursePOSIX(payload) {
					return true
				}
			}
			for _, payload := range extractBacktickPayloadsUnquoted(b.text) {
				if recursePOSIX(payload) {
					return true
				}
			}
		}
	}
	if strippedHD != command && recurseMode(strippedHD, basePOSIX) {
		return true
	}

	// Command-substitution and backtick payloads are pulled out of the whole
	// command BEFORE segment splitting so `;`, `&&`, `||`, `&`, `|` and newlines
	// inside `$(...)` or `...` cannot hide a protected path.
	for _, payload := range extractBacktickPayloadsSafe(command) {
		if recursePOSIX(payload) {
			return true
		}
	}
	dpPayloads, dpOv := collectDollarParenPayloadsCheckedMode(command, basePOSIX)
	if dpOv {
		return true
	}
	for _, payload := range dpPayloads {
		if recursePOSIX(payload) {
			return true
		}
		if (!basePOSIX || strings.Contains(payload, "@'") || strings.Contains(payload, `@"`)) && recurseMode(payload, false) {
			return true
		}
	}
	psPayloads, psOv := extractProcessSubPayloadsChecked(command)
	if psOv {
		return true
	}
	for _, payload := range psPayloads {
		if recursePOSIX(payload) {
			return true
		}
	}
	psArrayPayloads, psArrayOv := extractPSArraySubPayloadsChecked(command)
	if psArrayOv {
		return true
	}
	for _, p := range psArrayPayloads {
		for _, wd := range activeCWDs {
			if commandTouchesProtectedMode(p, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
				return true
			}
			if basePOSIX && commandTouchesProtectedMode(p, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
				return true
			}
		}
	}
	checkUnwrapped := func(unwrapPOSIX bool) bool {
		unwrapped := unwrapPSArraySubexpressionsMode(command, unwrapPOSIX)
		if unwrapped == command {
			return false
		}
		for _, wd := range activeCWDs {
			if commandTouchesProtectedMode(unwrapped, wd, repoDir, state, protected, depth+1, unwrapPOSIX, visited, evalCache) {
				return true
			}
			if commandTouchesProtectedMode(unwrapped, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
				return true
			}
		}
		return false
	}
	if checkUnwrapped(false) {
		return true
	}
	if basePOSIX {
		if checkUnwrapped(true) {
			return true
		}
	}
	// Every brace-expanded block is evaluated against every working directory
	// still in effect, and any `cd` performed inside a block widens the set of
	// directories the following blocks are checked against.
	blockCWDs := []string{cwd}
	for _, blk := range extractUnquotedBraceBlockPayloadsMode(command, basePOSIX) {
		for _, wd := range blockCWDs {
			if commandTouchesProtectedMode(blk, wd, repoDir, state, protected, depth+1, basePOSIX, visited, evalCache) {
				return true
			}
		}
		for _, subSeg := range splitCommandSegmentsWithEscapes(blk, basePOSIX) {
			for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, basePOSIX)) {
				var ov bool
				blockCWDs, ov = appendResolvedCWDs(blockCWDs, d, repoDir)
				if ov {
					return true
				}
			}
		}
	}
	// PowerShell treats ` as its escape character, so `.pcap`sule\mount.json`,
	// `.ag`ents` and `pcapsule pro`mote` only resolve once the backticks are gone.
	if (runtime.GOOS == "windows" || commandMentionsPowerShell(command)) && strings.ContainsRune(command, '`') {
		if unescaped := stripPowerShellBackticks(command); unescaped != command && recurseMode(unescaped, false) {
			return true
		}
		if unescaped := stripPowerShellEscapedQuotes(command); unescaped != command && recurseMode(unescaped, false) {
			return true
		}
		if unescaped := expandPowerShellNewlineEscapes(command); unescaped != command && recurseMode(unescaped, false) {
			return true
		}
	}
	if runtime.GOOS == "windows" && strings.ContainsRune(command, '^') {
		if unescaped := stripCmdCarets(command); unescaped != command && recurseMode(unescaped, false) {
			return true
		}
	}

	if !basePOSIX && strings.ContainsRune(command, '\n') {
		if joined := joinPSLineContinuations(command); joined != command && recurseMode(joined, false) {
			return true
		}
	}

	segments := splitCommandSegmentsWithEscapes(command, basePOSIX)
	openBraces := 0
	psItemVars := make(map[string]string)
	if !basePOSIX && strings.ContainsRune(command, '=') {
		if vars := extractPSPipelineItemVars(command); len(vars) > 0 {
			psItemVars = vars
		}
	}
	for idx, segment := range segments {
		segPOSIX := segmentUsesPOSIX(segment, basePOSIX)
		if !segPOSIX {
			for _, sd := range extractCmdStartDirs(segment) {
				var overflow bool
				activeCWDs, overflow = appendResolvedCWDs(activeCWDs, sd, repoDir)
				if overflow {
					return true
				}
			}
			normSeg := normalizeCmdInternalSegment(segment)
			if normSeg != segment && strings.Contains(normSeg, "&") {
				for _, wd := range activeCWDs {
					if commandTouchesProtectedMode(normSeg, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
						return true
					}
				}
				for _, subSeg := range splitCommandSegmentsWithEscapes(normSeg, false) {
					for _, sd := range extractCmdStartDirs(subSeg) {
						var overflow bool
						activeCWDs, overflow = appendResolvedCWDs(activeCWDs, sd, repoDir)
						if overflow {
							return true
						}
					}
					subToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(subSeg, false), false)
					for _, cdDir := range extractChdirDirsFromTokens(subToks) {
						var overflow bool
						activeCWDs, overflow = appendResolvedCWDs(activeCWDs, cdDir, repoDir)
						if overflow {
							return true
						}
					}
				}
			}
			segment = normSeg
			if vName, vRhs, ok := psExtractItemVarAssign(segment); ok {
				psItemVars[vName] = vRhs
			}
			if len(psItemVars) > 0 {
				lowSeg := strings.ToLower(segment)
				normItemSeg := normalizePSMethodCalls(lowSeg)
				if strings.Contains(normItemSeg, ".delete(") || strings.Contains(normItemSeg, ".delete.invoke(") || strings.Contains(normItemSeg, ".moveto(") || strings.Contains(normItemSeg, ".moveto.invoke(") {
					if subSeg := psSubstituteItemVars(segment, psItemVars); subSeg != segment {
						for _, wd := range activeCWDs {
							if commandTouchesProtectedMode(subSeg, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
								return true
							}
						}
					}
				}
			}
		}
		expandedSeg, rawOv := expandBracesRawSegmentMode(segment, segPOSIX)
		if rawOv {
			return true
		}
		segOpens, segCloses, _ := unquotedBraceStats(expandedSeg)
		prevOpenBraces := openBraces
		if openBraces += segOpens - segCloses; openBraces < 0 {
			openBraces = 0
		}
		segForTokens := stripPSBlockWrapper(expandedSeg, prevOpenBraces > 0)
		allowSegBraces := hasUnquotedBraceMode(segForTokens, segPOSIX)
		rawSegTokens := tokenizeCommandLineWithEscapes(segForTokens, segPOSIX)
		segTokens, segBraceOv := expandSegmentArgsMode(rawSegTokens, allowSegBraces)
		if segBraceOv {
			return true
		}
		rawArgTokens := tokenizeShellArgsWithEscapes(segForTokens, segPOSIX)
		argTokens, braceOv := expandSegmentArgsMode(rawArgTokens, allowSegBraces)
		if braceOv {
			return true
		}
		// Leading redirections (`>log cmd`, `2>&1 cmd`) are not part of the command
		// word, so the command word and its operands are re-derived from the segment
		// with those redirections stripped. The full token lists above are still
		// scanned for protected paths, including every redirection target.
		cmdSegment := stripPSBlockWrapper(stripSegmentRedirectionsMode(expandedSeg, segPOSIX), prevOpenBraces > 0)
		allowCmdBraces := hasUnquotedBraceMode(cmdSegment, segPOSIX)
		cmdArgTokens, cmdBraceOv := expandSegmentArgsMode(tokenizeShellArgsWithEscapes(cmdSegment, segPOSIX), allowCmdBraces)
		if cmdBraceOv {
			return true
		}
		cmdIdx, wrappers, wrapperChdirs := scanWrapperPrefix(cmdArgTokens)
		wrapped := len(wrappers) > 0 || hasWrapperPrefix(cmdArgTokens, cmdIdx)
		recDelete := cmdIdx < len(cmdArgTokens) && segmentHasRecursiveDelete(segment, cmdArgTokens[cmdIdx:])
		if recDelete && isPowerShellInterpreter(cmdArgTokens[cmdIdx]) {
			if inlineS, _, _ := extractInlineShellCScripts(segment, segPOSIX); len(inlineS) > 0 {
				recDelete = false
			}
		}
		if !recDelete && wrapped {
			for k := cmdIdx; k < len(cmdArgTokens); k++ {
				b := strings.TrimSuffix(pathBaseLower(cmdArgTokens[k]), ".exe")
				if b == "find" || isScriptRuntime(cmdArgTokens[k]) {
					if segmentHasRecursiveDelete(segment, cmdArgTokens[k:]) {
						recDelete = true
						break
					}
				}
			}
		}
		destructive := isDestructiveCommand(segment) || tokensHasCommand(cmdArgTokens, destructiveCommands) || recDelete
		strictDelete := isDeleteCommand(segment) || tokensHasCommand(cmdArgTokens, deleteCommands) || recDelete
		if cmdIdx < len(cmdArgTokens) && strings.TrimSuffix(pathBaseLower(cmdArgTokens[cmdIdx]), ".exe") == "find" && (destructive || strictDelete) && !findHasExplicitStartPath(cmdArgTokens[cmdIdx:]) {
			hasLiteralDelete := false
			for _, ft := range cmdArgTokens[cmdIdx+1:] {
				if strings.EqualFold(strings.TrimSpace(ft), "-delete") {
					hasLiteralDelete = true
					break
				}
			}
			if hasLiteralDelete {
				for _, wd := range activeCWDs {
					if commandTouchesProtectedMode("rm -rf .", wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
						return true
					}
				}
			} else {
				for _, sub := range extractFindExecSubcommands(cmdArgTokens[cmdIdx:]) {
					subCmd := joinShellQuotedPOSIX(sub.tokens)
					if !strings.Contains(subCmd, "{}") {
						continue
					}
					dotSub := strings.ReplaceAll(subCmd, "{}", ".")
					for _, wd := range activeCWDs {
						if commandTouchesProtectedMode(dotSub, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
							return true
						}
					}
					if outerHasScriptRuntime(dotSub) && scriptPayloadTouchesProtected(dotSub, activeCWDs, repoDir, state, protected, evalCache) {
						return true
					}
				}
			}
		}
		if recDelete && scriptPayloadTouchesProtected(segment, activeCWDs, repoDir, state, protected, evalCache) {
			return true
		}
		// Move commands (`mv src dst`) are destructive but not deletes: only the
		// source operand should be treated as a strict delete. The destination is the
		// last positional token or an explicit `-t`/`--target-directory`/`-destination`
		// flag, so `mv build.log ~` keeps `~` allowed while `mv ~ /tmp/backup` denies
		// moving the protected directory away.
		moveDest := ""
		var allDests []string
		if destructive && !strictDelete && cmdIdx < len(cmdArgTokens) {
			moveDest, allDests = extractMoveDests(cmdArgTokens[cmdIdx+1:])
		}
		// Copy/install/link commands also carry a destination operand, and an
		// attached destination flag (`-t<dir>`, `--target-directory=<dir>`,
		// `-Destination:<dir>`) can name a protected path even when the command
		// itself is not a delete.
		if len(allDests) == 0 && cmdIdx < len(cmdArgTokens) {
			cmdBase := strings.TrimSuffix(pathBaseLower(cmdArgTokens[cmdIdx]), ".exe")
			if cmdBase == "cp" || cmdBase == "copy" || cmdBase == "copy-item" || cmdBase == "cpi" || cmdBase == "install" || cmdBase == "ln" {
				_, allDests = extractMoveDests(cmdArgTokens[cmdIdx+1:])
			}
		}
		for _, td := range allDests {
			destVariants, destOv := expandBracesChecked(td)
			if destOv {
				return true
			}
			for _, dv := range destVariants {
				for _, baseCWD := range activeCWDs {
					if resolved, ok := evalCache.resolveBareOrPathToken(dv, baseCWD, repoDir); ok && evalCache.pathTouchesProtected(resolved, repoDir, state, protected, destructive, false) {
						return true
					}
				}
			}
		}
		tokenStrictDelete := func(tok string) bool {
			return strictDelete || (destructive && moveDest != "" && strings.Trim(strings.TrimSpace(tok), "\"'`") != moveDest)
		}

		// Wrapper directory flags (`-C dir`, `-C=dir`, `-Cdir`, `--chdir dir`,
		// `--chdir=dir`, bundled env short flags such as `-iCdir`, and `sudo -D`)
		// move the working directory before the real command runs, so they are
		// tracked like `cd` targets. The directory value for `-C`/`--chdir` is
		// consumed so quoted targets containing spaces are not mistaken for the
		// script payload; the scan stops at the first unquoted script payload.
		// Only uppercase `-C` is a directory flag (lowercase `-c` is the shell
		// command option), while `--chdir` is case-insensitive.
		hasEnv := wrappers["env"]
		hasSudo := wrappers["sudo"]
		for _, dir := range wrapperChdirs {
			var overflow bool
			activeCWDs, overflow = appendResolvedCWDs(activeCWDs, dir, repoDir)
			if overflow {
				return true
			}
		}
		lowChdirSeg := strings.ToLower(segment)
		if strings.Contains(lowChdirSeg, "chdir") || strings.Contains(lowChdirSeg, "fileutils.cd") || strings.Contains(lowChdirSeg, "fileutils::cd") || (strings.Contains(lowChdirSeg, "fileutils") && hasWordBoundedIdent(lowChdirSeg, "cd")) {
			for _, sd := range extractScriptChdirDirs(segment) {
				var overflow bool
				activeCWDs, overflow = appendResolvedCWDs(activeCWDs, sd, repoDir)
				if overflow {
					return true
				}
			}
		}
		if !segPOSIX && (strings.Contains(segment, "-S") || strings.Contains(strings.ToLower(segment), "--split-string")) {
			for _, payload := range envAttachedSplitArgs(tokenizeShellArgsWithEscapes(segment, true)) {
				for _, wd := range activeCWDs {
					if commandTouchesProtectedMode(payload, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
						return true
					}
				}
			}
		}
		for _, payload := range envAttachedSplitArgs(argTokens) {
			for _, wd := range activeCWDs {
				if commandTouchesProtectedMode(payload, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
					return true
				}
			}
			splitToks := tokenizeShellArgsWithEscapes(payload, true)
			if len(splitToks) > 0 {
				splitIdx, _, _ := scanWrapperPrefix(splitToks)
				if splitIdx < 0 || splitIdx >= len(splitToks) {
					splitIdx = 0
				}
				sb := strings.TrimSuffix(pathBaseLower(splitToks[splitIdx]), ".exe")
				if sb == "pwsh" || sb == "powershell" || sb == "start-job" || sb == "sajb" || sb == "start-threadjob" {
					if splitIdx+1 < len(splitToks) {
						_, wdDirs := stripPowerShellInterpFlags(splitToks[splitIdx+1:])
						for _, wdDir := range wdDirs {
							var overflow bool
							activeCWDs, overflow = appendResolvedCWDs(activeCWDs, wdDir, repoDir)
							if overflow {
								return true
							}
						}
					}
				}
				for k := splitIdx + 1; k < len(splitToks); k++ {
					st := strings.TrimSpace(splitToks[k])
					sl := strings.ToLower(st)
					if st == "-S" || sl == "--split-string" {
						if k+1 < len(splitToks) {
							sp := strings.TrimSpace(splitToks[k+1])
							if sp != "" {
								for _, wd := range activeCWDs {
									if commandTouchesProtectedMode("env "+sp, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
										return true
									}
								}
							}
						}
					}
					if strings.HasPrefix(sl, "--split-string=") {
						sp := strings.TrimSpace(st[len("--split-string="):])
						if sp != "" {
							for _, wd := range activeCWDs {
								if commandTouchesProtectedMode("env "+sp, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
									return true
								}
							}
						}
					}
					if len(st) > 2 && st[0] == '-' {
						attached := ""
						switch {
						case st[1] == 'S':
							attached = st[2:]
						case st[1] == 'i' && len(st) > 3 && st[2] == 'S':
							attached = st[3:]
						}
						if attached != "" {
							sp := strings.TrimSpace(attached)
							if sp != "" {
								for _, wd := range activeCWDs {
									if commandTouchesProtectedMode("env "+sp, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
										return true
									}
								}
							}
						}
					}
				}
			}
		}
		cmdBase := ""
		if cmdIdx < len(cmdArgTokens) {
			cmdBase = strings.TrimSuffix(pathBaseLower(cmdArgTokens[cmdIdx]), ".exe")
		}
		isTar := cmdBase == "tar" || cmdBase == "gtar" || cmdBase == "bsdtar"
		isPSJob := cmdBase == "start-job" || cmdBase == "sajb" || cmdBase == "start-threadjob"
	chdirScan:
		for j := cmdIdx + 1; j < len(cmdArgTokens); j++ {
			t := strings.TrimSpace(cmdArgTokens[j])
			if t == "" {
				continue
			}
			var dir string
			lower := strings.ToLower(t)
			flagPart := lower
			if sep := strings.IndexAny(lower, ":="); sep > 0 {
				flagPart = lower[:sep]
			}
			switch {
			case t == "-C" || lower == "--chdir" || lower == "--directory":
				if j+1 < len(cmdArgTokens) {
					dir = strings.TrimSpace(cmdArgTokens[j+1])
					j++
				}
			case strings.HasPrefix(t, "-C="):
				dir = strings.TrimSpace(strings.TrimPrefix(t, "-C="))
			case strings.HasPrefix(t, "-C") && len(t) > 2:
				dir = strings.TrimSpace(t[2:])
			case hasEnv && func() bool { _, _, ok := matchLongFlagPrefix(t, "--chdir", 3); return ok }():
				if val, hasEq, ok := matchLongFlagPrefix(t, "--chdir", 3); ok && hasEnv {
					if hasEq {
						dir = strings.TrimSpace(val)
					} else if j+1 < len(cmdArgTokens) {
						dir = strings.TrimSpace(cmdArgTokens[j+1])
						j++
					}
				}
			case strings.HasPrefix(lower, "--chdir=") || strings.HasPrefix(lower, "--directory="):
				dir = strings.TrimSpace(t[strings.Index(t, "=")+1:])
			case (cmdBase == "powershell" || cmdBase == "pwsh" || cmdBase == "start-job" || cmdBase == "sajb" || cmdBase == "start-threadjob") && !strings.HasPrefix(lower, "--") &&
				(flagPart == "-wd" || (len(flagPart) >= 3 && strings.HasPrefix("-workingdirectory", flagPart))):
				if sep := strings.IndexAny(lower, ":="); sep >= 0 && strings.TrimSpace(t[sep+1:]) != "" {
					dir = cleanChdirDirToken(t[sep+1:])
				} else {
					parsed, endIdx := extractPSDirExpr(cmdArgTokens, j+1)
					if parsed != "" {
						dir = parsed
					}
					if endIdx > j {
						j = endIdx
					}
				}
			case (hasEnv || cmdBase == "tar" || cmdBase == "gtar" || cmdBase == "bsdtar") && !strings.HasPrefix(lower, "--") && strings.HasPrefix(t, "-") && strings.Contains(t, "C"):
				idxC := strings.Index(t, "C")
				valOffset := 0
				if cmdBase == "tar" || cmdBase == "gtar" || cmdBase == "bsdtar" {
					for _, r := range t[:idxC] {
						if r == 'f' || r == 'T' || r == 'X' || r == 'b' || r == 'g' || r == 'I' {
							valOffset++
						}
					}
				}
				if idxC == len(t)-1 {
					argPos := j + 1 + valOffset
					if argPos < len(cmdArgTokens) {
						dir = strings.TrimSpace(cmdArgTokens[argPos])
						j = argPos
					}
				} else {
					dir = strings.TrimSpace(t[idxC+1:])
				}
			case hasSudo && (t == "-D" || strings.HasPrefix(t, "-D=") || (strings.HasPrefix(t, "-D") && len(t) > 2) ||
				(!strings.HasPrefix(lower, "--") && strings.HasPrefix(t, "-") && strings.Contains(t, "D"))):
				switch {
				case t == "-D":
					if j+1 < len(cmdArgTokens) {
						dir = strings.TrimSpace(cmdArgTokens[j+1])
						j++
					}
				case strings.HasPrefix(t, "-D="):
					dir = strings.TrimSpace(strings.TrimPrefix(t, "-D="))
				case strings.Contains(t, "D"):
					idxD := strings.Index(t, "D")
					if idxD == len(t)-1 {
						if j+1 < len(cmdArgTokens) {
							dir = strings.TrimSpace(cmdArgTokens[j+1])
							j++
						}
					} else {
						dir = strings.TrimSpace(t[idxD+1:])
					}
				}
			case isTar && j == cmdIdx+1 && !strings.HasPrefix(t, "-") && !strings.ContainsAny(t, "/\\ \t") && strings.Contains(t, "C"):
				idxC := strings.Index(t, "C")
				valOffset := 0
				for _, r := range t[:idxC] {
					if r == 'f' || r == 'T' || r == 'X' || r == 'b' || r == 'g' || r == 'I' {
						valOffset++
					}
				}
				argPos := j + 1 + valOffset
				if argPos < len(cmdArgTokens) {
					dir = strings.TrimSpace(cmdArgTokens[argPos])
				}
			default:
				if !(isTar || isPSJob) && !strings.HasPrefix(t, "-") && strings.ContainsAny(t, " \t\r\n><|;&(){}") {
					break chdirScan
				}
				continue
			}
			if dir == "" {
				continue
			}
			for _, base := range activeCWDs {
				if resolved, ok := evalCache.resolveBareOrPathToken(dir, base, repoDir); ok && evalCache.pathTouchesProtected(resolved, repoDir, state, protected, destructive || isTar, false) {
					return true
				}
			}
			var overflow bool
			activeCWDs, overflow = appendResolvedCWDs(activeCWDs, dir, repoDir)
			if overflow {
				return true
			}
		}
		for _, payload := range extractFlockCommandPayloads(cmdArgTokens) {
			if recursePOSIX(payload) {
				return true
			}
		}
		for _, payload := range extractScriptCommandPayloads(cmdArgTokens) {
			if recursePOSIX(payload) {
				return true
			}
		}

		if len(activeCWDs) > 1 {
			if recheckHeredocs(activeCWDs[1:]) {
				return true
			}
		}

		evalXargsCand := func(xToks []string, xIdx int, cand string, cwds []string, xPOSIX, checkUnquoted, xRuntime bool) bool {
			synths, xIsDestr, xIsFind, xIsExec, xtRuntime, xChdirs := xargsBuildSynths(xToks, xIdx, cand)
			xCWDs := append([]string(nil), cwds...)
			for _, d := range xChdirs {
				var ov bool
				xCWDs, ov = appendResolvedCWDs(xCWDs, d, repoDir)
				if ov {
					return true
				}
			}
			xHasPlaceholder := strings.Contains(segment, "{}") || xargsReplacePlaceholder(xToks, xIdx) != "{}"
			if checkUnquoted && xIsExec {
				seenUnq := make(map[string]struct{})
				for _, u := range unquoteXargsInputs(cand) {
					if _, dup := seenUnq[u]; dup {
						continue
					}
					seenUnq[u] = struct{}{}
					for _, wd := range xCWDs {
						if commandTouchesProtectedMode(u, wd, repoDir, state, protected, depth+1, xPOSIX, visited, evalCache) {
							return true
						}
						if xtRuntime || xRuntime {
							if scriptPayloadTouchesProtected(u, []string{wd}, repoDir, state, protected, evalCache) {
								return true
							}
						}
					}
				}
			}
			if xIsDestr || xIsFind || xIsExec || xtRuntime || xRuntime || len(xChdirs) > 0 || xHasPlaceholder {
				for _, synth := range synths {
					for _, wd := range xCWDs {
						if commandTouchesProtectedMode(synth, wd, repoDir, state, protected, depth+1, xPOSIX && !segmentTargetsPowerShell(synth), visited, evalCache) {
							return true
						}
					}
					if xtRuntime {
						if scriptPayloadTouchesProtected(cand, xCWDs, repoDir, state, protected, evalCache) {
							return true
						}
					}
				}
			}
			return false
		}

		xCmdIdx, xTokens, xOk := xargsSinkCommand(segment, segPOSIX)
		xPOSIX := false
		if xOk {
			xPOSIX = (segPOSIX || commandMentionsPOSIXInterpreter(segment)) && !isPowerShellInterpreter(xTokens[xCmdIdx])
			for _, wd := range activeCWDs {
				if commandTouchesProtectedMode(joinShellQuotedPOSIX(xTokens[xCmdIdx:]), wd, repoDir, state, protected, depth+1, xPOSIX, visited, evalCache) {
					return true
				}
			}
			if xArg0 := xargsWrapperArgv0Prefix(xTokens, xCmdIdx); xArg0 != "" {
				for _, wd := range activeCWDs {
					if commandTouchesProtectedMode(joinShellQuotedPOSIX(append([]string{"env", "-a", xArg0}, xTokens[xCmdIdx:]...)), wd, repoDir, state, protected, depth+1, xPOSIX, visited, evalCache) {
						return true
					}
				}
			}
		}

		inlineSinks, inlineChdirs := extractInlineXargsSinks(segment, segPOSIX)
		inlineCWDs := append([]string(nil), activeCWDs...)
		for _, d := range append(append([]string(nil), inlineChdirs...), extractShellSinkChdirs(segment, segPOSIX)...) {
			var ov bool
			inlineCWDs, ov = appendResolvedCWDs(inlineCWDs, d, repoDir)
			if ov {
				return true
			}
		}

		inPSPayloads, inPSOv := extractInputProcessSubPayloadsChecked(segment)
		if inPSOv {
			return true
		}
		if len(inPSPayloads) > 0 {
			inCands := []string{}
			for _, inP := range inPSPayloads {
				inCands = append(inCands, inP)
				subToks := tokenizeCommandLineWithEscapes(inP, segPOSIX)
				if len(subToks) > 1 {
					inCands = append(inCands, strings.Join(subToks[1:], " "))
					inCands = append(inCands, strings.Join(subToks[1:], "\n"))
				}
				for _, tok := range subToks {
					inCands = append(inCands, unquoteXargsInputs(tok)...)
				}
				upSegs := splitCommandSegmentsWithEscapes(inP, true)
				for _, subSeg := range upSegs {
					if implicitDotFromUpstreamArgs(tokenizeShellArgsWithEscapes(subSeg, true)) {
						inCands = append(inCands, ".")
						break
					}
				}
				upIn, upInOv := extractUpstreamScriptPayloadsWithEscapes(upSegs, segPOSIX)
				if upInOv {
					return true
				}
				for _, up := range upIn {
					inCands = append(inCands, up)
					inCands = append(inCands, unquoteXargsInputs(up)...)
					for _, upLine := range strings.Split(up, "\n") {
						if trimmedUp := strings.TrimSpace(upLine); trimmedUp != "" {
							inCands = append(inCands, trimmedUp)
						}
					}
				}
			}
			if len(inlineSinks) > 0 {
				for _, cand := range inCands {
					for _, xs := range inlineSinks {
						if evalXargsCand(xs.tokens, xs.cmdIdx, cand, inlineCWDs, xs.posix, true, false) {
							return true
						}
					}
				}
			}
			if len(inCands) > 0 {
				inCatTargets := []string{segment}
				inScripts, inSChdirs, inSPOSIX := extractInlineShellCScripts(segment, segPOSIX)
				inCatTargets = append(inCatTargets, inScripts...)
				inCatCWDs := append([]string(nil), inlineCWDs...)
				for _, d := range append(append([]string(nil), inSChdirs...), extractShellSinkChdirs(segment, segPOSIX)...) {
					var ov bool
					inCatCWDs, ov = appendResolvedCWDs(inCatCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				for _, inCatTarget := range inCatTargets {
					if strings.TrimSpace(inCatTarget) == "" {
						continue
					}
					inCatPOSIX := segPOSIX
					if inCatTarget != segment {
						inCatPOSIX = inSPOSIX
					}
					for _, inCatCand := range inCands {
						inCatCand = strings.TrimSpace(inCatCand)
						if inCatCand == "" {
							continue
						}
						inCatToks := tokenizeCommandLineWithEscapes(inCatCand, inCatPOSIX)
						for _, inCatRepl := range []string{inCatCand, strings.Join(inCatToks, " "), joinShellQuotedPOSIX(inCatToks)} {
							if strings.TrimSpace(inCatRepl) == "" {
								continue
							}
							if replaced, ok := replaceCatSubstitutions(inCatTarget, inCatRepl); ok {
								for _, wd := range inCatCWDs {
									if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, inCatPOSIX, visited, evalCache) {
										return true
									}
								}
							}
						}
					}
				}
			}
			if bareShellSinkWithEscapes(segment, segPOSIX) {
				sinkCWDs := append([]string(nil), activeCWDs...)
				for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
					var ov bool
					sinkCWDs, ov = appendResolvedCWDs(sinkCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				stdinArg0, stdinPosArgs, stdinIsFish := extractStdinShellPositionalArgsWithZero(segment, segPOSIX)
				sinkHasRuntime := false
				for k := cmdIdx; k < len(cmdArgTokens); k++ {
					if isScriptRuntime(cmdArgTokens[k]) {
						sinkHasRuntime = true
						break
					}
				}
				for _, inCand := range inCands {
					inCand = strings.TrimSpace(inCand)
					if inCand == "" {
						continue
					}
					evalCands := []string{inCand}
					if stdinArg0 != "" || len(stdinPosArgs) > 0 {
						if exp, ok := expandPositionalArgsForShell(inCand, stdinArg0, stdinPosArgs, stdinIsFish); ok {
							evalCands = append(evalCands, exp)
						}
					}
					for _, ec := range evalCands {
						for _, wd := range sinkCWDs {
							if commandTouchesProtectedMode(ec, wd, repoDir, state, protected, depth+1, segPOSIX, visited, evalCache) {
								return true
							}
							if sinkHasRuntime {
								if scriptPayloadTouchesProtected(ec, []string{wd}, repoDir, state, protected, evalCache) {
									return true
								}
							}
						}
					}
				}
			} else if (outerHasScriptRuntime(segment) || (cmdIdx >= 0 && cmdIdx < len(cmdArgTokens) && isScriptRuntime(cmdArgTokens[cmdIdx]))) && (textHasScriptDeleteAPI(segment) || (!segmentTargetsPowerShell(segment) && scriptHasExecAPI(segment))) {
				sinkCWDs := append([]string(nil), activeCWDs...)
				for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
					var ov bool
					sinkCWDs, ov = appendResolvedCWDs(sinkCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				for _, inCand := range inCands {
					if stdinDataTouchesProtectedForDeleteScript(inCand, sinkCWDs, repoDir, state, protected, depth, visited, evalCache) {
						return true
					}
					if !segmentTargetsPowerShell(segment) && scriptHasExecAPI(segment) {
						for _, wd := range sinkCWDs {
							if commandTouchesProtectedMode(inCand, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
								return true
							}
						}
					}
				}
			}
			if xOk {
				for _, inCand := range inCands {
					inCand = strings.TrimSpace(inCand)
					if inCand == "" {
						continue
					}
					if evalXargsCand(xTokens, xCmdIdx, inCand, activeCWDs, xPOSIX, true, false) {
						return true
					}
				}
			}
		}

		if idx > 0 && bareShellSinkWithEscapes(segment, segPOSIX) {
			sinkPOSIX := segPOSIX || commandMentionsPOSIXInterpreter(segment)
			if segmentTargetsPowerShell(segment) {
				sinkPOSIX = false
			}
			sinkHasRuntime := outerHasScriptRuntime(segment)
			if !sinkHasRuntime {
				for k := cmdIdx; k < len(cmdArgTokens); k++ {
					if isScriptRuntime(cmdArgTokens[k]) {
						sinkHasRuntime = true
						break
					}
				}
			}
			if !sinkHasRuntime {
				checkSplitPayload := func(p string) bool {
					if outerHasScriptRuntime(p) {
						return true
					}
					for _, ft := range strings.Fields(p) {
						if isScriptRuntime(ft) {
							return true
						}
					}
					return false
				}
				for _, payload := range envAttachedSplitArgs(cmdArgTokens) {
					if checkSplitPayload(payload) {
						sinkHasRuntime = true
						break
					}
				}
			}
			sinkCWDs := append([]string(nil), activeCWDs...)
			for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
				var ov bool
				sinkCWDs, ov = appendResolvedCWDs(sinkCWDs, d, repoDir)
				if ov {
					return true
				}
			}
			stdinArg0, stdinPosArgs, stdinIsFish := extractStdinShellPositionalArgsWithZero(segment, segPOSIX)
			seenCand := make(map[string]struct{})
			var tryUpstream func(string) bool
			tryUpstream = func(c string) bool {
				c = strings.TrimSpace(c)
				if c == "" {
					return false
				}
				if _, ok := seenCand[c]; ok {
					return false
				}
				seenCand[c] = struct{}{}
				if sinkHasRuntime {
					for _, wd := range sinkCWDs {
						if scriptPayloadTouchesProtected(c, []string{wd}, repoDir, state, protected, evalCache) {
							return true
						}
					}
				}
				for _, wd := range sinkCWDs {
					if commandTouchesProtectedMode(c, wd, repoDir, state, protected, depth+1, sinkPOSIX, visited, evalCache) {
						return true
					}
				}
				if stdinArg0 != "" || len(stdinPosArgs) > 0 {
					if exp, ok := expandPositionalArgsForShell(c, stdinArg0, stdinPosArgs, stdinIsFish); ok && tryUpstream(exp) {
						return true
					}
				}
				return false
			}
			for _, prev := range segments[:idx] {
				prevPOSIX := segmentUsesPOSIX(prev, sinkPOSIX)
				prevTokens := tokenizeCommandLineWithEscapes(prev, prevPOSIX)
				for _, tok := range prevTokens {
					if tryUpstream(tok) {
						return true
					}
				}
				if len(prevTokens) > 1 && tryUpstream(strings.Join(prevTokens, " ")) {
					return true
				}
				prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
				if len(prevArgs) > 1 && tryUpstream(strings.Join(prevArgs[1:], " ")) {
					return true
				}
				if len(prevArgs) > 1 && tryUpstream(strings.Join(prevArgs[1:], "\n")) {
					return true
				}
			}
			cands, candOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], sinkPOSIX)
			if candOv {
				return true
			}
			for _, cand := range cands {
				if tryUpstream(cand) {
					return true
				}
			}
		}

		hasDelPipeAPI := idx > 0 && textHasScriptDeleteAPI(segment)
		hasExecPipeAPI := idx > 0 && !segmentTargetsPowerShell(segment) && scriptHasExecAPI(segment)
		if idx > 0 && (outerHasScriptRuntime(segment) || (cmdIdx >= 0 && cmdIdx < len(cmdArgTokens) && isScriptRuntime(cmdArgTokens[cmdIdx]))) && (hasDelPipeAPI || hasExecPipeAPI) {
			sinkCWDs := append([]string(nil), activeCWDs...)
			for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
				var ov bool
				sinkCWDs, ov = appendResolvedCWDs(sinkCWDs, d, repoDir)
				if ov {
					return true
				}
			}
			tryExecCand := func(c string) bool {
				if !hasExecPipeAPI || strings.TrimSpace(c) == "" {
					return false
				}
				for _, wd := range sinkCWDs {
					if commandTouchesProtectedMode(c, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
						return true
					}
				}
				return false
			}
			for _, prev := range segments[:idx] {
				prevPOSIX := segmentUsesPOSIX(prev, segPOSIX)
				for _, tok := range tokenizeCommandLineWithEscapes(prev, prevPOSIX) {
					if hasDelPipeAPI && stdinDataTouchesProtectedForDeleteScript(tok, sinkCWDs, repoDir, state, protected, depth, visited, evalCache) {
						return true
					}
					if tryExecCand(tok) {
						return true
					}
				}
				prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
				if len(prevArgs) > 1 {
					joinedSp := strings.Join(prevArgs[1:], " ")
					joinedNL := strings.Join(prevArgs[1:], "\n")
					if hasDelPipeAPI && stdinDataTouchesProtectedForDeleteScript(joinedNL, sinkCWDs, repoDir, state, protected, depth, visited, evalCache) {
						return true
					}
					if tryExecCand(joinedSp) || tryExecCand(joinedNL) {
						return true
					}
				}
				if hasDelPipeAPI && implicitDotFromUpstreamArgs(prevArgs) && stdinDataTouchesProtectedForDeleteScript(".", sinkCWDs, repoDir, state, protected, depth, visited, evalCache) {
					return true
				}
			}
			upStream, upOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], segPOSIX)
			if upOv {
				return true
			}
			for _, up := range upStream {
				if hasDelPipeAPI && stdinDataTouchesProtectedForDeleteScript(up, sinkCWDs, repoDir, state, protected, depth, visited, evalCache) {
					return true
				}
				if tryExecCand(up) {
					return true
				}
			}
		}

		if idx > 0 {
			catTargets := []string{}
			catTargetPOSIX := []bool{}
			if _, ok := replaceCatSubstitutions(segment, ""); ok {
				catTargets = append(catTargets, segment)
				catTargetPOSIX = append(catTargetPOSIX, segPOSIX)
			}
			catScripts, catInChdirs, catInPOSIX := extractInlineShellCScripts(segment, segPOSIX)
			for _, sc := range catScripts {
				if _, ok := replaceCatSubstitutions(sc, ""); ok {
					catTargets = append(catTargets, sc)
					catTargetPOSIX = append(catTargetPOSIX, catInPOSIX)
				}
			}
			if len(catTargets) > 0 {
				catCWDs := append([]string(nil), activeCWDs...)
				for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
					var ov bool
					catCWDs, ov = appendResolvedCWDs(catCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				for _, d := range catInChdirs {
					var ov bool
					catCWDs, ov = appendResolvedCWDs(catCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				cands := []string{}
				seenCand := make(map[string]struct{})
				addCand := func(c string) {
					c = strings.TrimSpace(c)
					if c == "" {
						return
					}
					if _, dup := seenCand[c]; dup {
						return
					}
					seenCand[c] = struct{}{}
					cands = append(cands, c)
				}
				for _, prev := range segments[:idx] {
					prevPOSIX := segmentUsesPOSIX(prev, segPOSIX)
					prevTokens := tokenizeCommandLineWithEscapes(prev, prevPOSIX)
					for _, tok := range prevTokens {
						addCand(tok)
					}
					prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
					if len(prevArgs) > 1 {
						addCand(strings.Join(prevArgs[1:], " "))
						addCand(strings.Join(prevArgs[1:], "\n"))
					}
					for _, cand := range unquoteXargsInputs(prev) {
						addCand(cand)
					}
				}
				upXargs, upOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], segPOSIX)
				if upOv {
					return true
				}
				for _, up := range upXargs {
					addCand(up)
					for _, cand := range unquoteXargsInputs(up) {
						addCand(cand)
					}
				}
				for ti, target := range catTargets {
					targetPOSIX := catTargetPOSIX[ti]
					for _, cand := range cands {
						for _, sub := range []string{cand, strings.TrimSpace(cand), joinShellQuotedPOSIX([]string{strings.TrimSpace(cand)})} {
							if replaced, ok := replaceCatSubstitutions(target, sub); ok {
								for _, wd := range catCWDs {
									if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, targetPOSIX, visited, evalCache) {
										return true
									}
								}
								if outerHasScriptRuntime(replaced) {
									if scriptPayloadTouchesProtected(replaced, catCWDs, repoDir, state, protected, evalCache) {
										return true
									}
								}
							}
						}
					}
				}
			}
		}

		if idx > 0 {
			if len(inlineSinks) > 0 {
				for _, prev := range segments[:idx] {
					prevPOSIX := segmentUsesPOSIX(prev, segPOSIX)
					prevTokens := tokenizeCommandLineWithEscapes(prev, prevPOSIX)
					upCands := []string{}
					for _, tok := range prevTokens {
						upCands = append(upCands, tok)
					}
					prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
					if len(prevArgs) > 1 {
						upCands = append(upCands, strings.Join(prevArgs[1:], " "))
						upCands = append(upCands, strings.Join(prevArgs[1:], "\n"))
					}
					upXargs, upOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], segPOSIX)
					if upOv {
						return true
					}
					for _, up := range upXargs {
						upCands = append(upCands, up)
						upCands = append(upCands, unquoteXargsInputs(up)...)
						for _, line := range strings.Split(up, "\n") {
							if t := strings.TrimSpace(line); t != "" {
								upCands = append(upCands, t)
							}
						}
					}
					for _, cand := range upCands {
						for _, xs := range inlineSinks {
							if evalXargsCand(xs.tokens, xs.cmdIdx, cand, inlineCWDs, xs.posix, true, false) {
								return true
							}
						}
					}
				}
			}
			psTargets := []string{}
			if _, ok := replacePSPipelineVars(segment, ""); ok {
				psTargets = append(psTargets, segment)
			}
			psScripts, psInChdirs, _ := extractInlineShellCScripts(segment, segPOSIX)
			for _, sc := range psScripts {
				if _, ok := replacePSPipelineVars(sc, ""); ok {
					psTargets = append(psTargets, sc)
				}
			}
			if idx > 0 && !segPOSIX && strings.ContainsRune(segment, '{') {
				coalesced := coalesceOpenBracePrevSegs(segments[idx:])
				if len(coalesced) > 0 && coalesced[0] != segment {
					if _, ok := replacePSPipelineVars(coalesced[0], ""); ok {
						psTargets = append(psTargets, coalesced[0])
					}
				}
			}
			if len(psTargets) > 0 {
				psCWDs := append([]string(nil), activeCWDs...)
				for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
					var ov bool
					psCWDs, ov = appendResolvedCWDs(psCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				for _, d := range psInChdirs {
					var ov bool
					psCWDs, ov = appendResolvedCWDs(psCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				upPS, upPSOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], segPOSIX)
				if upPSOv {
					return true
				}
				psPipeSrc := extractPSPipeSourceInputs(segments[:idx])
				psPipeSrcDelete := false
				for _, target := range psTargets {
					lt := strings.ToLower(target)
					if strings.Contains(lt, ".delete(") || strings.Contains(lt, ".delete.invoke(") || strings.Contains(lt, "::delete(") || strings.Contains(lt, "::delete.invoke(") {
						psPipeSrcDelete = true
						break
					}
				}
				if psPipeSrcDelete {
					for _, cand := range psPipeSrc {
						for _, wd := range psCWDs {
							synth := "Remove-Item -Recurse -Force " + joinShellQuotedPOSIX([]string{cand})
							if commandTouchesProtectedMode(synth, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
								return true
							}
						}
					}
				}
				for _, prev := range segments[:idx] {
					raw := prev
					trimmed := strings.TrimSpace(prev)
					upCands := []string{raw, trimmed, "'" + strings.ReplaceAll(trimmed, "'", "''") + "'"}
					prevPOSIX := segmentUsesPOSIX(prev, segPOSIX)
					for _, tok := range tokenizeCommandLineWithEscapes(prev, prevPOSIX) {
						upCands = append(upCands, tok)
					}
					prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
					if len(prevArgs) > 1 {
						upCands = append(upCands, strings.Join(prevArgs[1:], " "))
						upCands = append(upCands, strings.Join(prevArgs[1:], "\n"))
					}
					upCands = append(upCands, unquoteXargsInputs(prev)...)
					upCands = append(upCands, psPipeSrc...)
					for _, up := range upPS {
						upCands = append(upCands, up)
						upCands = append(upCands, unquoteXargsInputs(up)...)
						for _, line := range strings.Split(up, "\n") {
							if t := strings.TrimSpace(line); t != "" {
								upCands = append(upCands, t)
							}
						}
					}
					for _, target := range psTargets {
						for _, c := range upCands {
							ct := strings.TrimSpace(c)
							for _, sub := range []string{c, ct, "'" + strings.ReplaceAll(ct, "'", "''") + "'"} {
								if replaced, ok := replacePSPipelineVars(target, sub); ok {
									for _, wd := range psCWDs {
										if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
											return true
										}
										for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
											if commandTouchesProtectedMode(blk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
												return true
											}
											if expBlk, ok := expandPSLocalVarAssignments(blk); ok && commandTouchesProtectedMode(expBlk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
												return true
											}
										}
									}
								}
							}
						}
					}
				}
			}
			if len(psTargets) == 0 && cmdIdx >= 0 && cmdIdx < len(cmdArgTokens) {
				pipeBase := strings.TrimSuffix(pathBaseLower(cmdArgTokens[cmdIdx]), ".exe")
				if pipeBase == "remove-item" || pipeBase == "ri" || pipeBase == "rm" || pipeBase == "rmdir" || pipeBase == "del" || pipeBase == "erase" || pipeBase == "rd" || pipeBase == "mi" || pipeBase == "move-item" || pipeBase == "mv" || pipeBase == "rename-item" || pipeBase == "rni" || pipeBase == "ren" || pipeBase == "rename" || pipeBase == "move" {
					psFlags := []string(nil)
					hasPositionalPath := false
					for i := cmdIdx + 1; i < len(cmdArgTokens); i++ {
						arg := cmdArgTokens[i]
						if !strings.HasPrefix(arg, "-") {
							hasPositionalPath = true
							continue
						}
						psFlags = append(psFlags, arg)
						low := strings.ToLower(arg)
						destFlag := false
						newNameFlag := false
						if pipeBase == "mi" || pipeBase == "move-item" || pipeBase == "mv" {
							f := strings.TrimPrefix(low, "-")
							if sep := strings.IndexAny(f, ":="); sep >= 0 {
								f = f[:sep]
							}
							destFlag = len(f) >= 2 && strings.HasPrefix("destination", f)
						}
						if pipeBase == "rename-item" || pipeBase == "rni" || pipeBase == "ren" || pipeBase == "rename" {
							f := strings.TrimPrefix(low, "-")
							if sep := strings.IndexAny(f, ":="); sep >= 0 {
								f = f[:sep]
							}
							newNameFlag = (len(f) >= 2 && strings.HasPrefix("newname", f)) || f == "n"
						}
						if isPSNonPathValueFlag(low) || destFlag || newNameFlag {
							if (destFlag || newNameFlag) && !strings.ContainsAny(low, ":=") {
								if i+1 < len(cmdArgTokens) && strings.HasPrefix(strings.TrimSpace(cmdArgTokens[i+1]), "{") {
									braceDepth := 0
									for i+1 < len(cmdArgTokens) {
										i++
										tok := cmdArgTokens[i]
										for _, ch := range tok {
											if ch == '{' {
												braceDepth++
											} else if ch == '}' {
												braceDepth--
											}
										}
										if braceDepth <= 0 {
											break
										}
									}
								} else {
									i = advancePSArrayValueTokens(cmdArgTokens, i)
								}
							} else {
								i = advancePSArrayValueTokens(cmdArgTokens, i)
							}
						}
					}
					if !hasPositionalPath {
						pipeInputs := extractPSPipeSourceInputs(segments[:idx])
						upOuts, upOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], false)
						if upOv {
							return true
						}
						for _, out := range upOuts {
							for _, line := range strings.Split(out, "\n") {
								if t := strings.TrimSpace(line); t != "" {
									pipeInputs = append(pipeInputs, t)
								}
							}
						}
						for _, cand := range pipeInputs {
							for _, wd := range activeCWDs {
								synth := ""
								if pipeBase == "mi" || pipeBase == "move-item" || pipeBase == "mv" || pipeBase == "move" || pipeBase == "rename-item" || pipeBase == "rni" || pipeBase == "ren" || pipeBase == "rename" {
									synth = "rm -rf " + joinShellQuotedPOSIX([]string{cand})
								} else {
									synth = cmdArgTokens[cmdIdx] + " " + strings.Join(append(append([]string(nil), psFlags...), joinShellQuotedPOSIX([]string{cand})), " ")
								}
								if commandTouchesProtectedMode(synth, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
									return true
								}
							}
						}
					}
				} else if pipeBase == "foreach-object" || pipeBase == "%" || pipeBase == "foreach" {
					memberDelete := false
					for i := cmdIdx + 1; i < len(cmdArgTokens); i++ {
						arg := cmdArgTokens[i]
						low := strings.ToLower(arg)
						if strings.HasPrefix(arg, "-") {
							flag := strings.TrimPrefix(low, "-")
							val := ""
							if sep := strings.IndexAny(flag, ":="); sep >= 0 {
								val = strings.Trim(strings.TrimSpace(flag[sep+1:]), "'\"")
								flag = flag[:sep]
							}
							if len(flag) >= 3 && strings.HasPrefix("membername", flag) && val == "delete" {
								memberDelete = true
							}
							if isPSNonPathValueFlag(low) {
								i = advancePSArrayValueTokens(cmdArgTokens, i)
							}
							continue
						}
						if strings.ContainsAny(arg, "{}") {
							continue
						}
						if strings.EqualFold(arg, "delete") {
							memberDelete = true
						}
					}
					if memberDelete {
						fPipeInputs := extractPSPipeSourceInputs(segments[:idx])
						fUpOuts, fUpOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], false)
						if fUpOv {
							return true
						}
						for _, out := range fUpOuts {
							for _, line := range strings.Split(out, "\n") {
								if t := strings.TrimSpace(line); t != "" {
									fPipeInputs = append(fPipeInputs, t)
								}
							}
						}
						for _, cand := range fPipeInputs {
							for _, wd := range activeCWDs {
								synth := "Remove-Item -Recurse -Force " + joinShellQuotedPOSIX([]string{cand})
								if commandTouchesProtectedMode(synth, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
									return true
								}
							}
						}
					}
				}
			}
		}

		if idx > 0 && xOk {
			for _, prev := range segments[:idx] {
				prevPOSIX := segmentUsesPOSIX(prev, xPOSIX)
				prevArgs := tokenizeShellArgsWithEscapes(prev, prevPOSIX)
				cands := []string{}
				seenCand := make(map[string]struct{})
				addCand := func(c string) {
					c = strings.TrimSpace(c)
					if c == "" {
						return
					}
					if _, dup := seenCand[c]; dup {
						return
					}
					seenCand[c] = struct{}{}
					cands = append(cands, c)
				}
				for _, tok := range tokenizeCommandLineWithEscapes(prev, prevPOSIX) {
					addCand(tok)
				}
				if len(prevArgs) > 1 {
					addCand(strings.Join(prevArgs[1:], " "))
				}
				if implicitDotFromUpstreamArgs(prevArgs) {
					addCand(".")
				}
				if !xPOSIX || strings.Contains(prev, ":\\") {
					prevTokensNP := tokenizeCommandLineWithEscapes(prev, false)
					for _, tok := range prevTokensNP {
						addCand(tok)
					}
					prevArgsNP := tokenizeShellArgsWithEscapes(prev, false)
					if len(prevArgsNP) > 1 {
						addCand(strings.Join(prevArgsNP[1:], " "))
					}
				}
				upXargs, upOv := extractUpstreamScriptPayloadsWithEscapes(segments[:idx], xPOSIX)
				if upOv {
					return true
				}
				for _, up := range upXargs {
					addCand(up)
					for _, cand := range unquoteXargsInputs(up) {
						addCand(cand)
					}
					for _, line := range strings.Split(up, "\n") {
						if t := strings.TrimSpace(line); t != "" {
							addCand(t)
						}
					}
				}
				for _, cand := range cands {
					if evalXargsCand(xTokens, xCmdIdx, cand, activeCWDs, xPOSIX, true, false) {
						return true
					}
				}
			}
		}

		hsPayloads := extractHereStringPayloadsMode(segment, segPOSIX)
		if (!basePOSIX || runtime.GOOS == "windows") && strings.Contains(segment, ":\\") {
			seenHS := make(map[string]struct{})
			for _, p := range hsPayloads {
				seenHS[p] = struct{}{}
			}
			for _, p := range extractHereStringPayloadsMode(segment, false) {
				if _, dup := seenHS[p]; dup {
					continue
				}
				seenHS[p] = struct{}{}
				hsPayloads = append(hsPayloads, p)
			}
		}
		if len(hsPayloads) > 0 {
			hsIsShell := cmdIdx >= 0 && cmdIdx < len(cmdArgTokens) && (isShellInterpreter(cmdArgTokens[cmdIdx]) || cmdBase == "eval" || isScriptRuntime(cmdArgTokens[cmdIdx]))
			hsIsRuntime := outerHasScriptRuntime(cmdSegment)
			hsPOSIX := (segPOSIX || commandMentionsPOSIXInterpreter(segment)) && !segmentTargetsPowerShell(cmdSegment)
			if bareShellSinkWithEscapes(cmdSegment, segPOSIX) || (hsIsShell && isShellInterpreter(cmdArgTokens[cmdIdx]) && !isPowerShellInterpreter(cmdArgTokens[cmdIdx])) || strings.Contains(cmdSegment, "-S") || strings.Contains(strings.ToLower(cmdSegment), "--split-string") {
				var stdinArg0 string
				var stdinPosArgs []string
				var stdinIsFish bool
				stdinArg0, stdinPosArgs, stdinIsFish = extractStdinShellPositionalArgsWithZero(cmdSegment, segPOSIX)
				if stdinArg0 != "" || len(stdinPosArgs) > 0 {
					hsExpSnapshot := append([]string(nil), hsPayloads...)
					seenHSExp := make(map[string]struct{}, len(hsPayloads))
					for _, p := range hsPayloads {
						seenHSExp[p] = struct{}{}
					}
					for _, hs := range hsExpSnapshot {
						if exp, ok := expandPositionalArgsForShell(hs, stdinArg0, stdinPosArgs, stdinIsFish); ok {
							if _, dup := seenHSExp[exp]; dup {
								continue
							}
							seenHSExp[exp] = struct{}{}
							hsPayloads = append(hsPayloads, exp)
						}
					}
				}
			}
			hsCWDs := append([]string(nil), activeCWDs...)
			for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
				var ov bool
				hsCWDs, ov = appendResolvedCWDs(hsCWDs, d, repoDir)
				if ov {
					return true
				}
			}
			scripts, inChdirs, inPOSIX := extractInlineShellCScripts(segment, segPOSIX)
			for _, d := range inChdirs {
				var ov bool
				hsCWDs, ov = appendResolvedCWDs(hsCWDs, d, repoDir)
				if ov {
					return true
				}
			}
			if _, ok := replacePSPipelineVars(segment, ""); ok {
				for _, hs := range hsPayloads {
					for _, sub := range []string{hs, strings.TrimSpace(hs), "'" + strings.ReplaceAll(strings.TrimSpace(hs), "'", "''") + "'"} {
						if replaced, ok := replacePSPipelineVars(segment, sub); ok {
							for _, wd := range hsCWDs {
								if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
									return true
								}
								for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
									if commandTouchesProtectedMode(blk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
										return true
									}
									if expBlk, ok := expandPSLocalVarAssignments(blk); ok && commandTouchesProtectedMode(expBlk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
										return true
									}
								}
							}
						}
					}
				}
			}
			if _, ok := replaceCatSubstitutions(segment, ""); ok {
				for _, hs := range hsPayloads {
					for _, sub := range []string{hs, strings.TrimSpace(hs), joinShellQuotedPOSIX([]string{strings.TrimSpace(hs)})} {
						if replaced, ok := replaceCatSubstitutions(segment, sub); ok {
							for _, wd := range hsCWDs {
								if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, segPOSIX, visited, evalCache) {
									return true
								}
							}
						}
					}
				}
			}
			for _, sc := range scripts {
				if _, ok := replacePSPipelineVars(sc, ""); ok {
					for _, hs := range hsPayloads {
						for _, sub := range []string{hs, strings.TrimSpace(hs), "'" + strings.ReplaceAll(strings.TrimSpace(hs), "'", "''") + "'"} {
							if replaced, ok := replacePSPipelineVars(sc, sub); ok {
								for _, wd := range hsCWDs {
									if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
										return true
									}
									for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
										if commandTouchesProtectedMode(blk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
											return true
										}
										if expBlk, ok := expandPSLocalVarAssignments(blk); ok && commandTouchesProtectedMode(expBlk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
											return true
										}
									}
								}
							}
						}
					}
				}
				if _, ok := replaceCatSubstitutions(sc, ""); ok {
					for _, hs := range hsPayloads {
						cands := []string{hs, strings.TrimSpace(hs), joinShellQuotedPOSIX([]string{strings.TrimSpace(hs)})}
						for _, cand := range cands {
							if replaced, ok := replaceCatSubstitutions(sc, cand); ok {
								for _, wd := range hsCWDs {
									if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
										return true
									}
								}
							}
						}
					}
				}
				for _, inSeg := range splitCommandSegmentsWithEscapes(sc, inPOSIX) {
					for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(inSeg, inPOSIX), inPOSIX)) {
						var ov bool
						hsCWDs, ov = appendResolvedCWDs(hsCWDs, d, repoDir)
						if ov {
							return true
						}
					}
				}
			}
			for _, hs := range hsPayloads {
				if hsIsShell || hsIsRuntime {
					for _, wd := range hsCWDs {
						if commandTouchesProtectedMode(hs, wd, repoDir, state, protected, depth+1, hsPOSIX, visited, evalCache) {
							return true
						}
						if cmdIdx >= 0 && cmdIdx < len(cmdArgTokens) && (isScriptRuntime(cmdArgTokens[cmdIdx]) || hsIsRuntime) {
							if scriptPayloadTouchesProtected(hs, []string{wd}, repoDir, state, protected, evalCache) {
								return true
							}
						}
					}
				}
				for _, xs := range inlineSinks {
					if evalXargsCand(xs.tokens, xs.cmdIdx, hs, hsCWDs, xs.posix, true, false) {
						return true
					}
				}
				if xOk {
					hsXPOSIX := hsPOSIX && !isPowerShellInterpreter(xTokens[xCmdIdx])
					if evalXargsCand(xTokens, xCmdIdx, hs, activeCWDs, hsXPOSIX, true, false) {
						return true
					}
				}
			}
		}

		outPS, outPSOv := extractOutputProcessSubPayloadsChecked(segment)
		if outPSOv {
			return true
		}
		for _, sink := range outPS {
			for _, wd := range activeCWDs {
				if commandTouchesProtectedMode(sink, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
					return true
				}
			}
			sinkCWDs := append([]string(nil), activeCWDs...)
			info := processSubIsSink(sink)
			for _, chdir := range info.chdirs {
				var chOv bool
				sinkCWDs, chOv = appendResolvedCWDs(sinkCWDs, chdir, repoDir)
				if chOv {
					return true
				}
			}
			catTargets := []string{sink}
			catSinkScripts, _, _ := extractInlineShellCScripts(sink, true)
			for _, sc := range catSinkScripts {
				if _, ok := replaceCatSubstitutions(sc, ""); ok {
					catTargets = append(catTargets, sc)
				}
			}
			psTargets := []string{sink}
			psSinkScripts, _, _ := extractInlineShellCScripts(sink, false)
			for _, sc := range psSinkScripts {
				if _, ok := replacePSPipelineVars(sc, ""); ok {
					psTargets = append(psTargets, sc)
				}
			}
			if !info.isExec && !info.hasRuntime && len(info.xargsTargets) == 0 && len(catTargets) == 0 && len(psTargets) == 0 {
				continue
			}
			sinkPOSIX := !info.hasPS
			rawSources := []string{replaceProcSubsWithPlaceholder(stripSegmentRedirectionsMode(segment, segPOSIX), " ")}
			if idx > 0 {
				rawSources = append(rawSources, segments[:idx]...)
			}
			rawSources = append(rawSources, extractHereStringPayloadsMode(segment, segPOSIX)...)
			for _, b := range bodies {
				if t := strings.TrimSpace(b.text); t != "" {
					rawSources = append(rawSources, t)
				}
			}
			rawSources = append(rawSources, inPSPayloads...)
			for _, inP := range inPSPayloads {
				inUps, _ := extractUpstreamScriptPayloadsWithEscapes([]string{inP}, true)
				rawSources = append(rawSources, inUps...)
			}
			cands := []string{}
			seenCand := make(map[string]struct{})
			addCand := func(c string) {
				c = strings.TrimSpace(c)
				if c == "" {
					return
				}
				if _, dup := seenCand[c]; dup {
					return
				}
				seenCand[c] = struct{}{}
				cands = append(cands, c)
			}
			for _, src := range rawSources {
				addCand(src)
				for _, tok := range tokenizeCommandLineWithEscapes(src, true) {
					addCand(tok)
				}
				args := tokenizeShellArgsWithEscapes(src, true)
				if len(args) > 1 {
					addCand(strings.Join(args[1:], " "))
					addCand(strings.Join(args[1:], "\n"))
				}
			}
			upPayloads, upOv := extractUpstreamScriptPayloadsWithEscapes(rawSources, true)
			if upOv {
				return true
			}
			for _, up := range upPayloads {
				addCand(up)
			}
			sinkHasDeleteAPI := info.hasRuntime && textHasScriptDeleteAPI(sink)
			sinkArg0, sinkPosArgs, sinkIsFish := extractStdinShellPositionalArgsWithZero(sink, true)
			for _, cand := range cands {
				for _, wd := range sinkCWDs {
					if info.isExec {
						if commandTouchesProtectedMode(cand, wd, repoDir, state, protected, depth+1, sinkPOSIX, visited, evalCache) {
							return true
						}
						if sinkArg0 != "" || len(sinkPosArgs) > 0 {
							if exp, ok := expandPositionalArgsForShell(cand, sinkArg0, sinkPosArgs, sinkIsFish); ok {
								if commandTouchesProtectedMode(exp, wd, repoDir, state, protected, depth+1, sinkPOSIX, visited, evalCache) {
									return true
								}
							}
						}
					}
					if info.hasRuntime {
						if scriptPayloadTouchesProtected(cand, []string{wd}, repoDir, state, protected, evalCache) {
							return true
						}
						if sinkHasDeleteAPI && stdinDataTouchesProtectedForDeleteScript(cand, []string{wd}, repoDir, state, protected, depth, visited, evalCache) {
							return true
						}
					}
				}
				ct := strings.TrimSpace(cand)
				for _, target := range catTargets {
					for _, sub := range []string{cand, ct, joinShellQuotedPOSIX([]string{ct})} {
						if replaced, ok := replaceCatSubstitutions(target, sub); ok {
							for _, wd := range sinkCWDs {
								if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
									return true
								}
							}
						}
					}
				}
				for _, target := range psTargets {
					for _, sub := range []string{cand, ct, "'" + strings.ReplaceAll(ct, "'", "''") + "'"} {
						if replaced, ok := replacePSPipelineVars(target, sub); ok {
							for _, wd := range sinkCWDs {
								if commandTouchesProtectedMode(replaced, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
									return true
								}
								for _, blk := range extractUnquotedBraceBlockPayloadsMode(replaced, false) {
									if commandTouchesProtectedMode(blk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
										return true
									}
								}
							}
						}
					}
				}
				for _, xt := range info.xargsTargets {
					if xt.cmdIdx >= 0 && xt.cmdIdx < len(xt.tokens) {
						xtPOSIX := sinkPOSIX && !isPowerShellInterpreter(xt.tokens[xt.cmdIdx])
						if evalXargsCand(xt.tokens, xt.cmdIdx, cand, sinkCWDs, xtPOSIX, true, info.hasRuntime) {
							return true
						}
					}
				}
			}
		}

		for _, sub := range extractFindExecSubcommands(cmdArgTokens) {
			subCmd := joinShellQuotedPOSIX(sub.tokens)
			execCWDs := append([]string(nil), activeCWDs...)
			lowSub := strings.ToLower(subCmd)
			rawDD := strings.Count(subCmd, "..") + strings.Count(lowSub, "split-path") + strings.Count(lowSub, ".parent") + strings.Count(lowSub, ".psparentpath") + strings.Count(lowSub, "dirname")
			if rawDD > 8 && (sub.execDir || strings.Contains(subCmd, "{}")) {
				return true
			}
			maxDD := rawDD
			if maxDD > 8 {
				maxDD = 8
			}
			if sub.execDir {
				for _, sp := range sub.searchPaths {
					var spOv bool
					execCWDs, spOv = appendResolvedCWDs(execCWDs, sp, repoDir)
					if spOv {
						return true
					}
				}
				if maxDD > 0 {
					roots := sub.searchPaths
					if len(roots) == 0 {
						roots = []string{"."}
					}
					for idxR, rsp := range roots {
						if idxR >= 4 {
							break
						}
						for lvl := 1; lvl <= maxDD; lvl++ {
							nested := strings.TrimRight(rsp, "\\/") + strings.Repeat("/__d", lvl)
							var nOv bool
							execCWDs, nOv = appendResolvedCWDs(execCWDs, nested, repoDir)
							if nOv {
								return true
							}
						}
					}
				}
			}
			for _, wd := range execCWDs {
				if commandTouchesProtectedMode(subCmd, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
					return true
				}
			}
			if strings.Contains(subCmd, "{}") {
				var reps []string
				if sub.execDir || len(sub.searchPaths) == 0 {
					reps = []string{"."}
				} else {
					for i, sp := range sub.searchPaths {
						if i >= 8 {
							break
						}
						reps = append(reps, sp)
					}
				}
				if !sub.execDir && maxDD > 0 {
					base := len(reps)
					if base > 4 {
						base = 4
					}
					for i := 0; i < base; i++ {
						for lvl := 1; lvl <= maxDD; lvl++ {
							if len(reps) >= 32 {
								break
							}
							reps = append(reps, strings.TrimRight(reps[i], "\\/")+strings.Repeat("/__d", lvl))
						}
					}
				}
				for _, rep := range reps {
					candCmd := strings.ReplaceAll(subCmd, "{}", joinShellQuotedPOSIX([]string{rep}))
					for _, wd := range execCWDs {
						if commandTouchesProtectedMode(candCmd, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
							return true
						}
					}
					if outerHasScriptRuntime(candCmd) && scriptPayloadTouchesProtected(candCmd, execCWDs, repoDir, state, protected, evalCache) {
						return true
					}
				}
			}
		}

		if len(activeCWDs) > 1 && strings.ContainsAny(segment, "$`<{") {
			recurseAddedCWDs := func(payload string, childPOSIX bool) bool {
				for _, base := range activeCWDs[1:] {
					if commandTouchesProtectedMode(payload, base, repoDir, state, protected, depth+1, childPOSIX, visited, evalCache) {
						return true
					}
				}
				return false
			}
			for _, p := range extractBacktickPayloadsSafe(segment) {
				if recurseAddedCWDs(p, true) {
					return true
				}
			}
			dollarParen, dpOv := collectDollarParenPayloadsCheckedMode(segment, segPOSIX)
			if dpOv {
				return true
			}
			for _, p := range dollarParen {
				if recurseAddedCWDs(p, true) {
					return true
				}
				if (!segPOSIX || strings.Contains(p, "@'") || strings.Contains(p, `@"`)) && recurseAddedCWDs(p, false) {
					return true
				}
			}
			psPayloads, psOv := extractProcessSubPayloadsChecked(segment)
			if psOv {
				return true
			}
			for _, p := range psPayloads {
				if recurseAddedCWDs(p, true) {
					return true
				}
			}
			// Brace-expanded blocks inherit every working directory still in
			// effect, and a `cd` inside one block propagates to the blocks that
			// follow it within the same segment.
			segBlockCWDs := append([]string(nil), activeCWDs...)
			for _, blk := range extractUnquotedBraceBlockPayloadsMode(segment, segPOSIX) {
				for _, wd := range segBlockCWDs {
					if commandTouchesProtectedMode(blk, wd, repoDir, state, protected, depth+1, segPOSIX, visited, evalCache) {
						return true
					}
				}
				for _, subSeg := range splitCommandSegmentsWithEscapes(blk, segPOSIX) {
					for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(subSeg, segPOSIX)) {
						var ov bool
						segBlockCWDs, ov = appendResolvedCWDs(segBlockCWDs, d, repoDir)
						if ov {
							return true
						}
					}
				}
			}
		}

		// Every token of this segment is evaluated against every working directory
		// still in effect, including each brace-expanded variant of the token.
		seenSegTok := make(map[string]struct{})
		for _, tok := range segTokens {
			if _, seen := seenSegTok[tok]; seen {
				continue
			}
			seenSegTok[tok] = struct{}{}
			variants := []string{tok}
			if allowSegBraces {
				expanded, overflow := expandBracesChecked(tok)
				if overflow {
					return true
				}
				variants = expanded
			}
			for _, variant := range variants {
				strictTok := variant
				if s, ok := stripFlagValuePrefix(strictTok); ok {
					strictTok = s
				}
				for _, base := range activeCWDs {
					if resolved, ok := evalCache.resolvePathToken(variant, base, repoDir); ok && evalCache.pathTouchesProtected(resolved, repoDir, state, protected, destructive, tokenStrictDelete(strictTok)) {
						return true
					}
					for _, cand := range stripFlagValueCandidates(variant) {
						if resolved, ok := evalCache.resolveBareOrPathToken(cand, base, repoDir); ok && evalCache.pathTouchesProtected(resolved, repoDir, state, protected, destructive, tokenStrictDelete(cand)) {
							return true
						}
					}
				}
			}
		}
		if wrapped && cmdIdx > 0 {
			shellWrapper, attachedPayloads := extractSudoSuShellPayloads(cmdArgTokens, cmdIdx)
			for _, ap := range attachedPayloads {
				if strings.TrimSpace(ap) != "" {
					if recurseMode(ap, segPOSIX) {
						return true
					}
				}
			}
			if shellWrapper {
				if cmdIdx < len(cmdArgTokens) {
					joined := strings.Join(cmdArgTokens[cmdIdx:], " ")
					if strings.ContainsAny(joined, " \t\r\n><|;&=(){}") {
						if recurseMode(joined, segPOSIX) {
							return true
						}
					}
				}
			}
		}
		seenArgTok := make(map[string]struct{})
		for i := 0; i < len(argTokens); i++ {
			rawTok := strings.TrimSpace(argTokens[i])
			var candTokens []string
			if !strings.HasPrefix(rawTok, "-") {
				candTokens = append(candTokens, rawTok)
			}
			candTokens = append(candTokens, stripFlagValueCandidates(rawTok)...)
			for _, tok := range candTokens {
				if tok == "" || strings.HasPrefix(tok, "-") {
					continue
				}
				if _, seen := seenArgTok[tok]; seen {
					continue
				}
				seenArgTok[tok] = struct{}{}
				if i >= cmdIdx && wrapped && strings.ContainsAny(tok, " \t\r\n><|;&=(){}") {
					if recurseMode(tok, segPOSIX) {
						return true
					}
					if checkBracePayloadProtected(tok, func(v string) bool { return recurseMode(v, segPOSIX) }) {
						return true
					}
				}
				variants := []string{tok}
				if allowSegBraces {
					expanded, overflow := expandBracesChecked(tok)
					if overflow {
						return true
					}
					variants = expanded
				}
				for _, variant := range variants {
					for _, base := range activeCWDs {
						if resolved, ok := evalCache.resolveBareOrPathToken(variant, base, repoDir); ok && evalCache.pathTouchesProtected(resolved, repoDir, state, protected, destructive, tokenStrictDelete(variant)) {
							return true
						}
						// Glued bare operands such as `node -e base` or `python -c base`
						// keep the path welded to punctuation; the pieces between those
						// delimiters are resolved too so the bare `base` cannot slip by.
						splitChars := ",(){}'\""
						if !strings.ContainsAny(variant, "/\\") {
							splitChars += "[]"
						}
						if strings.ContainsAny(variant, splitChars) {
							seenPieces := make(map[string]struct{})
							for _, piece := range strings.FieldsFunc(variant, func(r rune) bool { return strings.ContainsRune(splitChars, r) }) {
								piece = strings.TrimSpace(piece)
								if piece == "" {
									continue
								}
								if _, seen := seenPieces[piece]; seen {
									continue
								}
								seenPieces[piece] = struct{}{}
								if resolved, ok := evalCache.resolveBareOrPathToken(piece, base, repoDir); ok && evalCache.pathTouchesProtected(resolved, repoDir, state, protected, destructive, tokenStrictDelete(piece)) {
									return true
								}
							}
						}
					}
				}
			}
		}
		if cmdIdx < len(cmdArgTokens) {
			if spSynths, spChdirs, spOk := extractStartProcessSynthetic(cmdArgTokens[cmdIdx:]); spOk {
				spCWDs := append([]string(nil), activeCWDs...)
				for _, d := range spChdirs {
					var ov bool
					spCWDs, ov = appendResolvedCWDs(spCWDs, d, repoDir)
					if ov {
						return true
					}
					activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				for _, synth := range spSynths {
					for _, baseCWD := range spCWDs {
						if commandTouchesProtectedMode(synth, baseCWD, repoDir, state, protected, depth+1, false, visited, evalCache) {
							return true
						}
						if commandTouchesProtectedMode(synth, baseCWD, repoDir, state, protected, depth+1, segPOSIX, visited, evalCache) {
							return true
						}
					}
				}
			}
		}
		if strings.Contains(strings.ToLower(segment), "scriptblock]::create") {
			for _, sb := range append(extractNestedQuotedStrings(segment), extractPSHereStringBodies(segment)...) {
				for _, wd := range activeCWDs {
					if commandTouchesProtectedMode(sb, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
						return true
					}
				}
				// A scriptblock body can itself change the working directory, so
				// its `cd` targets are folded into the tracked CWD set instead of
				// being discarded along with the quoted payload.
				for _, sbSeg := range splitCommandSegmentsWithEscapes(sb, false) {
					for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(sbSeg, false)) {
						var ov bool
						activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
						if ov {
							return true
						}
					}
				}
			}
		}
		// Quoted payloads are only re-analysed as commands when a real shell
		// interpreter is involved, so `echo "cd .."` stays inert while
		// `sh -c "cd .. && rm -rf base"` is still caught.
		if cmdIdx < len(cmdArgTokens) && isShellInterpreter(cmdArgTokens[cmdIdx]) {
			interpPOSIX := segPOSIX || isPOSIXEscapeInterpreter(cmdArgTokens[cmdIdx])
			if isPowerShellInterpreter(cmdArgTokens[cmdIdx]) {
				interpPOSIX = false
			}
			interpCWDs := append([]string(nil), activeCWDs...)
			for _, sd := range extractShellSinkChdirs(segment, segPOSIX) {
				var ov bool
				interpCWDs, ov = appendResolvedCWDs(interpCWDs, sd, repoDir)
				if ov {
					return true
				}
			}
			recurseInterp := func(payload string) bool {
				for _, wd := range interpCWDs {
					if commandTouchesProtectedMode(payload, wd, repoDir, state, protected, depth+1, interpPOSIX, visited, evalCache) {
						return true
					}
				}
				if interpPOSIX && strings.Contains(payload, ":\\") {
					for _, wd := range interpCWDs {
						if commandTouchesProtectedMode(payload, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
							return true
						}
					}
				}
				return false
			}
			psPayloads, psOv := extractProcessSubPayloadsChecked(expandedSeg)
			if psOv {
				return true
			}
			for _, ps := range psPayloads {
				innerSegs := splitCommandSegmentsWithEscapes(ps, true)
				cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
				if candOv {
					return true
				}
				for _, cand := range cands {
					if recursePOSIX(cand) {
						return true
					}
				}
			}
			evalArgs := cmdArgTokens[cmdIdx+1:]
			if checkSpaceJoinedInterpArgs(cmdArgTokens[cmdIdx], evalArgs, recurseInterp, func(dirs []string) bool {
				for _, d := range dirs {
					var ov bool
					activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				return false
			}) {
				return true
			}
			for _, tok := range evalArgs {
				t := strings.TrimSpace(tok)
				if t == "" {
					continue
				}
				if !isPowerShellInterpreter(cmdArgTokens[cmdIdx]) {
					lt := strings.ToLower(t)
					if strings.HasPrefix(lt, "--command=") || strings.HasPrefix(lt, "--init-command=") {
						if eq := strings.IndexByte(t, '='); eq >= 0 && recurseInterp(t[eq+1:]) {
							return true
						}
					}
					if strings.TrimSuffix(pathBaseLower(cmdArgTokens[cmdIdx]), ".exe") == "fish" {
						if script, _, ok := extractFishBundledScript(t); ok && recurseInterp(script) {
							return true
						}
					}
				}
				if !strings.ContainsAny(t, " \t\r\n><|;&=(){}") {
					continue
				}
				if recurseInterp(t) {
					return true
				}
				if checkBracePayloadProtected(t, recurseInterp) {
					return true
				}
				for _, nested := range extractNestedQuotedStrings(t) {
					if recurseInterp(nested) {
						return true
					}
				}
				psPayloads, psOv := extractProcessSubPayloadsChecked(t)
				if psOv {
					return true
				}
				for _, ps := range psPayloads {
					innerSegs := splitCommandSegmentsWithEscapes(ps, true)
					cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
					if candOv {
						return true
					}
					for _, cand := range cands {
						if recursePOSIX(cand) {
							return true
						}
					}
				}
			}
			inScripts, _, inPOSIX := extractInlineShellCScripts(segment, segPOSIX)
			scriptDestr := false
			scriptStrictDel := false
			scQueue := append([]string(nil), inScripts...)
			for qi := 0; qi < len(scQueue) && qi < 16; qi++ {
				sc := scQueue[qi]
				for _, scSeg := range splitCommandSegmentsWithEscapes(sc, inPOSIX) {
					scToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(scSeg, inPOSIX), inPOSIX)
					scStrictDel := segmentHasRecursiveDelete(scSeg, scToks) || tokensHasCommand(scToks, destructiveCommands)
					scDestr := scStrictDel || tokensHasCommand(scToks, deleteCommands)
					if scStrictDel {
						scriptStrictDel = true
					}
					if scDestr {
						scriptDestr = true
					}
					scCmdIdx, _, _ := scanWrapperPrefix(scToks)
					if scCmdIdx >= 0 && scCmdIdx < len(scToks) {
						scBase := normalizeCmdBase(scToks[scCmdIdx])
						if isShellInterpreter(scToks[scCmdIdx]) {
							nestedScripts, _, _ := extractInlineShellCScripts(scSeg, inPOSIX)
							for _, ns := range nestedScripts {
								if len(scQueue) >= 16 {
									break
								}
								scQueue = append(scQueue, ns)
							}
							if scBase == "eval" {
								for _, ns := range extractNestedQuotedStrings(scSeg) {
									if len(scQueue) >= 16 {
										break
									}
									scQueue = append(scQueue, ns)
								}
							}
						} else if scBase == "eval" {
							for _, ns := range extractNestedQuotedStrings(scSeg) {
								if len(scQueue) >= 16 {
									break
								}
								scQueue = append(scQueue, ns)
							}
						}
					}
				}
			}
			if scriptDestr || scriptStrictDel {
				cmdVerb := "rm"
				if scriptStrictDel {
					cmdVerb = "rm -rf"
				}
				sawDashDash := false
				for _, arg := range evalArgs {
					t := strings.TrimSpace(arg)
					if t == "" {
						continue
					}
					if !sawDashDash && strings.HasPrefix(t, "-") {
						if t == "--" {
							sawDashDash = true
						}
						continue
					}
					isScript := false
					for _, sc := range inScripts {
						if sc == t {
							isScript = true
							break
						}
					}
					if isScript {
						continue
					}
					synth := cmdVerb + " " + joinShellQuotedPOSIX([]string{arg})
					for _, wd := range interpCWDs {
						if commandTouchesProtectedMode(synth, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
							return true
						}
					}
				}
			}
			for pos := 0; pos < len(evalArgs); pos++ {
				t := strings.TrimSpace(evalArgs[pos])
				if t == "" {
					continue
				}
				isScriptArg := false
				for _, sc := range inScripts {
					if sc == t {
						isScriptArg = true
						break
					}
				}
				if isScriptArg {
					continue
				}
				ab := normalizeCmdBase(t)
				_, isDestr := destructiveCommands[ab]
				_, isDel := deleteCommands[ab]
				if !isDestr && !isDel && ab != "find" && ab != "xargs" && !isShellInterpreter(t) && !isScriptRuntime(t) {
					continue
				}
				subCmd := joinShellQuotedPOSIX(evalArgs[pos:])
				for _, wd := range interpCWDs {
					if commandTouchesProtectedMode(subCmd, wd, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
						return true
					}
				}
				if idx > 0 && ab == "xargs" {
					for _, prev := range segments[:idx] {
						for _, wd := range interpCWDs {
							if commandTouchesProtectedMode(prev+" | "+subCmd, wd, repoDir, state, protected, depth+1, true, visited, evalCache) {
								return true
							}
						}
					}
				}
			}
			isFish := cmdIdx >= 0 && cmdIdx < len(cmdArgTokens) && pathBaseLower(cmdArgTokens[cmdIdx]) == "fish"
			arg0, posArgs := extractPositionalArgsForShell(evalArgs, inScripts, isFish)
			if !isFish && arg0 == "" && cmdIdx > 0 {
				arg0 = extractWrapperArgv0(cmdArgTokens[:cmdIdx])
			}
			if arg0 != "" || len(posArgs) > 0 {
				for _, sc := range inScripts {
					if expanded, ok := expandPositionalArgsForShell(sc, arg0, posArgs, isFish); ok {
						for _, wd := range interpCWDs {
							if commandTouchesProtectedMode(expanded, wd, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
								return true
							}
						}
					}
				}
			}
			for _, sc := range inScripts {
				for _, wd := range interpCWDs {
					if commandTouchesProtectedMode(sc, wd, repoDir, state, protected, depth+1, inPOSIX, visited, evalCache) {
						return true
					}
				}
			}
		}
		// Independent Windows argv check: tokenize the raw segment with Windows
		// argv rules so backslash-quoted payloads and wrapper prefixes are seen
		// even when the POSIX tokenizer did not surface a shell interpreter.
		if strings.ContainsRune(cmdSegment, '\\') {
			winArgv := tokenizeWinArgv(cmdSegment)
			sameTokens := func(a, b []string) bool {
				if len(a) != len(b) {
					return false
				}
				for i := range a {
					if a[i] != b[i] {
						return false
					}
				}
				return true
			}
			if len(winArgv) > 0 && !sameTokens(winArgv, cmdArgTokens) {
				winCmdIdx, winWrappers, winChdirs := scanWrapperPrefix(winArgv)
				for _, wd := range winChdirs {
					var overflow bool
					activeCWDs, overflow = appendResolvedCWDs(activeCWDs, wd, repoDir)
					if overflow {
						return true
					}
				}
				addCWDs := func(dirs []string) bool {
					for _, d := range dirs {
						var ov bool
						activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
						if ov {
							return true
						}
					}
					return false
				}
				for _, payload := range extractFlockCommandPayloads(winArgv) {
					if recurseMode(payload, true) {
						return true
					}
				}
				if winCmdIdx < len(winArgv) {
					if spSynths, spChdirs, spOk := extractStartProcessSynthetic(winArgv[winCmdIdx:]); spOk {
						spCWDs := activeCWDs
						for _, d := range spChdirs {
							var ov bool
							spCWDs, ov = appendResolvedCWDs(spCWDs, d, repoDir)
							if ov {
								return true
							}
							activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
							if ov {
								return true
							}
						}
						for _, synth := range spSynths {
							for _, baseCWD := range spCWDs {
								if commandTouchesProtectedMode(synth, baseCWD, repoDir, state, protected, depth+1, false, visited, evalCache) {
									return true
								}
								if commandTouchesProtectedMode(synth, baseCWD, repoDir, state, protected, depth+1, segPOSIX, visited, evalCache) {
									return true
								}
							}
						}
					}
				}
				if winCmdIdx < len(winArgv) && isShellInterpreter(winArgv[winCmdIdx]) {
					wPOSIX := segPOSIX || isPOSIXEscapeInterpreter(winArgv[winCmdIdx])
					if isPowerShellInterpreter(winArgv[winCmdIdx]) {
						wPOSIX = false
					}
					if checkSpaceJoinedInterpArgs(winArgv[winCmdIdx], winArgv[winCmdIdx+1:], func(p string) bool { return recurseMode(p, wPOSIX) }, addCWDs) {
						return true
					}
					if len(winArgv[winCmdIdx+1:]) >= 2 {
						if recurseMode(strings.Join(winArgv[winCmdIdx+1:], "\n"), wPOSIX) {
							return true
						}
					}
					for _, wt := range winArgv[winCmdIdx+1:] {
						if recurseMode(wt, wPOSIX) {
							return true
						}
						if strings.ContainsAny(wt, " \t\r\n><|;&=(){}") {
							for _, wtok := range tokenizeCommandLineWithEscapes(wt, wPOSIX) {
								if recurseMode(wtok, wPOSIX) {
									return true
								}
							}
							for _, nested := range extractNestedQuotedStrings(wt) {
								if recurseMode(nested, wPOSIX) {
									return true
								}
							}
						}
					}
				}
				if (len(winWrappers) > 0 || hasWrapperPrefix(winArgv, winCmdIdx)) && winCmdIdx < len(winArgv) {
					for k, wt := range winArgv {
						if !isShellInterpreter(wt) {
							continue
						}
						wPOSIX := segPOSIX || isPOSIXEscapeInterpreter(wt)
						if isPowerShellInterpreter(wt) {
							wPOSIX = false
						}
						if checkSpaceJoinedInterpArgs(wt, winArgv[k+1:], func(p string) bool { return recurseMode(p, wPOSIX) }, addCWDs) {
							return true
						}
						if len(winArgv[k+1:]) >= 2 {
							if recurseMode(strings.Join(winArgv[k+1:], "\n"), wPOSIX) {
								return true
							}
						}
						for _, warg := range winArgv[k+1:] {
							if recurseMode(warg, wPOSIX) {
								return true
							}
							if strings.ContainsAny(warg, " \t\r\n><|;&=(){}") {
								for _, wtok := range tokenizeCommandLineWithEscapes(warg, wPOSIX) {
									if recurseMode(wtok, wPOSIX) {
										return true
									}
								}
								for _, nested := range extractNestedQuotedStrings(warg) {
									if recurseMode(nested, wPOSIX) {
										return true
									}
								}
							}
						}
					}
					for _, wt := range winArgv[winCmdIdx:] {
						wtTrim := strings.TrimSpace(wt)
						if stripped, ok := stripFlagValuePrefix(wtTrim); ok {
							wtTrim = stripped
						}
						var wtCands []string
						if wtTrim != "" && !strings.HasPrefix(wtTrim, "-") {
							wtCands = append(wtCands, wtTrim)
						}
						wtCands = append(wtCands, stripFlagValueCandidates(wtTrim)...)
						for _, wtCand := range wtCands {
							for _, baseCWD := range activeCWDs {
								if resolved, ok := evalCache.resolveBareOrPathToken(wtCand, baseCWD, repoDir); ok && evalCache.pathTouchesProtected(resolved, repoDir, state, protected, destructive, tokenStrictDelete(wtCand)) {
									return true
								}
							}
						}
					}
				}
			}
		}
		// Wrapper segments (`timeout 10 sh -c ...`, `nice -n 10 sh -c ...`,
		// `chroot / sh -c ...`, `env --unset FOO sh -c ...`) hide the interpreter
		// behind option flags, so scan the whole segment for it.
		if wrapped {
			addCWDs := func(dirs []string) bool {
				for _, d := range dirs {
					var ov bool
					activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
					if ov {
						return true
					}
				}
				return false
			}
			for k, tok := range cmdArgTokens {
				if !isShellInterpreter(tok) {
					continue
				}
				interpPOSIX := segPOSIX || isPOSIXEscapeInterpreter(tok)
				if isPowerShellInterpreter(tok) {
					interpPOSIX = false
				}
				recurseInterp := func(payload string) bool {
					if recurseMode(payload, interpPOSIX) {
						return true
					}
					if interpPOSIX && strings.Contains(payload, ":\\") {
						for _, wd := range activeCWDs {
							if commandTouchesProtectedMode(payload, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
								return true
							}
						}
					}
					return false
				}
				psPayloads, psOv := extractProcessSubPayloadsChecked(expandedSeg)
				if psOv {
					return true
				}
				for _, ps := range psPayloads {
					innerSegs := splitCommandSegmentsWithEscapes(ps, true)
					cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
					if candOv {
						return true
					}
					for _, cand := range cands {
						if recursePOSIX(cand) {
							return true
						}
					}
				}
				if spSynths, spChdirs, spOk := extractStartProcessSynthetic(cmdArgTokens[k:]); spOk {
					spCWDs := append([]string(nil), activeCWDs...)
					for _, d := range spChdirs {
						var ov bool
						spCWDs, ov = appendResolvedCWDs(spCWDs, d, repoDir)
						if ov {
							return true
						}
						activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
						if ov {
							return true
						}
					}
					for _, synth := range spSynths {
						for _, baseCWD := range spCWDs {
							if commandTouchesProtectedMode(synth, baseCWD, repoDir, state, protected, depth+1, false, visited, evalCache) {
								return true
							}
							if commandTouchesProtectedMode(synth, baseCWD, repoDir, state, protected, depth+1, interpPOSIX, visited, evalCache) {
								return true
							}
						}
					}
				}
				evalArgs := cmdArgTokens[k+1:]
				if checkSpaceJoinedInterpArgs(tok, evalArgs, recurseInterp, addCWDs) {
					return true
				}
				subScripts, subChdirs, _ := extractInlineShellCScripts(joinShellQuotedPOSIX(cmdArgTokens[k:]), interpPOSIX)
				if addCWDs(subChdirs) {
					return true
				}
				isFish := pathBaseLower(tok) == "fish"
				arg0, posArgs := extractPositionalArgsForShell(evalArgs, subScripts, isFish)
				if !isFish && arg0 == "" {
					arg0 = extractWrapperArgv0(cmdArgTokens[:k])
				}
				if arg0 != "" || len(posArgs) > 0 {
					for _, sc := range subScripts {
						if expanded, ok := expandPositionalArgsForShell(sc, arg0, posArgs, isFish); ok {
							if recurseInterp(expanded) {
								return true
							}
						}
					}
				}
				for _, arg := range evalArgs {
					a := strings.TrimSpace(arg)
					if a == "" || !strings.ContainsAny(a, " \t\r\n><|;&=(){}") {
						continue
					}
					if recurseInterp(a) {
						return true
					}
					if checkBracePayloadProtected(a, recurseInterp) {
						return true
					}
					for _, nested := range extractNestedQuotedStrings(a) {
						if recurseInterp(nested) {
							return true
						}
					}
					psPayloads, psOv := extractProcessSubPayloadsChecked(a)
					if psOv {
						return true
					}
					for _, ps := range psPayloads {
						innerSegs := splitCommandSegmentsWithEscapes(ps, true)
						cands, candOv := extractUpstreamScriptPayloadsWithEscapes(innerSegs, true)
						if candOv {
							return true
						}
						for _, cand := range cands {
							if recursePOSIX(cand) {
								return true
							}
						}
					}
				}
			}
		}
		c := normalizeForCompare(segment)
		normPluginsRoot := normalizeForCompare(agentsDirName + "/" + pluginsDirName)
		for _, p := range protected {
			if p == "" {
				continue
			}
			np := normalizeForCompare(p)
			// Never substring-match the plugins root so sibling non-pcapsule plugins stay allowed.
			if strings.HasSuffix(np, "/"+agentsDirName+"/"+pluginsDirName) {
				if strings.Contains(c, normPluginsRoot+"/"+pluginPrefix) {
					return true
				}
				continue
			}
			offset := 0
			for {
				sub := strings.Index(c[offset:], np)
				if sub < 0 {
					break
				}
				idx := offset + sub
				after := idx + len(np)
				if after >= len(c) || isPathBoundaryRune(rune(c[after])) {
					return true
				}
				offset = idx + 1
			}
		}
		// Track directory-change commands per segment. Relative targets are expanded
		// against EVERY working directory still in effect and appended to the set;
		// earlier entries are never overwritten or removed.
		if !segPOSIX && strings.ContainsRune(segment, '(') {
			for _, pDir := range extractPSParenChdirs(segment) {
				var overflow bool
				activeCWDs, overflow = appendResolvedCWDs(activeCWDs, pDir, repoDir)
				if overflow {
					return true
				}
			}
		}
		if cmdIdx < len(cmdArgTokens) {
			rawCmd := strings.Trim(strings.TrimSpace(cmdArgTokens[cmdIdx]), " \t\r\n`\"'")
			rawCmdNoAt := strings.TrimLeft(rawCmd, "@")
			lowerRaw := strings.ToLower(rawCmdNoAt)
			base := ""
			attachedDir := ""
			// Attached targets keep the directory glued to the command name
			// (`cd..`, `cd.\sub`, `cd\Windows`, `cd/foo`, `chdir..`, `pushd\Windows`),
			// so the remainder after the command name is inspected separately.
			attachedRest := ""
			for _, cand := range []string{"chdir", "pushd", "cd"} {
				if len(rawCmdNoAt) > len(cand) && strings.EqualFold(rawCmdNoAt[:len(cand)], cand) {
					attachedRest = rawCmdNoAt[len(cand):]
					break
				}
			}
			attachedRel := attachedRest != "" &&
				(attachedRest[0] == '.' || attachedRest[0] == '\\' || attachedRest[0] == '/') &&
				(len(attachedRest) == 1 || attachedRest[1] == '.' || attachedRest[1] == '\\' || attachedRest[1] == '/')
			attachedRoot := attachedRest != "" &&
				(attachedRest[0] == '\\' || attachedRest[0] == '/') &&
				!(attachedRest[0] == '/' && (strings.EqualFold(attachedRest, "/d") ||
					strings.HasPrefix(strings.ToLower(attachedRest), "/d:") ||
					strings.HasPrefix(strings.ToLower(attachedRest), "/d=")))
			switch {
			case lowerRaw == "cd/d" || lowerRaw == "chdir/d":
				base = "cd"
			case strings.HasPrefix(lowerRaw, "cd/d:") || strings.HasPrefix(lowerRaw, "cd/d="):
				attachedDir = strings.TrimSpace(rawCmdNoAt[5:])
				base = "cd"
			case strings.HasPrefix(lowerRaw, "chdir/d:") || strings.HasPrefix(lowerRaw, "chdir/d="):
				attachedDir = strings.TrimSpace(rawCmdNoAt[8:])
				base = "cd"
			case strings.HasPrefix(lowerRaw, "cd/d") && len(rawCmdNoAt) > 4:
				attachedDir = strings.TrimSpace(rawCmdNoAt[4:])
				base = "cd"
			case strings.HasPrefix(lowerRaw, "chdir/d") && len(rawCmdNoAt) > 7:
				attachedDir = strings.TrimSpace(rawCmdNoAt[7:])
				base = "cd"
			case attachedRel:
				attachedDir = strings.TrimSpace(attachedRest)
				base = "cd"
			case attachedRoot:
				attachedDir = strings.TrimSpace(attachedRest)
				base = "cd"
			default:
				base = normalizeCmdBase(cmdArgTokens[cmdIdx])
			}
			if base == "cd" || base == "pushd" || base == "chdir" || base == "set-location" || base == "push-location" || base == "sl" {
				dir := ""
				var dirs []string
				if attachedDir != "" {
					if trimmedAttached := strings.Trim(attachedDir, " \t\r\n`\"'"); trimmedAttached != "" {
						dirs = append(dirs, trimmedAttached)
					}
				}
				hadDashS := false
				argsAfter := cmdArgTokens[cmdIdx+1:]
				splitPathDepth := 0
				inParenArg := false
				for idx := 0; idx < len(argsAfter); idx++ {
					t := strings.TrimSpace(argsAfter[idx])
					if t == "" {
						continue
					}
					lower := strings.ToLower(t)
					// PowerShell `-Path:<dir>`, `-Path=<dir>`, `-pa:<dir>`, `-pa=<dir>`,
					// `-LiteralPath:<dir>`, `-LiteralPath=<dir>`, `-lit:<dir>`, `-lp:<dir>`
					// and `-pspath:<dir>` (plus their unambiguous prefixes) carry the
					// target inline, so they must be handled before generic `-*` flags
					// are skipped.
					if sep := strings.IndexAny(lower, ":="); sep >= 0 {
						flagName := lower[:sep]
						if (len(flagName) >= 3 && (strings.HasPrefix("-path", flagName) ||
							strings.HasPrefix("-literalpath", flagName) ||
							strings.HasPrefix("-pspath", flagName))) || flagName == "-lp" {
							val := strings.Trim(strings.TrimSpace(t[sep+1:]), "\"'")
							if val != "" {
								dirs = append(dirs, val)
							}
							continue
						}
					}
					// `-s` is only the `-StackName` abbreviation for the explicit
					// PowerShell cmdlets. POSIX/zsh `cd -s <dir>` must keep `<dir>`
					// as the target instead of skipping it as a flag value.
					if (base == "push-location" || base == "set-location" || base == "sl") &&
						(lower == "-sn" || (len(lower) >= 2 && strings.HasPrefix("-stackname", lower))) {
						idx++
						continue
					}
					if (base == "cd" || base == "chdir" || base == "pushd") &&
						(lower == "-sn" || (len(lower) >= 3 && strings.HasPrefix("-stackname", lower))) {
						idx++
						continue
					}
					if (base == "cd" || base == "chdir" || base == "pushd") && lower == "-s" {
						hadDashS = true
						continue
					}
					// PowerShell common value-taking parameters consume the next token
					// as their value, so that value must not be mistaken for a target.
					if !strings.ContainsAny(lower, ":=") &&
						(lower == "-ea" || lower == "-ev" || lower == "-wa" || lower == "-wv" ||
							lower == "-ia" || lower == "-iv" || lower == "-ov" || lower == "-ob" ||
							lower == "-pv" || lower == "-prog" ||
							(len(lower) >= 3 && (strings.HasPrefix("-erroraction", lower) ||
								strings.HasPrefix("-errorvariable", lower) ||
								strings.HasPrefix("-warningaction", lower) ||
								strings.HasPrefix("-warningvariable", lower) ||
								strings.HasPrefix("-informationaction", lower) ||
								strings.HasPrefix("-informationvariable", lower) ||
								strings.HasPrefix("-outvariable", lower) ||
								strings.HasPrefix("-outbuffer", lower) ||
								strings.HasPrefix("-pipelinevariable", lower) ||
								strings.HasPrefix("-progressaction", lower)))) {
						idx++
						continue
					}
					if strings.HasPrefix(t, "(") || strings.HasPrefix(t, "$(") {
						if expr, endIdx := extractPSDirExpr(argsAfter, idx); expr != "" {
							dirs = append(dirs, expr)
							idx = endIdx
							continue
						}
					}
					if t == "(" {
						inParenArg = true
						continue
					}
					subCmd := normalizeCmdBase(strings.TrimRight(strings.TrimLeft(t, "($@"), ")"))
					if subCmd == "split-path" {
						splitPathDepth++
						continue
					}
					if inParenArg && (subCmd == "echo" || subCmd == "write-output") {
						continue
					}
					if lower == "--" || strings.HasPrefix(lower, "-") || strings.EqualFold(t, "/d") ||
						lower == "-p" || lower == "-l" || lower == "-e" || lower == "-@" || lower == "-path" ||
						lower == "-pa" || lower == "-literalpath" || lower == "-lit" ||
						isPSPathCmdletWrapper(t) {
						continue
					}
					for idx+1 < len(argsAfter) {
						next := strings.ToLower(strings.TrimSpace(argsAfter[idx+1]))
						if next == ".parent" || next == ".psparentpath" || next == ".directoryname" ||
							next == ".directory" || next == ".fullname" || next == ".path" ||
							next == ".pspath" || next == ".providerpath" {
							t += strings.TrimSpace(argsAfter[idx+1])
							idx++
							continue
						}
						break
					}
					cleaned := cleanChdirDirToken(t)
					if cleaned == "" {
						continue
					}
					locBase := normalizeCmdBase(strings.TrimLeft(t, "($@"))
					if locBase == "get-location" || locBase == "gl" || locBase == "pwd" {
						cleaned = "."
					}
					if splitPathDepth > 0 && cleaned != "" {
						cleaned = psStepParent(cleaned, splitPathDepth)
					}
					if inParenArg {
						dirs = append(dirs, cleaned)
						continue
					}
					if hadDashS {
						dirs = append(dirs, cleaned)
						if len(dirs) >= 2 {
							break
						}
						continue
					}
					dir = cleaned
					break
				}
				if len(dirs) > 0 || dir != "" {
					if dir != "" {
						dirs = append(dirs, dir)
					}
					for _, d := range dirs {
						var overflow bool
						activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
						if overflow {
							return true
						}
					}
				} else {
					// Zero-argument POSIX `cd` returns to the user home directory.
					// When the command is fed from a pipeline, prefer the directories
					// produced by the piped inputs and only fall back to the home
					// directory when no piped input yields one.
					if idx > 0 {
						pipeDirs := extractPSPipeSourceInputs(segments[:idx])
						if len(pipeDirs) > 0 {
							for _, d := range pipeDirs {
								var overflow bool
								activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
								if overflow {
									return true
								}
							}
							continue
						}
					}
					var overflow bool
					activeCWDs, overflow = addCWD(activeCWDs, expandHome("~"))
					if overflow {
						return true
					}
					continue
				}
			} else if base == "cd.." {
				var overflow bool
				activeCWDs, overflow = appendResolvedCWDs(activeCWDs, "..", repoDir)
				if overflow {
					return true
				}
			} else if base == "eval" {
				for _, d := range extractShellSinkChdirs(segment, segPOSIX) {
					var overflow bool
					activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
					if overflow {
						return true
					}
				}
			}
			if (!segPOSIX || segmentTargetsPowerShell(segment)) && !isShellInterpreter(cmdArgTokens[cmdIdx]) && base != "start-process" && base != "saps" && base != "start-job" && base != "sajb" && base != "start-threadjob" {
				var pipeInputs []string
				if idx > 0 {
					pipeInputs = extractPSPipeSourceInputs(segments[:idx])
				}
				braceSrc := segment
				if !segPOSIX && strings.ContainsRune(segment, '{') {
					if coalesced := coalesceOpenBracePrevSegs(segments[idx:]); len(coalesced) > 0 && coalesced[0] != "" {
						braceSrc = coalesced[0]
					}
				}
				for _, blk := range extractUnquotedBraceBlockPayloadsMode(braceSrc, false) {
					for _, cand := range pipeInputs {
						if replaced, ok := replacePSPipelineVars(blk, cand); ok {
							for _, rSeg := range splitCommandSegmentsWithEscapes(replaced, false) {
								for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(rSeg, false)) {
									var overflow bool
									activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
									if overflow {
										return true
									}
								}
							}
							if expBlk, ok := expandPSLocalVarAssignments(replaced); ok {
								for _, wd := range activeCWDs {
									if commandTouchesProtectedMode(expBlk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
										return true
									}
								}
								for _, rSeg := range splitCommandSegmentsWithEscapes(expBlk, false) {
									for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(rSeg, false)) {
										var overflow bool
										activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
										if overflow {
											return true
										}
									}
								}
							}
						}
					}
					for _, bSeg := range splitCommandSegmentsWithEscapes(blk, false) {
						for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(bSeg, false)) {
							var overflow bool
							activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
							if overflow {
								return true
							}
						}
					}
					if expBlk, ok := expandPSLocalVarAssignments(blk); ok {
						for _, wd := range activeCWDs {
							if commandTouchesProtectedMode(expBlk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
								return true
							}
						}
						for _, bSeg := range splitCommandSegmentsWithEscapes(expBlk, false) {
							for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(bSeg, false)) {
								var overflow bool
								activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
								if overflow {
									return true
								}
							}
						}
					}
				}
				for _, tail := range extractUnclosedBraceTails(braceSrc) {
					for _, cand := range pipeInputs {
						if replaced, ok := replacePSPipelineVars(tail, cand); ok {
							for _, rSeg := range splitCommandSegmentsWithEscapes(replaced, false) {
								for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(rSeg, false)) {
									var overflow bool
									activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
									if overflow {
										return true
									}
								}
							}
							if expBlk, ok := expandPSLocalVarAssignments(replaced); ok {
								for _, wd := range activeCWDs {
									if commandTouchesProtectedMode(expBlk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
										return true
									}
								}
								for _, rSeg := range splitCommandSegmentsWithEscapes(expBlk, false) {
									for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(rSeg, false)) {
										var overflow bool
										activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
										if overflow {
											return true
										}
									}
								}
							}
						}
					}
					for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(tail, false)) {
						var overflow bool
						activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
						if overflow {
							return true
						}
					}
					if expBlk, ok := expandPSLocalVarAssignments(tail); ok {
						for _, wd := range activeCWDs {
							if commandTouchesProtectedMode(expBlk, wd, repoDir, state, protected, depth+1, false, visited, evalCache) {
								return true
							}
						}
						for _, eSeg := range splitCommandSegmentsWithEscapes(expBlk, false) {
							for _, d := range extractChdirDirsFromTokens(tokenizeShellArgsWithEscapes(eSeg, false)) {
								var overflow bool
								activeCWDs, overflow = appendResolvedCWDs(activeCWDs, d, repoDir)
								if overflow {
									return true
								}
							}
						}
					}
				}
			}
		}
		segHS := extractHereStringPayloadsMode(segment, segPOSIX)
		if len(inPSPayloads) > 0 || len(segHS) > 0 || len(bodies) > 0 {
			srcSeg := stripPSBlockWrapper(stripSegmentRedirectionsMode(replaceProcSubsWithPlaceholder(expandedSeg, " "), segPOSIX), prevOpenBraces > 0)
			srcToks := tokenizeShellArgsWithEscapes(srcSeg, segPOSIX)
			aIdx, srcWrappers, _ := scanWrapperPrefix(srcToks)
			isSourceCmd := srcWrappers["."] || (aIdx >= 0 && aIdx < len(srcToks) && (normalizeCmdBase(srcToks[aIdx]) == "source" || normalizeCmdBase(srcToks[aIdx]) == "."))
			if isSourceCmd {
				var cands []string
				for _, inP := range inPSPayloads {
					cands = append(cands, inP)
					cands = append(cands, extractHereStringPayloadsMode(inP, true)...)
					if ups, upOv := extractUpstreamScriptPayloadsWithEscapes([]string{inP}, true); upOv {
						return true
					} else if len(ups) > 0 {
						cands = append(cands, ups...)
					}
				}
				cands = append(cands, segHS...)
				for _, b := range bodies {
					if bt := strings.TrimSpace(b.text); bt != "" {
						cands = append(cands, bt)
					}
				}
				for _, cand := range cands {
					candList := []string{cand}
					if exp, ok := expandInlineCommandSubs(cand); ok && exp != cand {
						candList = append(candList, exp)
					}
					for _, candItem := range candList {
						for _, inSeg := range splitCommandSegmentsWithEscapes(candItem, true) {
							inToks := tokenizeShellArgsWithEscapes(stripSegmentRedirectionsMode(inSeg, true), true)
							for _, d := range extractChdirDirsFromTokens(inToks) {
								var ov bool
								activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
								if ov {
									return true
								}
							}
							for _, d := range extractShellSinkChdirs(inSeg, true) {
								var ov bool
								activeCWDs, ov = appendResolvedCWDs(activeCWDs, d, repoDir)
								if ov {
									return true
								}
							}
						}
					}
				}
			}
		}
	}
	return false
}

// extractMoveDest returns the destination operand of a move command from the
// arguments that follow the command word. Explicit destination flags (`-t <dir>`,
// `-t=<dir>`, `-t<dir>`, `--target-directory <dir>`, `--target-directory=<dir>`
// and the case-insensitive PowerShell `-destination`, `-destination=<dir>` and
// `-destination:<dir>` forms) win over positional operands. Without one, the
// `-path`/`-literalpath` flag names are skipped while their values are collected
// as sources, and the last remaining positional operand is the destination.
func extractMoveDest(args []string) string {
	dest, _ := extractMoveDests(args)
	return dest
}

func extractMoveDests(args []string) (finalDest string, allDests []string) {
	var posArgs []string
	explicitFinal := ""
	var explicitDests []string
	endOpts := false
	for i := 0; i < len(args); i++ {
		t := strings.TrimSpace(args[i])
		if t == "" {
			continue
		}
		lower := strings.ToLower(t)
		flagName := lower
		if sep := strings.IndexAny(lower, ":="); sep >= 0 {
			flagName = lower[:sep]
		}
		if !endOpts && t == "--" {
			endOpts = true
			continue
		}
		if !endOpts {
			recordExplicit := func(raw string) {
				if dest := strings.Trim(strings.TrimSpace(raw), "\"'`"); dest != "" {
					explicitFinal = dest
					explicitDests = append(explicitDests, dest)
				}
			}
			switch {
			case bundledShortFlagTakesValue(t, "S") || lower == "--suffix":
				i++
				continue
			case t == "-t" ||
				(len(flagName) >= 3 && strings.HasPrefix("--target-directory", flagName)) ||
				(len(flagName) >= 3 && strings.HasPrefix("-destination", flagName)):
				if sep := strings.IndexAny(t, ":="); sep >= 0 && sep+1 < len(t) {
					recordExplicit(t[sep+1:])
				} else if i+1 < len(args) {
					recordExplicit(args[i+1])
					i++
				}
				continue
			case strings.HasPrefix(t, "-t=") && len(t) > 3:
				recordExplicit(t[3:])
				continue
			case strings.HasPrefix(t, "-t") && len(t) > 2:
				recordExplicit(t[2:])
				continue
			case strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) > 2 && strings.Contains(t, "t"):
				// GNU bundled short flags such as `-ft <dest>`, `-ft=<dest>` and
				// `-ft<dest>` carry the destination after the `t` flag letter.
				idxT := strings.Index(t, "t")
				validPre := true
				for k := 1; k < idxT; k++ {
					if !strings.ContainsRune("abCcDdFfHiLlnPpRrsTuvxZ", rune(t[k])) {
						validPre = false
						break
					}
				}
				if !validPre {
					continue
				}
				if idxT == len(t)-1 {
					if i+1 < len(args) {
						recordExplicit(args[i+1])
						i++
					}
				} else if strings.HasPrefix(t[idxT+1:], "=") {
					recordExplicit(t[idxT+2:])
				} else {
					recordExplicit(t[idxT+1:])
				}
				continue
			case lower == "-path" || lower == "-pa" || lower == "-literalpath" || lower == "-lit" ||
				strings.HasPrefix(lower, "-path:") || strings.HasPrefix(lower, "-path=") ||
				strings.HasPrefix(lower, "-pa:") || strings.HasPrefix(lower, "-pa=") ||
				strings.HasPrefix(lower, "-literalpath:") || strings.HasPrefix(lower, "-literalpath=") ||
				strings.HasPrefix(lower, "-lit:") || strings.HasPrefix(lower, "-lit="):
				if sep := strings.IndexAny(t, ":="); sep >= 0 && sep+1 < len(t) {
					if v := strings.TrimSpace(t[sep+1:]); v != "" {
						posArgs = append(posArgs, v)
					}
					continue
				}
				if i+1 < len(args) {
					i++
					if v := strings.TrimSpace(args[i]); v != "" {
						posArgs = append(posArgs, v)
					}
				}
				continue
			}
		}
		if !endOpts && strings.HasPrefix(t, "-") {
			continue
		}
		posArgs = append(posArgs, t)
	}
	allDests = append(allDests, explicitDests...)
	posDest := ""
	if len(posArgs) >= 2 {
		posDest = strings.Trim(strings.TrimSpace(posArgs[len(posArgs)-1]), "\"'`")
		if posDest != "" {
			allDests = append(allDests, posDest)
		}
	}
	if explicitFinal != "" {
		return explicitFinal, allDests
	}
	return posDest, allDests
}

// tokensHasCommand reports whether any token in tokens names a command in table.
func tokensHasCommand(tokens []string, table map[string]struct{}) bool {
	for _, tok := range tokens {
		trimmed := strings.TrimSpace(tok)
		if _, ok := table[pathBaseLower(trimmed)]; ok {
			return true
		}
		if _, ok := table[normalizeCmdBase(tok)]; ok {
			return true
		}
	}
	return false
}

// isShellEnvAssign reports whether tok is a shell environment assignment of the
// form NAME=VALUE, where NAME starts with a letter or underscore and continues
// with letters, digits or underscores.
func isShellEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	first := name[0]
	if !((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_') {
		return false
	}
	for k := 1; k < len(name); k++ {
		c := name[k]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// extractWrapperChdirFlag parses a wrapper directory flag (`-C`/`--chdir` for
// env, `-D`/`--chdir` for sudo) in exact case for the short flag and
// case-insensitively for the long flag. Returns the extracted directory, the
// next token index to inspect, and whether tok matched.
func extractWrapperChdirFlag(tok string, shortFlag byte, longFlag, otherValFlags string, tokens []string, i int) (string, int, bool) {
	lower := strings.ToLower(tok)
	sf := string(shortFlag)
	if tok == "-"+sf || lower == longFlag {
		if i+1 < len(tokens) {
			return strings.TrimSpace(tokens[i+1]), i + 2, true
		}
		return "", i + 1, true
	}
	if strings.HasPrefix(tok, "-"+sf+"=") {
		return strings.TrimSpace(tok[3:]), i + 1, true
	}
	if strings.HasPrefix(tok, "-"+sf) && len(tok) > 2 {
		return strings.TrimSpace(tok[2:]), i + 1, true
	}
	if strings.HasPrefix(lower, longFlag+"=") {
		return strings.TrimSpace(tok[len(longFlag)+1:]), i + 1, true
	}
	if longFlag == "--chdir" {
		minLen := 5
		if shortFlag == 'C' {
			minLen = 3
		}
		if v, hasEq, ok := matchLongFlagPrefix(tok, "--chdir", minLen); ok {
			if hasEq {
				return strings.TrimSpace(v), i + 1, true
			}
			if i+1 < len(tokens) {
				return strings.TrimSpace(tokens[i+1]), i + 2, true
			}
			return "", i + 1, true
		}
	}
	if !strings.HasPrefix(tok, "--") && strings.HasPrefix(tok, "-") {
		for k := 1; k < len(tok); k++ {
			if tok[k] == shortFlag {
				rest := strings.TrimSpace(tok[k+1:])
				if rest != "" {
					return rest, i + 1, true
				}
				if i+1 < len(tokens) {
					return strings.TrimSpace(tokens[i+1]), i + 2, true
				}
				return "", i + 1, true
			}
			if strings.IndexByte(otherValFlags, tok[k]) >= 0 {
				return "", i, false
			}
		}
	}
	return "", i, false
}

// envShortFlagTakesS inspects a short-flag token for the env -S/--split-string
// option. It returns the attached payload when -S carries an inline value,
// whether the value is supplied as a separate argument, and whether the token
// carries -S at all. Tokens where an earlier short flag such as -u or -C
// consumes the remainder of the token are reported as not carrying -S.
func envShortFlagTakesS(tok string) (attached string, separate bool, ok bool) {
	tok = strings.TrimSpace(tok)
	if !strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "--") || len(tok) < 2 {
		return "", false, false
	}
	for k := 1; k < len(tok); k++ {
		if tok[k] == 'u' || tok[k] == 'C' {
			return "", false, false
		}
		if tok[k] == 'S' {
			if k+1 < len(tok) {
				return tok[k+1:], false, true
			}
			return "", true, true
		}
	}
	return "", false, false
}

// bundledShortFlagTakesValue reports whether the final character of a bundled
// short flag takes a separate option argument, returning false if an earlier
// character in the bundle already consumed an inline value.
func bundledShortFlagTakesValue(tok, valueChars string) bool {
	if len(tok) < 2 || tok[0] != '-' || strings.HasPrefix(tok, "--") || strings.Contains(tok, "=") {
		return false
	}
	for k := 1; k < len(tok); k++ {
		if strings.IndexByte(valueChars, tok[k]) >= 0 {
			return k == len(tok)-1
		}
	}
	return false
}

// scanWrapperPrefix scans the token prefix for wrapper commands and returns
// the index where the actual command starts, a map of detected wrappers, and
// any --chdir directory arguments extracted.
func scanWrapperPrefix(tokens []string) (int, map[string]bool, []string) {
	return scanWrapperPrefixDepth(tokens, 0)
}

func scanWrapperPrefixDepth(tokens []string, depth int) (int, map[string]bool, []string) {
	wrappers := make(map[string]bool)
	var chdirs []string
	if depth > 4 {
		return 0, wrappers, chdirs
	}
	activeWrapper := ""
	optsEnded := false
	i := 0

	for i < len(tokens) {
		tok := strings.TrimSpace(tokens[i])
		if tok == "" {
			i++
			continue
		}
		lower := strings.ToLower(tok)

		switch activeWrapper {
		case "env":
			if !optsEnded {
				if tok == "--" {
					activeWrapper = ""
					i++
					continue
				}
				if dir, next, ok := extractWrapperChdirFlag(tok, 'C', "--chdir", "uaS", tokens, i); ok {
					if dir != "" {
						chdirs = append(chdirs, dir)
					}
					i = next
					continue
				}
				if bundledShortFlagTakesValue(tok, "ua") {
					i += 2
					continue
				}
				if _, hasEq, ok := matchLongFlagPrefix(tok, "--unset", 3); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if _, hasEq, ok := matchLongFlagPrefix(tok, "--argv0", 3); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				// Handle -S / --split-string with recursive scanning
				attS, sepS, hasS := envShortFlagTakesS(tok)
				separateArg := tok == "-S" || lower == "--split-string" || sepS
				attachedArg := (hasS && !sepS) || strings.HasPrefix(lower, "--split-string=")
				spVal, spHasEq, spOk := matchLongFlagPrefix(tok, "--split-string", 3)
				if spOk {
					if spHasEq {
						attachedArg = true
						separateArg = false
					} else {
						separateArg = true
						attachedArg = false
					}
				}
				if separateArg || attachedArg {
					var payload string
					var nextI int
					if separateArg {
						if i+1 < len(tokens) {
							payload = tokens[i+1]
							nextI = i + 2
						} else {
							payload = ""
							nextI = len(tokens)
						}
					} else {
						// Attached form: -S... or --split-string=...
						if hasS && !sepS {
							payload = attS
						} else if spOk && spHasEq {
							payload = spVal
						} else if eq := strings.IndexByte(tok, '='); eq >= 0 {
							payload = tok[eq+1:]
						}
						nextI = i + 1
					}
					subTokens := tokenizeShellArgs(payload)
					var subIdx int
					var subWrappers map[string]bool
					var subChdirs []string
					if len(subTokens) > 0 {
						subIdx, subWrappers, subChdirs = scanWrapperPrefixDepth(append([]string{"env"}, subTokens...), depth+1)
					} else {
						subIdx = 0
						subWrappers = make(map[string]bool)
						subChdirs = []string{}
					}
					for _, cd := range subChdirs {
						chdirs = append(chdirs, cd)
					}
					for k, v := range subWrappers {
						wrappers[k] = v
					}
					if len(subTokens) == 0 || subIdx >= len(subTokens)+1 {
						i = nextI
						continue
					}
					if separateArg {
						return nextI - 1, wrappers, chdirs
					}
					return i, wrappers, chdirs
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				if isShellEnvAssign(tok) {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false

		case "sudo":
			if !optsEnded {
				if tok == "--" {
					activeWrapper = ""
					i++
					continue
				}
				if dir, next, ok := extractWrapperChdirFlag(tok, 'D', "--chdir", "pughrtCTUcR", tokens, i); ok {
					if dir != "" {
						chdirs = append(chdirs, dir)
					}
					i = next
					continue
				}
				if bundledShortFlagTakesValue(tok, "pughrtCTUcR") {
					i += 2
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
					{"--prompt", 4},
					{"--user", 3},
					{"--group", 3},
					{"--host", 4},
					{"--role", 4},
					{"--type", 3},
					{"--close-from", 4},
					{"--command-timeout", 4},
					{"--other-user", 3},
					{"--chroot", 5},
				}); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				if isShellEnvAssign(tok) {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false

		case "timeout":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "ks") {
					i += 2
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
					{"--kill-after", 3},
					{"--signal", 3},
				}); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			// First non-flag positional argument after timeout options is DURATION.
			activeWrapper = ""
			optsEnded = false
			i++
			continue

		case "chroot":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
					{"--userspec", 3},
					{"--groups", 3},
				}); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			// First non-flag positional argument after chroot options is NEWROOT.
			activeWrapper = ""
			optsEnded = false
			i++
			continue

		case "nice":
			if !optsEnded {
				if bundledShortFlagTakesValue(tok, "n") {
					i += 2
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
					{"--adjustment", 3},
				}); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false

		case "exec":
			if !optsEnded {
				if bundledShortFlagTakesValue(tok, "a") {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false

		case "wt":
			if !optsEnded {
				if dir, next, ok := extractWrapperChdirFlag(tok, 'd', "--startingdirectory", "wps", tokens, i); ok {
					if dir != "" {
						chdirs = append(chdirs, dir)
					}
					i = next
					continue
				}
				if lower == "-w" || lower == "--window" || lower == "-p" || lower == "--profile" || lower == "--title" || lower == "-s" || lower == "--size" ||
					lower == "--tabcolor" || lower == "--pos" || lower == "--colorscheme" || lower == "-t" || lower == "--target" {
					i += 2
					continue
				}
				if lower == "--" {
					optsEnded = true
					activeWrapper = ""
					i++
					continue
				}
				if lower == "new-tab" || lower == "nt" || lower == "split-pane" || lower == "sp" ||
					lower == "focus-tab" || lower == "ft" || lower == "move-focus" || lower == "mf" ||
					lower == "swap-pane" || lower == "focus-pane" || lower == "fp" {
					activeWrapper = "wt"
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "stdbuf":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					activeWrapper = ""
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "ioe") {
					i += 2
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
					{"--input", 3},
					{"--output", 3},
					{"--error", 3},
				}); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "doas":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					activeWrapper = ""
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "Cua") {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "ionice":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					activeWrapper = ""
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "cnPpu") {
					i += 2
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
					{"--class", 7},
					{"--classdata", 8},
					{"--pid", 4},
					{"--pgid", 4},
					{"--uid", 3},
				}); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "flock":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if activeWrapper == "flock" && bundledShortFlagTakesValue(tok, "wE") {
					i += 2
					continue
				}
				if activeWrapper == "flock" {
					if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
						{"--wait", 3},
						{"--timeout", 3},
						{"--conflict-exit-code", 4},
					}); ok {
						if hasEq {
							i++
						} else {
							i += 2
						}
						continue
					}
				}
				if tok == "-c" {
					i += 2
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(tok, []longFlagPrefixSpec{
					{"--command", 5},
				}); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if strings.HasPrefix(lower, "--command=") {
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 2 && strings.Contains(tok, "c") {
					idxC := strings.IndexByte(tok, 'c')
					valid := true
					for _, ch := range tok[1:idxC] {
						if !strings.ContainsRune("sxuneoFwE", ch) {
							valid = false
							break
						}
					}
					if valid {
						if idxC == len(tok)-1 {
							i += 2
							continue
						}
						i++
						continue
					}
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
			i++
			continue
		case "taskset":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if strings.HasPrefix(lower, "--cpu-list=") {
					activeWrapper = ""
					optsEnded = false
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 2 {
					if idxC := strings.IndexByte(tok, 'c'); idxC >= 1 && idxC+1 < len(tok) && tok[idxC+1] >= '0' && tok[idxC+1] <= '9' {
						activeWrapper = ""
						optsEnded = false
						i++
						continue
					}
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
			i++
			continue
		case "busybox", "fakeroot":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					if activeWrapper == "fakeroot" && (tok == "-l" || tok == "-s" || tok == "-i" || tok == "-b" || tok == "-f" || lower == "--lib" || lower == "--save-file" || lower == "--faked" || lower == "--load-file") {
						if i+1 < len(tokens) && tokens[i+1] != "" {
							i += 2
							continue
						}
					}
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "caffeinate":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "tw") {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "unshare":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if dir, next, ok := extractWrapperChdirFlag(tok, 'w', "--wd", "", tokens, i); ok {
					if dir != "" {
						chdirs = append(chdirs, dir)
					}
					i = next
					continue
				}
				if bundledShortFlagTakesValue(tok, "RSGl") || lower == "--root" || lower == "--map-user" || lower == "--map-users" || lower == "--map-group" || lower == "--map-groups" || lower == "--setuid" || lower == "--setgid" || lower == "--setgroups" || lower == "--propagation" || lower == "--monotonic" || lower == "--boottime" || lower == "--whitelist-env" || lower == "--owner" || lower == "--load-interp" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "strace":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "aeopsSuPIXbEaOU") || lower == "--output" || lower == "--trace" || lower == "--trace-fds" || lower == "--trace-path" || lower == "--columns" || lower == "--signal" || lower == "--status" || lower == "--summary-columns" || lower == "--summary-sort-by" || lower == "--detach-on" || lower == "--interruptible" || lower == "--const-print-style" || lower == "--syscall-limit" || lower == "--env" || lower == "--string-limit" || lower == "--attach" || lower == "--user" || lower == "--argv0" || lower == "--abbrev" || lower == "--verbose" || lower == "--raw" || lower == "--inject" || lower == "--fault" || lower == "--read" || lower == "--write" || lower == "--summary-syscall-overhead" || lower == "--stack-trace-frame-limit" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "script":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if tok == "-c" || bundledShortFlagTakesValue(tok, "TBIOo") {
					i += 2
					continue
				}
				if _, hasEq, ok := matchLongFlagPrefix(lower, "--command", 4); ok {
					if hasEq {
						i++
					} else {
						i += 2
					}
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(lower, []longFlagPrefixSpec{
					{"--log-in", 7}, {"--log-out", 7}, {"--log-io", 7}, {"--log-timing", 7}, {"--echo", 3}, {"--output-limit", 3},
				}); ok {
					if !hasEq {
						i += 2
					} else {
						i++
					}
					continue
				}
				if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 2 {
					if idxC := strings.IndexByte(tok, 'c'); idxC >= 1 && idxC+1 == len(tok) {
						allValue := true
						for _, c := range tok[1:idxC] {
							if c != 'a' && c != 'e' && c != 'f' && c != 'o' && c != 'q' && c != 'r' && c != 't' {
								allValue = false
								break
							}
						}
						if allValue {
							i += 2
							continue
						}
					}
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
			if !isShellInterpreter(tok) && !isCommandWrapper(tok) && !isPowerShellInterpreter(tok) && !isScriptRuntime(tok) && !isDeleteCommand(tok) && !isDestructiveCommand(tok) && !isPcapsuleBinary(tok) {
				i++
				continue
			}
		case "start":
			if !optsEnded {
				swDirs, nextDir, nextOther, ok := parseStartSwitchToken(strings.TrimSpace(tok))
				if ok {
					chdirs = append(chdirs, swDirs...)
					if nextDir {
						if i+1 < len(tokens) && tokens[i+1] != "" {
							chdirs = append(chdirs, tokens[i+1])
						}
						i += 2
						continue
					}
					if nextOther {
						i += 2
						continue
					}
					i++
					continue
				}
				isTarBase := func(s string) bool {
					switch strings.TrimSuffix(pathBaseLower(s), ".exe") {
					case "tar", "gtar", "bsdtar", "xargs", "find":
						return true
					}
					return false
				}
				isNextSwitch := false
				if i+1 < len(tokens) {
					_, _, _, isNextSwitch = parseStartSwitchToken(strings.ToLower(strings.TrimSpace(tokens[i+1])))
				}
				if tok == "" || strings.ContainsAny(tok, " \t") || (i+1 < len(tokens) && !isShellInterpreter(tok) && !isCommandWrapper(tok) && !isDeleteCommand(tok) && !isDestructiveCommand(tok) && !isPcapsuleBinary(tok) && !isTarBase(tok) && (isNextSwitch || isShellInterpreter(tokens[i+1]) || isCommandWrapper(tokens[i+1]) || isDeleteCommand(tokens[i+1]) || isDestructiveCommand(tokens[i+1]) || isPcapsuleBinary(tokens[i+1]) || isTarBase(tokens[i+1]))) {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "su":
			if !optsEnded {
				if tok == "--" || tok == "-" {
					if tok == "--" {
						optsEnded = true
					}
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "sgGw") {
					i += 2
					continue
				}
				if hasEq, ok := matchAnyLongFlagPrefix(lower, []longFlagPrefixSpec{
					{"--shell", 4}, {"--group", 3}, {"--supp-group", 5}, {"--whitelist-environment", 3},
				}); ok {
					if !hasEq {
						i += 2
					} else {
						i++
					}
					continue
				}
				if tok == "-c" {
					i++
					continue
				}
				if _, _, ok := matchLongFlagPrefix(lower, "--command", 4); ok {
					i++
					continue
				}
				if _, _, ok := matchLongFlagPrefix(lower, "--session-command", 4); ok {
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				if i+1 < len(tokens) {
					nextLower := strings.ToLower(strings.TrimSpace(tokens[i+1]))
					if nextLower == "-c" || nextLower == "--command" || nextLower == "--session-command" ||
						strings.HasPrefix(nextLower, "--command=") || strings.HasPrefix(nextLower, "--session-command=") ||
						nextLower == "-s" || nextLower == "--shell" || nextLower == "-l" || nextLower == "--login" || nextLower == "-" ||
						strings.HasPrefix(nextLower, "-") {
						i++
						continue
					}
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "command", "nohup", "setsid", "builtin":
			if !optsEnded {
				if tok == "--" {
					activeWrapper = ""
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		case "time":
			if !optsEnded {
				if tok == "--" {
					optsEnded = true
					i++
					continue
				}
				if bundledShortFlagTakesValue(tok, "fo") || lower == "--format" || lower == "--output" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
			}
			activeWrapper = ""
			optsEnded = false
		}

		if strings.HasPrefix(tok, "-") {
			if dir, next, ok := extractWrapperChdirFlag(tok, 'C', "--chdir", "ug", tokens, i); ok {
				if dir != "" {
					chdirs = append(chdirs, dir)
				}
				i = next
				continue
			}
			if tok == "-C" || lower == "-u" || lower == "-g" || lower == "--user" ||
				lower == "--group" || lower == "--chdir" || lower == "--shell" ||
				lower == "--unset" {
				i += 2
				continue
			}
			i++
			continue
		}
		if isShellEnvAssign(tok) {
			i++
			continue
		}
		// Detect function headers: tok ending in () or next token being ()
		if strings.HasSuffix(tok, "()") && len(tok) > 2 && i+1 < len(tokens) {
			fnName := tok[:len(tok)-2]
			if !strings.ContainsAny(fnName, "$.():[] \t\r\n") {
				i++
				continue
			}
		}
		if i+2 < len(tokens) && tokens[i+1] == "()" && !strings.ContainsAny(tok, "$.():[] \t\r\n") {
			i += 2
			continue
		}
		// PowerShell dot-sourced scriptblock or command: `. { ... }` or `. command`
		if tok == "." && i+1 < len(tokens) {
			next := tokens[i+1]
			if strings.HasPrefix(next, "{") {
				i++
				continue
			}
			nextBase := normalizeCmdBase(next)
			if nextBase == "start-process" || nextBase == "saps" || nextBase == "set-location" || nextBase == "sl" || nextBase == "cd" || nextBase == "push-location" || nextBase == "pushd" {
				wrappers["."] = true
				i++
				continue
			}
			if isPowerShellInterpreter(next) || isScriptRuntime(next) || isShellInterpreter(next) || isDeleteCommand(next) || isDestructiveCommand(next) || isPcapsuleBinary(next) || isCommandWrapper(next) || nextBase == "find" {
				wrappers["."] = true
				i++
				continue
			}
		}
		base := normalizeCmdBase(tok)
		switch base {
		case "env", "sudo", "su", "timeout", "chroot", "nice", "exec", "command", "time", "nohup", "setsid", "builtin", "wt",
			"stdbuf", "doas", "ionice", "taskset", "flock", "start", "busybox", "unshare", "script", "caffeinate", "fakeroot", "strace":
			wrappers[base] = true
			activeWrapper = base
			optsEnded = false
			i++
			continue
		case "coproc":
			wrappers[base] = true
			activeWrapper = ""
			optsEnded = false
			i++
			// coproc takes a NAME only when the token after NAME starts a compound command.
			if i+1 < len(tokens) {
				nextTok := tokens[i]
				afterName := tokens[i+1]
				if !strings.HasPrefix(nextTok, "-") && nextTok != "{" && nextTok != "(" && nextTok != "!" {
					switch afterName {
					case "{", "(", "[[", "((", "case", "if", "while", "until", "for", "select", "time", "!", "coproc":
						i++
					}
				}
			}
			continue
		case "function":
			wrappers[base] = true
			activeWrapper = ""
			optsEnded = false
			i++
			if i < len(tokens) {
				if strings.HasSuffix(tokens[i], "()") {
					i++
				} else {
					i++
					if i < len(tokens) && tokens[i] == "()" {
						i++
					}
				}
			}
			continue
		case "{", "(", "!", "if", "then", "else", "elif", "do", "while", "until":
			i++
			continue
		}
		return i, wrappers, chdirs
	}
	return len(tokens), wrappers, chdirs
}

// hasNamedWrapper reports whether any token consumed before the command word
// names the given wrapper (env, sudo, ...), matching with or without an .exe
// suffix.
func hasNamedWrapper(tokens []string, _ int, name string) bool {
	_, wrappers, _ := scanWrapperPrefix(tokens)
	return wrappers[strings.TrimSuffix(strings.ToLower(name), ".exe")]
}

// extractSudoSuShellPayloads scans tokens before cmdIdx for sudo/su wrappers
// that invoke a shell. It reports whether a shell flag was found and any
// attached command payloads (e.g. --command=...).
func extractSudoSuShellPayloads(tokens []string, cmdIdx int) (shellFlag bool, attached []string) {
	sudoLongSpecs := []longFlagPrefixSpec{
		{"--chdir", 4}, {"--prompt", 3}, {"--user", 3}, {"--group", 3},
		{"--host", 3}, {"--role", 3}, {"--type", 3}, {"--close-from", 4},
		{"--command-timeout", 4}, {"--other-user", 3}, {"--chroot", 4},
	}
	for i := 0; i < cmdIdx && i < len(tokens); i++ {
		wrapper := normalizeCmdBase(tokens[i])
		if wrapper != "sudo" && wrapper != "su" && wrapper != "doas" {
			continue
		}
		innerBound := cmdIdx
		if wrapper == "su" {
			innerBound = len(tokens)
		}
		for j := i + 1; j < innerBound && j < len(tokens); j++ {
			flag := strings.TrimSpace(tokens[j])
			low := strings.ToLower(flag)
			if wrapper == "sudo" {
				if low == "--" {
					break
				}
				if low == "-s" || low == "-i" {
					shellFlag = true
				} else if _, ok := matchAnyLongFlagPrefix(low, []longFlagPrefixSpec{{"--shell", 4}, {"--login", 4}}); ok {
					shellFlag = true
				} else if strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") {
					for b := 1; b < len(flag); b++ {
						c := flag[b]
						if c == 'c' {
							val := ""
							if b+1 < len(flag) {
								val = flag[b+1:]
							} else if j+1 < cmdIdx && j+1 < len(tokens) {
								val = tokens[j+1]
							}
							if val != "" && (shellFlag || strings.ContainsAny(val, " \t\r\n><|;&=(){}/\\")) {
								attached = append(attached, val)
							}
							break
						}
						if strings.IndexByte("pughrtCTUR", c) >= 0 {
							break
						}
						if c == 's' || c == 'i' {
							shellFlag = true
						}
					}
				}
				if bundledShortFlagTakesValue(flag, "pughrtCTUcR") {
					j++
				} else if hasEq, ok := matchAnyLongFlagPrefix(low, sudoLongSpecs); ok && !hasEq {
					j++
				}
			} else if wrapper == "su" {
				if low == "--" {
					break
				}
				if low == "-c" {
					shellFlag = true
					if j+1 < innerBound {
						attached = append(attached, tokens[j+1])
						j++
					}
				} else if _, hasEq, ok := matchLongFlagPrefix(low, "--command", 4); ok {
					shellFlag = true
					if hasEq {
						if v := flag[strings.IndexByte(flag, '=')+1:]; v != "" {
							attached = append(attached, v)
						}
					} else if j+1 < innerBound {
						attached = append(attached, tokens[j+1])
						j++
					}
				} else if _, hasEq, ok := matchLongFlagPrefix(low, "--session-command", 4); ok {
					shellFlag = true
					if hasEq {
						if v := flag[strings.IndexByte(flag, '=')+1:]; v != "" {
							attached = append(attached, v)
						}
					} else if j+1 < innerBound {
						attached = append(attached, tokens[j+1])
						j++
					}
				} else if hasEq, ok := matchAnyLongFlagPrefix(low, []longFlagPrefixSpec{{"--shell", 4}, {"--group", 3}, {"--supp-group", 5}, {"--whitelist-environment", 3}}); ok && !hasEq {
					j++
					continue
				} else if strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") {
					for b := 1; b < len(flag); b++ {
						c := flag[b]
						if c == 'c' {
							if b+1 < len(flag) {
								attached = append(attached, flag[b+1:])
							} else {
								shellFlag = true
								if j+1 < len(tokens) {
									attached = append(attached, tokens[j+1])
									j++
								}
							}
							break
						}
						if strings.IndexByte("sgGw", c) >= 0 {
							if b == len(flag)-1 {
								j++
							}
							break
						}
					}
				}
			} else if wrapper == "doas" {
				if low == "--" {
					break
				}
				if strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") {
					for b := 1; b < len(flag); b++ {
						c := flag[b]
						if c == 's' {
							shellFlag = true
							break
						}
						if strings.IndexByte("Cua", c) >= 0 {
							break
						}
					}
				}
				if bundledShortFlagTakesValue(flag, "Cua") {
					j++
				}
			}
		}
	}
	return shellFlag, attached
}

// extractStartProcessSynthetic parses PowerShell Start-Process (alias saps)
// invocations and returns synthetic command strings plus any -WorkingDirectory
// chdir targets. It reports ok when at least one synthetic command or chdir is
// produced.
func extractStartProcessSynthetic(tokens []string) (synths []string, chdirs []string, ok bool) {
	if len(tokens) == 0 {
		return nil, nil, false
	}
	base := normalizeCmdBase(tokens[0])
	if base != "start-process" && base != "saps" {
		return nil, nil, false
	}

	var filePath string
	var argList []string

	valueless := map[string]bool{
		"-nnw": true, "-wi": true, "-cf": true,
	}
	valuelessPrefixes := []string{
		"-wait", "-nonewwindow", "-passthru",
		"-usenewenvironment", "-loaduserprofile", "-whatif", "-confirm",
	}

	valueFlags := map[string]bool{
		"-ws": true, "-cred": true, "-rso": true, "-rse": true, "-rsi": true,
		"-ea": true, "-wa": true, "-ia": true, "-ov": true, "-ev": true, "-env": true, "-prog": true,
		"-iv": true, "-wv": true, "-ob": true, "-pv": true, "-infa": true, "-runas": true,
	}
	valueFlagPrefixes := []string{
		"-verb", "-windowstyle", "-credential", "-environment", "-runas",
		"-redirectstandardoutput", "-redirectstandarderror", "-redirectstandardinput",
		"-erroraction", "-warningaction", "-informationaction", "-outvariable",
		"-errorvariable", "-progressaction",
		"-informationvariable", "-warningvariable", "-outbuffer", "-pipelinevariable",
	}

	matchesPSFlagPrefix := func(name string, prefixes []string) bool {
		if strings.HasPrefix(name, "--") || len(name) < 3 {
			return false
		}
		for _, p := range prefixes {
			if strings.HasPrefix(p, name) {
				return true
			}
		}
		return false
	}
	isValueless := func(name string) bool {
		return valueless[name] || matchesPSFlagPrefix(name, valuelessPrefixes)
	}
	isValueFlag := func(name string) bool {
		return valueFlags[name] || matchesPSFlagPrefix(name, valueFlagPrefixes)
	}

	for k := 1; k < len(tokens); k++ {
		tok := tokens[k]
		lower := strings.ToLower(tok)

		flagName := lower
		attached := ""
		hasAttached := false
		if strings.HasPrefix(lower, "-") {
			if idx := strings.IndexAny(lower, ":="); idx > 0 {
				flagName = lower[:idx]
				attached = tok[idx+1:]
				hasAttached = true
			}
		}

		if isValueless(flagName) {
			continue
		}

		if flagName == "-fp" || flagName == "-file" || flagName == "-pspath" || (!strings.HasPrefix(flagName, "--") && len(flagName) >= 3 && strings.HasPrefix("-filepath", flagName)) || (!strings.HasPrefix(flagName, "--") && len(flagName) >= 3 && strings.HasPrefix("-pspath", flagName)) {
			if hasAttached {
				filePath = strings.Trim(strings.TrimSpace(attached), "\"'()")
			} else {
				for k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) == "(" {
					k++
				}
				if k+1 < len(tokens) {
					filePath = strings.Trim(strings.TrimSpace(tokens[k+1]), "\"'()")
					k++
				}
			}
			continue
		}

		if flagName == "-wd" || flagName == "-work" || (!strings.HasPrefix(flagName, "--") && len(flagName) >= 3 && strings.HasPrefix("-workingdirectory", flagName)) {
			if hasAttached && strings.TrimSpace(attached) != "" {
				if v := cleanChdirDirToken(attached); v != "" {
					chdirs = append(chdirs, v)
				}
			} else {
				if v, endIdx := extractPSDirExpr(tokens, k+1); true {
					if v != "" {
						chdirs = append(chdirs, v)
					}
					if endIdx > k {
						k = endIdx
					}
				}
			}
			continue
		}

		if flagName == "-al" || flagName == "-args" || (!strings.HasPrefix(flagName, "--") && len(flagName) >= 3 && strings.HasPrefix("-argumentlist", flagName)) {
			if hasAttached {
				v := strings.Trim(strings.TrimSpace(attached), "(),\"'")
				if strings.Contains(v, ",") {
					for _, part := range strings.Split(v, ",") {
						trimmed := strings.TrimSpace(part)
						if trimmed == "(" || trimmed == ")" {
							continue
						}
						argList = append(argList, strings.Trim(strings.TrimSpace(part), "\"'()"))
					}
				} else {
					if strings.TrimSpace(v) != "(" && strings.TrimSpace(v) != ")" {
						argList = append(argList, v)
					}
				}
			} else {
				prevHadComma := false
				for k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) == "(" {
					k++
				}
				if k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) != ")" {
					v := strings.TrimSuffix(strings.TrimSpace(tokens[k+1]), ",")
					if strings.Contains(v, ",") {
						for _, part := range strings.Split(v, ",") {
							trimmed := strings.TrimSpace(part)
							if trimmed == "(" || trimmed == ")" {
								continue
							}
							argList = append(argList, strings.Trim(strings.TrimSpace(part), "\"'()"))
						}
					} else {
						if strings.TrimSpace(v) != "(" && strings.TrimSpace(v) != ")" {
							argList = append(argList, v)
						}
					}
					prevHadComma = strings.HasSuffix(strings.TrimSpace(tokens[k+1]), ",")
					k++
				}
				for k+1 < len(tokens) && strings.TrimSpace(tokens[k+1]) != ")" && (prevHadComma || strings.HasPrefix(strings.TrimSpace(tokens[k+1]), ",")) {
					v := strings.TrimSuffix(strings.TrimSpace(tokens[k+1]), ",")
					if strings.Contains(v, ",") {
						for _, part := range strings.Split(v, ",") {
							trimmed := strings.TrimSpace(part)
							if trimmed == "(" || trimmed == ")" {
								continue
							}
							argList = append(argList, strings.Trim(strings.TrimSpace(part), "\"'()"))
						}
					} else {
						if strings.TrimSpace(v) != "(" && strings.TrimSpace(v) != ")" {
							argList = append(argList, v)
						}
					}
					prevHadComma = strings.HasSuffix(strings.TrimSpace(tokens[k+1]), ",")
					k++
				}
			}
			continue
		}

		if isValueFlag(flagName) {
			scanPSEnvToken := func(tok string, depth int, inSingle, inDouble bool) (int, bool, bool) {
				runes := []rune(tok)
				for i := 0; i < len(runes); i++ {
					c := runes[i]
					if inSingle {
						if c == '\'' {
							if i+1 < len(runes) && runes[i+1] == '\'' {
								i++
								continue
							}
							inSingle = false
						}
						continue
					}
					if inDouble {
						if c == '`' {
							i++
							continue
						}
						if c == '"' {
							if i+1 < len(runes) && runes[i+1] == '"' {
								i++
								continue
							}
							inDouble = false
						}
						continue
					}
					switch c {
					case '\'':
						inSingle = true
					case '"':
						inDouble = true
					case '{':
						depth++
					case '}':
						depth--
					}
				}
				return depth, inSingle, inDouble
			}
			isEnvFlag := flagName == "-env" || strings.HasPrefix("-environment", flagName)
			if hasAttached && isEnvFlag && strings.Contains(attached, "{") {
				depth, inSingle, inDouble := scanPSEnvToken(attached, 0, false, false)
				for j := k + 1; (inSingle || inDouble || depth > 0) && j < len(tokens); j++ {
					depth, inSingle, inDouble = scanPSEnvToken(tokens[j], depth, inSingle, inDouble)
					k = j
				}
			} else if !hasAttached && k+1 < len(tokens) {
				if isEnvFlag && strings.Contains(tokens[k+1], "{") {
					depth, inSingle, inDouble := 0, false, false
					j := k + 1
					for ; j < len(tokens); j++ {
						depth, inSingle, inDouble = scanPSEnvToken(tokens[j], depth, inSingle, inDouble)
						if !inSingle && !inDouble && depth <= 0 {
							break
						}
					}
					k = j
				} else {
					k++
				}
			}
			continue
		}

		if strings.HasPrefix(tok, "-") {
			if filePath == "" {
				continue
			}
			argList = append(argList, strings.TrimSuffix(strings.TrimSpace(tok), ","))
			continue
		}
		if filePath == "" {
			filePath = tok
		} else {
			argList = append(argList, strings.TrimSuffix(strings.TrimSpace(tok), ","))
		}
	}

	if filePath == "" && len(argList) == 0 {
		return nil, chdirs, false
	}

	trimFile := strings.TrimSpace(filePath)
	joinedArgs := strings.TrimSpace(strings.Join(argList, " "))

	if trimFile != "" && joinedArgs != "" {
		synths = append(synths, trimFile+" "+joinedArgs)
		if strings.ContainsAny(trimFile, " \t") {
			synths = append(synths, joinShellQuotedPOSIX([]string{trimFile})+" "+joinedArgs)
		}
		synths = append(synths, joinShellQuotedPOSIX(append([]string{trimFile}, argList...)))
		for i, a := range argList {
			if strings.Contains(a, ",") {
				var splitArgs []string
				for _, part := range strings.Split(a, ",") {
					trimmed := strings.Trim(strings.TrimSpace(part), "\"'")
					if trimmed != "" {
						splitArgs = append(splitArgs, trimmed)
					}
				}
				if len(splitArgs) > 0 {
					newArgs := append([]string{}, argList[:i]...)
					newArgs = append(newArgs, splitArgs...)
					newArgs = append(newArgs, argList[i+1:]...)
					synths = append(synths, joinShellQuotedPOSIX(append([]string{trimFile}, newArgs...)))
				}
			}
		}
	} else if trimFile != "" {
		synths = append(synths, trimFile)
	} else {
		synths = append(synths, joinedArgs)
	}

	return synths, chdirs, len(synths) > 0 || len(chdirs) > 0
}

// appendResolvedCWDs brace- and home-expands dir and appends the resolved
// directories to cwds. Absolute targets are appended as-is; relative targets
// are joined onto cwds[0] (falling back to repoDir) plus every later entry that
// still exists as a directory on disk, so a stale or deleted CWD cannot spawn
// bogus resolutions. It reports overflow when the CWD set saturates.
func appendResolvedCWDs(cwds []string, dir string, repoDir string) ([]string, bool) {
	overflow := false
	expanded, braceOverflow := expandBracesChecked(dir)
	if braceOverflow {
		overflow = true
	}
	bases := make([]string, 0, len(cwds))
	seen := make(map[string]bool)
	addBase := func(b string) {
		if b == "" || seen[b] {
			return
		}
		seen[b] = true
		bases = append(bases, b)
	}
	if len(cwds) > 0 {
		for _, cur := range cwds {
			addBase(cur)
		}
	} else if repoDir != "" {
		addBase(repoDir)
	}
	base0 := ""
	if len(bases) > 0 {
		base0 = bases[0]
	}
	for _, target := range expanded {
		isTildePlus := target == "~+" || strings.HasPrefix(target, "~+/") || strings.HasPrefix(target, "~+\\")
		if isTildePlus {
			if len(bases) == 0 {
				exp := expandHome(expandTildePlus(target, "", repoDir))
				var ov bool
				cwds, ov = addCWD(cwds, filepath.Clean(exp))
				overflow = overflow || ov
			} else {
				for _, base := range bases {
					exp := expandHome(expandTildePlus(target, base, repoDir))
					var ov bool
					cwds, ov = addCWD(cwds, filepath.Clean(exp))
					overflow = overflow || ov
				}
			}
			continue
		}
		exp := expandHome(expandTildePlus(target, base0, repoDir))
		isDriveRel := runtime.GOOS == "windows" && len(exp) >= 2 && isASCIILetter(exp[0]) && exp[1] == ':' && (len(exp) == 2 || (exp[2] != '/' && exp[2] != '\\'))
		if isDriveRel {
			matched := false
			for _, base := range bases {
				if vol := strings.ToUpper(filepath.VolumeName(filepath.Clean(base))); vol == strings.ToUpper(exp[:2]) || vol == "" {
					var ov bool
					cwds, ov = addCWD(cwds, filepath.Clean(filepath.Join(filepath.Clean(base), filepath.FromSlash(filepath.ToSlash(exp[2:])))))
					overflow = overflow || ov
					matched = true
				}
			}
			if !matched {
				if dr, ok := resolveDriveRelativeWindows(exp, ""); ok {
					var ov bool
					cwds, ov = addCWD(cwds, dr)
					overflow = overflow || ov
				}
			}
			continue
		}
		if slash := filepath.ToSlash(exp); runtime.GOOS == "windows" && strings.HasPrefix(slash, "/") && !strings.HasPrefix(slash, "//") {
			matchedRoot := false
			for _, base := range bases {
				if rr, ok := resolveRootRelativeWindows(slash, base, repoDir); ok {
					var ov bool
					cwds, ov = addCWD(cwds, rr)
					overflow = overflow || ov
					matchedRoot = true
				}
			}
			if matchedRoot {
				continue
			}
		}
		if filepath.IsAbs(exp) || strings.HasPrefix(filepath.ToSlash(exp), "/") {
			var ov bool
			cwds, ov = addCWD(cwds, filepath.Clean(exp))
			overflow = overflow || ov
			continue
		}
		for _, base := range bases {
			var ov bool
			cwds, ov = addCWD(cwds, filepath.Clean(filepath.Join(base, filepath.FromSlash(exp))))
			overflow = overflow || ov
		}
	}
	return cwds, overflow
}

// hasWrapperPrefix reports whether any token consumed before the command word
// (tokens[:min(cmdIdx+1, len(tokens))]) is a command wrapper such as `timeout`,
// `nice`, `env`, `sudo`, `exec` or `nohup`.
func hasWrapperPrefix(tokens []string, cmdIdx int) bool {
	end := cmdIdx + 1
	if end > len(tokens) {
		end = len(tokens)
	}
	for i := 0; i < end; i++ {
		if isCommandWrapper(tokens[i]) {
			return true
		}
	}
	return false
}

// hasPOSIXShellPrefixBehindWrapper reports whether a backslash-escape aware
// interpreter sits behind a command wrapper, as in `timeout 10 sh -c ...`,
// where skipCommandPrefix leaves the option value (`10`) as the command word.
func hasPOSIXShellPrefixBehindWrapper(cmd string) bool {
	tokens := tokenizeShellArgsWithEscapes(cmd, false)
	if len(tokens) == 0 {
		return false
	}
	if !hasWrapperPrefix(tokens, len(tokens)-1) && !isCommandWrapper(tokens[0]) {
		return false
	}
	wrapperIdx := -1
	for idx, tok := range tokens {
		if isCommandWrapper(tok) {
			wrapperIdx = idx
			break
		}
	}
	for idx, tok := range tokens {
		if wrapperIdx >= 0 && idx <= wrapperIdx {
			continue
		}
		if isPOSIXEscapeInterpreter(tok) {
			return true
		}
	}
	return false
}

func isPOSIXEscapeInterpreter(token string) bool {
	base := normalizeCmdBase(token)
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash",
		"flock", "python", "py", "node", "nodejs", "ruby", "perl", "php":
		return true
	}
	return hasVersionedBase(base, "python") || hasVersionedBase(base, "py") ||
		hasVersionedBase(base, "node") || hasVersionedBase(base, "nodejs") ||
		hasVersionedBase(base, "ruby") || hasVersionedBase(base, "perl") || hasVersionedBase(base, "php")
}

// isPathBoundaryRune reports whether r is a valid path boundary character.
func isPathBoundaryRune(r rune) bool {
	switch r {
	case '/', '\\', ' ', '\t', '\r', '\n', '"', '\'', ';', '&', '|', '>', '<', ')',
		'}', ',', '{', '`', '$', ']', '[':
		return true
	}
	if r == ':' && runtime.GOOS == "windows" {
		return true
	}
	return false
}

// isDestructiveCommand reports whether a command line invokes a destructive
// shell command (rm, rmdir, mv, del, rd, erase, remove-item, ri).
func isDestructiveCommand(command string) bool {
	for _, segment := range splitCommandSegments(command) {
		tokens := tokenizeShellArgs(segment)
		for _, tok := range tokens {
			base := pathBaseLower(tok)
			if _, ok := destructiveCommands[base]; ok {
				return true
			}
			if nb := normalizeCmdBase(tok); nb != base {
				if _, ok := destructiveCommands[nb]; ok {
					return true
				}
			}
		}
	}
	return false
}

// isDeleteCommand reports whether a command line invokes a destructive shell
// command that deletes files (rm, rmdir, del, rd, erase, remove-item, ri).
func isDeleteCommand(command string) bool {
	for _, segment := range splitCommandSegments(command) {
		tokens := tokenizeShellArgs(segment)
		for _, tok := range tokens {
			base := pathBaseLower(tok)
			if _, ok := deleteCommands[base]; ok {
				return true
			}
			if nb := normalizeCmdBase(tok); nb != base {
				if _, ok := deleteCommands[nb]; ok {
					return true
				}
			}
		}
	}
	return false
}

// isASCIILetter reports whether b is an ASCII letter.
func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// expandTildePlus expands a leading `~+` reference against the active working
// directory, falling back to repoDir when cwd is empty. Tokens without a `~+`
// prefix are returned unchanged.
func expandTildePlus(t, cwd, repoDir string) string {
	t = strings.TrimSpace(t)
	base := strings.TrimSpace(cwd)
	if base == "" {
		base = strings.TrimSpace(repoDir)
	}
	if base != "" {
		if t == "~+" {
			return base
		}
		if strings.HasPrefix(t, "~+/") || strings.HasPrefix(t, "~+\\") {
			return filepath.Join(base, filepath.FromSlash(t[3:]))
		}
	}
	return t
}

// resolveDriveRelativeWindows resolves a drive-relative Windows reference such
// as `C:notes.md` against base. The second return value reports whether the
// token was handled here.
func resolveDriveRelativeWindows(expanded, base string) (string, bool) {
	if runtime.GOOS == "windows" && len(expanded) >= 2 && isASCIILetter(expanded[0]) && expanded[1] == ':' &&
		(len(expanded) == 2 || (expanded[2] != '/' && expanded[2] != '\\')) {
		drive := strings.ToUpper(expanded[:2])
		rel := expanded[2:]
		baseClean := filepath.Clean(strings.TrimSpace(base))
		vol := strings.ToUpper(filepath.VolumeName(baseClean))
		if base != "" && (vol == drive || vol == "") {
			return filepath.Clean(filepath.Join(baseClean, filepath.FromSlash(filepath.ToSlash(rel)))), true
		}
		if abs, err := filepath.Abs(expanded); err == nil {
			return filepath.Clean(abs), true
		}
		return filepath.Clean(expanded), true
	}
	return "", false
}

// stripFlagValuePrefix extracts the value portion of a flag-style token such as
// --flag=value, --flag:value, or /flag:value. The second return value reports
// whether a usable value was recovered from the token.
func stripFlagValuePrefix(t string) (string, bool) {
	if strings.HasPrefix(t, "-") {
		if sep := strings.IndexAny(t, ":="); sep >= 2 && sep+1 < len(t) && !strings.ContainsAny(t[:sep], " \t/\\") {
			if val := strings.Trim(strings.TrimSpace(t[sep+1:]), "\"'`"); val != "" {
				return val, true
			}
		}
		if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) >= 3 && isASCIILetter(t[1]) {
			rest := strings.Trim(strings.TrimSpace(t[2:]), "\"'`")
			if rest != "" {
				_, isProt := protectedFileNames[pathBaseLower(stripWindowsADS(rest))]
				if rest[0] == '.' || rest[0] == '/' || rest[0] == '\\' || rest[0] == '~' || (isProt && !strings.ContainsAny(rest, "/\\")) {
					return rest, true
				}
			}
			if sep := strings.IndexAny(t[2:], ".~"); sep > 0 {
				bundled := true
				for i := 1; i < 2+sep; i++ {
					if !isASCIILetter(t[i]) {
						bundled = false
						break
					}
				}
				if bundled {
					if cand := strings.Trim(strings.TrimSpace(t[2+sep:]), "\"'`"); cand != "" {
						if strings.HasPrefix(cand, "..") || strings.HasPrefix(cand, "~") ||
							strings.HasPrefix(strings.ToLower(cand), ".pcapsule") || strings.HasPrefix(strings.ToLower(cand), ".agents") ||
							strings.HasPrefix(cand, "./") || strings.HasPrefix(cand, ".\\") || strings.ContainsAny(cand, "/\\") {
							return cand, true
						}
					}
				}
			}
			if rest != "" && strings.ContainsAny(rest, "/\\") {
				return rest, true
			}
		}
		return "", false
	}
	if strings.HasPrefix(t, "/") {
		if sep := strings.IndexAny(t, ":="); sep >= 2 && sep+1 < len(t) {
			flag := t[1:sep]
			valid := flag != "" && ((flag[0] >= 'A' && flag[0] <= 'Z') || (flag[0] >= 'a' && flag[0] <= 'z'))
			for i := 1; valid && i < len(flag); i++ {
				ch := flag[i]
				if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
					valid = false
				}
			}
			if valid {
				if val := strings.Trim(strings.TrimSpace(t[sep+1:]), "\"'`"); val != "" {
					return val, true
				}
			}
		}
	}
	return "", false
}

// stripFlagValueCandidates returns every path candidate recoverable from a
// flag-style token. It starts with the single value from stripFlagValuePrefix
// and additionally peels multi-letter short-flag bundles such as `-czfbase/x`
// or `-Lobase/x` where the value is welded directly to the flag letters.
func stripFlagValueCandidates(t string) []string {
	var cands []string
	if v, ok := stripFlagValuePrefix(t); ok {
		cands = append(cands, v)
	}
	if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) >= 3 && isASCIILetter(t[1]) {
		for k := 2; k < len(t) && k <= 20; k++ {
			if !(isASCIILetter(t[k-1]) || (k > 2 && t[k-1] >= '0' && t[k-1] <= '9')) {
				break
			}
			cand := strings.Trim(strings.TrimSpace(t[k:]), "\"'`")
			if cand == "" || cand[0] == ':' || cand[0] == '=' || stripWindowsADS(cand) == "" {
				continue
			}
			if len(cand) >= 2 || cand == "~" || cand == "." {
				dup := false
				for _, c := range cands {
					if c == cand {
						dup = true
						break
					}
				}
				if !dup {
					cands = append(cands, cand)
				}
			}
		}
	}
	return cands
}

// resolveRootRelativeWindows resolves a Windows root-relative `/path` token
// against the volume of base (falling back to repoDir when base has no volume).
// It returns ok=false on non-Windows platforms or when no volume is available.
func resolveRootRelativeWindows(slash, base, repoDir string) (string, bool) {
	if runtime.GOOS != "windows" || !strings.HasPrefix(slash, "/") || strings.HasPrefix(slash, "//") {
		return "", false
	}
	vol := filepath.VolumeName(filepath.Clean(base))
	if vol == "" {
		vol = filepath.VolumeName(filepath.Clean(repoDir))
	}
	if vol == "" {
		return "", false
	}
	return filepath.Clean(vol + filepath.FromSlash(slash)), true
}

// resolvePathToken turns a single command-line token into an absolute path when
// the token looks like a filesystem reference. The second return value reports
// whether the token was path-like at all.
func resolvePathToken(token, cwd, repoDir string) (string, bool) {
	t := strings.Trim(strings.TrimSpace(token), "\"'`")
	if stripped, ok := stripFlagValuePrefix(t); ok {
		t = stripped
	}
	if t == "" {
		return "", false
	}
	if !isPathLike(t) {
		return "", false
	}
	expanded := stripWindowsADS(expandHome(expandTildePlus(t, cwd, repoDir)))
	base := strings.TrimSpace(cwd)
	if base == "" {
		base = strings.TrimSpace(repoDir)
	}
	if dr, ok := resolveDriveRelativeWindows(expanded, base); ok {
		return resolveDeepestSymlinks(dr), true
	}
	slash := filepath.ToSlash(expanded)
	if rr, ok := resolveRootRelativeWindows(slash, base, repoDir); ok {
		return resolveDeepestSymlinks(rr), true
	}
	if filepath.IsAbs(expanded) || strings.HasPrefix(slash, "/") || strings.HasPrefix(slash, "//") {
		return resolveDeepestSymlinks(filepath.Clean(filepath.FromSlash(slash))), true
	}
	if base == "" {
		return filepath.Clean(filepath.FromSlash(slash)), true
	}
	joined := filepath.Join(base, filepath.FromSlash(slash))
	return resolveDeepestSymlinks(filepath.Clean(joined)), true
}

// resolveBareOrPathToken resolves a command-line token that may be a bare
// filename or a path-like reference against the active working directory.
func resolveBareOrPathToken(token, cwd, repoDir string) (string, bool) {
	t := strings.Trim(strings.TrimSpace(token), "\"'`")
	if stripped, ok := stripFlagValuePrefix(t); ok {
		t = stripped
	}
	if t == "" {
		return "", false
	}
	if isPathLike(t) {
		return resolvePathToken(t, cwd, repoDir)
	}
	if _, ok := protectedFileNames[pathBaseLower(stripWindowsADS(t))]; ok {
		return resolvePathToken(t, cwd, repoDir)
	}
	cleanT := stripWindowsADS(t)
	base := strings.TrimSpace(cwd)
	if base == "" {
		base = strings.TrimSpace(repoDir)
	}
	if base == "" {
		return "", false
	}
	return resolveDeepestSymlinks(filepath.Clean(filepath.Join(base, filepath.FromSlash(cleanT)))), true
}

// isPathLike reports whether a token plausibly references a filesystem path.
func isPathLike(token string) bool {
	stripped := stripWindowsADS(token)
	if strings.Contains(token, "/") || strings.Contains(token, `\`) || strings.Contains(token, "..") ||
		strings.Contains(stripped, "/") || strings.Contains(stripped, `\`) || strings.Contains(stripped, "..") {
		return true
	}
	if runtime.GOOS == "windows" && len(token) >= 2 && isASCIILetter(token[0]) && token[1] == ':' {
		return true
	}
	base := pathBaseLower(token)
	strippedBase := pathBaseLower(stripped)
	if _, ok := protectedFileNames[base]; ok {
		return true
	}
	if _, ok := protectedFileNames[strippedBase]; ok {
		return true
	}
	if base == agentsDirName || base == stateDirName || base == ".git" {
		return true
	}
	if strippedBase == agentsDirName || strippedBase == stateDirName || strippedBase == ".git" {
		return true
	}
	lower := strings.ToLower(token)
	if strings.HasPrefix(lower, "~") {
		return true
	}
	return hasEnvVarPrefix(token, "$HOME") ||
		hasEnvVarPrefix(token, "${HOME}") ||
		hasEnvVarPrefix(token, "$env:USERPROFILE") ||
		hasEnvVarPrefix(token, "$env:HOME") ||
		hasEnvVarPrefix(token, "%USERPROFILE%")
}

// hasEnvBoundary reports whether an environment-variable reference occupying the
// first prefixLen bytes of s ends at a boundary: end-of-string, "/", or "\\".
// This keeps $HOMEFOO from matching the $HOME prefix.
func hasEnvBoundary(s string, prefixLen int) bool {
	if len(s) < prefixLen {
		return false
	}
	if len(s) == prefixLen {
		return true
	}
	switch s[prefixLen] {
	case '/', '\\':
		return true
	}
	return false
}

// hasEnvVarPrefix reports whether s starts with prefix, matched
// case-insensitively, and that the prefix is followed by a path boundary.
func hasEnvVarPrefix(s, prefix string) bool {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return false
	}
	return hasEnvBoundary(s, len(prefix))
}

// expandHome resolves ~, $HOME, and %USERPROFILE% prefixes against the current
// environment so shell-style targets can be matched against real paths.
// Environment-variable prefixes match case-insensitively but only when followed
// by end-of-string, "/", or "\\" so $HOMEFOO is left untouched.
func expandHome(token string) string {
	t := strings.TrimSpace(token)
	if t == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		home = ""
		for _, key := range []string{"USERPROFILE", "HOME"} {
			if v := strings.TrimSpace(os.Getenv(key)); v != "" {
				home = v
				break
			}
		}
	}
	if home == "" {
		return t
	}
	if t == "~" {
		return home
	}
	lower := strings.ToLower(t)
	if strings.HasPrefix(lower, "~/") || strings.HasPrefix(lower, `~\`) {
		return filepath.Join(home, t[2:])
	}
	for _, prefix := range []string{"${HOME}", "$HOME", "$env:USERPROFILE", "$env:HOME", "%USERPROFILE%"} {
		if hasEnvVarPrefix(t, prefix) {
			return filepath.Join(home, strings.TrimLeft(t[len(prefix):], `/\`))
		}
	}
	return t
}

// tokenizeShellArgs splits a shell command segment into arguments on
// whitespace, unquoted shell operators, and POSIX unquoted backslash escapes,
// stripping quotes cleanly. Empty quoted tokens ("" or ”) are preserved so
// that --repo "" is distinguishable from --repo with no value.
func tokenizeShellArgs(segment string) []string {
	return tokenizeShellArgsWithEscapes(segment, runtime.GOOS != "windows" || hasPOSIXShellPrefix(segment))
}

// tokenizeShellArgsWithEscapes splits a shell command segment into arguments,
// honoring POSIX backslash escapes only when posixEscapes is set. On Windows a
// trailing \" inside double quotes only escapes when the segment invokes a
// POSIX shell, so "C:\temp\" closes cleanly instead of swallowing the rest of
// the command line.
func tokenizeShellArgsWithEscapes(segment string, posixEscapes bool) []string {
	var tokens []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	hadToken := false
	tokenSawNUL := false
	runes := []rune(segment)
	memo := &subScanMemo{}
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		switch {
		case inDouble:
			if ch == '\\' && posixEscapes && i+1 < len(runes) {
				next := runes[i+1]
				if next == '"' || next == '\\' || next == '`' || next == '$' {
					if !tokenSawNUL {
						cur.WriteRune(next)
					}
					i++
					hadToken = true
					continue
				}
			}
			if !posixEscapes {
				if ch == '`' && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '`') {
					if !tokenSawNUL {
						cur.WriteRune(runes[i+1])
					}
					i++
					hadToken = true
					continue
				}
				if ch == '"' && i+1 < len(runes) && runes[i+1] == '"' {
					if !tokenSawNUL {
						cur.WriteRune('"')
					}
					i++
					hadToken = true
					continue
				}
			}
			if ch == '$' {
				if endIdx, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:endIdx]))
					}
					i = endIdx - 1
					hadToken = true
					continue
				}
				if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:endIdx]))
					}
					i = endIdx - 1
					hadToken = true
					continue
				}
			}
			if ch == '`' {
				if posixEscapes {
					if next, ok := skipBacktickSub(runes, i); ok {
						if !tokenSawNUL {
							cur.WriteString(string(runes[i:next]))
						}
						i = next - 1
						hadToken = true
						continue
					}
				} else if i+1 < len(runes) {
					if !tokenSawNUL {
						cur.WriteRune(runes[i+1])
					}
					i++
					hadToken = true
					continue
				}
			}
			if ch == '"' {
				inDouble = false
				hadToken = true
				continue
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
			hadToken = true
		case inSingle:
			if !posixEscapes && ch == '\'' && i+1 < len(runes) && runes[i+1] == '\'' {
				if !tokenSawNUL {
					cur.WriteRune('\'')
				}
				i++
				hadToken = true
				continue
			}
			if ch == '\'' {
				inSingle = false
				hadToken = true
				continue
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
			hadToken = true
		case ch == '@':
			if !posixEscapes {
				if nextIdx, ok := skipPSHereString(runes, i); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:nextIdx]))
					}
					i = nextIdx - 1
					hadToken = true
					continue
				}
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
			hadToken = true
		case ch == '"':
			inDouble = true
			hadToken = true
		case ch == '\'':
			inSingle = true
			hadToken = true
		case ch == '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, i); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:next]))
					}
					hadToken = true
					i = next - 1
					continue
				}
			} else if i+1 < len(runes) {
				if !tokenSawNUL {
					cur.WriteRune(runes[i+1])
				}
				i++
				hadToken = true
				continue
			}
			if hadToken || cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hadToken = false
				tokenSawNUL = false
			}
		case posixEscapes && ch == '\\':
			if i+1 < len(runes) {
				i++
				if !tokenSawNUL {
					cur.WriteRune(runes[i])
				}
				hadToken = true
			}
		case ch == '$' && i+1 < len(runes) && runes[i+1] == '"':
			inDouble = true
			hadToken = true
			i++
		case ch == '$':
			if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
				if !tokenSawNUL {
					cur.WriteString(string(runes[i:endIdx]))
				}
				i = endIdx - 1
				hadToken = true
				continue
			}
			if endIdx, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				if !tokenSawNUL {
					cur.WriteString(string(runes[i:endIdx]))
				}
				i = endIdx - 1
				hadToken = true
				continue
			}
			if posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
				if decoded, nextIdx, ansiNUL, ok := readAnsiCString(runes, i+1); ok {
					if !tokenSawNUL {
						cur.WriteString(decoded)
					}
					if ansiNUL {
						tokenSawNUL = true
					}
					i = nextIdx - 1
					hadToken = true
					continue
				}
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
			hadToken = true
		case ch == '(' && i+1 < len(runes) && runes[i+1] == ')':
			if !tokenSawNUL {
				cur.WriteString("()")
			}
			i++
			hadToken = true
		case ch == '(':
			if hadToken || cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hadToken = false
				tokenSawNUL = false
			}
			tokens = append(tokens, "(")
		case ch == '>' || ch == '<' || ch == '|' || ch == ';' || ch == '&' || ch == ')':
			if hadToken || cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hadToken = false
				tokenSawNUL = false
			}
		case unicode.IsSpace(ch):
			if hadToken || cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hadToken = false
				tokenSawNUL = false
			}
		default:
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
			hadToken = true
		}
	}
	if hadToken || cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// tokenizeCommandLine splits a shell command line on whitespace, quotes, shell
// operators, brace and list separators, backticks, and flag assignment
// separators, dropping the quoting characters. Quoted substrings are recursively
// tokenized so embedded paths and shell separators are exposed as individual
// tokens.
func tokenizeCommandLine(command string) []string {
	return tokenizeCommandLineWithEscapes(command, runtime.GOOS != "windows" || hasPOSIXShellPrefix(command))
}

// tokenizeCommandLineWithEscapes splits a shell command line, honoring POSIX
// backslash escapes only when posixEscapes is set.
func tokenizeCommandLineWithEscapes(command string, posixEscapes bool) []string {
	var tokens []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	hadQuote := false
	tokenSawNUL := false

	flush := func() {
		if cur.Len() > 0 {
			tok := cur.String()
			tokens = append(tokens, tok)
			if hadQuote && strings.ContainsAny(tok, " \t\r\n><|;&=()") {
				for _, sub := range tokenizeCommandLineWithEscapes(tok, posixEscapes) {
					if sub != tok {
						tokens = append(tokens, sub)
					}
				}
			}
			cur.Reset()
			hadQuote = false
			tokenSawNUL = false
		}
	}

	runes := []rune(command)
	memo := &subScanMemo{}
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		switch {
		case inDouble:
			if ch == '\\' && posixEscapes && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
				if !tokenSawNUL {
					cur.WriteRune(runes[i+1])
				}
				i++
				continue
			}
			if !posixEscapes {
				if ch == '`' && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '`') {
					if !tokenSawNUL {
						cur.WriteRune(runes[i+1])
					}
					i++
					hadQuote = true
					continue
				}
				if ch == '"' && i+1 < len(runes) && runes[i+1] == '"' {
					if !tokenSawNUL {
						cur.WriteRune('"')
					}
					i++
					hadQuote = true
					continue
				}
			}
			if ch == '$' {
				if endIdx, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:endIdx]))
					}
					i = endIdx - 1
					continue
				}
				if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:endIdx]))
					}
					i = endIdx - 1
					continue
				}
			}
			if ch == '`' {
				if posixEscapes {
					if next, ok := skipBacktickSub(runes, i); ok {
						if !tokenSawNUL {
							cur.WriteString(string(runes[i:next]))
						}
						i = next - 1
						continue
					}
				} else if i+1 < len(runes) {
					if !tokenSawNUL {
						cur.WriteRune(runes[i+1])
					}
					i++
					continue
				}
			}
			if ch == '"' {
				inDouble = false
				continue
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
		case inSingle:
			if !posixEscapes && ch == '\'' && i+1 < len(runes) && runes[i+1] == '\'' {
				if !tokenSawNUL {
					cur.WriteRune('\'')
				}
				i++
				hadQuote = true
				continue
			}
			if ch == '\'' {
				inSingle = false
				continue
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
		case ch == '@':
			if !posixEscapes {
				if nextIdx, ok := skipPSHereString(runes, i); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:nextIdx]))
					}
					i = nextIdx - 1
					continue
				}
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
		case ch == '"':
			inDouble = true
			hadQuote = true
		case ch == '\'':
			inSingle = true
			hadQuote = true
		case posixEscapes && ch == '\\':
			if i+1 < len(runes) {
				if !tokenSawNUL {
					cur.WriteRune(runes[i+1])
				}
				i++
				continue
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
		case ch == '$' && i+1 < len(runes) && runes[i+1] == '"':
			inDouble = true
			hadQuote = true
			i++
		case ch == '$':
			if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
				if !tokenSawNUL {
					cur.WriteString(string(runes[i:endIdx]))
				}
				i = endIdx - 1
				continue
			}
			if endIdx, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				if !tokenSawNUL {
					cur.WriteString(string(runes[i:endIdx]))
				}
				i = endIdx - 1
				continue
			}
			if posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
				if decoded, nextIdx, ansiNUL, ok := readAnsiCString(runes, i+1); ok {
					if !tokenSawNUL {
						cur.WriteString(decoded)
					}
					if ansiNUL {
						tokenSawNUL = true
					}
					i = nextIdx - 1
					continue
				}
			}
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
		case ch == '[' || ch == ']':
			if strings.ContainsAny(cur.String(), "/\\") {
				if !tokenSawNUL {
					cur.WriteRune(ch)
				}
			} else {
				flush()
			}
		case ch == '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, i); ok {
					if !tokenSawNUL {
						cur.WriteString(string(runes[i:next]))
					}
					i = next - 1
					continue
				}
			} else if i+1 < len(runes) {
				if !tokenSawNUL {
					cur.WriteRune(runes[i+1])
				}
				i++
				continue
			}
			flush()
		case ch == '>' || ch == '<' || ch == '|' || ch == ';' || ch == '&' || ch == '=' || ch == '(' || ch == ')' ||
			ch == '{' || ch == '}' || ch == ',':
			flush()
		case unicode.IsSpace(ch):
			flush()
		default:
			if !tokenSawNUL {
				cur.WriteRune(ch)
			}
		}
	}
	flush()
	return tokens
}

// normalizeForCompare slash-normalizes a path and, on case-insensitive
// platforms, lowercases it so that casing drift cannot slip past the firewall.
func normalizeForCompare(p string) string {
	s := filepath.ToSlash(strings.TrimSpace(p))
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		s = strings.ToLower(s)
	}
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(s, "//?/") {
			rest := s[len("//?/"):]
			if strings.HasPrefix(rest, "unc/") {
				s = "//" + rest[len("unc/"):]
			} else {
				s = rest
			}
		} else if strings.HasPrefix(s, "//./") {
			s = s[len("//./"):]
		}
	}
	return s
}

// normalizeGlobPattern slash-normalizes a path WITHOUT lowercasing it, so that
// glob bracket-class casing (e.g. `[M-a]`) is preserved for case-insensitive
// matching. On Windows it strips `//?/` and `//./` prefixes identically to
// normalizeForCompare, preserving the UNC `//` form case-insensitively on the
// `unc/` prefix.
func normalizeGlobPattern(p string) string {
	s := filepath.ToSlash(strings.TrimSpace(p))
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(s, "//?/") {
			rest := s[len("//?/"):]
			if len(rest) >= len("unc/") && strings.EqualFold(rest[:len("unc/")], "unc/") {
				s = "//" + rest[len("unc/"):]
			} else {
				s = rest
			}
		} else if strings.HasPrefix(s, "//./") {
			s = s[len("//./"):]
		}
	}
	return s
}

// stripWindowsADS removes NTFS alternate data stream suffixes (the ":..." part
// after a colon) from each path segment on Windows, while preserving drive
// letters and device prefixes. On non-Windows platforms it returns p unchanged.
func stripWindowsADS(p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	s := strings.ReplaceAll(p, "\\", "/")
	lower := strings.ToLower(s)
	for _, provider := range []string{"microsoft.powershell.core/filesystem::", "filesystem::"} {
		if strings.HasPrefix(lower, provider) {
			s = s[len(provider):]
			lower = strings.ToLower(s)
			break
		}
	}
	if s == "" {
		return p
	}
	prefix := ""
	if strings.HasPrefix(s, "//?/") {
		prefix = "//?/"
	} else if strings.HasPrefix(s, "//./") {
		prefix = "//./"
	}
	rest := s[len(prefix):]
	drive := ""
	if len(rest) >= 2 && ((rest[0] >= 'a' && rest[0] <= 'z') || (rest[0] >= 'A' && rest[0] <= 'Z')) && rest[1] == ':' {
		drive = rest[:2]
		rest = rest[2:]
	}
	segments := strings.Split(rest, "/")
	for i, seg := range segments {
		if strings.HasPrefix(strings.ToLower(seg), "$env:") {
			continue
		}
		for idx := 0; idx < len(seg); idx++ {
			if seg[idx] == '[' && idx+1 < len(seg) && (seg[idx+1] == ':' || seg[idx+1] == '.' || seg[idx+1] == '=') {
				marker := seg[idx+1]
				closed := -1
				for j := idx + 2; j < len(seg); j++ {
					if seg[j] == marker && j+1 < len(seg) && seg[j+1] == ']' {
						closed = j + 1
						break
					}
				}
				if closed >= 0 {
					idx = closed
					continue
				}
			}
			if seg[idx] == ':' {
				segments[i] = seg[:idx]
				break
			}
		}
	}
	return prefix + drive + strings.Join(segments, "/")
}

func readAnsiCString(runes []rune, start int) (string, int, bool, bool) {
	if start >= len(runes) || runes[start] != '\'' {
		return "", start, false, false
	}
	var b strings.Builder
	sawNUL := false
	writeDecoded := func(r rune) {
		if r == 0 {
			sawNUL = true
			return
		}
		if !sawNUL {
			b.WriteRune(r)
		}
	}
	j := start + 1
	for j < len(runes) {
		ch := runes[j]
		if ch == '\'' {
			return b.String(), j + 1, sawNUL, true
		}
		if ch == '\\' && j+1 < len(runes) {
			j++
			switch runes[j] {
			case 'n':
				writeDecoded('\n')
			case 'r':
				writeDecoded('\r')
			case 't':
				writeDecoded('\t')
			case '\'':
				writeDecoded('\'')
			case '"':
				writeDecoded('"')
			case '\\':
				writeDecoded('\\')
			case 'a':
				writeDecoded('\a')
			case 'b':
				writeDecoded('\b')
			case 'e', 'E':
				writeDecoded(0x1b)
			case 'f':
				writeDecoded('\f')
			case 'v':
				writeDecoded('\v')
			case '?':
				writeDecoded('?')
			case '0', '1', '2', '3', '4', '5', '6', '7':
				val := int(runes[j] - '0')
				digits := 1
				for digits < 3 && j+digits < len(runes) && runes[j+digits] >= '0' && runes[j+digits] <= '7' {
					val = val*8 + int(runes[j+digits]-'0')
					digits++
				}
				j += digits - 1
				writeDecoded(rune(val & 0xff))
			case 'u', 'U':
				maxDigits := 4
				if runes[j] == 'U' {
					maxDigits = 8
				}
				count := 0
				for count < maxDigits && j+count+1 < len(runes) && isHexDigit(runes[j+count+1]) {
					count++
				}
				if count > 0 {
					val, err := strconv.ParseUint(string(runes[j+1:j+count+1]), 16, 32)
					if err == nil && val <= 0x10FFFF {
						writeDecoded(rune(val))
						j += count + 1
						continue
					}
				}
				writeDecoded(runes[j])
			case 'x':
				count := 0
				for count < 2 && j+count+1 < len(runes) && isHexDigit(runes[j+count+1]) {
					count++
				}
				if count > 0 {
					val, err := strconv.ParseUint(string(runes[j+1:j+count+1]), 16, 32)
					if err == nil {
						switch {
						case val == 0:
							writeDecoded(0)
						case val <= 0xff:
							if !sawNUL {
								b.WriteByte(byte(val))
							}
						default:
							writeDecoded(rune(val))
						}
						j += count + 1
						continue
					}
				}
				writeDecoded('x')
			case 'c':
				if j+1 < len(runes) {
					next := runes[j+1]
					if next == '?' {
						writeDecoded(0x7f)
					} else {
						writeDecoded(rune(next & 0x1f))
					}
					j += 2
					continue
				}
				writeDecoded('c')
			default:
				writeDecoded(runes[j])
			}
			j++
			continue
		}
		writeDecoded(ch)
		j++
	}
	return "", start, false, false
}

func isHexDigit(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func writeDecision(w io.Writer, d decision) error {
	return writeJSON(w, d)
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal hook response: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write hook response: %w", err)
	}
	return nil
}
