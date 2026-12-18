package promote

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/rserva/pcapsule/internal/capsule"
	"github.com/rserva/pcapsule/internal/mount"
)

// Finding describes a single leak or denylist hit discovered while scanning
// overlay content before it may be promoted into the licensed base.
type Finding struct {
	Rule  string `json:"rule"`
	Match string `json:"match"`
	Line  int    `json:"line"`
}

// PromoteResult is the outcome of a promote invocation.
type PromoteResult struct {
	OverlayPath      string    `json:"overlay_path"`
	TargetBasePath   string    `json:"target_base_path"`
	Findings         []Finding `json:"findings"`
	RequiresApproval bool      `json:"requires_approval"`
	Applied          bool      `json:"applied"`
	NewBaseSHA       string    `json:"new_base_sha,omitempty"`
	DiffPreview      string    `json:"diff_preview,omitempty"`
}

// PromoteOptions controls a single promote invocation.
type PromoteOptions struct {
	Approve bool
	Force   bool
	Append  bool
	Note    string
}

type auditEntry struct {
	Timestamp      string `json:"timestamp"`
	SourceRepo     string `json:"source_repo"`
	OverlayPath    string `json:"overlay_path"`
	TargetBasePath string `json:"target_base_path"`
	Note           string `json:"note"`
	SHA256         string `json:"sha256"`
}

type denyRule struct {
	raw        string
	normalized string
}

var secretRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"aws-access-key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"github-token", regexp.MustCompile(`(ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})`)},
	{"api-secret-prefix", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{12,}`)},
	{"private-key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)},

	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"slack-token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"google-api-key", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{"stripe-key", regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}`)},
	{"connection-string", regexp.MustCompile(`(?i)(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s:@]+:[^\s@]+@`)},
	{"credential-assignment", regexp.MustCompile(`(?i)\b(?:password|api[_-]?key|secret|token)["']?\s*[:=]\s*(?:"[^"\s]{8,}"|'[^'\s]{8,}'|[A-Za-z0-9_+/\-=.]{8,})(?:\s|$|[,;"')\]\}])`)},
}

const (
	overlayDirName = ".pcapsule"
	mountFileName  = "mount.json"
	auditFileName  = "promote.audit.jsonl"
)

var protectedBaseFiles = []string{"capsule.yaml", "capsule.lock.json", capsule.AuditFile}

// redactSecret never echoes a full secret into findings or audit output.
func redactSecret(s string) string {
	if len(s) <= 10 {
		return "[REDACTED]"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

// normalizeForDenylist strips punctuation and case so that "Acme Corp",
// "acme-corp" and "AcmeCorp" all match the same protected term.
func normalizeForDenylist(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch r {
		case ' ', '-', '_', '.':
			continue
		case '\u200B', '\u200C', '\u200D', '\uFEFF', '\u00AD', '\u2060':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Scan inspects content line by line (1-based line numbers) for credential
// leaks and denylist substrings. Secret matches are always redacted.
func Scan(content string, denylist []string) []Finding {
	var findings []Finding

	var deny []denyRule
	for _, entry := range denylist {
		raw := strings.TrimSpace(entry)
		if raw == "" {
			continue
		}
		norm := normalizeForDenylist(raw)
		if norm == "" {
			continue
		}
		deny = append(deny, denyRule{raw: raw, normalized: norm})
	}

	lines := strings.Split(content, "\n")
	for i, line := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		for _, rule := range secretRules {
			for _, loc := range rule.re.FindAllStringIndex(line, -1) {
				findings = append(findings, Finding{
					Rule:  rule.name,
					Match: redactSecret(strings.TrimSpace(line[loc[0]:loc[1]])),
					Line:  lineNo,
				})
			}
		}
		if len(deny) > 0 {
			normLine := normalizeForDenylist(line)
			for _, d := range deny {
				if strings.Contains(normLine, d.normalized) {
					findings = append(findings, Finding{
						Rule:  "denylist",
						Match: d.raw,
						Line:  lineNo,
					})
				}
			}
		}
	}
	return findings
}

// Promote moves a single overlay artifact into the licensed personal base.
func Promote(repoDir, overlayRelPath, targetBaseRelPath string, approve bool, note string) (*PromoteResult, error) {
	return PromoteWithOptions(repoDir, overlayRelPath, targetBaseRelPath, PromoteOptions{
		Approve: approve,
		Note:    note,
	})
}

// PromoteWithOptions moves a single overlay artifact into the licensed
// personal base. Promotion is blocked outright when any finding is present,
// even with Approve == true. Without approval the base is left untouched
// (dry run) and a diff preview is returned.
func PromoteWithOptions(repoDir, overlayRelPath, targetBaseRelPath string, opts PromoteOptions) (*PromoteResult, error) {
	if strings.TrimSpace(repoDir) == "" {
		return nil, fmt.Errorf("promote: repo directory is required")
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("promote: resolve repo: %w", err)
	}

	state, err := mount.Status(absRepo)
	if err != nil {
		return nil, fmt.Errorf("promote: read mount state: %w", err)
	}
	if state == nil || strings.TrimSpace(state.BasePath) == "" {
		return nil, fmt.Errorf("promote: no mount state found for repo %s", absRepo)
	}

	if err := verifyBaseLock(state.BasePath, state.BaseSHA256); err != nil {
		return nil, err
	}

	manifest, err := capsule.Load(state.BasePath)
	if err != nil {
		return nil, fmt.Errorf("promote: load capsule: %w", err)
	}

	overlayRoot := filepath.Join(absRepo, overlayDirName, "overlay")
	overlayAbs, err := resolveInside(overlayRoot, overlayRelPath)
	if err != nil {
		return nil, fmt.Errorf("promote: overlay path %q: %w", overlayRelPath, err)
	}

	targetRel, err := normalizeRel(targetBaseRelPath)
	if err != nil {
		return nil, fmt.Errorf("promote: target path %q: %w", targetBaseRelPath, err)
	}
	if isProtectedBaseFile(targetRel) {
		return nil, fmt.Errorf("promote: refusing to overwrite protected base file %q", targetRel)
	}
	targetAbs, err := resolveInside(state.BasePath, targetRel)
	if err != nil {
		return nil, fmt.Errorf("promote: target path %q: %w", targetBaseRelPath, err)
	}

	content, err := os.ReadFile(overlayAbs)
	if err != nil {
		return nil, fmt.Errorf("promote: read overlay file: %w", err)
	}

	findings := Scan(string(content), manifest.Promote.Denylist)
	noteFindings := Scan(opts.Note, manifest.Promote.Denylist)
	findings = append(findings, noteFindings...)
	if len(findings) > 0 {
		return &PromoteResult{
			OverlayPath:      filepath.ToSlash(overlayRelPath),
			TargetBasePath:   filepath.ToSlash(targetRel),
			Findings:         findings,
			RequiresApproval: true,
			Applied:          false,
		}, fmt.Errorf("promotion blocked: %d leak/denylist finding(s)", len(findings))
	}

	prior, priorExisted, err := readIfExists(targetAbs)
	if err != nil {
		return nil, err
	}

	var next []byte
	if opts.Append && priorExisted {
		next = append(append([]byte{}, prior...), content...)
	} else {
		next = append([]byte{}, content...)
	}

	targetExists := priorExisted
	preview := diffPreview(string(prior), string(next))

	if targetExists && !opts.Force && !opts.Append {
		if opts.Approve {
			return &PromoteResult{
				OverlayPath:      filepath.ToSlash(overlayRelPath),
				TargetBasePath:   filepath.ToSlash(targetRel),
				Findings:         nil,
				RequiresApproval: true,
				Applied:          false,
				DiffPreview:      preview,
			}, fmt.Errorf("promote: target %q already exists (use --force to overwrite or --append to append)", targetRel)
		}
		return &PromoteResult{
			OverlayPath:      filepath.ToSlash(overlayRelPath),
			TargetBasePath:   filepath.ToSlash(targetRel),
			Findings:         nil,
			RequiresApproval: true,
			Applied:          false,
			DiffPreview:      preview,
		}, nil
	}

	if !opts.Approve {
		return &PromoteResult{
			OverlayPath:      filepath.ToSlash(overlayRelPath),
			TargetBasePath:   filepath.ToSlash(targetRel),
			Findings:         nil,
			RequiresApproval: true,
			Applied:          false,
			DiffPreview:      preview,
		}, nil
	}

	if err := os.MkdirAll(filepath.Dir(targetAbs), 0o755); err != nil {
		return nil, fmt.Errorf("promote: create target directory: %w", err)
	}
	if err := writeFileAtomic(targetAbs, next, 0o644); err != nil {
		return nil, fmt.Errorf("promote: write target file: %w", err)
	}

	lf, err := capsule.Seal(state.BasePath)
	if err != nil {
		if rbErr := rollbackTarget(targetAbs, prior, priorExisted); rbErr != nil {
			return nil, fmt.Errorf("promote: re-seal base: %w (rollback failed: %v)", err, rbErr)
		}
		return nil, fmt.Errorf("promote: re-seal base: %w", err)
	}

	sum := sha256.Sum256(content)
	entry := auditEntry{
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		SourceRepo:     hashRepo(absRepo),
		OverlayPath:    filepath.ToSlash(overlayRelPath),
		TargetBasePath: filepath.ToSlash(targetRel),
		Note:           opts.Note,
		SHA256:         hex.EncodeToString(sum[:]),
	}
	if err := appendAudit(state.BasePath, entry); err != nil {
		if rbErr := rollbackTarget(targetAbs, prior, priorExisted); rbErr != nil {
			return nil, fmt.Errorf("promote: append audit: %w (rollback failed: %v)", err, rbErr)
		}
		if _, sealErr := capsule.Seal(state.BasePath); sealErr != nil {
			return nil, fmt.Errorf("promote: append audit: %w (re-seal failed: %v)", err, sealErr)
		}
		return nil, fmt.Errorf("promote: append audit: %w", err)
	}

	if err := mount.UpdateBaseSHA(absRepo, lf.RootHash); err != nil {
		if rbErr := rollbackTarget(targetAbs, prior, priorExisted); rbErr != nil {
			return nil, fmt.Errorf("promote: update base sha: %w (rollback failed: %v)", err, rbErr)
		}
		if _, sealErr := capsule.Seal(state.BasePath); sealErr != nil {
			return nil, fmt.Errorf("promote: update base sha: %w (re-seal failed: %v)", err, sealErr)
		}
		return nil, fmt.Errorf("promote: update base sha: %w", err)
	}
	state.BaseSHA256 = lf.RootHash

	return &PromoteResult{
		OverlayPath:      filepath.ToSlash(overlayRelPath),
		TargetBasePath:   filepath.ToSlash(targetRel),
		Findings:         nil,
		RequiresApproval: false,
		Applied:          true,
		NewBaseSHA:       lf.RootHash,
		DiffPreview:      preview,
	}, nil
}

// verifyBaseLock refuses promotion when the base lock is missing, dirty, or
// when the recorded root hash no longer matches the expected base SHA.
func verifyBaseLock(basePath, expectedSHA string) error {
	lockPath := filepath.Join(basePath, capsule.LockFile)
	data, err := os.ReadFile(lockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("promote: refusing to promote into unsealed base: %s is missing", capsule.LockFile)
		}
		return fmt.Errorf("promote: stat base lock: %w", err)
	}
	clean, diffs, err := capsule.VerifyLock(basePath)
	if err != nil {
		return fmt.Errorf("promote: verify base lock: %w", err)
	}
	if !clean {
		return fmt.Errorf("promote: refusing to promote into tampered base: %s", strings.Join(diffs, "; "))
	}
	if strings.TrimSpace(expectedSHA) != "" {
		var lock struct {
			RootHash string `json:"root_hash"`
		}
		if err := json.Unmarshal(data, &lock); err != nil {
			return fmt.Errorf("promote: parse base lock: %w", err)
		}
		if !strings.EqualFold(strings.TrimSpace(lock.RootHash), strings.TrimSpace(expectedSHA)) {
			return fmt.Errorf("promote: refusing to promote into tampered base: root hash mismatch")
		}
	}
	return nil
}

func hashRepo(absRepo string) string {
	key := filepath.ToSlash(absRepo)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		key = strings.ToLower(key)
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:16]
}

func readIfExists(p string) ([]byte, bool, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("promote: read target file: %w", err)
	}
	return data, true, nil
}

func rollbackTarget(targetAbs string, prior []byte, priorExisted bool) error {
	if priorExisted {
		return writeFileAtomic(targetAbs, prior, 0o644)
	}
	if err := os.Remove(targetAbs); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func writeFileAtomic(p string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(p)
	tmp, err := os.CreateTemp(dir, ".pcapsule-promote-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, p)
}

func appendAudit(basePath string, entry auditEntry) error {
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("promote: encode audit entry: %w", err)
	}
	auditPath := filepath.Join(basePath, auditFileName)
	f, err := os.OpenFile(auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("promote: open audit log: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("promote: write audit log: %w", err)
	}
	return nil
}

func isProtectedBaseFile(rel string) bool {
	slash := strings.ReplaceAll(filepath.ToSlash(rel), "\\", "/")
	for _, seg := range strings.Split(slash, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if equalFold(seg, ".git") {
			return true
		}
	}
	name := path.Base(slash)
	for _, p := range protectedBaseFiles {
		if equalFold(name, p) {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	return strings.EqualFold(a, b)
}

// normalizeRel validates a relative path and returns its slash-normalized form.
func normalizeRel(rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("empty path")
	}
	slash := strings.ReplaceAll(filepath.ToSlash(rel), "\\", "/")
	if strings.HasPrefix(slash, "/") || filepath.VolumeName(rel) != "" || (len(slash) >= 2 && slash[1] == ':' && ((slash[0] >= 'A' && slash[0] <= 'Z') || (slash[0] >= 'a' && slash[0] <= 'z'))) {
		return "", fmt.Errorf("absolute path not allowed: %s", rel)
	}
	cleaned := path.Clean(slash)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path escapes root: %s", rel)
	}
	if cleaned == "." || cleaned == "" {
		return "", fmt.Errorf("path must name a file: %s", rel)
	}
	return cleaned, nil
}

// resolveInside confines rel strictly inside root, rejecting traversal,
// absolute escapes, and symlink escapes.
func resolveInside(root, rel string) (string, error) {
	cleaned, err := normalizeRel(rel)
	if err != nil {
		return "", err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	absRoot = filepath.Clean(absRoot)

	realRoot, err := resolveReal(absRoot, absRoot)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absRoot, filepath.FromSlash(cleaned))
	real, err := resolveReal(absRoot, target)
	if err != nil {
		return "", err
	}
	if !strictlyInside(realRoot, real) {
		return "", fmt.Errorf("path escapes root: %s", rel)
	}
	return real, nil
}

// resolveReal resolves symlinks for the deepest existing ancestor of target and
// re-joins the remaining components.
func resolveReal(absRoot, target string) (string, error) {
	rest := []string{}
	cur := filepath.Clean(target)
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", fmt.Errorf("resolve symlinks: %w", err)
			}
			for i := len(rest) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, rest[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		rest = append(rest, filepath.Base(cur))
		cur = parent
	}
	return filepath.Clean(target), nil
}

func strictlyInside(root, target string) bool {
	r := filepath.Clean(root)
	t := filepath.Clean(target)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		r = strings.ToLower(r)
		t = strings.ToLower(t)
	}
	if r == t {
		return false
	}
	return strings.HasPrefix(t, r+string(filepath.Separator))
}

func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// diffPreview renders a minimal line-level diff between old and new content.
func diffPreview(oldText, newText string) string {
	if len(oldText)+len(newText) > 256*1024 {
		return boundedSummaryDiff(oldText, newText)
	}
	oldLines := splitLines(oldText)
	newLines := splitLines(newText)

	n, m := len(oldLines), len(newLines)
	if n > 500 || m > 500 || int64(n)*int64(m) > 250000 {
		return boundedSummaryDiff(oldText, newText)
	}
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			switch {
			case oldLines[i] == newLines[j]:
				dp[i][j] = dp[i+1][j+1] + 1
			case dp[i+1][j] >= dp[i][j+1]:
				dp[i][j] = dp[i+1][j]
			default:
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var b strings.Builder
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case oldLines[i] == newLines[j]:
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			b.WriteString("- " + oldLines[i] + "\n")
			i++
		default:
			b.WriteString("+ " + newLines[j] + "\n")
			j++
		}
	}
	for ; i < n; i++ {
		b.WriteString("- " + oldLines[i] + "\n")
	}
	for ; j < m; j++ {
		b.WriteString("+ " + newLines[j] + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// boundedSummaryDiff renders a capped head/tail summary when the full LCS
// diff would be too expensive to compute.
func boundedSummaryDiff(oldText, newText string) string {
	const limit = 10
	const maxBytes = 16 * 1024
	oldLines := splitLines(oldText)
	newLines := splitLines(newText)
	var b strings.Builder
	truncated := false
	fmt.Fprintf(&b, "- %d old lines / + %d new lines\n", len(oldLines), len(newLines))
	writeLine := func(prefix, ln string) bool {
		overhead := len(prefix) + 1
		if b.Len()+overhead >= maxBytes {
			truncated = true
			return false
		}
		room := maxBytes - b.Len() - overhead
		if len(ln) > room {
			if room > 0 {
				b.WriteString(prefix + " " + ln[:room])
			}
			truncated = true
			return false
		}
		b.WriteString(prefix + " " + ln + "\n")
		return true
	}
	appendCapped := func(prefix string, lines []string) {
		if len(lines) == 0 {
			return
		}
		if len(lines) <= limit*2 {
			for _, ln := range lines {
				if !writeLine(prefix, ln) {
					return
				}
			}
			return
		}
		for i := 0; i < limit; i++ {
			if !writeLine(prefix, lines[i]) {
				return
			}
		}
		fmt.Fprintf(&b, "%s ... diff truncated (%d more lines)\n", prefix, len(lines)-limit*2)
		for i := len(lines) - limit; i < len(lines); i++ {
			if !writeLine(prefix, lines[i]) {
				return
			}
		}
	}
	appendCapped("-", oldLines)
	appendCapped("+", newLines)
	out := strings.TrimRight(b.String(), "\n")
	if truncated {
		out += "\n... diff truncated\n"
	}
	return out
}
