package promote

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/rserva/pcapsule/internal/capsule"
	"github.com/rserva/pcapsule/internal/mount"
)

// setup creates a fresh capsule base, optionally applies a promote denylist,
// and mounts it into a fresh temporary repo directory. The authoritative
// out-of-repo mount state store is redirected into a per-test temp dir so
// tests never touch the developer's real ~/.pcapsule directory.
func setup(t *testing.T, denylist []string) (baseDir string, repoDir string) {
	t.Helper()

	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	tmp := t.TempDir()
	baseDir = filepath.Join(tmp, "base")
	repoDir = filepath.Join(tmp, "repo")

	if err := capsule.Init(baseDir, "test-capsule", "test-owner"); err != nil {
		t.Fatalf("capsule.Init: %v", err)
	}

	if len(denylist) > 0 {
		applyDenylist(t, baseDir, denylist)
	}

	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	if _, err := mount.Mount(baseDir, repoDir); err != nil {
		t.Fatalf("mount.Mount: %v", err)
	}

	return baseDir, repoDir
}

// applyDenylist rewrites capsule.yaml with the given denylist and re-seals the
// base so the lockfile stays consistent before mounting.
func applyDenylist(t *testing.T, baseDir string, entries []string) {
	t.Helper()

	path := filepath.Join(baseDir, "capsule.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read capsule.yaml: %v", err)
	}

	var m capsule.Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal capsule.yaml: %v", err)
	}

	m.Promote.Denylist = entries

	out, err := yaml.Marshal(&m)
	if err != nil {
		t.Fatalf("marshal capsule.yaml: %v", err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatalf("write capsule.yaml: %v", err)
	}

	if _, err := capsule.Seal(baseDir); err != nil {
		t.Fatalf("capsule.Seal: %v", err)
	}
}

func writeOverlay(t *testing.T, repoDir, relPath, content string) string {
	t.Helper()

	full := filepath.Join(repoDir, ".pcapsule", "overlay", filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir overlay parent: %v", err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write overlay file: %v", err)
	}
	return filepath.ToSlash(relPath)
}

func hasRule(findings []Finding, rule string) bool {
	for i := range findings {
		if findings[i].Rule == rule {
			return true
		}
	}
	return false
}

func findFinding(findings []Finding, rule string, line int) *Finding {
	for i := range findings {
		if findings[i].Rule == rule && findings[i].Line == line {
			return &findings[i]
		}
	}
	return nil
}

func mustNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("expected %q to not exist, stat err=%v", path, err)
	}
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}

func readAuditLines(t *testing.T, baseDir string) []string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(baseDir, "promote.audit.jsonl"))
	if err != nil {
		t.Fatalf("read promote.audit.jsonl: %v", err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func readAuditEntry(t *testing.T, baseDir string, index int) map[string]any {
	t.Helper()

	lines := readAuditLines(t, baseDir)
	if index >= len(lines) {
		t.Fatalf("expected at least %d audit lines, got %d", index+1, len(lines))
	}

	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[index]), &entry); err != nil {
		t.Fatalf("unmarshal audit line %d: %v (line=%q)", index, err, lines[index])
	}
	return entry
}

func TestRedactSecret(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "[REDACTED]"},
		{"short", "abc", "[REDACTED]"},
		{"exactly ten", "0123456789", "[REDACTED]"},
		{"eleven", "01234567890", "0123…7890"},
		{"aws shaped", "AKIAIOSFODNN7EXAMPLE", "AKIA…MPLE"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSecret(tc.in)
			if got != tc.want {
				t.Errorf("redactSecret(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if len(tc.in) > 10 && strings.Contains(got, tc.in) {
				t.Errorf("redactSecret(%q) = %q still contains the raw secret", tc.in, got)
			}
		})
	}
}

func TestScanDetectsSecretsAndDenylist(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		denylist []string
		rule     string
		line     int
	}{
		{
			name:    "aws access key id",
			content: "credential AKIAIOSFODNN7EXAMPLE\n",
			rule:    "aws-access-key",
			line:    1,
		},
		{
			name:    "github classic token",
			content: "tok ghp_aaaabbbbccccdddd\n",
			rule:    "github-token",
			line:    1,
		},
		{
			name:    "github fine grained token",
			content: "tok github_pat_aaaabbbbccccdddd\n",
			rule:    "github-token",
			line:    1,
		},
		{
			name:    "sk prefixed api secret",
			content: "k sk-aaaabbbbccccdddd\n",
			rule:    "api-secret-prefix",
			line:    1,
		},
		{
			name:    "private key header",
			content: "-----BEGIN RSA PRIVATE KEY-----\n",
			rule:    "private-key",
			line:    1,
		},
		{
			name:    "password assignment",
			content: "password= hunter2hunter2\n",
			rule:    "credential-assignment",
			line:    1,
		},
		{
			name:    "api key assignment",
			content: "api_key: abcdef123456\n",
			rule:    "credential-assignment",
			line:    1,
		},
		{
			name:     "denylist case insensitive lower pattern upper content",
			content:  "ACMECORP internal guide\n",
			denylist: []string{"AcmeCorp"},
			rule:     "denylist",
			line:     1,
		},
		{
			name:     "denylist case insensitive upper pattern lower content",
			content:  "see internal.acme.local for details\n",
			denylist: []string{"INTERNAL.ACME.LOCAL"},
			rule:     "denylist",
			line:     1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := Scan(tc.content, tc.denylist)
			f := findFinding(findings, tc.rule, tc.line)
			if f == nil {
				t.Fatalf("expected finding rule=%q line=%d, got %+v", tc.rule, tc.line, findings)
			}
			if f.Match == "" {
				t.Errorf("expected non-empty Match for rule %q", tc.rule)
			}
		})
	}
}

func TestScanExpandedSecretRules(t *testing.T) {
	cases := []struct {
		name    string
		content string
		rule    string
		raw     string
	}{
		{
			name:    "jwt",
			content: "auth eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
			rule:    "jwt",
			raw:     "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		},
		{
			name:    "slack bot token",
			content: "slack " + "xoxb-" + "123456789012-" + "1234567890123-" + "abcdefghijklmnopqrstuvwxyz\n",
			rule:    "slack-token",
			raw:     "abcdefghijklmnopqrstuvwxyz",
		},
		{
			name:    "google api key",
			content: "gkey AIzaSyA1234567890abcdefghijklmnopqrstuv\n",
			rule:    "google-api-key",
			raw:     "AIzaSyA1234567890abcdefghijklmnopqrstuv",
		},
		{
			name:    "stripe live secret key",
			content: "stripe " + "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc\n",
			rule:    "stripe-key",
			raw:     "4eC39HqLyjWDarjtT1zdp7dc",
		},
		{
			name:    "postgres connection string",
			content: "dsn postgres://svc:hunter2hunter2@db.internal.example:5432/app\n",
			rule:    "connection-string",
			raw:     "hunter2hunter2",
		},
		{
			name:    "mongodb srv connection string",
			content: "dsn mongodb+srv://svc:hunter2hunter2@cluster0.example.mongodb.net\n",
			rule:    "connection-string",
			raw:     "hunter2hunter2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := Scan(tc.content, nil)
			f := findFinding(findings, tc.rule, 1)
			if f == nil {
				t.Fatalf("expected finding rule=%q line=1, got %+v", tc.rule, findings)
			}
			if f.Match == "" {
				t.Fatalf("expected non-empty Match for rule %q", tc.rule)
			}
			if strings.Contains(f.Match, tc.raw) {
				t.Errorf("rule %q: Match %q still contains raw secret %q", tc.rule, f.Match, tc.raw)
			}
		})
	}
}

func TestScanRedactsSecretMatches(t *testing.T) {
	cases := []struct {
		name    string
		content string
		rule    string
		raw     string
	}{
		{
			name:    "aws access key",
			content: "credential AKIAIOSFODNN7EXAMPLE\n",
			rule:    "aws-access-key",
			raw:     "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:    "github token",
			content: "tok ghp_aaaabbbbccccdddd\n",
			rule:    "github-token",
			raw:     "ghp_aaaabbbbccccdddd",
		},
		{
			name:    "private key",
			content: "-----BEGIN RSA PRIVATE KEY-----\n",
			rule:    "private-key",
			raw:     "BEGIN RSA PRIVATE KEY",
		},
		{
			name:    "credential assignment",
			content: "password= hunter2hunter2\n",
			rule:    "credential-assignment",
			raw:     "hunter2hunter2",
		},
		{
			name:    "jwt signature",
			content: "auth eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
			rule:    "jwt",
			raw:     "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		},
		{
			name:    "stripe key",
			content: "stripe " + "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc\n",
			rule:    "stripe-key",
			raw:     "4eC39HqLyjWDarjtT1zdp7dc",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := Scan(tc.content, nil)
			f := findFinding(findings, tc.rule, 1)
			if f == nil {
				t.Fatalf("expected finding rule=%q line=1, got %+v", tc.rule, findings)
			}
			if strings.Contains(f.Match, tc.raw) {
				t.Errorf("rule %q: Match %q leaks raw secret %q", tc.rule, f.Match, tc.raw)
			}
			if f.Match == "" {
				t.Errorf("rule %q: expected non-empty redacted Match", tc.rule)
			}
			if !strings.Contains(f.Match, "…") && f.Match != "[REDACTED]" {
				t.Errorf("rule %q: expected redaction marker in Match, got %q", tc.rule, f.Match)
			}
		})
	}
}

func TestScanDenylistStoresEntryNotLineText(t *testing.T) {
	findings := Scan("AcmeCorp internal guide\n", []string{"Acme Corp"})
	f := findFinding(findings, "denylist", 1)
	if f == nil {
		t.Fatalf("expected denylist finding, got %+v", findings)
	}
	if !strings.Contains(strings.ToLower(f.Match), "acme") {
		t.Errorf("expected Match to reference the denylist entry, got %q", f.Match)
	}
	if strings.Contains(f.Match, "guide") {
		t.Errorf("expected Match to avoid surrounding line text, got %q", f.Match)
	}
}

func TestScanDenylistNormalization(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		denylist []string
	}{
		{
			name:     "spaced pattern matches unspaced content",
			content:  "AcmeCorp internal guide\n",
			denylist: []string{"Acme Corp"},
		},
		{
			name:     "dashed pattern matches underscored content",
			content:  "ACME_CORP internal guide\n",
			denylist: []string{"acme-corp"},
		},
		{
			name:     "dotted pattern matches unseparated content",
			content:  "host internalacmelocal here\n",
			denylist: []string{"Internal.Acme.Local"},
		},
		{
			name:     "underscored pattern matches dotted content",
			content:  "host internal.acme.local here\n",
			denylist: []string{"internal_acme_local"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := Scan(tc.content, tc.denylist)
			if !hasRule(findings, "denylist") {
				t.Fatalf("expected denylist finding for content %q with denylist %v, got %+v", tc.content, tc.denylist, findings)
			}
		})
	}
}

func TestScanCredentialAssignmentDoesNotFalsePositiveOnFunctionCall(t *testing.T) {
	content := "token = getToken()\n" +
		"password = loadPassword()\n" +
		"api_key = getAPIKey()\n" +
		"secret = computeSecret()\n"

	findings := Scan(content, nil)
	if hasRule(findings, "credential-assignment") {
		t.Errorf("expected no credential-assignment false positive, got %+v", findings)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for benign code, got %+v", findings)
	}
}

func TestScanUsesOneBasedLineNumbers(t *testing.T) {
	content := "clean first line\nanother clean line\nAKIAIOSFODNN7EXAMPLE\n"

	findings := Scan(content, nil)
	if findFinding(findings, "aws-access-key", 3) == nil {
		t.Fatalf("expected aws-access-key finding on line 3, got %+v", findings)
	}
	if findFinding(findings, "aws-access-key", 1) != nil {
		t.Errorf("did not expect aws-access-key finding on line 1, got %+v", findings)
	}
}

func TestScanCleanContentProducesNoFindings(t *testing.T) {
	findings := Scan("Always wrap errors with %w\nno secrets here\n", []string{"AcmeCorp"})
	if len(findings) != 0 {
		t.Fatalf("expected no findings for clean content, got %+v", findings)
	}
}

func TestScanIgnoresEmptyDenylistEntries(t *testing.T) {
	findings := Scan("Always wrap errors with %w\n", []string{""})
	if len(findings) != 0 {
		t.Fatalf("expected no findings with empty denylist entry, got %+v", findings)
	}
}

func TestPromoteBlocksSecretEvenWithApproval(t *testing.T) {
	baseDir, repoDir := setup(t, nil)

	shaBefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	writeOverlay(t, repoDir, "leaks/aws.md", "credential AKIAIOSFODNN7EXAMPLE\n")

	res, err := Promote(repoDir, "leaks/aws.md", "docs/aws.md", true, "i approve this")
	if err == nil {
		t.Fatal("expected promote to be blocked for secret content even with approve=true")
	}
	if res == nil {
		t.Fatal("expected non-nil PromoteResult")
	}
	if res.Applied {
		t.Error("expected Applied=false when secrets are detected")
	}
	if !res.RequiresApproval {
		t.Error("expected RequiresApproval=true")
	}
	if len(res.Findings) == 0 {
		t.Error("expected at least one finding")
	}
	if !hasRule(res.Findings, "aws-access-key") {
		t.Errorf("expected aws-access-key finding, got %+v", res.Findings)
	}
	for i := range res.Findings {
		if strings.Contains(res.Findings[i].Match, "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("finding %q leaks the raw secret", res.Findings[i].Match)
		}
	}
	if res.OverlayPath != "leaks/aws.md" {
		t.Errorf("expected OverlayPath=leaks/aws.md, got %q", res.OverlayPath)
	}
	if res.TargetBasePath != "docs/aws.md" {
		t.Errorf("expected TargetBasePath=docs/aws.md, got %q", res.TargetBasePath)
	}

	mustNotExist(t, filepath.Join(baseDir, "docs", "aws.md"))

	shaAfter, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if shaAfter != shaBefore {
		t.Errorf("expected base unchanged, before=%s after=%s", shaBefore, shaAfter)
	}
}

func TestPromoteBlocksDenylistEvenWithApproval(t *testing.T) {
	baseDir, repoDir := setup(t, []string{"AcmeCorp", "internal.acme.local"})

	shaBefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	writeOverlay(t, repoDir, "notes/acme.md", "AcmeCorp internal guide\n")

	res, err := Promote(repoDir, "notes/acme.md", "docs/acme.md", true, "approve anyway")
	if err == nil {
		t.Fatal("expected promote to be blocked for denylist content even with approve=true")
	}
	if res == nil {
		t.Fatal("expected non-nil PromoteResult")
	}
	if res.Applied {
		t.Error("expected Applied=false when denylist matches")
	}
	if !res.RequiresApproval {
		t.Error("expected RequiresApproval=true")
	}
	if !hasRule(res.Findings, "denylist") {
		t.Errorf("expected denylist finding, got %+v", res.Findings)
	}

	mustNotExist(t, filepath.Join(baseDir, "docs", "acme.md"))

	shaAfter, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if shaAfter != shaBefore {
		t.Errorf("expected base unchanged, before=%s after=%s", shaBefore, shaAfter)
	}
}

func TestPromoteRejectsPathEscapes(t *testing.T) {
	baseDir, repoDir := setup(t, nil)
	tmp := filepath.Dir(repoDir)

	shaBefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	cases := []struct {
		name           string
		overlayRelPath string
		targetRelPath  string
	}{
		{"overlay dotdot", "../escape.md", "docs/ok.md"},
		{"overlay absolute", "/tmp/escape.md", "docs/ok.md"},
		{"overlay nested dotdot", "sub/../../escape.md", "docs/ok.md"},
		{"target dotdot", "ok.md", "../outside.md"},
		{"target absolute", "ok.md", "/etc/passwd"},
		{"target capsule manifest", "ok.md", "capsule.yaml"},
		{"target lockfile", "ok.md", "capsule.lock.json"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Promote(repoDir, tc.overlayRelPath, tc.targetRelPath, true, "should never apply")
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if res != nil && res.Applied {
				t.Errorf("expected Applied=false for %s", tc.name)
			}
		})
	}

	mustNotExist(t, filepath.Join(tmp, "escape.md"))
	mustNotExist(t, filepath.Join(tmp, "outside.md"))

	shaAfter, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if shaAfter != shaBefore {
		t.Errorf("expected base unchanged after escape attempts, before=%s after=%s", shaBefore, shaAfter)
	}
}

func TestPromoteDryRunLeavesBaseUntouched(t *testing.T) {
	baseDir, repoDir := setup(t, nil)

	shaBefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	writeOverlay(t, repoDir, "clean.md", "Always wrap errors with %w\n")

	res, err := Promote(repoDir, "clean.md", "docs/clean.md", false, "")
	if err != nil {
		t.Fatalf("Promote dry-run: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil PromoteResult")
	}
	if res.Applied {
		t.Error("expected Applied=false for dry-run")
	}
	if !res.RequiresApproval {
		t.Error("expected RequiresApproval=true for dry-run")
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings for clean content, got %+v", res.Findings)
	}
	if res.NewBaseSHA != "" {
		t.Errorf("expected empty NewBaseSHA for dry-run, got %q", res.NewBaseSHA)
	}

	mustNotExist(t, filepath.Join(baseDir, "docs", "clean.md"))
	mustNotExist(t, filepath.Join(baseDir, "promote.audit.jsonl"))

	shaAfter, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if shaAfter != shaBefore {
		t.Errorf("expected base unchanged on dry-run, before=%s after=%s", shaBefore, shaAfter)
	}
}

func TestPromoteApprovedWritesBaseAppendsAuditAndReseals(t *testing.T) {
	baseDir, repoDir := setup(t, nil)

	shaBefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	const content = "Always wrap errors with %w\n"
	writeOverlay(t, repoDir, "clean.md", content)

	res, err := Promote(repoDir, "clean.md", "docs/clean.md", true, "approved by owner")
	if err != nil {
		t.Fatalf("Promote approved: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil PromoteResult")
	}
	if !res.Applied {
		t.Error("expected Applied=true")
	}
	if res.NewBaseSHA == "" {
		t.Fatal("expected non-empty NewBaseSHA")
	}
	if res.NewBaseSHA == shaBefore {
		t.Errorf("expected base hash to change, both are %s", res.NewBaseSHA)
	}

	got, err := os.ReadFile(filepath.Join(baseDir, "docs", "clean.md"))
	if err != nil {
		t.Fatalf("read promoted file: %v", err)
	}
	if string(got) != content {
		t.Errorf("promoted content mismatch: want %q got %q", content, string(got))
	}

	lines := readAuditLines(t, baseDir)
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 audit line, got %d", len(lines))
	}

	entry := readAuditEntry(t, baseDir, 0)
	for _, key := range []string{"timestamp", "source_repo", "overlay_path", "target_base_path", "note", "sha256"} {
		if _, ok := entry[key]; !ok {
			t.Errorf("audit entry missing key %q: %v", key, entry)
		}
	}
	if note, _ := entry["note"].(string); note != "approved by owner" {
		t.Errorf("expected audit note %q, got %q", "approved by owner", note)
	}
	if op, _ := entry["overlay_path"].(string); !strings.Contains(op, "clean.md") {
		t.Errorf("expected audit overlay_path to reference clean.md, got %q", op)
	}
	if tp, _ := entry["target_base_path"].(string); !strings.Contains(tp, "clean.md") {
		t.Errorf("expected audit target_base_path to reference clean.md, got %q", tp)
	}

	ok, diffs, err := capsule.VerifyLock(baseDir)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Errorf("expected lock to be valid after promote, diffs=%v", diffs)
	}

	lockData, err := os.ReadFile(filepath.Join(baseDir, "capsule.lock.json"))
	if err != nil {
		t.Fatalf("read capsule.lock.json: %v", err)
	}
	var lf capsule.Lockfile
	if err := json.Unmarshal(lockData, &lf); err != nil {
		t.Fatalf("unmarshal lockfile: %v", err)
	}
	found := false
	for _, e := range lf.Entries {
		if strings.HasSuffix(filepath.ToSlash(e.Path), "docs/clean.md") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected lockfile entry for docs/clean.md, entries=%+v", lf.Entries)
	}

	state, err := mount.Status(repoDir)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	if state.BaseSHA256 != res.NewBaseSHA {
		t.Errorf("expected mount state BaseSHA256=%q, got %q", res.NewBaseSHA, state.BaseSHA256)
	}

	shaAfter, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if shaAfter != res.NewBaseSHA {
		t.Errorf("expected ComputeDirHash=%q to match NewBaseSHA=%q", shaAfter, res.NewBaseSHA)
	}
}

func TestPromoteRefusesTamperedBase(t *testing.T) {
	baseDir, repoDir := setup(t, nil)

	manifestPath := filepath.Join(baseDir, "capsule.yaml")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read capsule.yaml: %v", err)
	}
	if err := os.WriteFile(manifestPath, append(data, []byte("\n# tampered after seal\n")...), 0o644); err != nil {
		t.Fatalf("tamper capsule.yaml: %v", err)
	}

	if ok, _, err := capsule.VerifyLock(baseDir); err == nil && ok {
		t.Fatal("expected VerifyLock to report a tampered base before promote")
	}

	writeOverlay(t, repoDir, "clean.md", "Always wrap errors with %w\n")

	res, err := PromoteWithOptions(repoDir, "clean.md", "docs/clean.md", PromoteOptions{
		Approve: true,
		Note:    "approved",
	})
	if err == nil {
		t.Fatal("expected promote to refuse a tampered base")
	}
	if !strings.Contains(err.Error(), "tampered base") {
		t.Errorf("expected tampered-base error, got %v", err)
	}
	if res != nil && res.Applied {
		t.Error("expected Applied=false when the base is tampered")
	}

	mustNotExist(t, filepath.Join(baseDir, "docs", "clean.md"))
}

func TestPromoteScansNote(t *testing.T) {
	baseDir, repoDir := setup(t, []string{"AcmeCorp"})

	shaBefore, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}

	writeOverlay(t, repoDir, "clean.md", "Always wrap errors with %w\n")

	res, err := Promote(repoDir, "clean.md", "docs/clean.md", true, "context: AKIAIOSFODNN7EXAMPLE was the old key")
	if err == nil {
		t.Fatal("expected promote to be blocked by a secret inside the note")
	}
	if res == nil {
		t.Fatal("expected non-nil PromoteResult")
	}
	if res.Applied {
		t.Error("expected Applied=false when the note contains a secret")
	}
	if !hasRule(res.Findings, "aws-access-key") {
		t.Errorf("expected aws-access-key finding from note, got %+v", res.Findings)
	}
	for i := range res.Findings {
		if strings.Contains(res.Findings[i].Match, "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("note finding %q leaks the raw secret", res.Findings[i].Match)
		}
	}
	mustNotExist(t, filepath.Join(baseDir, "docs", "clean.md"))

	res2, err := Promote(repoDir, "clean.md", "docs/clean2.md", true, "this mentions Acme Corp in the note")
	if err == nil {
		t.Fatal("expected promote to be blocked by a denylist term inside the note")
	}
	if res2 == nil {
		t.Fatal("expected non-nil PromoteResult")
	}
	if res2.Applied {
		t.Error("expected Applied=false when the note matches the denylist")
	}
	if !hasRule(res2.Findings, "denylist") {
		t.Errorf("expected denylist finding from note, got %+v", res2.Findings)
	}
	mustNotExist(t, filepath.Join(baseDir, "docs", "clean2.md"))

	shaAfter, err := capsule.ComputeDirHash(baseDir)
	if err != nil {
		t.Fatalf("ComputeDirHash: %v", err)
	}
	if shaAfter != shaBefore {
		t.Errorf("expected base unchanged when note is blocked, before=%s after=%s", shaBefore, shaAfter)
	}
}

func TestPromoteAuditHashesSourceRepo(t *testing.T) {
	baseDir, repoDir := setup(t, nil)

	writeOverlay(t, repoDir, "clean.md", "Always wrap errors with %w\n")

	if _, err := Promote(repoDir, "clean.md", "docs/clean.md", true, "approved"); err != nil {
		t.Fatalf("Promote: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(baseDir, "promote.audit.jsonl"))
	if err != nil {
		t.Fatalf("read promote.audit.jsonl: %v", err)
	}

	entry := readAuditEntry(t, baseDir, 0)
	src, _ := entry["source_repo"].(string)
	if src == "" {
		t.Fatalf("expected non-empty source_repo, entry=%v", entry)
	}
	if len(src) != 16 {
		t.Errorf("expected 16-char hashed source_repo, got %q", src)
	}
	if !isHex(src) {
		t.Errorf("expected lowercase hex source_repo, got %q", src)
	}
	if strings.Contains(src, "/") || strings.Contains(src, string(os.PathSeparator)) {
		t.Errorf("expected source_repo to be a bare hash, got %q", src)
	}
	if src == repoDir || src == filepath.ToSlash(repoDir) {
		t.Errorf("source_repo leaks the raw repo path: %q", src)
	}
	if strings.Contains(string(raw), filepath.ToSlash(repoDir)) {
		t.Errorf("audit log leaks the raw repo path: %s", string(raw))
	}
	if strings.Contains(string(raw), repoDir) {
		t.Errorf("audit log leaks the raw repo path: %s", string(raw))
	}
}

func TestPromoteOverwriteProtection(t *testing.T) {
	baseDir, repoDir := setup(t, nil)

	writeOverlay(t, repoDir, "clean.md", "Always wrap errors with %w\n")

	first, err := PromoteWithOptions(repoDir, "clean.md", "docs/clean.md", PromoteOptions{
		Approve: true,
		Note:    "initial",
	})
	if err != nil {
		t.Fatalf("initial promote: %v", err)
	}
	if !first.Applied {
		t.Fatal("expected initial promote to apply")
	}

	targetPath := filepath.Join(baseDir, "docs", "clean.md")
	before, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}

	writeOverlay(t, repoDir, "clean.md", "second revision\n")

	// Approved overwrite of an existing target must be refused.
	res, err := PromoteWithOptions(repoDir, "clean.md", "docs/clean.md", PromoteOptions{
		Approve: true,
		Note:    "overwrite silently",
	})
	if err == nil {
		t.Fatal("expected approved promote to refuse silent overwrite of an existing target")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("expected overwrite error, got %v", err)
	}
	if res != nil && res.Applied {
		t.Error("expected Applied=false for refused overwrite")
	}

	got, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read target after refused overwrite: %v", err)
	}
	if string(got) != string(before) {
		t.Errorf("expected target unchanged after refused overwrite, want %q got %q", string(before), string(got))
	}

	// Dry-run against an existing target must preview without applying.
	dry, err := PromoteWithOptions(repoDir, "clean.md", "docs/clean.md", PromoteOptions{})
	if err != nil {
		t.Fatalf("dry-run overwrite preview: %v", err)
	}
	if dry == nil {
		t.Fatal("expected non-nil PromoteResult for dry-run preview")
	}
	if dry.Applied {
		t.Error("expected Applied=false for dry-run preview")
	}
	if !dry.RequiresApproval {
		t.Error("expected RequiresApproval=true for dry-run preview")
	}
	if strings.TrimSpace(dry.DiffPreview) == "" {
		t.Error("expected non-empty DiffPreview for overwrite dry-run")
	}

	// --force overwrites.
	forced, err := PromoteWithOptions(repoDir, "clean.md", "docs/clean.md", PromoteOptions{
		Approve: true,
		Force:   true,
		Note:    "forced overwrite",
	})
	if err != nil {
		t.Fatalf("forced promote: %v", err)
	}
	if !forced.Applied {
		t.Error("expected Applied=true for --force overwrite")
	}
	got, err = os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read target after force: %v", err)
	}
	if string(got) != "second revision\n" {
		t.Errorf("expected overwritten content %q, got %q", "second revision\n", string(got))
	}

	// --append appends instead of overwriting.
	writeOverlay(t, repoDir, "clean.md", "third revision\n")
	appended, err := PromoteWithOptions(repoDir, "clean.md", "docs/clean.md", PromoteOptions{
		Approve: true,
		Append:  true,
		Note:    "append revision",
	})
	if err != nil {
		t.Fatalf("append promote: %v", err)
	}
	if !appended.Applied {
		t.Error("expected Applied=true for --append")
	}
	got, err = os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read target after append: %v", err)
	}
	if string(got) != "second revision\nthird revision\n" {
		t.Errorf("expected appended content %q, got %q", "second revision\nthird revision\n", string(got))
	}

	ok, diffs, err := capsule.VerifyLock(baseDir)
	if err != nil {
		t.Fatalf("VerifyLock: %v", err)
	}
	if !ok {
		t.Errorf("expected lock to be valid after overwrite/append promotes, diffs=%v", diffs)
	}

	state, err := mount.Status(repoDir)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	if state.BaseSHA256 != appended.NewBaseSHA {
		t.Errorf("expected mount state BaseSHA256=%q, got %q", appended.NewBaseSHA, state.BaseSHA256)
	}

	lines := readAuditLines(t, baseDir)
	if len(lines) < 3 {
		t.Errorf("expected at least 3 audit lines (initial, force, append), got %d", len(lines))
	}
}

// promoteFixtureIn builds a sealed base plus a mounted repo inside the given
// directories. seedBase files are written before sealing so the resulting lock
// already covers them.
func promoteFixtureIn(t *testing.T, baseDir, repoDir string, seedBase map[string]string) {
	t.Helper()

	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())

	if err := capsule.Init(baseDir, "test-capsule", "test-owner"); err != nil {
		t.Fatalf("capsule.Init: %v", err)
	}

	for rel, body := range seedBase {
		abs := filepath.Join(baseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir seed dir for %s: %v", rel, err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
			t.Fatalf("write seed %s: %v", rel, err)
		}
	}

	if _, err := capsule.Seal(baseDir); err != nil {
		t.Fatalf("seal base: %v", err)
	}

	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	if _, err := mount.Mount(baseDir, repoDir); err != nil {
		t.Fatalf("mount.Mount: %v", err)
	}
}

func promoteFixture(t *testing.T) (repoDir, baseDir string) {
	t.Helper()
	root := t.TempDir()
	baseDir = filepath.Join(root, "base")
	repoDir = filepath.Join(root, "repo")
	promoteFixtureIn(t, baseDir, repoDir, nil)
	return repoDir, baseDir
}

// TestPromoteRefusesMissingBaseLock covers the unsealed-base regression: a base
// without capsule.lock.json must be refused on both dry-run and approve.
func TestPromoteRefusesMissingBaseLock(t *testing.T) {
	repoDir, baseDir := promoteFixture(t)
	writeOverlay(t, repoDir, "locked.md", "locked body\n")

	if err := os.Remove(filepath.Join(baseDir, capsule.LockFile)); err != nil {
		t.Fatalf("remove %s: %v", capsule.LockFile, err)
	}

	dry, err := PromoteWithOptions(repoDir, "locked.md", "rules/locked.md", PromoteOptions{})
	if err == nil {
		t.Fatal("expected dry-run promote to refuse a base without capsule.lock.json")
	}
	if dry != nil && dry.Applied {
		t.Error("expected Applied=false for dry-run promote without a base lock")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "lock") {
		t.Errorf("expected a lock-related refusal, got %v", err)
	}

	res, err := PromoteWithOptions(repoDir, "locked.md", "rules/locked.md", PromoteOptions{
		Approve: true,
		Note:    "approve without lock",
	})
	if err == nil {
		t.Fatal("expected approved promote to refuse a base without capsule.lock.json")
	}
	if res != nil && res.Applied {
		t.Error("expected Applied=false for approved promote without a base lock")
	}

	if _, statErr := os.Lstat(filepath.Join(baseDir, "rules", "locked.md")); statErr == nil {
		t.Error("expected no target file to be written for an unsealed base")
	}
}

// TestPromoteRefusesTamperedBaseSHA covers the RootHash drift regression: the
// lock on disk re-seals cleanly, but the mount state still records the previous
// BaseSHA256, so promote must report a tampered base.
func TestPromoteRefusesTamperedBaseSHA(t *testing.T) {
	repoDir, baseDir := promoteFixture(t)
	writeOverlay(t, repoDir, "tamper.md", "tamper body\n")

	rulePath := filepath.Join(baseDir, "rules", "AGENTS.md")
	if err := os.MkdirAll(filepath.Dir(rulePath), 0o755); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	if err := os.WriteFile(rulePath, []byte("tampered persona\n"), 0o644); err != nil {
		t.Fatalf("write rule: %v", err)
	}
	if _, err := capsule.Seal(baseDir); err != nil {
		t.Fatalf("re-seal base: %v", err)
	}
	if ok, _, err := capsule.VerifyLock(baseDir); err != nil || !ok {
		t.Fatalf("expected the re-sealed base to verify on disk, ok=%v err=%v", ok, err)
	}

	state, err := mount.Status(repoDir)
	if err != nil {
		t.Fatalf("mount.Status: %v", err)
	}
	if state.BaseSHA256 == "" {
		t.Fatal("expected mount state to record a BaseSHA256")
	}

	res, err := PromoteWithOptions(repoDir, "tamper.md", "rules/tamper.md", PromoteOptions{
		Approve: true,
		Note:    "approve onto drifted base",
	})
	if err == nil {
		t.Fatal("expected promote to refuse a base whose RootHash no longer matches mount state")
	}
	if !strings.Contains(err.Error(), "tampered base") {
		t.Errorf("expected \"tampered base\" in error, got %v", err)
	}
	if res != nil && res.Applied {
		t.Error("expected Applied=false for a tampered base")
	}
	if _, statErr := os.Lstat(filepath.Join(baseDir, "rules", "tamper.md")); statErr == nil {
		t.Error("expected no target file to be written for a tampered base")
	}
}

// TestPromoteRefusesProtectedBaseTargets covers protectedBaseFiles plus the
// .git segment rejection in normalizeRel.
func TestPromoteRefusesProtectedBaseTargets(t *testing.T) {
	targets := []string{
		"promote.audit.jsonl",
		"Promote.Audit.Jsonl",
		".git/hooks/pre-commit",
		".git\\hooks\\pre-commit",
	}
	for _, target := range targets {
		target := target
		t.Run(target, func(t *testing.T) {
			repoDir, baseDir := promoteFixture(t)
			writeOverlay(t, repoDir, "blocked.md", "blocked body\n")

			res, err := PromoteWithOptions(repoDir, "blocked.md", target, PromoteOptions{
				Approve: true,
				Force:   true,
				Note:    "protected target",
			})
			if err == nil {
				t.Fatalf("expected promote to refuse protected target %q", target)
			}
			if res != nil && res.Applied {
				t.Errorf("expected Applied=false for protected target %q", target)
			}
			if _, statErr := os.Lstat(filepath.Join(baseDir, filepath.FromSlash(target))); statErr == nil {
				t.Errorf("expected %q to remain untouched", target)
			}
		})
	}
}

// TestPromoteResolvesSymlinkedParentDirs covers resolveInside/resolveReal
// canonicalizing the root before the containment check (macOS /var -> /private/var).
func TestPromoteResolvesSymlinkedParentDirs(t *testing.T) {
	root := t.TempDir()
	realRoot := filepath.Join(root, "real")
	if err := os.MkdirAll(realRoot, 0o755); err != nil {
		t.Fatalf("mkdir real root: %v", err)
	}
	linkRoot := filepath.Join(root, "link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}

	baseDir := filepath.Join(linkRoot, "base")
	repoDir := filepath.Join(linkRoot, "repo")
	promoteFixtureIn(t, baseDir, repoDir, nil)

	writeOverlay(t, repoDir, "symlinked.md", "symlinked body\n")

	res, err := PromoteWithOptions(repoDir, "symlinked.md", "rules/symlinked.md", PromoteOptions{
		Approve: true,
		Note:    "promote through symlinked parent",
	})
	if err != nil {
		t.Fatalf("promote through symlinked parent: %v", err)
	}
	if res == nil || !res.Applied {
		t.Fatal("expected Applied=true when repo/base live under a symlinked parent")
	}

	realTarget := filepath.Join(realRoot, "base", "rules", "symlinked.md")
	got, err := os.ReadFile(realTarget)
	if err != nil {
		t.Fatalf("read promoted target: %v", err)
	}
	if string(got) != "symlinked body\n" {
		t.Errorf("expected %q, got %q", "symlinked body\n", string(got))
	}
}

// TestScanCatchesObfuscatedSecrets covers the widened credential boundary, the
// PGP private key header, and zero-width denylist obfuscation.
func TestScanCatchesObfuscatedSecrets(t *testing.T) {
	body := strings.Join([]string{
		`{"password":"supersecretvalue"}`,
		`token="mysecretvalue123")`,
		`-----BEGIN PGP PRIVATE KEY BLOCK-----`,
		"\"Acme\u200BCorp\"",
	}, "\n")

	findings := Scan(body, []string{"Acme Corp"})

	blob := strings.ToLower(fmt.Sprint(findings))
	if len(findings) < 4 {
		t.Fatalf("expected at least 4 findings, got %d: %s", len(findings), blob)
	}
	if !strings.Contains(blob, "private-key") {
		t.Errorf("scan missed PGP private key; findings = %s", blob)
	}
	if !strings.Contains(blob, "acme") {
		t.Errorf("zero-width denylist entry was not normalised; findings = %s", blob)
	}
}

// TestDiffPreviewCapsOversizedInputs asserts diffPreview stays bounded and
// self-describing when either side exceeds the preview budget. It covers the
// three shapes that a naive line-count guard lets through: many lines on both
// sides, a brand-new file (oldText == "", so n*m == 0), and giant single lines
// (one line, so the line count never trips).
func TestDiffPreviewCapsOversizedInputs(t *testing.T) {
	const budget = 16*1024 + 512

	check := func(name, oldText, newText string) {
		t.Helper()

		out := diffPreview(oldText, newText)
		if out == "" {
			t.Fatalf("%s: diffPreview returned empty output for oversized inputs", name)
		}
		if len(out) > budget {
			t.Errorf("%s: diffPreview output unbounded: %d bytes exceeds %d byte budget", name, len(out), budget)
		}
		if !strings.Contains(out, "truncated") {
			t.Errorf("%s: expected a truncation marker in the bounded preview, got %d bytes", name, len(out))
		}
	}

	// Case 1: 640 lines on both sides (line count and n*m both blow up).
	var left, right strings.Builder
	for i := 0; i < 640; i++ {
		fmt.Fprintf(&left, "left line %04d\n", i)
		fmt.Fprintf(&right, "right line %04d\n", i)
	}
	check("many lines both sides", left.String(), right.String())

	// Case 2: brand-new oversized file. oldText is empty, so the n*m product is
	// zero and only the byte/line guards can bound this.
	var fresh strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&fresh, "brand new line %04d with some padding text\n", i)
	}
	check("brand-new file", "", fresh.String())

	// Case 3: giant single lines. One 300 KiB line defeats any line-count guard;
	// only the total byte-length guard can bound it.
	giant := strings.Repeat("x", 300*1024)
	check("giant single line", "", giant)

	// A small diff must stay clean and unmarked.
	small := diffPreview("alpha\n", "beta\n")
	if small == "" {
		t.Fatal("diffPreview returned empty output for a small diff")
	}
	if strings.Contains(small, "truncated") {
		t.Errorf("small diff must not be marked truncated: %q", small)
	}
}
