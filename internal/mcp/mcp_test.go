package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rserva/pcapsule/internal/capsule"
	"github.com/rserva/pcapsule/internal/mount"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func setupEnv(t *testing.T) (string, string) {
	t.Helper()
	t.Setenv("PCAPSULE_STATE_DIR", t.TempDir())
	baseDir := filepath.Join(t.TempDir(), "base")
	if err := capsule.Init(baseDir, "testcap", "tester"); err != nil {
		t.Fatalf("capsule.Init: %v", err)
	}
	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if _, err := mount.Mount(baseDir, repoDir); err != nil {
		t.Fatalf("mount.Mount: %v", err)
	}
	return baseDir, repoDir
}

func overlayDir(t *testing.T, repoDir string) string {
	t.Helper()
	return filepath.Join(repoDir, ".pcapsule", "overlay")
}

func TestReadBaseReturnsFileContent(t *testing.T) {
	baseDir, repoDir := setupEnv(t)
	writeFile(t, filepath.Join(baseDir, "memory", "heuristics.md"), "prefer small diffs")

	got, err := ReadBase(repoDir, "memory/heuristics.md")
	if err != nil {
		t.Fatalf("ReadBase: %v", err)
	}
	if got != "prefer small diffs" {
		t.Fatalf("ReadBase = %q, want %q", got, "prefer small diffs")
	}
}

func TestReadBaseRejectsEscapes(t *testing.T) {
	_, repoDir := setupEnv(t)

	for _, rel := range []string{"../secret.txt", "rules/../../secret.txt", "/etc/passwd", "C:\\Windows\\win.ini"} {
		if _, err := ReadBase(repoDir, rel); err == nil {
			t.Fatalf("ReadBase(%q) = nil error, want escape rejection", rel)
		}
	}
}

func TestReadBaseMissingFile(t *testing.T) {
	_, repoDir := setupEnv(t)
	if _, err := ReadBase(repoDir, "does/not/exist.md"); err == nil {
		t.Fatal("ReadBase(missing) = nil error, want error")
	}
}

func TestReadBaseRefusesProtectedFiles(t *testing.T) {
	baseDir, repoDir := setupEnv(t)

	writeFile(t, filepath.Join(baseDir, capsule.LockFile), `{"root_hash":"deadbeef"}`)
	writeFile(t, filepath.Join(baseDir, capsule.AuditFile), `{"ts":"2024-01-01T00:00:00Z"}`)
	writeFile(t, filepath.Join(baseDir, ".git", "config"), "[core]\n\tbare = false\n")
	writeFile(t, filepath.Join(baseDir, ".git", "HEAD"), "ref: refs/heads/main\n")

	for _, rel := range []string{
		capsule.LockFile,
		capsule.AuditFile,
		".git",
		".git/config",
		".git/HEAD",
		".GIT/config",
		".Git/HEAD",
		"CAPSULE.LOCK.JSON",
		"Promote.Audit.Jsonl",
		"rules/../" + capsule.LockFile,
		"rules/../" + capsule.AuditFile,
	} {
		got, err := ReadBase(repoDir, rel)
		if err == nil {
			t.Fatalf("ReadBase(%q) = %q, nil error, want refusal", rel, got)
		}
	}
}

func TestReadOverlayReturnsFileContent(t *testing.T) {
	_, repoDir := setupEnv(t)
	writeFile(t, filepath.Join(overlayDir(t, repoDir), "notes", "learn.md"), "wrap errors with %w")

	got, err := ReadOverlay(repoDir, "notes/learn.md")
	if err != nil {
		t.Fatalf("ReadOverlay: %v", err)
	}
	if got != "wrap errors with %w" {
		t.Fatalf("ReadOverlay = %q, want %q", got, "wrap errors with %w")
	}
}

func TestReadOverlayRejectsEscapes(t *testing.T) {
	_, repoDir := setupEnv(t)

	for _, rel := range []string{"../mount.json", "notes/../../mount.json", "/etc/passwd"} {
		if _, err := ReadOverlay(repoDir, rel); err == nil {
			t.Fatalf("ReadOverlay(%q) = nil error, want escape rejection", rel)
		}
	}
}

func TestWriteOverlayCreatesFileAndReturnsRelPath(t *testing.T) {
	_, repoDir := setupEnv(t)

	rel, err := WriteOverlay(repoDir, "notes/learn.md", "always wrap errors with %w")
	if err != nil {
		t.Fatalf("WriteOverlay: %v", err)
	}
	if strings.Contains(rel, "\\") {
		t.Fatalf("WriteOverlay returned non-slash path %q", rel)
	}
	if filepath.ToSlash(rel) != ".pcapsule/overlay/notes/learn.md" {
		t.Fatalf("WriteOverlay rel = %q, want %q", rel, ".pcapsule/overlay/notes/learn.md")
	}
	if got := readFile(t, filepath.Join(overlayDir(t, repoDir), "notes", "learn.md")); got != "always wrap errors with %w" {
		t.Fatalf("overlay content = %q", got)
	}
}

func TestWriteOverlayRejectsDotDot(t *testing.T) {
	_, repoDir := setupEnv(t)

	for _, rel := range []string{"../escape.txt", "notes/../../escape.txt", ".."} {
		if _, err := WriteOverlay(repoDir, rel, "nope"); err == nil {
			t.Fatalf("WriteOverlay(%q) = nil error, want rejection", rel)
		}
	}
	if _, err := os.Stat(filepath.Join(repoDir, "escape.txt")); err == nil {
		t.Fatal("escape write created file outside overlay")
	}
}

func TestWriteOverlayRejectsAbsolutePaths(t *testing.T) {
	_, repoDir := setupEnv(t)

	abs := filepath.Join(t.TempDir(), "outside.txt")
	if _, err := WriteOverlay(repoDir, abs, "nope"); err == nil {
		t.Fatalf("WriteOverlay(absolute %q) = nil error, want rejection", abs)
	}
	if _, err := os.Stat(abs); err == nil {
		t.Fatal("absolute write created file outside overlay")
	}
}

func TestWriteOverlayRefusesSymlink(t *testing.T) {
	_, repoDir := setupEnv(t)

	outside := filepath.Join(t.TempDir(), "outside-target.md")
	writeFile(t, outside, "do not touch")

	rel := filepath.Join("notes", "learn.md")
	final := filepath.Join(overlayDir(t, repoDir), rel)
	if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outside, final); err != nil {
		t.Skipf("symlink unsupported in this environment: %v", err)
	}

	if _, err := WriteOverlay(repoDir, rel, "pwned"); err == nil {
		t.Fatalf("WriteOverlay(%q) through symlink = nil error, want refusal", rel)
	}
	if got := readFile(t, outside); got != "do not touch" {
		t.Fatalf("symlink target was modified: %q", got)
	}
}

func TestListOverlaySorted(t *testing.T) {
	_, repoDir := setupEnv(t)

	for _, p := range []string{"zeta.md", "notes/b.md", "notes/a.md", "alpha.md"} {
		if _, err := WriteOverlay(repoDir, p, "x"); err != nil {
			t.Fatalf("WriteOverlay(%q): %v", p, err)
		}
	}

	got, err := ListOverlay(repoDir)
	if err != nil {
		t.Fatalf("ListOverlay: %v", err)
	}
	want := []string{"alpha.md", "notes/a.md", "notes/b.md", "zeta.md"}
	if len(got) != len(want) {
		t.Fatalf("ListOverlay = %v, want %v", got, want)
	}
	for i := range want {
		if filepath.ToSlash(got[i]) != want[i] {
			t.Fatalf("ListOverlay[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestListOverlayEmpty(t *testing.T) {
	_, repoDir := setupEnv(t)
	got, err := ListOverlay(repoDir)
	if err != nil {
		t.Fatalf("ListOverlay: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ListOverlay = %v, want empty", got)
	}
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestServeStdioRoundTrip(t *testing.T) {
	baseDir, repoDir := setupEnv(t)
	writeFile(t, filepath.Join(baseDir, "rules", "AGENTS.md"), "base rules content")

	type req struct {
		JSONRPC string `json:"jsonrpc"`
		ID      *int   `json:"id,omitempty"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}
	id := func(n int) *int { return &n }

	reqs := []req{
		{JSONRPC: "2.0", ID: id(1), Method: "initialize", Params: map[string]any{}},
		{JSONRPC: "2.0", Method: "notifications/initialized", Params: map[string]any{}},
		{JSONRPC: "2.0", ID: id(2), Method: "tools/list", Params: map[string]any{}},
		{JSONRPC: "2.0", ID: id(3), Method: "tools/call", Params: map[string]any{
			"name":      "pcapsule_read_base",
			"arguments": map[string]any{"path": "rules/AGENTS.md"},
		}},
		{JSONRPC: "2.0", ID: id(4), Method: "tools/call", Params: map[string]any{
			"name":      "pcapsule_write_overlay",
			"arguments": map[string]any{"path": "notes/learn.md", "content": "always wrap errors with %w"},
		}},
		{JSONRPC: "2.0", ID: id(5), Method: "tools/call", Params: map[string]any{
			"name":      "pcapsule_read_overlay",
			"arguments": map[string]any{"path": "notes/learn.md"},
		}},
		{JSONRPC: "2.0", ID: id(6), Method: "tools/call", Params: map[string]any{
			"name":      "pcapsule_list_overlay",
			"arguments": map[string]any{},
		}},
	}

	var in strings.Builder
	for _, r := range reqs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		in.WriteString(string(b))
		in.WriteString("\n")
	}

	var out strings.Builder
	if err := ServeStdio(repoDir, strings.NewReader(in.String()), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	byID := map[int]rpcResponse{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var resp rpcResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		if resp.ID == nil {
			continue
		}
		byID[*resp.ID] = resp
	}

	initResp, ok := byID[1]
	if !ok {
		t.Fatalf("no response for initialize; output=%q", out.String())
	}
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	if !strings.Contains(string(initResp.Result), "2024-11-05") {
		t.Fatalf("initialize result missing protocolVersion: %s", initResp.Result)
	}

	listResp, ok := byID[2]
	if !ok {
		t.Fatalf("no response for tools/list; output=%q", out.String())
	}
	if listResp.Error != nil {
		t.Fatalf("tools/list error: %+v", listResp.Error)
	}
	for _, tool := range []string{"pcapsule_read_base", "pcapsule_read_overlay", "pcapsule_write_overlay", "pcapsule_list_overlay"} {
		if !strings.Contains(string(listResp.Result), tool) {
			t.Fatalf("tools/list missing %q: %s", tool, listResp.Result)
		}
	}

	readBaseResp, ok := byID[3]
	if !ok {
		t.Fatalf("no response for read_base call; output=%q", out.String())
	}
	if readBaseResp.Error != nil {
		t.Fatalf("read_base error: %+v", readBaseResp.Error)
	}
	if !strings.Contains(string(readBaseResp.Result), "base rules content") {
		t.Fatalf("read_base result missing content: %s", readBaseResp.Result)
	}

	writeResp, ok := byID[4]
	if !ok {
		t.Fatalf("no response for write_overlay call; output=%q", out.String())
	}
	if writeResp.Error != nil {
		t.Fatalf("write_overlay error: %+v", writeResp.Error)
	}
	if got := readFile(t, filepath.Join(overlayDir(t, repoDir), "notes", "learn.md")); got != "always wrap errors with %w" {
		t.Fatalf("overlay content after write_overlay = %q", got)
	}

	readOverlayResp, ok := byID[5]
	if !ok {
		t.Fatalf("no response for read_overlay call; output=%q", out.String())
	}
	if readOverlayResp.Error != nil {
		t.Fatalf("read_overlay error: %+v", readOverlayResp.Error)
	}
	if !strings.Contains(string(readOverlayResp.Result), "always wrap errors with %w") {
		t.Fatalf("read_overlay result missing content: %s", readOverlayResp.Result)
	}

	listResp2, ok := byID[6]
	if !ok {
		t.Fatalf("no response for list_overlay call; output=%q", out.String())
	}
	if listResp2.Error != nil {
		t.Fatalf("list_overlay error: %+v", listResp2.Error)
	}
	if !strings.Contains(string(listResp2.Result), "notes/learn.md") {
		t.Fatalf("list_overlay result missing path: %s", listResp2.Result)
	}
}

func TestServeStdioRejectsEscapeInToolCall(t *testing.T) {
	_, repoDir := setupEnv(t)

	id := 1
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "pcapsule_write_overlay",
			"arguments": map[string]any{"path": "../escape.txt", "content": "nope"},
		},
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var out strings.Builder
	if err := ServeStdio(repoDir, strings.NewReader(string(b)+"\n"), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	line := strings.TrimSpace(out.String())
	if line == "" {
		t.Fatal("no response emitted")
	}
	if !strings.Contains(line, "error") && !strings.Contains(line, `"isError":true`) {
		t.Fatalf("expected error response for escape path, got %q", line)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "escape.txt")); err == nil {
		t.Fatal("escape write created file outside overlay")
	}
}

func TestReadBaseRefusesSymlinkToAuditLog(t *testing.T) {
	baseDir, repoDir := setupEnv(t)

	writeFile(t, filepath.Join(baseDir, capsule.AuditFile), `{"ts":"2024-01-01T00:00:00Z"}`)
	rulesDir := filepath.Join(baseDir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	link := filepath.Join(rulesDir, "leak.md")
	if err := os.Symlink(filepath.Join("..", capsule.AuditFile), link); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	if got, err := ReadBase(repoDir, "rules/leak.md"); err == nil {
		t.Fatalf("ReadBase(symlink to %s) = %q, nil error, want refusal", capsule.AuditFile, got)
	}
}

func TestWriteOverlayRefusesSymlinkedIntermediateWithoutCreatingOutsideDirs(t *testing.T) {
	_, repoDir := setupEnv(t)

	outsideDir := t.TempDir()
	overlayRoot := overlayDir(t, repoDir)
	if err := os.MkdirAll(overlayRoot, 0o755); err != nil {
		t.Fatalf("mkdir overlay root: %v", err)
	}
	link := filepath.Join(overlayRoot, "out")
	if err := os.Symlink(outsideDir, link); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	if _, err := WriteOverlay(repoDir, "out/sub/nested.md", "x"); err == nil {
		t.Fatal("WriteOverlay through symlinked intermediate = nil error, want error")
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "sub")); statErr == nil {
		t.Fatal("WriteOverlay created a sub directory outside the overlay root through a symlink")
	}
}

func TestCleanRelRejectsDotAndNullAndBackslash(t *testing.T) {
	baseDir, repoDir := setupEnv(t)
	writeFile(t, filepath.Join(baseDir, "rules", "ok.md"), "fine")

	for _, rel := range []string{
		".",
		"./",
		"foo\x00bar",
		"C:foo",
		"c:/windows/system32",
		"..\\outside",
		"rules/../../outside.md",
	} {
		if got, err := ReadBase(repoDir, rel); err == nil {
			t.Fatalf("ReadBase(%q) = %q, nil error, want rejection", rel, got)
		}
		if got, err := ReadOverlay(repoDir, rel); err == nil {
			t.Fatalf("ReadOverlay(%q) = %q, nil error, want rejection", rel, got)
		}
	}
}

func TestServeStdioJSONRPCValidation(t *testing.T) {
	baseDir, repoDir := setupEnv(t)

	// A JSON-RPC notification (no "id" member at all) must not produce a response.
	notif, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "ping",
	})
	if err != nil {
		t.Fatalf("marshal notification: %v", err)
	}
	var notifOut strings.Builder
	if err := ServeStdio(repoDir, strings.NewReader(string(notif)+"\n"), &notifOut); err != nil {
		t.Fatalf("ServeStdio(notification): %v", err)
	}
	if got := strings.TrimSpace(notifOut.String()); got != "" {
		t.Fatalf("notification produced response %q, want no response", got)
	}

	// "id": null is a request per JSON-RPC 2.0 and must produce a response.
	nullID, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"method":  "ping",
	})
	if err != nil {
		t.Fatalf("marshal null-id request: %v", err)
	}
	var nullOut strings.Builder
	if err := ServeStdio(repoDir, strings.NewReader(string(nullID)+"\n"), &nullOut); err != nil {
		t.Fatalf("ServeStdio(null id): %v", err)
	}
	nullLine := strings.TrimSpace(nullOut.String())
	if nullLine == "" {
		t.Fatal("no response emitted for request with explicit null id")
	}
	if !strings.Contains(nullLine, `"id"`) {
		t.Fatalf("null-id response missing id member: %q", nullLine)
	}

	// Unknown tool must return JSON-RPC method-not-found (-32601).
	unknownTool, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      21,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "pcapsule_no_such_tool",
			"arguments": map[string]any{},
		},
	})
	if err != nil {
		t.Fatalf("marshal unknown tool request: %v", err)
	}
	var unknownOut strings.Builder
	if err := ServeStdio(repoDir, strings.NewReader(string(unknownTool)+"\n"), &unknownOut); err != nil {
		t.Fatalf("ServeStdio(unknown tool): %v", err)
	}
	unknownLine := strings.TrimSpace(unknownOut.String())
	if unknownLine == "" {
		t.Fatal("no response emitted for unknown tool call")
	}
	var unknownResp rpcResponse
	if err := json.Unmarshal([]byte(unknownLine), &unknownResp); err != nil {
		t.Fatalf("unmarshal unknown-tool response %q: %v", unknownLine, err)
	}
	if unknownResp.Error == nil {
		t.Fatalf("unknown tool call produced no error: %q", unknownLine)
	}
	if !strings.Contains(unknownLine, "-32601") {
		t.Fatalf("unknown tool response missing -32601: %q", unknownLine)
	}

	// pcapsule_write_overlay requires a content key.
	missingContent, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      22,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "pcapsule_write_overlay",
			"arguments": map[string]any{"path": "notes/learn.md"},
		},
	})
	if err != nil {
		t.Fatalf("marshal missing-content request: %v", err)
	}
	var missingOut strings.Builder
	if err := ServeStdio(repoDir, strings.NewReader(string(missingContent)+"\n"), &missingOut); err != nil {
		t.Fatalf("ServeStdio(missing content): %v", err)
	}
	missingLine := strings.TrimSpace(missingOut.String())
	if missingLine == "" {
		t.Fatal("no response emitted for write_overlay without content")
	}
	if !strings.Contains(missingLine, "error") && !strings.Contains(missingLine, `"isError":true`) {
		t.Fatalf("write_overlay without content did not fail: %q", missingLine)
	}
	if _, err := os.Stat(filepath.Join(overlayDir(t, repoDir), "notes", "learn.md")); err == nil {
		t.Fatal("write_overlay without content created a file")
	}

	// ReadBase must reject files larger than 4 MiB.
	big := strings.Repeat("a", (4<<20)+1)
	writeFile(t, filepath.Join(baseDir, "rules", "big.md"), big)
	if got, err := ReadBase(repoDir, "rules/big.md"); err == nil {
		t.Fatalf("ReadBase(oversized) = %d bytes, nil error, want error", len(got))
	}
}

func TestServeStdioPing(t *testing.T) {
	_, repoDir := setupEnv(t)

	id := 7
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "ping",
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var out strings.Builder
	if err := ServeStdio(repoDir, strings.NewReader(string(b)+"\n"), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	line := strings.TrimSpace(out.String())
	if line == "" {
		t.Fatalf("no response emitted for ping; output=%q", out.String())
	}

	var resp rpcResponse
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("unmarshal ping response %q: %v", line, err)
	}
	if resp.ID == nil || *resp.ID != id {
		t.Fatalf("ping response id = %v, want %d", resp.ID, id)
	}
	if resp.Error != nil {
		t.Fatalf("ping error: %+v", resp.Error)
	}
	if strings.TrimSpace(string(resp.Result)) != "{}" {
		t.Fatalf("ping result = %s, want {}", string(resp.Result))
	}
}

// Round-2 regression (M-5): pcapsule_write_overlay must reject non-string
// content with a JSON-RPC -32602 error and must never touch the target file.
func TestServeStdioWriteOverlayRejectsNonStringContent(t *testing.T) {
	_, repoDir := setupEnv(t)

	const relPath = "notes/learn.md"
	const original = "original overlay content\n"
	absOverlay := filepath.Join(overlayDir(t, repoDir), "notes", "learn.md")
	if err := os.MkdirAll(filepath.Dir(absOverlay), 0o755); err != nil {
		t.Fatalf("mkdir overlay notes dir: %v", err)
	}
	writeFile(t, absOverlay, original)

	cases := []string{
		`123`,
		`null`,
		`true`,
		`["not","a","string"]`,
		`{"nested":"object"}`,
	}
	for _, raw := range cases {
		req := `{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"pcapsule_write_overlay","arguments":{"path":"` + relPath + `","content":` + raw + `}}}`

		var out strings.Builder
		err := ServeStdio(repoDir, strings.NewReader(req+"\n"), &out)
		line := strings.TrimSpace(out.String())
		if line == "" {
			t.Fatalf("no response emitted for content=%s (err=%v)", raw, err)
		}
		if !strings.Contains(line, "-32602") {
			t.Fatalf("content=%s did not produce -32602: %q", raw, line)
		}

		var parsed map[string]any
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		errVal, ok := parsed["error"]
		if !ok || errVal == nil {
			t.Fatalf("content=%s response missing error object: %q", raw, line)
		}

		got, err := os.ReadFile(absOverlay)
		if err != nil {
			t.Fatalf("read overlay after content=%s: %v", raw, err)
		}
		if string(got) != original {
			t.Fatalf("content=%s modified overlay file: got %q, want %q", raw, string(got), original)
		}
	}
}

// Round-2 regression (L3): a JSON parse error must still emit a response whose
// id is JSON null.
func TestServeStdioParseErrorHasNullID(t *testing.T) {
	_, repoDir := setupEnv(t)

	const malformed = `{"jsonrpc":"2.0","id":5,"method":"ping",`

	var out strings.Builder
	err := ServeStdio(repoDir, strings.NewReader(malformed+"\n"), &out)
	line := strings.TrimSpace(out.String())
	if line == "" {
		t.Fatalf("no response emitted for malformed JSON (err=%v)", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		t.Fatalf("unmarshal parse-error response %q: %v", line, err)
	}
	idVal, ok := parsed["id"]
	if !ok {
		t.Fatalf("parse-error response missing id field: %q", line)
	}
	if idVal != nil {
		t.Fatalf("parse-error response id = %v, want null: %q", idVal, line)
	}
	errVal, ok := parsed["error"]
	if !ok || errVal == nil {
		t.Fatalf("parse-error response missing error object: %q", line)
	}
	if !strings.Contains(line, "-32700") {
		t.Fatalf("parse-error response missing -32700: %q", line)
	}
}
