package mcp

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rserva/pcapsule/internal/capsule"
	"github.com/rserva/pcapsule/internal/mount"
)

const (
	protocolVersion = "2024-11-05"
	serverName      = "pcapsule"

	stateDirName   = ".pcapsule"
	overlayDirName = "overlay"

	dirPerm  = 0o755
	filePerm = 0o644
)

// JSON-RPC 2.0 error codes.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// ---------------------------------------------------------------------------
// JSON-RPC / MCP wire types
// ---------------------------------------------------------------------------

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      *json.RawMessage `json:"id,omitempty"`
	Result  any              `json:"result,omitempty"`
	Error   *jsonRPCError    `json:"error,omitempty"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type mcpCapabilities struct {
	Tools map[string]any `json:"tools,omitempty"`
}

type initializeResult struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    mcpCapabilities `json:"capabilities"`
	ServerInfo      serverInfo      `json:"serverInfo"`
}

type inputSchema struct {
	Type       string                    `json:"type"`
	Properties map[string]propertySchema `json:"properties"`
	Required   []string                  `json:"required,omitempty"`
}

type propertySchema struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
}

type toolDef struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema inputSchema `json:"inputSchema"`
}

type toolsListResult struct {
	Tools []toolDef `json:"tools"`
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type toolArgs struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callResult struct {
	Content []contentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// maxReadSize caps the size of files served through the MCP read tools.
const maxReadSize = 4 << 20

// ReadBase reads a file from the mounted capsule base directory. The relative
// path is strictly confined inside the recorded base path. Integrity and audit
// artifacts plus git internals are never exposed through the MCP surface.
func ReadBase(repoDir, relPath string) (string, error) {
	state, err := mount.Status(repoDir)
	if err != nil {
		return "", err
	}
	if state.Status != mount.StatusMounted {
		return "", fmt.Errorf("capsule is not mounted (status: %s)", state.Status)
	}
	if state.BasePath == "" {
		return "", errors.New("mount state is missing base_path")
	}

	clean, err := cleanRel(relPath)
	if err != nil {
		return "", err
	}
	if err := rejectBlockedBaseRel(clean); err != nil {
		return "", err
	}

	abs, err := confineExisting(state.BasePath, clean)
	if err != nil {
		return "", err
	}

	realBase, err := evalRoot(state.BasePath)
	if err != nil {
		return "", err
	}
	relReal, err := filepath.Rel(realBase, abs)
	if err != nil {
		return "", fmt.Errorf("resolve base-relative path: %w", err)
	}
	if err := rejectBlockedBaseRel(filepath.ToSlash(relReal)); err != nil {
		return "", err
	}

	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat base file %s: %w", relPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("base file is not a regular file: %s", relPath)
	}
	if info.Size() > maxReadSize {
		return "", fmt.Errorf("base file too large: %s", relPath)
	}

	data, err := os.ReadFile(abs)
	if err != nil {
		return "", fmt.Errorf("read base file %s: %w", relPath, err)
	}
	return string(data), nil
}

// ReadOverlay reads a file from the repository overlay directory.
func ReadOverlay(repoDir, relPath string) (string, error) {
	root, err := overlayRoot(repoDir)
	if err != nil {
		return "", err
	}
	abs, err := confineExisting(root, relPath)
	if err != nil {
		return "", err
	}

	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat overlay file %s: %w", relPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("overlay file is not a regular file: %s", relPath)
	}
	if info.Size() > maxReadSize {
		return "", fmt.Errorf("overlay file too large: %s", relPath)
	}

	data, err := os.ReadFile(abs)
	if err != nil {
		return "", fmt.Errorf("read overlay file %s: %w", relPath, err)
	}
	return string(data), nil
}

// WriteOverlay writes content into the repository overlay directory and
// returns the slash-normalized repository-relative path of the written file.
// The write is atomic and refuses to follow a pre-existing symlink at the
// destination.
func WriteOverlay(repoDir, relPath, content string) (string, error) {
	root, err := overlayRoot(repoDir)
	if err != nil {
		return "", err
	}

	clean, err := cleanRel(relPath)
	if err != nil {
		return "", err
	}

	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return "", fmt.Errorf("resolve repo dir: %w", err)
	}

	// Ensure the overlay root exists without following symlinks that escape
	// the repository before creating anything inside it.
	if err := ensureOverlayRoot(absRepo, root); err != nil {
		return "", err
	}

	realRoot, err := evalRoot(root)
	if err != nil {
		return "", err
	}

	// Verify existing directory ancestors of clean under realRoot are not
	// symlinks pointing outside realRoot before MkdirAll creates anything.
	if err := verifyAncestors(realRoot, clean); err != nil {
		return "", err
	}

	target := filepath.Join(realRoot, filepath.FromSlash(clean))
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, dirPerm); err != nil {
		return "", fmt.Errorf("create overlay parent dirs: %w", err)
	}

	realParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", fmt.Errorf("resolve overlay parent %s: %w", clean, err)
	}
	if !withinRoot(realRoot, realParent) {
		return "", fmt.Errorf("path escapes overlay directory: %s", relPath)
	}

	final := filepath.Join(realParent, filepath.Base(target))

	if info, lerr := os.Lstat(final); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to write through symlink inside overlay: %s", relPath)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("stat overlay destination %s: %w", relPath, lerr)
	}

	if err := writeFileAtomic(realParent, filepath.Base(final), []byte(content), filePerm); err != nil {
		return "", fmt.Errorf("write overlay file %s: %w", relPath, err)
	}

	return stateDirName + "/" + overlayDirName + "/" + clean, nil
}

// ensureOverlayRoot creates the .pcapsule and overlay directories under
// absRepo only when no existing symlink along the way escapes absRepo.
func ensureOverlayRoot(absRepo, root string) error {
	// Canonicalize the repository root first so a symlinked repo root
	// (e.g. macOS /var -> /private/var) does not make every resolved
	// overlay path look like it escapes the repository.
	realRepo, err := evalRoot(absRepo)
	if err != nil {
		return err
	}
	stateDir := filepath.Join(realRepo, stateDirName)
	if err := ensureDirNoEscape(realRepo, stateDir); err != nil {
		return err
	}
	return ensureDirNoEscape(realRepo, root)
}

// ensureDirNoEscape creates dir (and parents) when missing, or verifies an
// existing dir/symlink resolves inside absRepo.
func ensureDirNoEscape(absRepo, dir string) error {
	realRepo, err := evalRoot(absRepo)
	if err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(dir, dirPerm); err != nil {
				return fmt.Errorf("create overlay dir %s: %w", filepath.ToSlash(dir), err)
			}
			return nil
		}
		return fmt.Errorf("stat overlay dir %s: %w", filepath.ToSlash(dir), err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		real, rerr := filepath.EvalSymlinks(dir)
		if rerr != nil {
			return fmt.Errorf("resolve overlay dir %s: %w", filepath.ToSlash(dir), rerr)
		}
		if !withinRoot(realRepo, real) {
			return fmt.Errorf("symlink escapes repository: %s", filepath.ToSlash(dir))
		}
	}
	return nil
}

// verifyAncestors walks the existing directory ancestors of rel under root and
// ensures none of them is a symlink resolving outside root.
func verifyAncestors(root, rel string) error {
	segments := strings.Split(rel, "/")
	cur := root
	for i := 0; i < len(segments)-1; i++ {
		cur = filepath.Join(cur, segments[i])
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Nothing exists below this point yet; MkdirAll will create
				// regular directories, so there is nothing to verify.
				return nil
			}
			return fmt.Errorf("stat overlay ancestor %s: %w", filepath.ToSlash(cur), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			real, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return fmt.Errorf("resolve overlay ancestor %s: %w", filepath.ToSlash(cur), rerr)
			}
			if !withinRoot(root, real) {
				return fmt.Errorf("path escapes overlay directory: %s", rel)
			}
		}
	}
	return nil
}

// ListOverlay returns the sorted, slash-normalized relative paths of all
// regular files inside the repository overlay directory.
func ListOverlay(repoDir string) ([]string, error) {
	root, err := overlayRoot(repoDir)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, nil
		}
		return nil, fmt.Errorf("stat overlay dir: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("overlay path is not a directory: %s", filepath.ToSlash(root))
	}

	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolve overlay dir: %w", err)
	}

	out := []string{}
	werr := filepath.WalkDir(realRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(realRoot, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if werr != nil {
		return nil, fmt.Errorf("walk overlay dir: %w", werr)
	}

	sort.Strings(out)
	return out, nil
}

// ServeStdio runs a line-delimited JSON-RPC 2.0 MCP server loop over r/w.
func ServeStdio(repoDir string, r io.Reader, w io.Writer) error {
	if r == nil || w == nil {
		return errors.New("nil reader or writer")
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			nullID := json.RawMessage("null")
			_ = writeResponse(w, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      &nullID,
				Error: &jsonRPCError{
					Code:    codeParseError,
					Message: "parse error",
				},
			})
			continue
		}

		isNotification := len(req.ID) == 0
		var respID *json.RawMessage
		if !isNotification {
			id := req.ID
			respID = &id
		}
		if req.JSONRPC != "" && req.JSONRPC != "2.0" {
			if !isNotification {
				_ = writeResponse(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Error: &jsonRPCError{
						Code:    codeInvalidRequest,
						Message: "invalid request: unsupported jsonrpc version",
					},
				})
			}
			continue
		}
		if req.Method == "" {
			if !isNotification {
				_ = writeResponse(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Error: &jsonRPCError{
						Code:    codeInvalidRequest,
						Message: "invalid request: missing method",
					},
				})
			}
			continue
		}

		switch req.Method {
		case "initialize":
			if !isNotification {
				if err := writeResponse(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Result: initializeResult{
						ProtocolVersion: protocolVersion,
						Capabilities:    mcpCapabilities{Tools: map[string]any{}},
						ServerInfo:      serverInfo{Name: serverName, Version: "0.1.0"},
					},
				}); err != nil {
					return err
				}
			}

		case "ping":
			if !isNotification {
				if err := writeResponse(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Result:  map[string]any{},
				}); err != nil {
					return err
				}
			}

		case "notifications/initialized", "initialized", "notifications/cancelled":
			// Notifications never receive a response.

		case "tools/list":
			if !isNotification {
				if err := writeResponse(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Result:  toolsListResult{Tools: toolCatalog()},
				}); err != nil {
					return err
				}
			}

		case "tools/call":
			resp, err := handleToolsCall(repoDir, req.Params)
			if err != nil {
				code := codeInvalidParams
				var mnf *errMethodNotFound
				if errors.As(err, &mnf) {
					code = codeMethodNotFound
				}
				if !isNotification {
					_ = writeResponse(w, jsonRPCResponse{
						JSONRPC: "2.0",
						ID:      respID,
						Error: &jsonRPCError{
							Code:    code,
							Message: err.Error(),
						},
					})
				}
				continue
			}
			if !isNotification {
				if err := writeResponse(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Result:  resp,
				}); err != nil {
					return err
				}
			}

		default:
			if !isNotification {
				_ = writeResponse(w, jsonRPCResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Error: &jsonRPCError{
						Code:    codeMethodNotFound,
						Message: fmt.Sprintf("method not found: %s", req.Method),
					},
				})
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read jsonrpc stream: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Tool dispatch
// ---------------------------------------------------------------------------

func toolCatalog() []toolDef {
	strProp := func(desc string) propertySchema {
		return propertySchema{Type: "string", Description: desc}
	}
	return []toolDef{
		{
			Name:        "pcapsule_read_base",
			Description: "Read a file from the mounted personal capsule base (read-only).",
			InputSchema: inputSchema{
				Type:       "object",
				Properties: map[string]propertySchema{"path": strProp("Base-relative file path.")},
				Required:   []string{"path"},
			},
		},
		{
			Name:        "pcapsule_read_overlay",
			Description: "Read a file from the repository-local pcapsule overlay.",
			InputSchema: inputSchema{
				Type:       "object",
				Properties: map[string]propertySchema{"path": strProp("Overlay-relative file path.")},
				Required:   []string{"path"},
			},
		},
		{
			Name:        "pcapsule_write_overlay",
			Description: "Write a file into the repository-local pcapsule overlay.",
			InputSchema: inputSchema{
				Type: "object",
				Properties: map[string]propertySchema{
					"path":    strProp("Overlay-relative file path."),
					"content": strProp("UTF-8 file content."),
				},
				Required: []string{"path", "content"},
			},
		},
		{
			Name:        "pcapsule_list_overlay",
			Description: "List all files currently present in the repository-local pcapsule overlay.",
			InputSchema: inputSchema{
				Type:       "object",
				Properties: map[string]propertySchema{},
			},
		},
	}
}

func handleToolsCall(repoDir string, params json.RawMessage) (*callResult, error) {
	if len(params) == 0 {
		return nil, errors.New("missing params")
	}
	var cp callParams
	if err := json.Unmarshal(params, &cp); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	if strings.TrimSpace(cp.Name) == "" {
		return nil, errors.New("missing tool name")
	}

	var raw map[string]any
	if len(cp.Arguments) > 0 {
		if err := json.Unmarshal(cp.Arguments, &raw); err != nil {
			return nil, fmt.Errorf("invalid tool arguments: %w", err)
		}
	}
	if raw == nil {
		raw = map[string]any{}
	}
	pathVal, hasPath := raw["path"]
	pathStr, pathOK := pathVal.(string)
	if hasPath && !pathOK {
		return nil, fmt.Errorf("invalid params: argument \"path\" must be a string")
	}

	switch cp.Name {
	case "pcapsule_read_base":
		if !hasPath || strings.TrimSpace(pathStr) == "" {
			return nil, fmt.Errorf("invalid params: missing required argument \"path\"")
		}
		text, err := ReadBase(repoDir, pathStr)
		return textResult(text, err), nil

	case "pcapsule_read_overlay":
		if !hasPath || strings.TrimSpace(pathStr) == "" {
			return nil, fmt.Errorf("invalid params: missing required argument \"path\"")
		}
		text, err := ReadOverlay(repoDir, pathStr)
		return textResult(text, err), nil

	case "pcapsule_write_overlay":
		if !hasPath || strings.TrimSpace(pathStr) == "" {
			return nil, fmt.Errorf("invalid params: missing required argument \"path\"")
		}
		contentVal, hasContent := raw["content"]
		if !hasContent {
			return nil, fmt.Errorf("invalid params: missing required argument \"content\"")
		}
		content, contentOK := contentVal.(string)
		if !contentOK {
			return nil, fmt.Errorf("invalid params: argument \"content\" must be a string")
		}
		rel, err := WriteOverlay(repoDir, pathStr, content)
		if err != nil {
			return textResult("", err), nil
		}
		return textResult("wrote "+rel, nil), nil

	case "pcapsule_list_overlay":
		paths, err := ListOverlay(repoDir)
		if err != nil {
			return textResult("", err), nil
		}
		if len(paths) == 0 {
			return textResult("(overlay is empty)", nil), nil
		}
		return textResult(strings.Join(paths, "\n"), nil), nil

	default:
		return nil, &errMethodNotFound{name: cp.Name}
	}
}

// errMethodNotFound signals a JSON-RPC -32601 (method or tool not found).
type errMethodNotFound struct{ name string }

func (e *errMethodNotFound) Error() string {
	return fmt.Sprintf("unknown tool: %s", e.name)
}

func textResult(text string, err error) *callResult {
	if err != nil {
		return &callResult{
			Content: []contentBlock{{Type: "text", Text: err.Error()}},
			IsError: true,
		}
	}
	return &callResult{
		Content: []contentBlock{{Type: "text", Text: text}},
	}
}

// ---------------------------------------------------------------------------
// Path confinement helpers
// ---------------------------------------------------------------------------

func overlayRoot(repoDir string) (string, error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return "", fmt.Errorf("resolve repo dir: %w", err)
	}
	return filepath.Join(absRepo, stateDirName, overlayDirName), nil
}

func evalRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve root %s: %w", filepath.ToSlash(abs), err)
	}
	return real, nil
}

// rejectBlockedBaseRel refuses integrity/audit artifacts and git internals.
func rejectBlockedBaseRel(slashClean string) error {
	if slashClean == "" {
		return errors.New("empty relative path")
	}
	for _, seg := range strings.Split(slashClean, "/") {
		switch strings.ToLower(seg) {
		case ".git":
			return fmt.Errorf("refusing to access git internals: %s", slashClean)
		case capsule.LockFile:
			return fmt.Errorf("refusing to expose capsule lock file: %s", slashClean)
		case capsule.AuditFile:
			return fmt.Errorf("refusing to expose promote audit log: %s", slashClean)
		}
	}
	return nil
}

// confineExisting resolves rel against root and guarantees the resolved real
// path (after symlink expansion) remains inside the real root.
func confineExisting(root, rel string) (string, error) {
	clean, err := cleanRel(rel)
	if err != nil {
		return "", err
	}

	realRoot, err := evalRoot(root)
	if err != nil {
		return "", err
	}

	target := filepath.Join(realRoot, filepath.FromSlash(clean))
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", fmt.Errorf("resolve path %s: %w", clean, err)
	}
	if !withinRoot(realRoot, realTarget) {
		return "", fmt.Errorf("path escapes root directory: %s", rel)
	}
	return realTarget, nil
}

// cleanRel normalizes rel and rejects absolute or escaping paths.
func cleanRel(rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" {
		return "", errors.New("empty relative path")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("invalid path: NUL byte")
	}

	slash := strings.ReplaceAll(filepath.ToSlash(trimmed), "\\", "/")
	if strings.HasPrefix(slash, "/") || strings.HasPrefix(slash, "//") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("absolute path not allowed: %s", rel)
	}
	if len(slash) >= 2 && ((slash[0] >= 'A' && slash[0] <= 'Z') || (slash[0] >= 'a' && slash[0] <= 'z')) && slash[1] == ':' {
		return "", fmt.Errorf("absolute path not allowed: %s", rel)
	}

	clean := filepath.Clean(filepath.FromSlash(slash))
	slashClean := filepath.ToSlash(clean)
	if slashClean == "." {
		return "", fmt.Errorf("invalid relative path: %s", rel)
	}
	if slashClean == ".." || strings.HasPrefix(slashClean, "../") {
		return "", fmt.Errorf("path escapes root directory: %s", rel)
	}
	return slashClean, nil
}

// withinRoot reports whether target is root or nested inside root.
func withinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err == nil {
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false
		}
		return true
	}

	// Case-insensitive fallback (Windows path semantics).
	lr := strings.ToLower(filepath.ToSlash(root))
	lt := strings.ToLower(filepath.ToSlash(target))
	if lr == lt {
		return true
	}
	return strings.HasPrefix(lt, strings.TrimSuffix(lr, "/")+"/")
}

// writeFileAtomic writes data to dir/name via a temp file in dir, syncing and
// renaming over the destination so readers never observe a partial file.
func writeFileAtomic(dir, name string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(dir, "."+name+".pcapsule-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", filepath.ToSlash(dir), err)
	}
	tmpName := tmp.Name()

	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod temp file: %w", err)
	}

	final := filepath.Join(dir, name)
	if err := os.Rename(tmpName, final); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp file into place: %w", err)
	}
	return nil
}

func writeResponse(w io.Writer, resp jsonRPCResponse) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal jsonrpc response: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write jsonrpc response: %w", err)
	}
	return nil
}
