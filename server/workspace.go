package server

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root (traversal via ".." is neutralised). All routes sit
// behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// wsResolveConfined maps a user-supplied relative path to a canonicalized path
// inside the work dir, resolving symlinks in every component and rejecting any
// traversal, broken symlink, symlink loop, or target that escapes s.m.dir.
func (s *Server) wsResolveConfined(r *http.Request, rel string, forList bool) (confinedPath, bool) {
	cp, err := resolveWithinRoot(s.m.dir, rel, true)
	if err != nil {
		return confinedPath{}, false
	}
	if workspacePathDenied(cp.realRoot, cp.realPath) {
		return confinedPath{}, false
	}
	// Classify the CANONICAL path (symlinks resolved, ".." collapsed), not the
	// raw request path: otherwise "tasks/<mine>/../<theirs>/f" or a symlink inside
	// the caller's own task dir would be classified as the caller's while
	// resolving to another user's subtree.
	canonRel, err := filepath.Rel(cp.realRoot, cp.realPath)
	if err != nil {
		return confinedPath{}, false
	}
	if !s.wsAllowed(r, filepath.ToSlash(canonRel), forList) {
		return confinedPath{}, false
	}
	return cp, true
}

// wsPathClass classifies a workspace-relative path for per-user access. The work
// dir intermingles every user's task and chat artifacts; this maps a path back
// to the entity that owns it. kind is one of: "task"/"exp"/"session" (a
// per-entity subtree keyed by id), "container" (a shared parent dir that only
// holds per-entity subtrees — listable, then filtered), or "deny" (not
// attributable to a user: drafts, evidence, delete staging, traffic, root files).
func wsPathClass(rel string) (kind, id string) {
	rel = strings.Trim(filepath.ToSlash(rel), "/")
	if rel == "" || rel == "." {
		return "container", ""
	}
	segs := strings.Split(rel, "/")
	switch segs[0] {
	case "tasks":
		if len(segs) == 1 {
			return "container", ""
		}
		return "task", segs[1]
	case "archives":
		// archives/tasks/<x> is keyed by archive id, not task id, so it cannot be
		// safely mapped to a task owner; keep completed-task archives admin-only.
		return "deny", ""
	case "spill":
		if len(segs) == 1 {
			return "container", ""
		}
		switch segs[1] {
		case "tasks":
			if len(segs) == 2 {
				return "container", ""
			}
			return "task", segs[2]
		case "sessions":
			if len(segs) == 2 {
				return "container", ""
			}
			return "session", segs[2]
		}
		return "deny", ""
	case "sessions":
		if len(segs) == 1 {
			return "container", ""
		}
		return "session", segs[1]
	case "transcripts":
		if len(segs) == 1 {
			return "container", ""
		}
		// exp<explorationID>-... (a .jsonl file or a sidechain dir)
		if name := segs[1]; strings.HasPrefix(name, "exp") {
			rest := name[3:]
			i := 0
			for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
				i++
			}
			if i > 0 {
				return "exp", rest[:i]
			}
		}
		return "deny", ""
	default:
		return "deny", "" // drafts/, evidence/, traffic/, .delete-staging/, root files
	}
}

// wsAllowed reports whether the caller may act on a workspace path. Admin and the
// ARTEX bootstrap reach everything. A 'user' reaches only the subtrees of tasks
// it can access, their explorations' transcripts, and its own chat sessions; a
// shared container is reachable only for listing (its entries are then filtered).
func (s *Server) wsAllowed(r *http.Request, rel string, forList bool) bool {
	scope := s.requestTaskScope(r)
	if scope.admin {
		return true
	}
	kind, id := wsPathClass(rel)
	switch kind {
	case "task":
		return scope.allowsTask(id)
	case "exp":
		n, _ := strconv.ParseInt(id, 10, 64)
		return scope.exps[n]
	case "session":
		n, _ := strconv.ParseInt(id, 10, 64)
		return s.canAccessConversation(r, n)
	case "container":
		return forList // only a listing descends a container; its entries are filtered
	default:
		return false
	}
}

// workspaceDeniedPrefixes are platform-internal subtrees under the data dir
// that the workspace file manager must not expose. traffic/_ca holds the
// capture proxy CA private key; traffic/_index holds the SQLite exchange index;
// traffic/_blobs holds the captured bodies the index refers to by hash.
var workspaceDeniedPrefixes = []string{"traffic/_ca", "traffic/_index", "traffic/_blobs"}

// workspacePathDenied reports whether realPath lands in a platform-internal
// subtree. It compares the canonicalized path relative to the real root, so a
// symlink alias cannot reach a denied directory. Segments are lower-cased and
// trailing dots/spaces are trimmed because Windows resolves those spellings to
// the same directory.
func workspacePathDenied(realRoot, realPath string) bool {
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil {
		return true // fail closed
	}
	rel = filepath.ToSlash(rel)
	if rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
		return true // outside the root: fail closed
	}
	segs := strings.Split(rel, "/")
	for i, seg := range segs {
		segs[i] = strings.ToLower(strings.TrimRight(seg, ". "))
	}
	rel = strings.Join(segs, "/")
	for _, prefix := range workspaceDeniedPrefixes {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return false
}

// workspaceHoldsDenied reports whether a platform-internal subtree lies beneath
// path, so that removing path would remove it too. Segments are normalised as
// in workspacePathDenied.
func workspaceHoldsDenied(realRoot, path string) bool {
	rel, err := filepath.Rel(realRoot, path)
	if err != nil {
		return true // fail closed
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	for i, seg := range segs {
		segs[i] = strings.ToLower(strings.TrimRight(seg, ". "))
	}
	rel = strings.Join(segs, "/")
	for _, prefix := range workspaceDeniedPrefixes {
		if strings.HasPrefix(prefix, rel+"/") {
			return true
		}
	}
	return false
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	base, err := resolveRealRoot(s.m.dir)
	if err != nil {
		base = filepath.Clean(s.m.dir)
	}
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveConfined(r, r.URL.Query().Get("path"), true)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	abs := cp.realPath
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "path does not exist")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "not a directory")
		return
	}
	ents, err := os.ReadDir(abs)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		entryRel := s.wsRel(filepath.Join(abs, e.Name()))
		// A 'user' sees only entries it may reach (its tasks / explorations /
		// chat sessions, or a shared container to descend further).
		if !s.wsAllowed(r, entryRel, true) {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  entryRel,
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// Directories first, each sorted by name.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveConfined(r, r.URL.Query().Get("path"), false)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	abs := cp.realPath
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "file does not exist")
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "is a directory, cannot be read as a file")
		return
	}
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cp, ok := s.wsResolveConfined(r, req.Path, false)
	if !ok || cp.realPath == cp.realRoot {
		writeErr(w, 400, "invalid path")
		return
	}
	abs := cp.realPath
	if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
		writeErr(w, 400, "target is a directory")
		return
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if err := os.WriteFile(abs, []byte(req.Content), 0o644); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cp, ok := s.wsResolveConfined(r, req.Path, false)
	if !ok || cp.realPath == cp.realRoot {
		writeErr(w, 400, "invalid path")
		return
	}
	abs := cp.realPath
	if err := os.MkdirAll(abs, 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveConfined(r, r.URL.Query().Get("path"), false)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if cp.realPath == cp.realRoot {
		writeErr(w, 400, "cannot delete the workspace root directory")
		return
	}
	// entryPath is what RemoveAll removes: a symlink is removed as a link, a
	// directory with everything beneath it.
	if workspaceHoldsDenied(cp.realRoot, cp.entryPath) {
		writeErr(w, 400, "cannot delete a directory that holds platform data (the capture CA, index and blob store)")
		return
	}
	if !cp.exists {
		writeErr(w, 404, "path does not exist")
		return
	}
	if err := os.RemoveAll(cp.entryPath); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	cp, ok := s.wsResolveConfined(r, r.URL.Query().Get("path"), false)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	abs := cp.realPath
	fi, err := os.Stat(abs)
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "file does not exist")
		return
	}
	name := filepath.Base(cp.entryPath)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeFile(w, r, abs)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dir, ok := s.wsResolveConfined(r, r.URL.Query().Get("path"), false)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if fi, err := os.Stat(dir.realPath); err != nil || !fi.IsDir() {
		writeErr(w, 400, "target directory does not exist")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload or size limit exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	dirRel := s.wsRel(dir.realPath)
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destRel := name
		if dirRel != "" {
			destRel = dirRel + "/" + name
		}
		dest, okd := s.wsResolveConfined(r, destRel, false)
		if !okd || dest.realPath == dest.realRoot {
			writeErr(w, 400, "invalid path")
			return
		}
		if err := saveUpload(hdr, dest.realPath); err != nil {
			writeErr(w, 500, safeFSErr(err))
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	if err := refuseUploadSymlink(dest); err != nil {
		return err
	}
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := openUploadFileNoFollow(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// refuseUploadSymlink rejects a destination that is already a symlink. os.Create
// follows one, including a dangling link that Stat reports as missing, so an
// agent that can write the uploads directory could aim the server's write at
// another path. Lstat sees the link itself.
func refuseUploadSymlink(dest string) error {
	fi, err := os.Lstat(dest)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write through a symlink")
	}
	return nil
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
