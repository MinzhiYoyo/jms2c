package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"jms2c/internal/audit"
	"jms2c/internal/store"
)

// adminAuditBlobView is one clickable body reference on the audit page.
type adminAuditBlobView struct {
	Label       string
	Path        string
	URL         string
	Stored      bool
	SHA256      string
	Size        int64
	ContentType string
	Note        string
}

// handleAdminAuditBlob serves one body from data/audit-blobs. The blob path is
// validated by audit.BlobStore.OpenPath (strict regexp, symlink and TOCTOU
// checks); this handler never accepts an arbitrary filesystem path.
func (s *Server) handleAdminAuditBlob(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	if path == "" {
		s.setAuditBlobView(r, nil, audit.ResultFailed, "invalid_path")
		s.renderError(w, r, http.StatusBadRequest, "缺少 blob 路径")
		return
	}
	blobStore := (*audit.BlobStore)(nil)
	if s.deps.Audit != nil {
		blobStore = s.deps.Audit.BlobStore()
	}
	if blobStore == nil {
		s.setAuditBlobView(r, nil, audit.ResultFailed, "missing")
		s.renderError(w, r, http.StatusNotFound, "正文存储未配置")
		return
	}
	reader, err := blobStore.OpenPath(path)
	if err != nil {
		switch {
		case errors.Is(err, audit.ErrBlobInvalidPath), errors.Is(err, audit.ErrBlobUnsafePath):
			s.setAuditBlobView(r, nil, audit.ResultFailed, "invalid_path")
			s.renderError(w, r, http.StatusBadRequest, "blob 路径无效")
		case errors.Is(err, audit.ErrBlobNotStored):
			s.setAuditBlobView(r, nil, audit.ResultFailed, "not_stored")
			s.renderError(w, r, http.StatusNotFound, "正文未保存")
		case errors.Is(err, audit.ErrBlobNotFound):
			s.setAuditBlobView(r, nil, audit.ResultFailed, "missing")
			s.renderError(w, r, http.StatusNotFound, "正文不存在")
		default:
			s.deps.Log.Error("open audit blob", slog.String("path", path), slog.Any("error", err))
			s.setAuditBlobView(r, nil, audit.ResultFailed, "failed")
			s.renderError(w, r, http.StatusInternalServerError, "读取正文失败")
		}
		return
	}
	defer reader.Close()

	s.setAuditBlobView(r, reader, audit.ResultOK, "")
	blobName := "audit-blob.bin"
	if len(reader.SHA256) >= 12 {
		blobName = "audit-blob-" + reader.SHA256[:12] + ".bin"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+blobName+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Cache-Control", "private, no-store")
	if reader.SHA256 != "" {
		w.Header().Set("ETag", `"`+reader.SHA256+`"`)
	}
	// ServeContent sets Last-Modified, handles Range and If-None-Match / 304.
	http.ServeContent(w, r, "", reader.ModTime, reader.File)
}

// setAuditBlobView records the safe blob metadata on the unified audit row.
// It never records the body itself.
func (s *Server) setAuditBlobView(r *http.Request, reader *audit.BlobReader, result, reason string) {
	entry := audit.EntryFromContext(r.Context())
	if entry == nil {
		return
	}
	entry.SetType("admin.audit.blob_view").
		SetResult(result)
	if reason != "" {
		entry.SetReason(reason)
	}
	targetID := ""
	business := map[string]any{
		"range": strings.TrimSpace(r.Header.Get("Range")),
	}
	if reader != nil {
		targetID = reader.SHA256
		business["path"] = reader.Path
		business["sha256"] = reader.SHA256
		business["bytes"] = reader.Size
		business["content_type"] = reader.ContentType
	} else if path := strings.TrimSpace(r.URL.Query().Get("path")); path != "" {
		business["path"] = path
		if sha := blobSHAFromPath(path); sha != "" {
			targetID = sha
			business["sha256"] = sha
		}
	}
	entry.SetTarget("audit-blob", targetID, "")
	for key, value := range business {
		entry.SetBusiness(key, value)
	}
}

// blobSHAFromPath extracts the sha256 segment without opening the file so an
// invalid/missing reference still gets a useful audit target.
func blobSHAFromPath(path string) string {
	base := path
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	base = strings.TrimSuffix(base, ".bin")
	parts := strings.Split(base, "_")
	if len(parts) != 4 || len(parts[2]) != 64 {
		return ""
	}
	return parts[2]
}

// collectAuditBlobViews extracts raw_blob / converted_blob / blob_refs from a
// detail_json document. It only reads metadata; the body is fetched by the
// separate blob handler after the administrator clicks the link.
func collectAuditBlobViews(detailJSON string) []adminAuditBlobView {
	if strings.TrimSpace(detailJSON) == "" {
		return nil
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(detailJSON), &root); err != nil {
		return nil
	}
	views := make([]adminAuditBlobView, 0, 2)
	if business, ok := root["business"].(map[string]any); ok {
		views = appendBlobRef(views, "raw_blob", "原始响应", business["raw_blob"])
		views = appendBlobRef(views, "converted_blob", "转换后 YAML", business["converted_blob"])
		views = appendBlobRefs(views, business["blob_refs"])
	}
	views = appendBlobRefs(views, root["blob_refs"])
	return views
}

func appendBlobRefs(views []adminAuditBlobView, raw any) []adminAuditBlobView {
	list, ok := raw.([]any)
	if !ok {
		return views
	}
	for i, item := range list {
		views = appendBlobRef(views, fmt.Sprintf("blob_refs[%d]", i), "blob_refs", item)
	}
	return views
}

func appendBlobRef(views []adminAuditBlobView, key, label string, raw any) []adminAuditBlobView {
	ref, ok := raw.(map[string]any)
	if !ok {
		return views
	}
	view := adminAuditBlobView{Label: label}
	if value, ok := ref["stored"].(bool); ok {
		view.Stored = value
	}
	view.Path, _ = ref["path"].(string)
	view.SHA256, _ = ref["sha256"].(string)
	view.ContentType, _ = ref["content_type"].(string)
	switch value := ref["size"].(type) {
	case float64:
		view.Size = int64(value)
	case json.Number:
		if n, err := value.Int64(); err == nil {
			view.Size = n
		}
	}
	if view.Path == "" {
		view.Stored = false
	}
	if view.Stored {
		view.URL = "/admin/audit/blobs?path=" + url.QueryEscape(view.Path)
	} else {
		view.Note = "正文未保存"
	}
	if view.Label == "blob_refs" {
		view.Label = key
	}
	views = append(views, view)
	return views
}

// auditBlobRefMap groups body references by audit row id for the template.
func auditBlobRefMap(logs []store.AuditLog) map[int64][]adminAuditBlobView {
	out := make(map[int64][]adminAuditBlobView)
	for i := range logs {
		refs := collectAuditBlobViews(logs[i].DetailJSON)
		if len(refs) > 0 {
			out[logs[i].ID] = refs
		}
	}
	return out
}
