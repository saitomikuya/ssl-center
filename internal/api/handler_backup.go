package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"ssl-center/internal/backup"
	"ssl-center/internal/config"
)

// BackupHandler serves /api/v1/backup/export and /api/v1/backup/restore.
type BackupHandler struct {
	svc *backup.Service
	cfg *config.Config
}

// NewBackupHandler constructs a BackupHandler.
func NewBackupHandler(svc *backup.Service, cfg *config.Config) *BackupHandler {
	return &BackupHandler{
		svc: svc,
		cfg: cfg,
	}
}

// Export handles POST /api/v1/backup/export.
func (h *BackupHandler) Export(w http.ResponseWriter, r *http.Request) {
	if err := os.MkdirAll(h.cfg.TmpDir(), 0o700); err != nil {
		Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to prepare export temp directory", nil)
		return
	}

	tmpFile, err := os.CreateTemp(h.cfg.TmpDir(), "export-stream-*.tar.gz")
	if err != nil {
		Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to create export temp file", nil)
		return
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	var opts struct {
		Password string `json:"password"`
	}
	if r.ContentLength != 0 && strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := BindJSON(r, &opts); err != nil {
			Fail(w, 400, CodeBadRequest, "导出参数格式无效", nil)
			return
		}
	}
	if err := h.svc.Export(r.Context(), tmpFile, opts.Password, ClientIPFromContext(r.Context())); err != nil {
		var ve *backup.ValidationError
		if errors.As(err, &ve) {
			Fail(w, 400, CodeBadRequest, ve.Error(), nil)
			return
		}
		Fail(w, http.StatusInternalServerError, CodeInternalError, "Backup export failed: "+err.Error(), nil)
		return
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to rewind export archive", nil)
		return
	}
	stat, err := tmpFile.Stat()
	if err != nil {
		Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to stat export archive", nil)
		return
	}

	filename := fmt.Sprintf("ssl-center-backup-%s.tar.gz", time.Now().UTC().Format("20060102T150405Z"))
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Content-Type", "application/gzip")
	if opts.Password != "" {
		filename += ".age"
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, tmpFile)
}

// Restore handles POST /api/v1/backup/restore (multipart form field "file").
func (h *BackupHandler) Restore(w http.ResponseWriter, r *http.Request) {
	const multipartOverhead = 2 << 20
	r.Body = http.MaxBytesReader(w, r.Body, backup.DefaultMaxBackupBytes+multipartOverhead)

	mr, err := r.MultipartReader()
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, "Expected multipart/form-data upload with 'file' field", nil)
		return
	}

	var password string
	var tmpFile *os.File
	var tmpPath string
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	for {
		part, partErr := mr.NextPart()
		if errors.Is(partErr, io.EOF) {
			break
		}
		if partErr != nil {
			Fail(w, http.StatusBadRequest, CodeBadRequest, "Failed to read multipart upload: "+partErr.Error(), nil)
			return
		}
		switch part.FormName() {
		case "password":
			data, err := io.ReadAll(io.LimitReader(part, 1025))
			_ = part.Close()
			if err != nil || len(data) > 1024 {
				Fail(w, http.StatusBadRequest, CodeBadRequest, "备份口令格式错误", nil)
				return
			}
			password = string(data)
		case "file":
			if tmpFile != nil {
				_ = part.Close()
				Fail(w, http.StatusBadRequest, CodeBadRequest, "Multiple 'file' form fields are not supported", nil)
				return
			}
			if err := os.MkdirAll(h.cfg.TmpDir(), 0o700); err != nil {
				_ = part.Close()
				Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to prepare restore temp directory", nil)
				return
			}
			f, err := os.CreateTemp(h.cfg.TmpDir(), "restore-upload-*")
			if err != nil {
				_ = part.Close()
				Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to create restore temp file", nil)
				return
			}
			tmpFile = f
			tmpPath = f.Name()
			n, copyErr := io.Copy(tmpFile, io.LimitReader(part, backup.DefaultMaxBackupBytes+1))
			_ = part.Close()
			if copyErr != nil {
				Fail(w, http.StatusBadRequest, CodeBadRequest, "Failed to read backup file: "+copyErr.Error(), nil)
				return
			}
			if n > backup.DefaultMaxBackupBytes {
				Fail(w, http.StatusBadRequest, CodeBadRequest, "Backup file exceeds maximum allowed size", nil)
				return
			}
		default:
			_ = part.Close()
		}
	}

	if tmpFile == nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, "Missing 'file' form field in multipart upload", nil)
		return
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to rewind uploaded backup file", nil)
		return
	}

	res, err := h.svc.Restore(r.Context(), tmpFile, password, ClientIPFromContext(r.Context()))
	if err != nil {
		var ve *backup.ValidationError
		switch {
		case errors.As(err, &ve):
			Fail(w, http.StatusBadRequest, CodeBadRequest, ve.Error(), nil)
		case strings.Contains(err.Error(), "maintenance operation already in progress"):
			Fail(w, http.StatusServiceUnavailable, CodeMaintenanceInProgress, "Maintenance operation already in progress", nil)
		default:
			Fail(w, http.StatusInternalServerError, CodeInternalError, "Backup restore failed: "+err.Error(), nil)
		}
		return
	}

	OK(w, res)
}
