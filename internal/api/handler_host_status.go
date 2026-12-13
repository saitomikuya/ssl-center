package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

type statusChecker interface {
	CheckHostStatus(context.Context, *model.Host) model.HostStatus
}

// RefreshStatus is an authenticated, CSRF-protected POST. Listing hosts is
// always a database read, including for callers outside the host workbench.
func (h *HostHandler) RefreshStatus(w http.ResponseWriter, r *http.Request) {
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	// Serialize checks per target and re-read after waiting. Two tabs opening
	// the page together should produce just one remote connection.
	release, err := h.db.Operations.Acquire(ctx, "host-check", id, true)
	if err != nil {
		MapDBError(w, err)
		return
	}
	defer release()
	host, err := h.db.GetHost(ctx, id)
	if err != nil {
		MapDBError(w, err)
		return
	}
	if host.CanRefreshStatus() && time.Since(*host.LastCheckAt) >= 24*time.Hour {
		checker, ok := h.transport.(statusChecker)
		if !ok {
			Fail(w, http.StatusNotImplemented, CodeInternalError, "当前环境不支持快速复检", nil)
			return
		}
		select {
		case h.statusSlots <- struct{}{}:
			defer func() { <-h.statusSlots }()
		case <-ctx.Done():
			Fail(w, http.StatusServiceUnavailable, CodeInternalError, "复检繁忙，请稍后重试", nil)
			return
		}
		checkCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		status := checker.CheckHostStatus(checkCtx, host)
		if checkCtx.Err() != nil {
			status = model.HostStatus{Message: "快速复检超时，请测试连接查看详情", CaddyStatus: model.CaddyStatusUnknown}
		}
		stop()
		if ctx.Err() != nil {
			Fail(w, http.StatusServiceUnavailable, CodeInternalError, "复检未完成，请稍后重试", nil)
			return
		}
		// A slow remote check must not block a deployment or restore the status
		// of a host that has since been edited or had its key reset.
		err = h.db.SaveHostStatus(ctx, host, status)
		if err != nil && !errors.Is(err, db.ErrConflict) {
			MapDBError(w, err)
			return
		}
	}
	h.GetHost(w, r)
}
