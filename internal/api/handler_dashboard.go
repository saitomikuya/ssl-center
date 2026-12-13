package api

import (
	"net/http"
	"time"

	"ssl-center/internal/acme"

	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

// DashboardHandler serves GET /api/v1/dashboard.
type DashboardHandler struct {
	loc *time.Location
	db  *db.DB
}

// NewDashboardHandler constructs a DashboardHandler.
func NewDashboardHandler(database *db.DB) *DashboardHandler {
	return &DashboardHandler{db: database}
}

// Get handles GET /api/v1/dashboard.
func (h *DashboardHandler) Get(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	certStats, hostStats, deployStats, err := h.db.GetDashboardCounts(ctx)
	if err != nil {
		MapDBError(w, err)
		return
	}

	recentEvents, err := h.db.ListRecentAuditEvents(ctx, 30)
	if err != nil {
		MapDBError(w, err)
		return
	}
	if recentEvents == nil {
		recentEvents = make([]model.AuditEvent, 0)
	}

	settings, err := h.db.GetSettingsDTO(ctx)
	if err != nil {
		MapDBError(w, err)
		return
	}
	loc := h.loc
	if loc == nil {
		loc = time.UTC
	}
	next := acme.NextInspectTime(time.Now(), settings.InspectTime, loc)
	attention, err := h.db.Attention(ctx, next, loc.String(), settings.RenewBeforeDays)
	if err != nil {
		MapDBError(w, err)
		return
	}
	checklist := []model.ChecklistItem{
		{
			Key:   "ca_account",
			Title: "配置 CA 签发账户",
			Done:  attention.CA,
			Href:  "/credentials",
		},
		{
			Key:   "dns_credential",
			Title: "配置 DNS 解析凭据",
			Done:  attention.DNS,
			Href:  "/credentials?tab=dns",
		},
		{
			Key:   "host",
			Title: "接入主机或测试本机 Caddy",
			Done:  hostStats.Total > 1 || hostStats.Reachable > 0,
			Href:  "/hosts",
		},
		{
			Key:   "certificate",
			Title: "创建并签发首张证书",
			Done:  certStats.Valid > 0 || certStats.Expiring > 0,
			Href:  "/certificates",
		},
		{
			Key:   "deployment",
			Title: "绑定自动化部署目标",
			Done:  deployStats.Total > 0,
			Href:  "/certificates",
		},
	}

	OK(w, model.DashboardResponse{Attention: attention,
		CertStats:       certStats,
		HostStats:       hostStats,
		DeploymentStats: deployStats,
		RecentEvents:    recentEvents,
		Checklist:       checklist,
	})
}
