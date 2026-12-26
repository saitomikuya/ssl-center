package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"ssl-center/internal/acme"
	"ssl-center/internal/api"
	"ssl-center/internal/artifacts"
	"ssl-center/internal/auth"
	"ssl-center/internal/backup"
	"ssl-center/internal/caddy"
	"ssl-center/internal/config"
	"ssl-center/internal/crypto"
	"ssl-center/internal/db"
	"ssl-center/internal/deploy"
	"ssl-center/internal/model"
	"ssl-center/internal/notify"
)

const (
	defaultLogPruneInterval    = 24 * time.Hour
	defaultHostRefreshDelay    = 30 * time.Second
	defaultHostRefreshInterval = 4 * time.Hour
	shutdownGracePeriod        = 8 * time.Second
)

type hostStatusChecker interface {
	CheckHostStatus(context.Context, *model.Host) model.HostStatus
}

// refreshStaleHostsOnce checks previously verified hosts whose last check is
// older than interval using bounded concurrency and non-blocking locks.
func refreshStaleHostsOnce(
	ctx context.Context,
	database *db.DB,
	transport model.RemoteTransport,
	maint model.MaintenanceCoordinator,
	logger *slog.Logger,
	interval time.Duration,
) int {
	checker, ok := transport.(hostStatusChecker)
	if !ok || database == nil {
		return 0
	}
	if (maint != nil && maint.IsActive()) || database.Blocked() || !database.Traffic.TryRLock() {
		return 0
	}
	defer database.Traffic.RUnlock()

	hosts, err := database.ListHosts(ctx)
	if err != nil {
		if ctx.Err() == nil && logger != nil {
			logger.Warn("host status refresh: list hosts failed", "error", err)
		}
		return 0
	}

	var due []model.Host
	for _, h := range hosts {
		if h.CanRefreshStatus() && time.Since(*h.LastCheckAt) >= interval {
			due = append(due, h)
		}
	}
	if len(due) == 0 {
		return 0
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		refreshed int
		jobs      = make(chan model.Host, len(due))
	)
	for _, h := range due {
		jobs <- h
	}
	close(jobs)

	workers := min(3, len(due))
	for range workers {
		wg.Go(func() {
			for host := range jobs {
				if ctx.Err() != nil || (maint != nil && maint.IsActive()) || database.Blocked() {
					return
				}
				release, lockErr := database.Operations.Acquire(ctx, "host-check", host.ID, false)
				if lockErr != nil {
					continue
				}
				checkCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				status := checker.CheckHostStatus(checkCtx, &host)
				timedOut := checkCtx.Err() != nil
				cancel()
				if ctx.Err() != nil {
					release()
					return
				}
				if timedOut {
					status = model.HostStatus{Message: "后台复检超时，请测试连接查看详情", CaddyStatus: model.CaddyStatusUnknown}
				}
				if saveErr := database.SaveHostStatus(ctx, &host, status); saveErr != nil && !errors.Is(saveErr, db.ErrConflict) {
					if logger != nil {
						logger.Warn("host status refresh: save failed", "host_id", host.ID, "error", saveErr)
					}
				} else if saveErr == nil {
					mu.Lock()
					refreshed++
					mu.Unlock()
				}
				release()
			}
		})
	}
	wg.Wait()
	if refreshed > 0 && logger != nil {
		logger.Info("background host status refresh completed", "count", refreshed)
	}
	return refreshed
}

func runHostStatusRefresher(
	ctx context.Context,
	database *db.DB,
	transport model.RemoteTransport,
	maint model.MaintenanceCoordinator,
	logger *slog.Logger,
	initialDelay, interval time.Duration,
) {
	if interval <= 0 {
		interval = defaultHostRefreshInterval
	}
	if initialDelay > 0 {
		timer := time.NewTimer(initialDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	refreshStaleHostsOnce(ctx, database, transport, maint, logger, interval)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshStaleHostsOnce(ctx, database, transport, maint, logger, interval)
		}
	}
}

var logOutput io.Writer = os.Stdout

// logPruner implements model.LogPruneTrigger and coordinates scheduled/manual
// log retention cleanup while respecting global maintenance pauses.
type logPruner struct {
	db     *db.DB
	maint  model.MaintenanceCoordinator
	logger *slog.Logger
	mu     sync.Mutex
}

func newLogPruner(database *db.DB, maint model.MaintenanceCoordinator, logger *slog.Logger) *logPruner {
	return &logPruner{
		db:     database,
		maint:  maint,
		logger: logger,
	}
}

// PruneNow executes retention cleanup using the current settings from SQLite.
func (p *logPruner) PruneNow(ctx context.Context) (*model.PruneResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.maint != nil && p.maint.IsActive() {
		return nil, errors.New("log prune skipped: maintenance in progress")
	}

	settings, err := p.db.GetSettingsDTO(ctx)
	if err != nil {
		return nil, err
	}
	return p.db.PruneLogs(ctx, settings.LogRetentionDays, settings.LogMaxRows)
}

func runDailyLogPruner(ctx context.Context, pruner *logPruner, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		interval = defaultLogPruneInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if pruner.maint != nil && pruner.maint.IsActive() {
				continue
			}
			pruneCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			res, err := pruner.PruneNow(pruneCtx)
			cancel()
			if err != nil {
				if ctx.Err() == nil && logger != nil {
					logger.Warn("scheduled log prune failed", "error", err)
				}
				continue
			}
			if logger != nil && (res.TotalDeleted > 0 || res.VacuumRan) {
				logger.Info("scheduled log prune completed",
					"cert_jobs_deleted", res.CertJobsDeleted,
					"deploy_logs_deleted", res.DeployLogsDeleted,
					"audit_events_deleted", res.AuditEventsDeleted,
					"vacuum_ran", res.VacuumRan,
				)
			}
		}
	}
}

type appRuntime struct {
	cfg       *config.Config
	db        *db.DB
	cipher    *crypto.Cipher
	redactor  *crypto.SecretRedactor
	redactOut *crypto.RedactingWriter
	logger    *slog.Logger
	issuer    *acme.Issuer
	notifier  *notify.WebhookNotifier
	transport model.RemoteTransport
	maint     model.MaintenanceCoordinator
	scheduler *acme.Scheduler
	pruner    *logPruner
	router    http.Handler
}

func initApp(ctx context.Context, cfg *config.Config) (*appRuntime, error) {
	if err := cfg.EnsureDataDirs(); err != nil {
		return nil, fmt.Errorf("ensure data dirs: %w", err)
	}

	if err := backup.RecoverRestore(cfg); err != nil {
		return nil, fmt.Errorf("roll back interrupted restore: %w", err)
	}
	out := logOutput
	if out == nil {
		out = os.Stdout
	}
	redactor := crypto.NewSecretRedactor()
	redactOut := redactor.RedactingWriter(out)
	logger := slog.New(slog.NewTextHandler(redactOut, &slog.HandlerOptions{
		Level: parseSlogLevel(cfg.LogLevel),
	}))

	existing, statErr := os.Stat(cfg.DBPath())
	if statErr != nil && !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("check database: %w", statErr)
	}
	if statErr == nil {
		if _, keyErr := os.Stat(cfg.MasterKeyPath()); keyErr != nil {
			return nil, fmt.Errorf("existing database requires the original master.key, restore the matching key or complete backup: %w", keyErr)
		}
	}
	// A partial volume mount must not turn existing certificates into
	// "orphans" in a new empty database.
	if existing == nil || existing.Size() == 0 {
		files, err := os.ReadDir(cfg.CertsDir())
		if err != nil {
			return nil, fmt.Errorf("check certificate directory: %w", err)
		}
		if len(files) > 0 {
			return nil, errors.New("missing or empty app.db with existing certificate files, check the data mount or restore a complete backup")
		}
	}
	masterKey, keyCreated, err := crypto.LoadOrCreateMasterKey(cfg.MasterKeyPath())
	if err != nil {
		return nil, fmt.Errorf("load/create master key: %w", err)
	}
	cipher, err := crypto.NewCipher(masterKey)
	crypto.ZeroBytes(masterKey)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	if keyCreated {
		logger.Info("generated new AES-256 master key", "path", cfg.MasterKeyPath())
	}

	database, err := db.Open(cfg.DBPath())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	database.AttachCipher(cipher)
	// Verify prior credentials before sealing any legacy URL or snapshot.
	secrets, err := backup.CollectAllSecrets(ctx, database, cipher)
	if err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("verify master.key against credentials: %w", err)
	}
	redactor.ReplaceAll(secrets)

	if err := database.ProtectExisting(ctx); err != nil {
		_ = database.Close()
		return nil, err
	}
	if err := database.RecoverInterrupted(ctx); err != nil {
		_ = database.Close()
		return nil, err
	}
	if err := artifacts.Rebase(ctx, database, cfg, cfg, false); err != nil {
		_ = database.Close()
		return nil, err
	}
	if err := artifacts.CollectOrphans(ctx, database, cfg); err != nil {
		logger.Warn("certificate cleanup deferred", "error", err)
	}
	authSvc := auth.NewService(database, cfg, nil)
	if _, err := authSvc.BootstrapAdmin(ctx); err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("bootstrap admin: %w", err)
	}

	maint := api.NewMaintenanceCoordinator()
	broker := api.NewCertJobBroker()
	notifier := notify.NewWebhookNotifier(database, cipher, redactor, notify.WithDurableDelivery())
	transport := deploy.NewTransport(database, cipher, redactor, logger)
	deployEngine := deploy.NewEngine(database, transport, notifier, redactor, logger)
	caSvc := acme.NewCAService(database, cipher, redactor)
	dnsSvc := acme.NewDNSService(database, cipher, redactor)
	issuer := acme.NewIssuer(database, cfg, caSvc, dnsSvc, redactor, broker, deployEngine, notifier)
	scheduler := acme.NewScheduler(database, cfg, issuer, notifier, maint)
	caddyMgr := caddy.NewManager(database, transport, notifier, redactor)
	maint.RegisterSchedulerHook(nil, dnsSvc.ClearZoneCache)
	backupSvc := backup.NewService(cfg, database, cipher, redactor, maint, scheduler)
	pruner := newLogPruner(database, maint, logger)

	router := api.NewRouter(api.RouterDeps{
		Config:       cfg,
		DB:           database,
		Cipher:       cipher,
		Redactor:     redactor,
		Logger:       logger,
		Auth:         authSvc,
		Maint:        maint,
		Broker:       broker,
		Notifier:     notifier,
		Transport:    transport,
		DeployEngine: deployEngine,
		CAService:    caSvc,
		DNSService:   dnsSvc,
		Issuer:       issuer,
		Scheduler:    scheduler,
		PruneTrigger: pruner,
		CaddyManager: caddyMgr,
		BackupSvc:    backupSvc,
	})

	return &appRuntime{
		cfg:       cfg,
		db:        database,
		cipher:    cipher,
		redactor:  redactor,
		redactOut: redactOut,
		logger:    logger,
		issuer:    issuer,
		scheduler: scheduler, notifier: notifier, transport: transport, maint: maint,
		pruner: pruner,
		router: router,
	}, nil
}

func parseSlogLevel(raw string) slog.Level {
	switch raw {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func run(ctx context.Context, cfg *config.Config) error {
	app, err := initApp(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() {
		if app.redactOut != nil {
			_ = app.redactOut.Flush()
		}
	}()

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		_ = app.db.Close()
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}

	bgCtx, cancelBg := context.WithCancel(context.Background())
	var bgWg sync.WaitGroup

	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           app.router,
		BaseContext:       func(net.Listener) context.Context { return bgCtx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	bgWg.Go(func() { app.notifier.Run(bgCtx, app.maint) })
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		app.scheduler.Run(bgCtx)
	}()

	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		runDailyLogPruner(bgCtx, app.pruner, defaultLogPruneInterval, app.logger)
	}()

	bgWg.Go(func() {
		runHostStatusRefresher(bgCtx, app.db, app.transport, app.maint, app.logger, defaultHostRefreshDelay, defaultHostRefreshInterval)
	})

	serveErrCh := make(chan error, 1)
	go func() {
		app.logger.Info("ssl-center server listening", "addr", ln.Addr().String(), "data_dir", cfg.DataDir, "tz", cfg.TZ)
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	var serveErr error
	select {
	case <-ctx.Done():
		shutdownStart := time.Now()
		app.logger.Info("shutdown signal received")
		app.issuer.Stop()
		// Cancel bgCtx immediately so active SSE handlers (r.Context().Done())
		// exit without stalling srv.Shutdown until shutdownGracePeriod expires.
		cancelBg()
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownGracePeriod)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			app.logger.Warn("http server graceful shutdown error", "error", err)
			if errors.Is(err, context.DeadlineExceeded) {
				_ = srv.Close()
			}
		}
		cancelShutdown()
		app.logger.Info("http shutdown completed", "elapsed", time.Since(shutdownStart))
		serveErr = <-serveErrCh
	case serveErr = <-serveErrCh:
		cancelBg()
	}

	drainStart := time.Now()
	bgWg.Wait()
	app.issuer.Stop()
	app.issuer.Wait()
	app.logger.Info("workers drained", "elapsed", time.Since(drainStart))

	if err := app.db.Close(); err != nil {
		app.logger.Warn("database close error", "error", err)
	}
	app.logger.Info("ssl-center shutdown complete")
	return serveErr
}

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config load failed: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "server exited with error: %v\n", err)
		os.Exit(1)
	}
}
