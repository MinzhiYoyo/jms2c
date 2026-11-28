package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"jms2c/internal/account"
	"jms2c/internal/artifact"
	"jms2c/internal/audit"
	"jms2c/internal/auth"
	"jms2c/internal/backup"
	"jms2c/internal/cache"
	"jms2c/internal/cli"
	"jms2c/internal/config"
	"jms2c/internal/geo"
	"jms2c/internal/job"
	"jms2c/internal/link"
	"jms2c/internal/logger"
	"jms2c/internal/mail"
	"jms2c/internal/maintenance"
	"jms2c/internal/store"
	"jms2c/internal/web"
)

var appVersion = "v1.0.0"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误：", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return serve(nil)
	}
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "run":
		return runJobs(args[1:])
	case "admin":
		return adminCommand(args[1:])
	case "rotate-link-secret":
		return rotateLinkSecret(args[1:])
	case "backup":
		return backupCommand(args[1:])
	case "artifacts":
		return cli.RunArtifacts(args[1:])
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		return fmt.Errorf("未知命令 %q（可用：serve、run、admin、rotate-link-secret、backup、artifacts）", args[0])
	}
}

func usage() {
	fmt.Println(`jms2c v0.10.0-r3

用法：
  jms2c serve [-config data/config.yaml] [-data-dir DIR]
  jms2c run --once [-config ...] [-data-dir ...] [-job NAME] [-no-mail] [-mail-timeout 30s]
  jms2c admin passwd [--email EMAIL] [--password-stdin] [-config ...] [-data-dir ...]
  jms2c rotate-link-secret [-config ...] [-data-dir ...]
  jms2c backup --out FILE.zip [--artifacts copy] [-config ...] [-data-dir ...]
  jms2c artifacts migrate|verify|switch [options]`)
}

func loadConfig(fs *flag.FlagSet, args []string) (*config.Config, error) {
	configPath := fs.String("config", "data/config.yaml", "配置文件路径")
	dataDir := fs.String("data-dir", "", "覆盖 data.dir")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return config.Load(*configPath, *dataDir)
}

type geoRuntime struct {
	service  *geo.Service
	metadata geo.Metadata
	source   string
	path     string
	closer   func()
}

func (g *geoRuntime) Close() {
	if g != nil && g.closer != nil {
		g.closer()
	}
}

// geoExternalCandidates returns external MMDB paths in priority order: an
// explicit geo.database first, then <data.dir>/geo/dbip-country-lite.mmdb.
// Duplicate paths are collapsed so pointing geo.database at the default file
// logs and opens it once.
func geoExternalCandidates(cfg *config.Config) []string {
	candidates := make([]string, 0, 2)
	seen := make(map[string]struct{}, 2)
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		if _, ok := seen[path]; ok {
			return
		}
		seen[path] = struct{}{}
		candidates = append(candidates, path)
	}
	add(cfg.Geo.Database)
	add(cfg.GeoDefaultDatabasePath())
	return candidates
}

// openGeoRuntime opens the configured external MMDB when it exists and falls
// back to the embedded DB-IP Lite database. A missing or invalid database only
// warns: the process still starts and jobs keep the upstream node names.
func openGeoRuntime(cfg *config.Config, log *slog.Logger) *geoRuntime {
	rt := &geoRuntime{}
	if cfg == nil || !cfg.Geo.Enabled {
		return rt
	}

	explicitPath := strings.TrimSpace(cfg.Geo.Database)
	var (
		reader *geo.MMDB
		source string
		path   string
	)

	// data/geo/current first, then the default file, then the embedded database.
	// An explicit path keeps priority over the managed pointer file.
	if explicitPath == "" {
		geoDir := filepath.Join(cfg.Data.Dir, "geo")
		opened, name, err := geo.OpenCurrentMMDB(geoDir)
		switch {
		case err == nil:
			reader = opened
			source = "current"
			path = filepath.Join(geoDir, name)
		case errors.Is(err, geo.ErrNoReader):
			// No pointer file: the normal embedded/default fallback applies.
		default:
			log.Warn("geo database unavailable", "source", "current", "error", err.Error())
		}
	}

	if reader == nil {
		for _, candidate := range geoExternalCandidates(cfg) {
			info, err := os.Stat(candidate)
			if err != nil {
				// Only an explicitly configured path is worth a warning; a missing
				// default file is the normal case when the embedded database is used.
				if candidate == explicitPath {
					log.Warn("geo database unavailable", "source", "external", "path", candidate, "error", err.Error())
				}
				continue
			}
			if !info.Mode().IsRegular() {
				log.Warn("geo database unavailable", "source", "external", "path", candidate, "error", "not a regular file")
				continue
			}
			opened, err := geo.OpenMMDB(candidate)
			if err != nil {
				log.Warn("geo database unavailable", "source", "external", "path", candidate, "error", err.Error())
				continue
			}
			reader = opened
			source = "external"
			path = candidate
			break
		}
	}

	if reader == nil {
		opened, err := geo.OpenEmbedded()
		if err != nil {
			log.Warn("geo database unavailable", "source", "embedded", "error", err.Error())
			return rt
		}
		reader = opened
		source = "embedded"
	}

	rt.service = geo.NewService(reader, nil, geo.Options{
		DNSTimeout:      cfg.Geo.DNS.Timeout.Duration(),
		MaxAddresses:    cfg.Geo.DNS.MaxAddresses,
		CacheTTL:        cfg.Geo.Cache.MemoryTTL.Duration(),
		PrivateSuffixes: cfg.Geo.DNS.PrivateSuffixes,
		// No online locator is installed, so country lookups stay offline
		// even if allow_online_fallback is true.
		AllowOnlineFallback: false,
	})
	rt.metadata = reader.Metadata()
	rt.source = source
	rt.path = path
	rt.closer = func() { _ = reader.Close() }

	args := []any{
		"source", source,
		"build", rt.metadata.BuildEpoch,
		"database", rt.metadata.Source,
	}
	if path != "" {
		args = append(args, "path", path)
	}
	log.Info("geo database loaded", args...)
	return rt
}

// openArtifactManager builds the configured primary store, optional read
// fallback and S3 cache. The default local backend keeps the v0.5 layout and
// call behaviour. Credentials are read inside artifact.NewS3Store and are
// never logged here.
func openArtifactManager(cfg *config.Config, st *store.Store, log *slog.Logger) (*artifact.Manager, error) {
	if log == nil {
		log = slog.Default()
	}
	local := artifact.NewLocalStore(filepath.Join(cfg.Data.Dir, "artifacts"))

	var primary artifact.Store = local
	switch strings.TrimSpace(cfg.Storage.Type) {
	case "", "local":
	case "s3":
		s3, err := newS3Store(cfg)
		if err != nil {
			return nil, err
		}
		primary = s3
	default:
		return nil, fmt.Errorf("storage.type: 未知后端 %q", cfg.Storage.Type)
	}

	var fallback artifact.Store
	switch strings.TrimSpace(cfg.Storage.ReadFallback) {
	case "", "none":
	case "local":
		if primary.Name() != "local" {
			fallback = local
		}
	case "s3":
		if primary.Name() != "s3" {
			s3, err := newS3Store(cfg)
			if err != nil {
				return nil, err
			}
			fallback = s3
		}
	default:
		return nil, fmt.Errorf("storage.read_fallback: 未知后端 %q", cfg.Storage.ReadFallback)
	}

	var cacheStore *artifact.Cache
	if primary.Name() == "s3" {
		cacheStore = artifact.NewCache(cfg.Data.Dir, cfg.Storage.Cache.MaxBytes, cfg.Storage.Cache.TTL.Duration())
		cacheStore.SetLogger(log)
	}

	mgr := artifact.NewWithStores(st, primary, fallback, cfg.Data.ArtifactKeep, cacheStore, primary.Name())
	mgr.SetLogger(log)
	if err := mgr.Init(); err != nil {
		return nil, err
	}

	if cfg.Storage.Type == "s3" && cfg.Storage.S3.RequireHealth {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := mgr.Health(ctx)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("storage.s3 health: %w", err)
		}
	}

	args := []any{
		"type", primary.Name(),
		"fallback", cfg.Storage.ReadFallback,
		"cache", cacheStore != nil && cacheStore.Enabled(),
	}
	if primary.Name() == "s3" {
		s3 := cfg.Storage.S3
		args = append(args,
			"endpoint", s3.Endpoint,
			"bucket", s3.Bucket,
			"prefix", s3.Prefix,
			"path_style", s3.PathStyle,
		)
	}
	log.Info("artifact_storage", args...)
	return mgr, nil
}

func newS3Store(cfg *config.Config) (artifact.Store, error) {
	s3 := cfg.Storage.S3
	return artifact.NewS3Store(artifact.S3Options{
		Endpoint:              s3.Endpoint,
		Region:                s3.Region,
		Bucket:                s3.Bucket,
		Prefix:                s3.Prefix,
		PathStyle:             s3.PathStyle,
		AccessKeyEnv:          s3.AccessKeyEnv,
		SecretKeyEnv:          s3.SecretKeyEnv,
		SessionTokenEnv:       s3.SessionTokenEnv,
		AccessKeyFile:         cfg.ResolvePath(s3.AccessKeyFile),
		SecretKeyFile:         cfg.ResolvePath(s3.SecretKeyFile),
		AllowInsecureEndpoint: s3.AllowInsecureEndpoint,
		Timeout:               s3.Timeout.Duration(),
	})
}

// maintainArtifactCache runs the hourly eviction and TTL cleanup. It is started
// from serve, not from the maintenance package.
func maintainArtifactCache(ctx context.Context, mgr *artifact.Manager, log *slog.Logger) {
	if mgr == nil {
		return
	}
	cache := mgr.Cache()
	if cache == nil || !cache.Enabled() {
		return
	}
	run := func() {
		if err := cache.Maintain(time.Now()); err != nil {
			log.Warn("artifact cache maintain", "error", err.Error())
		}
	}
	run()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Admin.Email) == "" {
		return errors.New("admin.email: 必填（用于初始化唯一管理员）")
	}
	log, closer, err := logger.New(cfg.Logging, cfg.Data.Dir)
	if err != nil {
		return err
	}
	if closer != nil {
		defer closer.Close()
	}
	linkKey, privacyKey, err := config.EnsureKeys(cfg.Data.Dir)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.Data.Dir, "jms2c.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Runs().MarkInterrupted(context.Background()); err != nil {
		log.Warn("mark interrupted runs", "error", err.Error())
	}

	authSvc := auth.NewService(st, cfg)
	linkMgr := link.New(linkKey)
	artifactMgr, err := openArtifactManager(cfg, st, log)
	if err != nil {
		return err
	}
	mailSvc, err := mail.NewService(st, cfg, log)
	if err != nil {
		return err
	}
	blobStore, err := audit.NewBlobStore(cfg)
	if err != nil {
		return err
	}
	auditRec := audit.New(st, cfg, privacyKey)
	auditRec.SetBlobStore(blobStore)

	geoRT := openGeoRuntime(cfg, log)
	defer geoRT.Close()
	jobMgr, err := job.NewManager(cfg, st, artifactMgr, mailSvc, linkMgr, log, cache.New())
	if err != nil {
		return err
	}
	jobMgr.SetGeoEnricher(job.NewGeoEnricher(cfg, st, geoRT.service, geoRT.metadata, log))
	jobMgr.SetNodeGeoResolver(job.NewServiceNodeGeoResolver(cfg, geoRT.service, geoRT.metadata))
	jobMgr.SetAuditRecorder(auditRec)
	if err := jobMgr.UpsertArtifacts(context.Background()); err != nil {
		return err
	}

	// Lifecycle mutations run in BEGIN IMMEDIATE; the injected revocations use
	// the transaction repos so sessions and unused tokens are revoked atomically
	// with the account update. Using the store-level repos here would deadlock
	// because the store has a single connection.
	accountSvc := account.NewWithOptions(st, account.Options{
		Argon2: cfg.Security.Argon2,
		Audit:  auditRec,
		RevokeSessions: func(ctx context.Context, tx *store.Tx, user *store.User) error {
			return tx.Sessions().DeleteByUser(ctx, user.ID, nil)
		},
		RevokeTokens: func(ctx context.Context, tx *store.Tx, user *store.User) error {
			for _, purpose := range []string{auth.TokenPurposeInvite, auth.TokenPurposeReset} {
				if err := tx.Tokens().InvalidateUserPurpose(ctx, user.ID, purpose); err != nil {
					return err
				}
			}
			return nil
		},
	})
	adminPlain, adminCreated, err := accountSvc.EnsureAdmin(context.Background(), cfg.Admin.Email)
	if err != nil {
		return fmt.Errorf("管理员初始化失败：%w", err)
	}
	if adminCreated {
		// 仅首次创建时输出一次；明文不进入日志、审计或数据库。
		fmt.Printf("管理员初始密码（仅显示一次）：%s\n", adminPlain)
	}

	linkSvc := link.NewService(linkMgr, st.UserLinks(), link.ServiceConfig{
		MaxPerUser:           cfg.Security.Links.MaxPerUser,
		NameMaxLen:           cfg.Security.Links.NameMaxLen,
		LastUsedTouchSeconds: cfg.Security.Links.LastUsedTouchSeconds,
		AcceptLegacyTokens:   cfg.Security.Links.AcceptLegacyTokens,
	})

	app, err := web.New(web.Deps{
		Config: cfg, Store: st, Auth: authSvc, Account: accountSvc, Links: linkMgr, Artifacts: artifactMgr,
		Jobs: jobMgr, Mail: mailSvc, Audit: auditRec, Log: log,
		LinkService: linkSvc,
		GeoService:  geoRT.service, GeoMeta: geoRT.metadata,
	})
	if err != nil {
		return err
	}

	server := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           app.Handler(),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Duration(),
		ReadTimeout:       cfg.Server.ReadTimeout.Duration(),
		WriteTimeout:      cfg.Server.WriteTimeout.Duration(),
		IdleTimeout:       cfg.Server.IdleTimeout.Duration(),
		// Cap header bytes before parsing. The web handler chain repeats the
		// 64 KiB cap for requests that bypass this server (H1).
		MaxHeaderBytes: 64 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go maintainArtifactCache(ctx, artifactMgr, log)

	maint := maintenance.New(cfg, st, mailSvc, log)
	maint.SetBlobGC(func(ctx context.Context) error {
		stats, err := auditRec.RunBlobGC(ctx)
		if err != nil {
			return err
		}
		if stats.Candidates > 0 || stats.Deleted > 0 {
			log.Info("blob_gc",
				"candidates", stats.Candidates,
				"deleted", stats.Deleted,
				"skipped_referenced", stats.SkippedReferenced,
				"skipped_young", stats.SkippedYoung,
				"bytes_reclaimed", stats.BytesReclaimed,
				"duration_ms", stats.DurationMs,
			)
		}
		return nil
	})
	jobMgr.Start(ctx)
	mailSvc.Start(ctx)
	maint.Start(ctx)
	errCh := make(chan error, 1)
	go func() {
		log.Info("server_start", "listen", cfg.Server.Listen)
		errCh <- server.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout.Duration())
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Warn("server_shutdown", "error", err.Error())
	}
	maint.Stop()
	jobMgr.Stop(shutdownCtx)
	mailSvc.Stop()
	log.Info("server_stop")
	return nil
}

func runJobs(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	once := fs.Bool("once", false, "运行一轮后退出")
	jobName := fs.String("job", "", "只运行指定任务")
	noMail := fs.Bool("no-mail", false, "跳过邮件排空")
	mailTimeout := fs.Duration("mail-timeout", 30*time.Second, "邮件排空超时")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	if !*once {
		return errors.New("run 目前只支持 --once")
	}
	log, closer, err := logger.New(cfg.Logging, cfg.Data.Dir)
	if err != nil {
		return err
	}
	if closer != nil {
		defer closer.Close()
	}
	linkKey, privacyKey, err := config.EnsureKeys(cfg.Data.Dir)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.Data.Dir, "jms2c.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	artifactMgr, err := openArtifactManager(cfg, st, log)
	if err != nil {
		return err
	}
	mailSvc, err := mail.NewService(st, cfg, log)
	if err != nil {
		return err
	}
	blobStore, err := audit.NewBlobStore(cfg)
	if err != nil {
		return err
	}
	auditRec := audit.New(st, cfg, privacyKey)
	auditRec.SetBlobStore(blobStore)
	geoRT := openGeoRuntime(cfg, log)
	defer geoRT.Close()
	jobMgr, err := job.NewManager(cfg, st, artifactMgr, mailSvc, link.New(linkKey), log, cache.New())
	if err != nil {
		return err
	}
	jobMgr.SetGeoEnricher(job.NewGeoEnricher(cfg, st, geoRT.service, geoRT.metadata, log))
	jobMgr.SetNodeGeoResolver(job.NewServiceNodeGeoResolver(cfg, geoRT.service, geoRT.metadata))
	jobMgr.SetAuditRecorder(auditRec)
	if err := jobMgr.UpsertArtifacts(context.Background()); err != nil {
		return err
	}

	names := jobMgr.JobNames()
	if *jobName != "" {
		if _, ok := jobMgr.Def(*jobName); !ok {
			return fmt.Errorf("任务不存在：%s", *jobName)
		}
		names = []string{*jobName}
	}
	failed := 0
	for _, name := range names {
		id, skipped, err := jobMgr.RunSync(context.Background(), name, "cli")
		if err != nil {
			fmt.Fprintf(os.Stderr, "任务 %s 触发失败：%v\n", name, err)
			failed++
			continue
		}
		run, err := st.Runs().Get(context.Background(), id)
		if err != nil {
			fmt.Fprintf(os.Stderr, "任务 %s 读取运行结果失败：%v\n", name, err)
			failed++
			continue
		}
		fmt.Printf("任务 %s run=%d status=%s skipped=%v changed=%v\n", name, id, run.Status, skipped, run.Changed)
		if run.Status == "failed" {
			failed++
		}
	}
	if !*noMail {
		if err := st.Emails().ResetSending(context.Background(), time.Now().Unix()); err != nil {
			fmt.Fprintf(os.Stderr, "重置邮件发送状态失败：%v\n", err)
			failed++
		} else {
			stats, err := mailSvc.Drain(context.Background(), *mailTimeout)
			if stats.Sent > 0 {
				fmt.Printf("邮件已处理 %d 封\n", stats.Sent)
			}
			if stats.Retry > 0 {
				fmt.Printf("邮件重试 %d 封\n", stats.Retry)
			}
			if stats.Failed > 0 {
				fmt.Printf("邮件失败 %d 封\n", stats.Failed)
				failed += stats.Failed
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "邮件排空失败：%v\n", err)
				failed++
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d 个任务或邮件处理失败", failed)
	}
	return nil
}

func adminCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("admin 需要子命令：passwd")
	}
	switch args[0] {
	case "passwd":
		return adminPasswd(args[1:])
	default:
		return fmt.Errorf("未知 admin 子命令 %q", args[0])
	}
}

func adminCreate(args []string) error {
	fs := flag.NewFlagSet("admin create", flag.ContinueOnError)
	email := fs.String("email", "", "邮箱")
	name := fs.String("name", "", "姓名")
	role := fs.String("role", "admin", "角色：admin 或 user")
	passwordStdin := fs.Bool("password-stdin", false, "从 stdin 读取密码")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	if *email == "" || *name == "" {
		return errors.New("--email 与 --name 必填")
	}
	if *role != "admin" && *role != "user" {
		return errors.New("--role 必须是 admin 或 user")
	}
	password, err := readPassword(*passwordStdin)
	if err != nil {
		return err
	}
	if err := auth.ValidatePassword(password); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.Data.Dir, "jms2c.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	hasher := auth.NewPasswordHasher(cfg.Security.Argon2)
	hash, err := hasher.Hash(password)
	if err != nil {
		return err
	}
	now := timeNow()
	u := &store.User{
		Email:           strings.ToLower(strings.TrimSpace(*email)),
		Name:            strings.TrimSpace(*name),
		PasswordHash:    hash,
		Role:            *role,
		Status:          "active",
		EmailVerifiedAt: &now,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := st.Users().Create(context.Background(), u); err != nil {
		if store.IsUniqueViolation(err) {
			return fmt.Errorf("邮箱已存在：%s", *email)
		}
		return err
	}
	fmt.Printf("已创建用户 #%d %s\n", u.ID, u.Email)
	return nil
}

func adminPasswd(args []string) error {
	fs := flag.NewFlagSet("admin passwd", flag.ContinueOnError)
	email := fs.String("email", "", "管理员邮箱（省略时使用 admin.email）")
	passwordStdin := fs.Bool("password-stdin", false, "从 stdin 读取密码")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	targetEmail := strings.ToLower(strings.TrimSpace(*email))
	if targetEmail == "" {
		targetEmail = strings.ToLower(strings.TrimSpace(cfg.Admin.Email))
	}

	generated := !*passwordStdin
	var password string
	if generated {
		password, err = account.GeneratePassword()
		if err != nil {
			return err
		}
	} else {
		password, err = readPassword(true)
		if err != nil {
			return err
		}
		if err := auth.ValidatePassword(password); err != nil {
			return err
		}
	}

	st, err := store.Open(filepath.Join(cfg.Data.Dir, "jms2c.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	hasher := auth.NewPasswordHasher(cfg.Security.Argon2)
	hash, err := hasher.Hash(password)
	if err != nil {
		return err
	}

	admin, err := st.Users().GetAdmin(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if targetEmail == "" {
			return errors.New("管理员不存在，且未配置 admin.email")
		}
		if _, err := st.Users().EnsureAdmin(ctx, targetEmail, hash); err != nil {
			return err
		}
		admin, err = st.Users().GetAdmin(ctx)
		if err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		// 有邮箱来源时先按 admin.email 同步唯一管理员；EnsureAdmin 不覆盖密码。
		if targetEmail != "" {
			if _, err := st.Users().EnsureAdmin(ctx, targetEmail, hash); err != nil {
				return err
			}
			admin, err = st.Users().GetAdmin(ctx)
			if err != nil {
				return err
			}
		}
		if err := st.Users().SetPasswordHash(ctx, admin.ID, hash); err != nil {
			return err
		}
	}
	if err := st.Sessions().DeleteByUser(ctx, admin.ID, nil); err != nil {
		return err
	}

	rec := audit.New(st, cfg, nil)
	entry := audit.NewEntry(nil, "", "", "")
	entry.SetSource("cli").
		SetType(audit.EventCLICommand).
		SetActor(nil, "system", "", "").
		SetTarget("system", "", "").
		SetResult(audit.ResultSuccess).
		SetBusiness("action", "admin.passwd").
		SetBusiness("target_user_id", admin.ID).
		SetBusiness("sessions_revoked", true)
	entry.Finalize(0, 0, 0)
	if err := rec.WriteEntry(ctx, entry); err != nil {
		return fmt.Errorf("写入审计失败：%w", err)
	}

	if generated {
		// 随机密码只在控制台输出一次；数据库只保存 Argon2id 哈希。
		fmt.Printf("管理员 %s 的新密码（仅显示一次）：%s\n", admin.Email, password)
	} else {
		fmt.Printf("已更新管理员密码：%s（所有会话已失效）\n", admin.Email)
	}
	return nil
}

func rotateLinkSecret(args []string) error {
	fs := flag.NewFlagSet("rotate-link-secret", flag.ContinueOnError)
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	if _, err := config.RotateLinkKey(cfg.Data.Dir); err != nil {
		return err
	}
	fmt.Println("link.key 已轮换；所有现有直链立即失效。")
	return nil
}

func backupCommand(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	out := fs.String("out", "", "输出 zip 路径")
	artifactsMode := fs.String("artifacts", "", "对象处理：copy 表示把全部对象复制进归档（仅 storage.type=s3）")
	configPath := fs.String("config", "data/config.yaml", "配置文件路径")
	dataDir := fs.String("data-dir", "", "覆盖 data.dir")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("backup 需要 --out")
	}
	if *artifactsMode != "" && *artifactsMode != "copy" {
		return errors.New("backup --artifacts 只支持 copy")
	}
	cfg, err := config.Load(*configPath, *dataDir)
	if err != nil {
		return err
	}

	opts := backup.Options{
		DBPath:     filepath.Join(cfg.Data.Dir, "jms2c.db"),
		DataDir:    cfg.Data.Dir,
		ConfigPath: *configPath,
		OutPath:    *out,
		Version:    appVersion,
	}
	if cfg.Storage.Type == "s3" {
		storeBackend, err := newS3Store(cfg)
		if err != nil {
			return err
		}
		opts.ArtifactStore = storeBackend
		opts.ArtifactsCopy = *artifactsMode == "copy"
	} else if *artifactsMode == "copy" {
		fmt.Fprintln(os.Stderr, "提示：本地存储的 artifacts/ 默认已包含在备份中，--artifacts copy 仅对 storage.type=s3 生效。")
	}

	manifest, err := backup.Create(context.Background(), opts)
	if err != nil {
		return err
	}
	fmt.Printf("备份已写入 %s（%d 个文件，%d 个对象引用）\n", *out, len(manifest.Files), len(manifest.ArtifactObjects))
	return nil
}

func readPassword(fromStdin bool) (string, error) {
	if pw := os.Getenv("JMS2C_ADMIN_PASSWORD"); pw != "" {
		return pw, nil
	}
	reader := bufio.NewReader(os.Stdin)
	if !fromStdin {
		fmt.Fprint(os.Stderr, "密码：")
	}
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("读取密码失败：%w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func timeNow() int64 {
	return time.Now().Unix()
}
