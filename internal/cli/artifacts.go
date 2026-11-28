// Package cli implements local-only maintenance commands that are not exposed
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"jms2c/internal/artifact"
	"jms2c/internal/config"
	"jms2c/internal/store"
)

// VersionError is one failed version in a migration or verification report.
type VersionError struct {
	VersionID int64
	Key       string
	Reason    string
}

// MigrateOptions describes one migration direction. Source is the backend
// currently holding the bytes, Target is where missing objects are copied.
type MigrateOptions struct {
	DB          *store.Store
	Source      artifact.Store
	Target      artifact.Store
	TargetName  string
	Concurrency int
	VerifyHash  bool
	Out         io.Writer
}

// MigrateResult summarises a migration. Database rows and source objects are
// never modified.
type MigrateResult struct {
	Total    int
	Migrated int
	Skipped  int
	Failed   int
	Errors   []VersionError
}

// Migrate copies every artifact_versions object that is missing from Target.
// Existing objects of the right size are skipped (and hash-checked when
// VerifyHash is set). Source objects are never deleted and the database is
// never updated; switch is a separate, explicit step.
func Migrate(ctx context.Context, opts MigrateOptions) (MigrateResult, error) {
	var result MigrateResult
	if opts.DB == nil {
		return result, errors.New("artifacts migrate: database is required")
	}
	if opts.Source == nil || opts.Target == nil {
		return result, errors.New("artifacts migrate: source and target stores are required")
	}
	if opts.TargetName == "" {
		opts.TargetName = opts.Target.Name()
	}
	if opts.Concurrency < 1 {
		opts.Concurrency = 4
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	if err := opts.Target.Health(ctx); err != nil {
		return result, fmt.Errorf("artifacts migrate: target %s is not healthy: %w", opts.TargetName, err)
	}
	records, err := opts.DB.ListArtifactVersionRecords(ctx)
	if err != nil {
		return result, fmt.Errorf("artifacts migrate: list versions: %w", err)
	}
	result.Total = len(records)

	type outcome struct {
		rec    store.ArtifactVersionRecord
		status string
		err    error
	}
	jobs := make(chan store.ArtifactVersionRecord)
	results := make(chan outcome)
	workers := opts.Concurrency
	if workers > len(records) {
		workers = len(records)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rec := range jobs {
				status, err := migrateOne(ctx, rec, opts.Source, opts.Target, opts.VerifyHash)
				select {
				case results <- outcome{rec: rec, status: status, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, rec := range records {
			select {
			case jobs <- rec:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	for item := range results {
		switch item.status {
		case "migrated":
			result.Migrated++
			fmt.Fprintf(out, "成功 %d %s (%d bytes)\n", item.rec.ID, item.rec.StorageKey, item.rec.Size)
		case "skipped":
			result.Skipped++
			fmt.Fprintf(out, "跳过 %d %s (目标已存在)\n", item.rec.ID, item.rec.StorageKey)
		default:
			result.Failed++
			reason := "unknown error"
			if item.err != nil {
				reason = item.err.Error()
			}
			result.Errors = append(result.Errors, VersionError{VersionID: item.rec.ID, Key: item.rec.StorageKey, Reason: reason})
			fmt.Fprintf(out, "失败 %d %s: %s\n", item.rec.ID, item.rec.StorageKey, reason)
		}
	}
	sort.Slice(result.Errors, func(i, j int) bool { return result.Errors[i].VersionID < result.Errors[j].VersionID })
	fmt.Fprintf(out, "迁移完成：成功 %d，跳过 %d，失败 %d（共 %d）\n",
		result.Migrated, result.Skipped, result.Failed, result.Total)
	if result.Failed > 0 {
		return result, fmt.Errorf("artifacts migrate: %d of %d objects failed", result.Failed, result.Total)
	}
	return result, nil
}

func migrateOne(ctx context.Context, rec store.ArtifactVersionRecord, source, target artifact.Store, verifyHash bool) (string, error) {
	if rec.StorageKey == "" {
		return "failed", errors.New("empty storage key")
	}
	if err := ctx.Err(); err != nil {
		return "failed", err
	}
	info, err := target.Stat(ctx, rec.StorageKey)
	switch {
	case err == nil:
		if info.Size == rec.Size {
			if !verifyHash {
				return "skipped", nil
			}
			sum, err := hashStoreObject(ctx, target, rec.StorageKey)
			if err != nil {
				return "failed", fmt.Errorf("verify target: %w", err)
			}
			if strings.EqualFold(sum, rec.SHA256) {
				return "skipped", nil
			}
			// A same-size object with the wrong hash is corrupt. Remove it and
			// repair from the source below.
			if err := target.Delete(ctx, rec.StorageKey); err != nil {
				return "failed", fmt.Errorf("remove corrupt target object: %w", err)
			}
		} else {
			if err := target.Delete(ctx, rec.StorageKey); err != nil {
				return "failed", fmt.Errorf("remove wrong-size target object: %w", err)
			}
		}
	case errors.Is(err, artifact.ErrNotFound):
		// Missing object: copy it below.
	default:
		return "failed", err
	}

	srcInfo, err := source.Stat(ctx, rec.StorageKey)
	if err != nil {
		if errors.Is(err, artifact.ErrNotFound) {
			return "failed", errors.New("source object is missing")
		}
		return "failed", fmt.Errorf("stat source: %w", err)
	}
	if srcInfo.Size != rec.Size {
		return "failed", fmt.Errorf("source size mismatch: got %d, want %d", srcInfo.Size, rec.Size)
	}
	src, err := source.Open(ctx, rec.StorageKey, -1, -1)
	if err != nil {
		return "failed", fmt.Errorf("open source: %w", err)
	}
	defer src.Close()

	h := sha256.New()
	putInfo, err := target.Put(ctx, rec.StorageKey, io.TeeReader(src, h), rec.Size, "")
	if err != nil {
		return "failed", fmt.Errorf("put target: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if putInfo.Size != rec.Size || !strings.EqualFold(sum, rec.SHA256) {
		_ = target.Delete(ctx, rec.StorageKey)
		return "failed", fmt.Errorf("sha256 or size mismatch after copy (got %s/%d, want %s/%d)",
			sum, putInfo.Size, rec.SHA256, rec.Size)
	}
	return "migrated", nil
}

func hashStoreObject(ctx context.Context, st artifact.Store, key string) (string, error) {
	r, err := st.Open(ctx, key, -1, -1)
	if err != nil {
		return "", err
	}
	defer r.Close()
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyOptions describes an existence/size/hash check against one backend.
type VerifyOptions struct {
	DB          *store.Store
	Backend     artifact.Store
	BackendName string
	Hash        bool
	Out         io.Writer
}

// VerifyResult summarises a verification run.
type VerifyResult struct {
	Total  int
	OK     int
	Failed int
	Errors []VersionError
}

// Verify checks every artifact_versions object in Backend, regardless of the
// backend recorded on each row. With Hash it downloads and recomputes sha256.
func Verify(ctx context.Context, opts VerifyOptions) (VerifyResult, error) {
	var result VerifyResult
	if opts.DB == nil {
		return result, errors.New("artifacts verify: database is required")
	}
	if opts.Backend == nil {
		return result, errors.New("artifacts verify: backend store is required")
	}
	if opts.BackendName == "" {
		opts.BackendName = opts.Backend.Name()
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	if err := opts.Backend.Health(ctx); err != nil {
		return result, fmt.Errorf("artifacts verify: backend %s is not healthy: %w", opts.BackendName, err)
	}
	records, err := opts.DB.ListArtifactVersionRecords(ctx)
	if err != nil {
		return result, fmt.Errorf("artifacts verify: list versions: %w", err)
	}
	result.Total = len(records)
	for _, rec := range records {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		reason := ""
		info, err := opts.Backend.Stat(ctx, rec.StorageKey)
		switch {
		case err != nil:
			reason = err.Error()
		case info.Size != rec.Size:
			reason = fmt.Sprintf("size mismatch: got %d, want %d", info.Size, rec.Size)
		case opts.Hash:
			sum, err := hashStoreObject(ctx, opts.Backend, rec.StorageKey)
			if err != nil {
				reason = err.Error()
			} else if !strings.EqualFold(sum, rec.SHA256) {
				reason = fmt.Sprintf("sha256 mismatch: got %s, want %s", sum, rec.SHA256)
			}
		}
		if reason != "" {
			result.Failed++
			result.Errors = append(result.Errors, VersionError{VersionID: rec.ID, Key: rec.StorageKey, Reason: reason})
			fmt.Fprintf(out, "失败 %d %s: %s\n", rec.ID, rec.StorageKey, reason)
			continue
		}
		result.OK++
		fmt.Fprintf(out, "通过 %d %s (%d bytes)\n", rec.ID, rec.StorageKey, rec.Size)
	}
	fmt.Fprintf(out, "校验完成：通过 %d，失败 %d（共 %d，后端 %s）\n",
		result.OK, result.Failed, result.Total, opts.BackendName)
	if result.Failed > 0 {
		return result, fmt.Errorf("artifacts verify: %d of %d objects failed", result.Failed, result.Total)
	}
	return result, nil
}

// SwitchOptions describes a storage_backend switch. ReadOnly updates only
// versions whose target object exists with the right size (the double-read
// phase); otherwise every remaining row is moved (write phase).
type SwitchOptions struct {
	DB       *store.Store
	Target   artifact.Store
	To       string
	ReadOnly bool
	Out      io.Writer
}

// SwitchResult summarises a switch.
type SwitchResult struct {
	Total   int
	Updated int
	Skipped int
}

// Switch changes artifact_versions.storage_backend in one transaction. It never
// changes config.yaml or moves objects.
func Switch(ctx context.Context, opts SwitchOptions) (SwitchResult, error) {
	var result SwitchResult
	if opts.DB == nil {
		return result, fmt.Errorf("artifacts switch: database is required")
	}
	opts.To = strings.TrimSpace(opts.To)
	if opts.To != "local" && opts.To != "s3" {
		return result, errors.New("artifacts switch: --to must be local or s3")
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	records, err := opts.DB.ListArtifactVersionRecords(ctx)
	if err != nil {
		return result, fmt.Errorf("artifacts switch: list versions: %w", err)
	}
	result.Total = len(records)

	if !opts.ReadOnly {
		updated, err := opts.DB.SwitchArtifactBackends(ctx, opts.To)
		if err != nil {
			return result, fmt.Errorf("artifacts switch: update backends: %w", err)
		}
		result.Updated = int(updated)
		result.Skipped = result.Total - result.Updated
		fmt.Fprintf(out, "切换完成（write）：更新 %d，跳过 %d（共 %d，目标 %s）\n",
			result.Updated, result.Skipped, result.Total, opts.To)
		return result, nil
	}

	if opts.Target == nil {
		return result, errors.New("artifacts switch: read-only mode requires a target store")
	}
	if err := opts.Target.Health(ctx); err != nil {
		return result, fmt.Errorf("artifacts switch: target %s is not healthy: %w", opts.To, err)
	}
	var ids []int64
	for _, rec := range records {
		if rec.StorageBackend == opts.To {
			continue
		}
		info, err := opts.Target.Stat(ctx, rec.StorageKey)
		if err != nil || info.Size != rec.Size {
			continue
		}
		ids = append(ids, rec.ID)
	}
	updated, err := opts.DB.SetArtifactVersionBackends(ctx, ids, opts.To)
	if err != nil {
		return result, fmt.Errorf("artifacts switch: update backends: %w", err)
	}
	result.Updated = int(updated)
	result.Skipped = result.Total - result.Updated
	fmt.Fprintf(out, "切换完成（read-only）：更新 %d，跳过 %d（共 %d，目标 %s）\n",
		result.Updated, result.Skipped, result.Total, opts.To)
	return result, nil
}

// RunArtifacts dispatches `jms2c artifacts <command>`. It loads config, opens
// the database and builds the requested stores; main.go is intentionally not
// wired to it yet. The name avoids colliding with cli.Run used by the mail DSN
// command in the same package.
func RunArtifacts(args []string) error {
	if len(args) == 0 {
		return errors.New("用法：jms2c artifacts <migrate|verify|switch> [options]")
	}
	switch args[0] {
	case "migrate":
		return runMigrate(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "switch":
		return runSwitch(args[1:])
	default:
		return fmt.Errorf("未知 artifacts 子命令 %q（可用：migrate、verify、switch）", args[0])
	}
}

func runMigrate(args []string) error {
	fs := flag.NewFlagSet("artifacts migrate", flag.ContinueOnError)
	to := fs.String("to", "", "目标后端：local 或 s3")
	configPath := fs.String("config", "data/config.yaml", "配置文件路径")
	dataDir := fs.String("data-dir", "", "覆盖 data.dir")
	concurrency := fs.Int("concurrency", 4, "并发对象数")
	verifyHash := fs.Bool("hash", true, "复制时校验 sha256")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *to != "local" && *to != "s3" {
		return errors.New("artifacts migrate 需要 --to local|s3")
	}
	cfg, db, err := loadConfigAndDB(*configPath, *dataDir)
	if err != nil {
		return err
	}
	defer db.Close()

	target, err := buildStore(cfg, *to)
	if err != nil {
		return err
	}
	sourceName := "local"
	if *to == "local" {
		sourceName = "s3"
	}
	source, err := buildStore(cfg, sourceName)
	if err != nil {
		return err
	}
	_, err = Migrate(context.Background(), MigrateOptions{
		DB: db, Source: source, Target: target, TargetName: *to,
		Concurrency: *concurrency, VerifyHash: *verifyHash, Out: os.Stdout,
	})
	return err
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("artifacts verify", flag.ContinueOnError)
	backendName := fs.String("backend", "", "要校验的后端：local 或 s3")
	configPath := fs.String("config", "data/config.yaml", "配置文件路径")
	dataDir := fs.String("data-dir", "", "覆盖 data.dir")
	verifyHash := fs.Bool("hash", false, "完整读取并校验 sha256")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *backendName != "local" && *backendName != "s3" {
		return errors.New("artifacts verify 需要 --backend local|s3")
	}
	cfg, db, err := loadConfigAndDB(*configPath, *dataDir)
	if err != nil {
		return err
	}
	defer db.Close()
	backend, err := buildStore(cfg, *backendName)
	if err != nil {
		return err
	}
	_, err = Verify(context.Background(), VerifyOptions{
		DB: db, Backend: backend, BackendName: *backendName, Hash: *verifyHash, Out: os.Stdout,
	})
	return err
}

func runSwitch(args []string) error {
	fs := flag.NewFlagSet("artifacts switch", flag.ContinueOnError)
	to := fs.String("to", "", "目标后端：local 或 s3")
	configPath := fs.String("config", "data/config.yaml", "配置文件路径")
	dataDir := fs.String("data-dir", "", "覆盖 data.dir")
	readOnly := fs.Bool("read-only", false, "只切换已校验版本的读取后端")
	write := fs.Bool("write", false, "切换剩余版本的写入后端")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *to != "local" && *to != "s3" {
		return errors.New("artifacts switch 需要 --to local|s3")
	}
	if *readOnly == *write {
		return errors.New("artifacts switch 需要且只能指定 --read-only 或 --write 之一")
	}
	cfg, db, err := loadConfigAndDB(*configPath, *dataDir)
	if err != nil {
		return err
	}
	defer db.Close()

	var target artifact.Store
	if *readOnly {
		target, err = buildStore(cfg, *to)
		if err != nil {
			return err
		}
	}
	_, err = Switch(context.Background(), SwitchOptions{
		DB: db, Target: target, To: *to, ReadOnly: *readOnly, Out: os.Stdout,
	})
	return err
}

func loadConfigAndDB(configPath, dataDir string) (*config.Config, *store.Store, error) {
	cfg, err := config.Load(configPath, dataDir)
	if err != nil {
		return nil, nil, err
	}
	db, err := store.Open(filepath.Join(cfg.Data.Dir, "jms2c.db"))
	if err != nil {
		return nil, nil, err
	}
	return cfg, db, nil
}

func buildStore(cfg *config.Config, name string) (artifact.Store, error) {
	switch name {
	case "local":
		return artifact.NewLocalStore(filepath.Join(cfg.Data.Dir, "artifacts")), nil
	case "s3":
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
	default:
		return nil, fmt.Errorf("未知存储后端 %q", name)
	}
}
