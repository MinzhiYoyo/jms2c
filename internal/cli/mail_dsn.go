package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"jms2c/internal/audit"
	"jms2c/internal/config"
	"jms2c/internal/mail"
	"jms2c/internal/store"
)

// Run imports delivery status notifications for `jms2c mail dsn`.
//
// Supported sources (exactly one):
//
//	--stdin          read one DSN from standard input
//	--file PATH      import one file without moving it
//	--dir DIR        process a directory once, moving files to processed/ or failed/
//
// It prints imported/suppressed/skipped/failed counts. The directory scan is
// never started here; that is owned by the server process.
func Run(args []string) error {
	fs := flag.NewFlagSet("mail dsn", flag.ContinueOnError)
	configPath := fs.String("config", "data/config.yaml", "配置文件路径")
	dataDir := fs.String("data-dir", "", "覆盖 data.dir")
	stdin := fs.Bool("stdin", false, "从标准输入读取一封 DSN")
	file := fs.String("file", "", "导入单个 DSN 文件（不移动文件）")
	dir := fs.String("dir", "", "一次性处理目录（移动到 processed/ 或 failed/）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	modes := 0
	for _, enabled := range []bool{*stdin, *file != "", *dir != ""} {
		if enabled {
			modes++
		}
	}
	if modes != 1 {
		return errors.New("mail dsn: 必须且只能指定 --stdin、--file 或 --dir 之一")
	}

	cfg, err := config.Load(*configPath, *dataDir)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.Data.Dir, "jms2c.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	worker, err := mail.NewBounceWorker(st, cfg, log)
	if err != nil {
		return err
	}

	ctx := context.Background()
	var result mail.IngestResult
	switch {
	case *stdin:
		result, err = worker.IngestDSN(ctx, os.Stdin, "cli:stdin")
	case *file != "":
		result, err = worker.IngestFile(ctx, *file)
	default:
		result, err = worker.ProcessDir(ctx, *dir)
	}

	auditErr := writeDSNAudit(ctx, st, cfg, result.Events)
	fmt.Printf("导入退信：%d，新增抑制：%d，跳过：%d，失败：%d\n",
		result.Bounces, result.Suppressed, result.Skipped, result.Failed)
	if err != nil {
		return fmt.Errorf("mail dsn: %w", err)
	}
	if auditErr != nil {
		return fmt.Errorf("mail dsn: 写审计失败：%w", auditErr)
	}
	if result.Failed > 0 {
		return fmt.Errorf("mail dsn: %d 个 DSN 处理失败", result.Failed)
	}
	return nil
}

// writeDSNAudit records system.email.bounce and system.email.suppression rows
// for imported DSNs. It never stores diagnostic text, DSN headers or bodies.
func writeDSNAudit(ctx context.Context, st *store.Store, cfg *config.Config, events []mail.BounceEvent) error {
	if len(events) == 0 {
		return nil
	}
	_, privacyKey, err := config.EnsureKeys(cfg.Data.Dir)
	if err != nil {
		return fmt.Errorf("读取隐私密钥：%w", err)
	}
	rec := audit.New(st, cfg, privacyKey)
	var errs []error
	for _, ev := range events {
		if ev.Email == "" {
			// A DSN with no recipient only has a parse-error category; there is
			// no email target to audit.
			continue
		}
		bounce := (&audit.Entry{}).
			SetType("system.email.bounce").
			SetSource("system").
			SetActor(nil, "system", "", "").
			SetTarget("email", ev.Email, ev.Email).
			SetResult(audit.ResultOK).
			SetBusiness("kind", string(ev.Kind)).
			SetBusiness("source", string(ev.Source)).
			SetBusiness("smtp_code", ev.SMTPCode).
			SetBusiness("enhanced_status", ev.EnhancedStatus).
			SetBusiness("template", ev.Template)
		if ev.OutboxID != nil {
			bounce.SetBusiness("outbox_id", *ev.OutboxID)
		}
		if ev.BounceID != 0 {
			bounce.SetBusiness("bounce_id", ev.BounceID)
		}
		if err := rec.WriteEntry(ctx, bounce); err != nil {
			errs = append(errs, err)
		}
		if ev.SuppressionID == 0 {
			continue
		}
		suppression := (&audit.Entry{}).
			SetType("system.email.suppression").
			SetSource("system").
			SetActor(nil, "system", "", "").
			SetTarget("email", ev.Email, ev.Email).
			SetResult(audit.ResultOK).
			SetBusiness("reason", store.SuppressionReasonHardBounce).
			SetBusiness("bounce_id", ev.BounceID).
			SetBusiness("suppression_id", ev.SuppressionID)
		if err := rec.WriteEntry(ctx, suppression); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
