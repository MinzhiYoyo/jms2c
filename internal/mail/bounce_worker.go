package mail

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"jms2c/internal/config"
	"jms2c/internal/store"
)

// ErrDSNUnsupported is returned by the compatibility DSN entry points. R3
// handles hard bounces synchronously from the SMTP response and no longer
// scans a DSN directory.
var ErrDSNUnsupported = errors.New("mail: DSN 导入已在 R3 移除")

// BounceEvent is the audit-ready description of a persisted hard bounce or a
// new suppression. It intentionally contains no diagnostic text.
type BounceEvent struct {
	Email          string
	Kind           BounceKind
	Source         BounceSource
	Template       string
	OutboxID       *int64
	UserID         *int64
	SMTPCode       int
	EnhancedStatus string
	BounceID       int64
	SuppressionID  int64
}

// IngestResult is kept so older CLI wiring still compiles. R3 never creates
// DSN rows, so every field stays zero.
//
// Deprecated: DSN ingestion was removed in R3.
type IngestResult struct {
	Recipients  int
	Bounces     int
	Suppressed  int
	Skipped     int
	Failed      int
	ParseErrors []string
	Errors      []string
	Events      []BounceEvent
}

// BounceWorker is a source-compatible no-op. R3 no longer runs a periodic DSN
// scan; hard bounces are classified from the synchronous SMTP response.
//
// Deprecated: use Service, which records suppressions directly.
type BounceWorker struct {
	log *slog.Logger

	observer func(BounceEvent)
}

// NewBounceWorker creates a disabled worker. It accepts the historical
// arguments so main/CLI wiring keeps compiling during the R3 transition.
func NewBounceWorker(st *store.Store, cfg *config.Config, log *slog.Logger) (*BounceWorker, error) {
	if st == nil {
		return nil, errors.New("mail: nil store")
	}
	if cfg == nil {
		return nil, errors.New("mail: nil config")
	}
	if log == nil {
		log = slog.Default()
	}
	return &BounceWorker{log: log}, nil
}

// SetBounceObserver is retained for source compatibility. The disabled worker
// never emits events.
func (w *BounceWorker) SetBounceObserver(fn func(BounceEvent)) {
	if w == nil {
		return
	}
	w.observer = fn
}

// Start is a no-op: R3 has no DSN directory scan.
func (w *BounceWorker) Start(context.Context) {}

// Stop is a no-op.
func (w *BounceWorker) Stop() {}

// IngestDSN is retired.
func (w *BounceWorker) IngestDSN(context.Context, io.Reader, string) (IngestResult, error) {
	return IngestResult{}, ErrDSNUnsupported
}

// IngestFile is retired.
func (w *BounceWorker) IngestFile(context.Context, string) (IngestResult, error) {
	return IngestResult{}, ErrDSNUnsupported
}

// ProcessDir is retired.
func (w *BounceWorker) ProcessDir(context.Context, string) (IngestResult, error) {
	return IngestResult{}, ErrDSNUnsupported
}
