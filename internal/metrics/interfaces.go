package metrics

// The observers below are the narrow seams business packages should depend on.
// *Metrics implements all of them; Noop and a nil *Metrics are safe stand-ins.
// Keeping these small avoids importing HTTP or the full Metrics value from
// workers that only record one kind of event.

// HTTPObserver records completed HTTP requests and in-flight requests.
type HTTPObserver interface {
	ObserveHTTP(route, method string, status int, seconds float64, bytes int64)
	IncInFlight()
	DecInFlight()
}

// DownloadObserver records download outcomes, denials and rate limits.
type DownloadObserver interface {
	ObserveDownload(artifact, result string, seconds float64, bytes int64)
	ObserveDownloadDenied(reason string)
	ObserveQuotaDenied(scope string)
	ObserveDownloadRateLimited()
}

// JobObserver records job runs and scheduler state.
type JobObserver interface {
	ObserveJobRun(job, status, trigger string, seconds float64)
	SetJobLastSuccess(job string, ts int64)
	SetJobInProgress(job string, n int)
}

// ArtifactObserver records artifact publishing and storage backend activity.
type ArtifactObserver interface {
	ObserveArtifactPublish(job string, changed bool)
	ObserveStoreOp(backend, op, result string)
	ObserveStoreFallback(from, to string)
	SetArtifactCacheBytes(n int64)
}

// MailObserver records email worker activity.
type MailObserver interface {
	ObserveEmailSent(template string, seconds float64)
	ObserveEmailFailed(template, reason string)
	SetEmailPending(template string, n int)
	ObserveEmailBounce(kind string)
	ObserveEmailSuppressed(action string)
}

// AuditObserver records audit write results.
type AuditObserver interface {
	ObserveAuditWrite(result string, seconds float64, bytes int64)
}

var (
	_ HTTPObserver     = (*Metrics)(nil)
	_ DownloadObserver = (*Metrics)(nil)
	_ JobObserver      = (*Metrics)(nil)
	_ ArtifactObserver = (*Metrics)(nil)
	_ MailObserver     = (*Metrics)(nil)
	_ AuditObserver    = (*Metrics)(nil)
)
