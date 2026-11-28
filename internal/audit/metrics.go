package audit

import "time"

// Observer is the narrow metrics seam for audit writes. It is satisfied
// structurally by *metrics.Metrics; tests inject fakes. A nil Observer is valid.
type Observer interface {
	ObserveAuditWrite(result string, seconds float64, bytes int64)
}

// SetObserver installs the optional metrics observer. Passing nil disables
// audit write metrics. It is safe to call while requests are in flight.
func (r *Recorder) SetObserver(obs Observer) {
	if r == nil {
		return
	}
	r.obsMu.Lock()
	r.obs = obs
	r.obsMu.Unlock()
}

// SetMetrics is an alias for SetObserver for wiring code that passes the
// application metrics value.
func (r *Recorder) SetMetrics(obs Observer) {
	r.SetObserver(obs)
}

func (r *Recorder) observer() Observer {
	if r == nil {
		return nil
	}
	r.obsMu.RLock()
	defer r.obsMu.RUnlock()
	return r.obs
}

// observeWrite reports one audit write result. bytes is the size of the
// detail_json that was committed; failed writes report 0 so the byte counter
// only reflects stored data.
func (r *Recorder) observeWrite(start time.Time, err error, bytes int) {
	obs := r.observer()
	if obs == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "error"
	}
	obs.ObserveAuditWrite(result, time.Since(start).Seconds(), int64(bytes))
}
