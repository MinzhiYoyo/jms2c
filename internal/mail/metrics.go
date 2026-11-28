package mail

// Observer is the narrow metrics seam for the mail worker. It is satisfied
// structurally by *metrics.Metrics; tests inject fakes. A nil Observer is valid.
//
// Pending outbox counts are database-derived: they are refreshed by the store
// helper (internal/store/metrics.go) during scrapes, not by the worker.
type Observer interface {
	ObserveEmailSent(template string, seconds float64)
	ObserveEmailFailed(template, reason string)
	SetEmailPending(template string, n int)
	ObserveEmailBounce(kind string)
	ObserveEmailSuppressed(action string)
}

// SetObserver installs the optional metrics observer. Passing nil disables
// mail metrics. It is safe to call while the worker is running.
func (s *Service) SetObserver(obs Observer) {
	if s == nil {
		return
	}
	s.obsMu.Lock()
	s.obs = obs
	s.obsMu.Unlock()
}

// SetMetrics is an alias for SetObserver for wiring code that passes the
// application metrics value.
func (s *Service) SetMetrics(obs Observer) {
	s.SetObserver(obs)
}

func (s *Service) observer() Observer {
	if s == nil {
		return nil
	}
	s.obsMu.RLock()
	defer s.obsMu.RUnlock()
	return s.obs
}

// BounceEventObserver wraps a BounceEvent callback so hard bounces also update
// jms2c_email_bounces_total. Wire it only to Service.SetBounceObserver or to
// the deprecated BounceWorker, never both.
//
// next may be nil.
func BounceEventObserver(obs Observer, next func(BounceEvent)) func(BounceEvent) {
	return func(ev BounceEvent) {
		if obs != nil {
			if ev.Kind != "" {
				obs.ObserveEmailBounce(string(ev.Kind))
			}
			if ev.SuppressionID != 0 {
				obs.ObserveEmailSuppressed("blocked")
			}
		}
		if next != nil {
			next(ev)
		}
	}
}
