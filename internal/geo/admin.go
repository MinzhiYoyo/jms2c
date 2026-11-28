package geo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"jms2c/internal/naming"
	"jms2c/internal/store"
)

// Administrative geo errors. Callers map them to HTTP 404/409/422.
var (
	ErrJobNotFound      = errors.New("geo: job not found")
	ErrNodeNotFound     = errors.New("geo: node not found")
	ErrOverrideNotFound = errors.New("geo: override not found")
	ErrJobRunning       = errors.New("geo: job is running")
)

// ValidationError is a field-level input error (HTTP 422).
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return "geo: " + e.Message
	}
	return "geo: " + e.Field + ": " + e.Message
}

func validationError(field, format string, args ...any) *ValidationError {
	return &ValidationError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// Constants used by the admin service and exposed to the web layer.
const (
	SourceOverride       = "override"
	SourceGlobalOverride = "global_override"

	DefaultPreviewLimit = 500
	MaxPreviewLimit     = 1000
	MaxOverrideNote     = 200
)

// JobLocks is a process-local naming lock. The job runner and the admin
// renumber operation share one instance so a run and a renumber cannot overlap
// inside this process. It does not coordinate multiple processes.
type JobLocks struct {
	mu   sync.Mutex
	held map[string]struct{}
}

// NewJobLocks returns an empty lock set.
func NewJobLocks() *JobLocks {
	return &JobLocks{held: make(map[string]struct{})}
}

// ProcessJobLocks is the default lock set used by admin services. A job runner
// that wants mutual exclusion should acquire from this instance as well.
var ProcessJobLocks = NewJobLocks()

// TryAcquire takes the lock for one job without waiting. The returned release
// function is safe to call more than once.
func (l *JobLocks) TryAcquire(jobName string) (func(), bool) {
	jobName = strings.TrimSpace(jobName)
	if jobName == "" {
		return func() {}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held == nil {
		l.held = make(map[string]struct{})
	}
	if _, ok := l.held[jobName]; ok {
		return func() {}, false
	}
	l.held[jobName] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.held, jobName)
			l.mu.Unlock()
		})
	}, true
}

// Held reports whether the job lock is currently held.
func (l *JobLocks) Held(jobName string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.held[strings.TrimSpace(jobName)]
	return ok
}

// AdminOptions configures the geo management service. KnownJobs is the
// caller-supplied task set used to reject unknown job names; an empty slice
// disables that check (useful for migration tooling and tests).
type AdminOptions struct {
	KnownJobs    []string
	PreviewLimit int
	Template     string
	SeqWidth     int
	Now          func() time.Time
	Locks        *JobLocks
}

// AdminService implements overrides, rename previews and manual renumbering.
// It never runs jobs, calls the network or writes audit rows; callers write
// audit events from the returned data.
type AdminService struct {
	st    *store.Store
	opts  AdminOptions
	jobs  map[string]struct{}
	locks *JobLocks
}

// NewAdminService builds the management service.
func NewAdminService(st *store.Store, opts AdminOptions) *AdminService {
	jobs := make(map[string]struct{}, len(opts.KnownJobs))
	for _, name := range opts.KnownJobs {
		name = strings.TrimSpace(name)
		if name == "" || name == "*" {
			continue
		}
		jobs[name] = struct{}{}
	}
	if opts.PreviewLimit <= 0 {
		opts.PreviewLimit = DefaultPreviewLimit
	}
	if opts.PreviewLimit > MaxPreviewLimit {
		opts.PreviewLimit = MaxPreviewLimit
	}
	if opts.Template == "" {
		opts.Template = naming.DefaultTemplate
	}
	if opts.SeqWidth == 0 {
		opts.SeqWidth = naming.DefaultSeqWidth
	}
	if opts.SeqWidth < 1 || opts.SeqWidth > 6 {
		opts.SeqWidth = naming.DefaultSeqWidth
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Locks == nil {
		opts.Locks = ProcessJobLocks
	}
	return &AdminService{st: st, opts: opts, jobs: jobs, locks: opts.Locks}
}

// Locks exposes the naming lock set for a future job-runner integration.
func (s *AdminService) Locks() *JobLocks { return s.locks }

func (s *AdminService) now() int64 { return s.opts.Now().Unix() }

func (s *AdminService) options() naming.Options {
	return naming.Options{Template: s.opts.Template, SeqWidth: s.opts.SeqWidth}
}

func (s *AdminService) jobExists(jobName string) bool {
	jobName = strings.TrimSpace(jobName)
	if jobName == "*" {
		return true
	}
	if len(s.jobs) == 0 {
		return jobName != ""
	}
	_, ok := s.jobs[jobName]
	return ok
}

func (s *AdminService) requireStore() error {
	if s.st == nil {
		return errors.New("geo: admin service needs a store")
	}
	return nil
}

// OverrideInput is the validated input for SaveOverride.
type OverrideInput struct {
	JobName     string
	NodeKey     string
	CountryCode string
	Note        string
	UpdatedBy   *int64
}

// OverrideSaveResult carries the saved row plus the previous value for audit.
type OverrideSaveResult struct {
	Override        store.GeoOverrideDetail
	OriginalName    string
	PreviousCountry string
	Created         bool
	AppliedNow      bool
}

// SaveOverride validates and upserts one task-level or global override.
// Assignment tables are intentionally not rebuilt here; the next job run
// applies the override (AppliedNow is false).
func (s *AdminService) SaveOverride(ctx context.Context, input OverrideInput) (OverrideSaveResult, error) {
	if err := s.requireStore(); err != nil {
		return OverrideSaveResult{}, err
	}
	jobName := strings.TrimSpace(input.JobName)
	if jobName == "" {
		return OverrideSaveResult{}, validationError("job_name", "is required")
	}
	if jobName != "*" && len([]rune(jobName)) > 128 {
		return OverrideSaveResult{}, validationError("job_name", "must be at most 128 characters")
	}
	if !s.jobExists(jobName) {
		return OverrideSaveResult{}, ErrJobNotFound
	}
	nodeKey := strings.TrimSpace(input.NodeKey)
	if !isNodeKey(nodeKey) {
		return OverrideSaveResult{}, validationError("node_key", "must be 16 lowercase hexadecimal characters")
	}
	countryCode, err := normalizeOverrideCountry(input.CountryCode)
	if err != nil {
		return OverrideSaveResult{}, err
	}
	note, err := cleanOverrideNote(input.Note)
	if err != nil {
		return OverrideSaveResult{}, err
	}

	admin := s.st.GeoAdmin()
	result := OverrideSaveResult{}
	if jobName == "*" {
		ok, err := admin.NodeKeyExistsAnyJob(ctx, nodeKey)
		if err != nil {
			return OverrideSaveResult{}, err
		}
		if !ok {
			return OverrideSaveResult{}, ErrNodeNotFound
		}
		if detail, err := admin.GetAssignmentDetailAnyJob(ctx, nodeKey); err == nil {
			result.OriginalName = detail.OriginalName
		}
	} else {
		ok, err := admin.NodeKeyExists(ctx, jobName, nodeKey)
		if err != nil {
			return OverrideSaveResult{}, err
		}
		if !ok {
			return OverrideSaveResult{}, ErrNodeNotFound
		}
		if detail, err := admin.GetAssignmentDetail(ctx, jobName, nodeKey); err == nil {
			result.OriginalName = detail.OriginalName
		}
	}

	previous, err := admin.GetOverrideDetail(ctx, jobName, nodeKey)
	switch {
	case err == nil:
		result.PreviousCountry = previous.CountryCode
	case errors.Is(err, store.ErrNotFound):
		result.Created = true
	default:
		return OverrideSaveResult{}, err
	}

	row := store.GeoOverrideDetail{
		GeoOverride: store.GeoOverride{
			JobName:     jobName,
			NodeKey:     nodeKey,
			CountryCode: countryCode,
			Note:        note,
			UpdatedAt:   s.now(),
		},
		UpdatedBy: input.UpdatedBy,
	}
	if err := admin.SaveOverrideDetail(ctx, row); err != nil {
		return OverrideSaveResult{}, err
	}
	result.Override = row
	return result, nil
}

// OverrideDeleteResult reports the deleted row and the effective fallback.
type OverrideDeleteResult struct {
	Found           bool
	Previous        store.GeoOverrideDetail
	OriginalName    string
	FallbackCountry string
	FallbackSource  string
}

// DeleteOverride removes one override. A missing row is not an error: Found is
// false so the caller can redirect without writing an audit row.
func (s *AdminService) DeleteOverride(ctx context.Context, jobName, nodeKey string) (OverrideDeleteResult, error) {
	if err := s.requireStore(); err != nil {
		return OverrideDeleteResult{}, err
	}
	jobName = strings.TrimSpace(jobName)
	if jobName == "" {
		return OverrideDeleteResult{}, validationError("job_name", "is required")
	}
	if !s.jobExists(jobName) {
		return OverrideDeleteResult{}, ErrJobNotFound
	}
	admin := s.st.GeoAdmin()
	var fallback *store.GeoOverrideDetail
	var err error
	if jobName != "*" {
		fallback, err = admin.GetOverrideDetail(ctx, "*", strings.TrimSpace(nodeKey))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return OverrideDeleteResult{}, err
		}
	}
	previous, err := admin.DeleteOverrideReturning(ctx, jobName, nodeKey)
	if errors.Is(err, store.ErrNotFound) {
		return OverrideDeleteResult{Found: false}, nil
	}
	if err != nil {
		return OverrideDeleteResult{}, err
	}
	result := OverrideDeleteResult{Found: true, Previous: *previous}
	if detail, err := admin.GetAssignmentDetail(ctx, jobName, strings.TrimSpace(nodeKey)); err == nil {
		result.OriginalName = detail.OriginalName
	} else if detail, err := admin.GetAssignmentDetailAnyJob(ctx, strings.TrimSpace(nodeKey)); err == nil {
		result.OriginalName = detail.OriginalName
	}
	if fallback != nil {
		result.FallbackCountry = fallback.CountryCode
		result.FallbackSource = SourceGlobalOverride
	}
	if result.FallbackSource == "" {
		result.FallbackSource = "automatic"
	}
	return result, nil
}

// ListOverrides returns the effective override rows for a job. Job rows shadow
// global rows for the same node key.
func (s *AdminService) ListOverrides(ctx context.Context, jobName string) ([]store.GeoOverrideDetail, error) {
	if err := s.requireStore(); err != nil {
		return nil, err
	}
	jobName = strings.TrimSpace(jobName)
	if jobName != "" && jobName != "*" && !s.jobExists(jobName) {
		return nil, ErrJobNotFound
	}
	return s.st.GeoAdmin().ListOverrideDetails(ctx, jobName)
}

func normalizeOverrideCountry(raw string) (string, error) {
	code := naming.NormalizeCountryCode(raw)
	if code == "" {
		return "", validationError("country_code", "must be a two-letter ISO 3166-1 alpha-2 code")
	}
	if _, ok := naming.CountryByAlpha2(code); !ok {
		return "", validationError("country_code", "must be a real ISO 3166-1 alpha-2 code, got %q", raw)
	}
	return code, nil
}

func isNodeKey(value string) bool {
	if len(value) != 16 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func cleanOverrideNote(note string) (string, error) {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, note)
	cleaned = strings.TrimSpace(cleaned)
	if len([]rune(cleaned)) > MaxOverrideNote {
		return "", validationError("note", "must be at most %d characters", MaxOverrideNote)
	}
	return cleaned, nil
}

// PreviewKind selects rename or renumber semantics.
type PreviewKind string

const (
	PreviewRename   PreviewKind = "rename"
	PreviewRenumber PreviewKind = "renumber"
)

// DraftOverride is a preview-only country change. It is never persisted.
type DraftOverride struct {
	NodeKey     string `json:"node_key"`
	CountryCode string `json:"country_code"`
}

// PreviewInput controls a read-only rename or renumber preview.
type PreviewInput struct {
	JobName     string
	CountryCode string
	Search      string
	Drafts      []DraftOverride
	Kind        PreviewKind
	Limit       int
	Offset      int
}

// PreviewRow is one row of the preview table.
type PreviewRow struct {
	NodeKey        string
	OriginalName   string
	Server         string
	Port           int
	CountryCode    string
	NewCountryCode string
	Seq            int
	NewSeq         int
	DisplayName    string
	NewDisplayName string
	Source         string
	AliasCount     int
	Conflicts      []string
}

// PreviewConflict aggregates a warning for the whole preview.
type PreviewConflict struct {
	NodeKey string
	Kind    string
	Message string
}

// PreviewAudit is everything the web layer needs for admin.naming.preview.
type PreviewAudit struct {
	JobName       string
	Filters       string
	DraftOverride string
	RowCount      int
	ConflictCount int
}

// PreviewResult is a read-only preview page.
type PreviewResult struct {
	Rows      []PreviewRow
	Total     int
	Offset    int
	Limit     int
	Truncated bool
	Conflicts []PreviewConflict
	Warnings  []string
	Audit     PreviewAudit
}

// Preview computes names without writing any table, running a job or calling
// the network. Overrides and drafts are applied to the effective country.
func (s *AdminService) Preview(ctx context.Context, input PreviewInput) (PreviewResult, error) {
	if err := s.requireStore(); err != nil {
		return PreviewResult{}, err
	}
	jobName := strings.TrimSpace(input.JobName)
	if jobName == "" {
		return PreviewResult{}, validationError("job_name", "is required")
	}
	if jobName == "*" {
		return PreviewResult{}, validationError("job_name", "must name a task, not the global scope")
	}
	if !s.jobExists(jobName) {
		return PreviewResult{}, ErrJobNotFound
	}
	kind := input.Kind
	if kind == "" {
		kind = PreviewRename
	}
	if kind != PreviewRename && kind != PreviewRenumber {
		return PreviewResult{}, validationError("kind", "must be rename or renumber")
	}
	countryFilter := ""
	if strings.TrimSpace(input.CountryCode) != "" {
		code := naming.NormalizeCountryCode(input.CountryCode)
		if _, ok := naming.CountryByAlpha2(code); !ok {
			return PreviewResult{}, validationError("country_code", "must be a real country code or empty")
		}
		countryFilter = code
	}

	admin := s.st.GeoAdmin()
	assignments, err := admin.ListAssignmentDetails(ctx, jobName, true)
	if err != nil {
		return PreviewResult{}, err
	}
	history, err := admin.ListAssignmentDetails(ctx, jobName, false)
	if err != nil {
		return PreviewResult{}, err
	}
	historyBest := bestPreviewHistory(history)
	historyMax := previewHistoryMax(history)
	historyAliases := make(map[string][]string, len(history))
	historyOrder := append([]store.GeoAssignmentDetail(nil), history...)
	sort.SliceStable(historyOrder, func(i, j int) bool {
		if historyOrder[i].Active != historyOrder[j].Active {
			return !historyOrder[i].Active
		}
		if historyOrder[i].LastSeen != historyOrder[j].LastSeen {
			return historyOrder[i].LastSeen < historyOrder[j].LastSeen
		}
		return historyOrder[i].ID < historyOrder[j].ID
	})
	for _, row := range historyOrder {
		historyAliases[row.NodeKey] = naming.MergeAliases(historyAliases[row.NodeKey], row.Aliases, "")
	}
	overrides, err := admin.ListOverrideDetails(ctx, jobName)
	if err != nil {
		return PreviewResult{}, err
	}
	overrideByNode := make(map[string]store.GeoOverrideDetail, len(overrides))
	for _, override := range overrides {
		code := naming.NormalizeCountryCode(override.CountryCode)
		if _, ok := naming.CountryByAlpha2(code); !ok {
			continue
		}
		overrideByNode[override.NodeKey] = override
	}

	draftByNode := make(map[string]string, len(input.Drafts))
	knownNodes := make(map[string]struct{}, len(assignments))
	for _, assignment := range assignments {
		knownNodes[assignment.NodeKey] = struct{}{}
	}
	for _, draft := range input.Drafts {
		nodeKey := strings.TrimSpace(draft.NodeKey)
		if _, ok := knownNodes[nodeKey]; !ok {
			return PreviewResult{}, ErrNodeNotFound
		}
		code, err := normalizeOverrideCountry(draft.CountryCode)
		if err != nil {
			return PreviewResult{}, err
		}
		draftByNode[nodeKey] = code
	}

	warnings := make([]string, 0)
	conflicts := make([]PreviewConflict, 0)
	rows := make([]PreviewRow, 0, len(assignments))
	usedNames := make(map[string]struct{}, len(assignments))
	seqSeen := make(map[string]string, len(assignments))
	renumber := naming.RenumberResult{}
	renumberByNode := make(map[string]naming.RenumberChange, len(assignments))
	renumberConflicts := make(map[string][]string, len(assignments))

	if kind == PreviewRenumber {
		namingRows := make([]naming.RenumberRow, 0, len(assignments))
		for _, assignment := range assignments {
			code := effectiveCountry(assignment, overrideByNode, draftByNode)
			namingRows = append(namingRows, naming.RenumberRow{
				NodeKey:      assignment.NodeKey,
				CountryCode:  code,
				Seq:          assignment.Seq,
				DisplayName:  assignment.DisplayName,
				OriginalName: assignment.OriginalName,
				Aliases:      assignment.Aliases,
			})
		}
		renumber, err = naming.Renumber(namingRows, countryFilter, s.options())
		if err != nil {
			return PreviewResult{}, err
		}
		warnings = append(warnings, renumber.Warnings...)
		for _, conflict := range renumber.Conflicts {
			conflicts = append(conflicts, PreviewConflict{
				NodeKey: conflict.NodeKey, Kind: conflict.Kind, Message: conflict.Message,
			})
			renumberConflicts[conflict.NodeKey] = append(renumberConflicts[conflict.NodeKey], conflict.Kind)
		}
		for _, change := range renumber.Changes {
			renumberByNode[change.NodeKey] = change
		}
	}

	previewOrder := append([]store.GeoAssignmentDetail(nil), assignments...)
	sort.SliceStable(previewOrder, func(i, j int) bool {
		left := effectiveCountry(previewOrder[i], overrideByNode, draftByNode)
		right := effectiveCountry(previewOrder[j], overrideByNode, draftByNode)
		if left != right {
			return left < right
		}
		if previewOrder[i].Seq != previewOrder[j].Seq {
			return previewOrder[i].Seq < previewOrder[j].Seq
		}
		return previewOrder[i].NodeKey < previewOrder[j].NodeKey
	})
	previewSeq := make(map[string]int, len(assignments))
	for _, assignment := range assignments {
		previewSeq[assignment.NodeKey] = assignment.Seq
	}
	if kind == PreviewRename {
		counters := make(map[string]int)
		for _, assignment := range assignments {
			code := effectiveCountry(assignment, overrideByNode, draftByNode)
			if code == assignment.CountryCode {
				continue
			}
			if _, ok := counters[code]; ok {
				continue
			}
			next, err := s.st.Geo().NextSeq(ctx, jobName, code)
			if err != nil {
				return PreviewResult{}, err
			}
			counters[code] = next
		}
		previewSeq = allocatePreviewSequences(previewOrder, overrideByNode, draftByNode,
			historyBest, historyMax, counters)
	}
	widths := previewSequenceWidths(previewOrder, previewSeq, overrideByNode, draftByNode, s.opts.SeqWidth)
	renameTemplate, err := naming.CompileTemplate(s.opts.Template)
	if err != nil {
		return PreviewResult{}, err
	}

	for _, assignment := range previewOrder {
		code := effectiveCountry(assignment, overrideByNode, draftByNode)
		newSeq := assignment.Seq
		if candidate := previewSeq[assignment.NodeKey]; candidate > 0 {
			newSeq = candidate
		}
		row := PreviewRow{
			NodeKey:        assignment.NodeKey,
			OriginalName:   assignment.OriginalName,
			Server:         assignment.Server,
			Port:           assignment.Port,
			CountryCode:    assignment.CountryCode,
			NewCountryCode: code,
			Seq:            assignment.Seq,
			NewSeq:         newSeq,
			DisplayName:    assignment.DisplayName,
			NewDisplayName: assignment.DisplayName,
			Source:         previewSource(assignment, overrideByNode, draftByNode),
		}
		if change, ok := renumberByNode[assignment.NodeKey]; ok {
			row.NewSeq = change.NewSeq
			if change.Affected {
				row.NewDisplayName = change.NewDisplayName
			}
			row.AliasCount = len(change.NewAliases)
			row.Conflicts = append(row.Conflicts, renumberConflicts[assignment.NodeKey]...)
		} else {
			width := widths[code]
			if width <= 0 {
				width = s.opts.SeqWidth
			}
			base := renameTemplate.Render(naming.TemplateData{
				CountryCode:  code,
				Seq:          row.NewSeq,
				SeqWidth:     width,
				OriginalName: assignment.OriginalName,
			})
			unlimited := renameTemplate.RenderUnlimited(naming.TemplateData{
				CountryCode:  code,
				Seq:          row.NewSeq,
				SeqWidth:     width,
				OriginalName: assignment.OriginalName,
			})
			if len([]rune(unlimited)) > naming.MaxDisplayNameRunes {
				conflicts = append(conflicts, PreviewConflict{
					NodeKey: assignment.NodeKey, Kind: "name_too_long",
					Message: fmt.Sprintf("node %q display name exceeds %d runes and is truncated",
						assignment.NodeKey, naming.MaxDisplayNameRunes),
				})
				row.Conflicts = append(row.Conflicts, "name_too_long")
			}
			if base == "" {
				base = naming.CleanDisplayName(assignment.OriginalName)
				if base == "" {
					base = assignment.NodeKey
				}
				conflicts = append(conflicts, PreviewConflict{
					NodeKey: assignment.NodeKey, Kind: "empty_display_name",
					Message: fmt.Sprintf("node %q renders an empty display name", assignment.NodeKey),
				})
				row.Conflicts = append(row.Conflicts, "empty_display_name")
			}
			final, renamed := naming.UniquifyDisplayName(base, usedNames)
			if renamed {
				conflicts = append(conflicts, PreviewConflict{
					NodeKey: assignment.NodeKey, Kind: "duplicate_display_name",
					Message: fmt.Sprintf("display name %q conflicts; preview becomes %q", base, final),
				})
				row.Conflicts = append(row.Conflicts, "duplicate_display_name")
			}
			row.NewDisplayName = final
			row.AliasCount = len(naming.MergeAliases(historyAliases[assignment.NodeKey],
				[]string{assignment.DisplayName}, final))
		}

		seqKey := row.NewCountryCode + "\x00" + fmt.Sprintf("%d", row.NewSeq)
		if other, ok := seqSeen[seqKey]; ok && other != row.NodeKey {
			row.Conflicts = append(row.Conflicts, "same_country_seq")
			conflicts = append(conflicts, PreviewConflict{
				NodeKey: row.NodeKey, Kind: "same_country_seq",
				Message: fmt.Sprintf("nodes %q and %q share country %s sequence %d",
					other, row.NodeKey, row.NewCountryCode, row.NewSeq),
			})
		} else {
			seqSeen[seqKey] = row.NodeKey
		}
		rows = append(rows, row)
	}

	rows = filterPreviewRows(rows, countryFilter, input.Search)
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].NewCountryCode != rows[j].NewCountryCode {
			return rows[i].NewCountryCode < rows[j].NewCountryCode
		}
		if rows[i].NewSeq != rows[j].NewSeq {
			return rows[i].NewSeq < rows[j].NewSeq
		}
		return rows[i].NodeKey < rows[j].NodeKey
	})

	limit := input.Limit
	if limit <= 0 {
		limit = s.opts.PreviewLimit
	}
	if limit > MaxPreviewLimit {
		limit = MaxPreviewLimit
	}
	offset := input.Offset
	if offset < 0 {
		offset = 0
	}
	total := len(rows)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	page := append([]PreviewRow(nil), rows[offset:end]...)

	draftJSON, _ := json.Marshal(input.Drafts)
	filters, _ := json.Marshal(map[string]string{
		"country_code": countryFilter,
		"search":       strings.TrimSpace(input.Search),
		"kind":         string(kind),
	})
	return PreviewResult{
		Rows:      page,
		Total:     total,
		Offset:    offset,
		Limit:     limit,
		Truncated: end < total,
		Conflicts: conflicts,
		Warnings:  warnings,
		Audit: PreviewAudit{
			JobName:       jobName,
			Filters:       string(filters),
			DraftOverride: string(draftJSON),
			RowCount:      total,
			ConflictCount: len(conflicts),
		},
	}, nil
}

func effectiveCountry(assignment store.GeoAssignmentDetail, overrides map[string]store.GeoOverrideDetail, drafts map[string]string) string {
	if code, ok := drafts[assignment.NodeKey]; ok {
		return code
	}
	if override, ok := overrides[assignment.NodeKey]; ok {
		return naming.NormalizeCountryCode(override.CountryCode)
	}
	return assignment.CountryCode
}

func previewSource(assignment store.GeoAssignmentDetail, overrides map[string]store.GeoOverrideDetail, drafts map[string]string) string {
	if _, ok := drafts[assignment.NodeKey]; ok {
		return SourceOverride
	}
	if override, ok := overrides[assignment.NodeKey]; ok {
		if override.JobName == "*" {
			return SourceGlobalOverride
		}
		return SourceOverride
	}
	switch strings.TrimSpace(assignment.Source) {
	case SourceOverride:
		return SourceOverride
	case SourceGlobalOverride:
		return SourceGlobalOverride
	case SourceOnline:
		return SourceOnline
	case "cache":
		return "cache"
	case "offline", SourceDBIP, SourceGeoLite2, "embedded":
		return "offline"
	case "":
		return "unknown"
	default:
		return "unknown"
	}
}

type previewHistorySlot struct {
	seq    int
	active bool
}

func previewHistoryKey(nodeKey, countryCode string) string {
	return nodeKey + "\x00" + countryCode
}

// bestPreviewHistory keeps the slot a stable plan would prefer for each
// (node, country): an active row, otherwise the lowest historical sequence.
func bestPreviewHistory(rows []store.GeoAssignmentDetail) map[string]previewHistorySlot {
	best := make(map[string]previewHistorySlot, len(rows))
	for _, row := range rows {
		if row.Seq <= 0 {
			continue
		}
		key := previewHistoryKey(row.NodeKey, row.CountryCode)
		current, ok := best[key]
		if !ok || (row.Active && !current.active) ||
			(row.Active == current.active && row.Seq < current.seq) {
			best[key] = previewHistorySlot{seq: row.Seq, active: row.Active}
		}
	}
	return best
}

func previewHistoryMax(rows []store.GeoAssignmentDetail) map[string]int {
	maxSeq := make(map[string]int)
	for _, row := range rows {
		if row.Seq > maxSeq[row.CountryCode] {
			maxSeq[row.CountryCode] = row.Seq
		}
	}
	return maxSeq
}

// allocatePreviewSequences mirrors the stable slot algorithm for a rename
// preview. Unchanged countries keep their sequence; a node whose country was
// overridden reuses an old slot in the target country when available and
// otherwise takes the next free counter value.
func allocatePreviewSequences(
	rows []store.GeoAssignmentDetail,
	overrides map[string]store.GeoOverrideDetail,
	drafts map[string]string,
	history map[string]previewHistorySlot,
	historyMax map[string]int,
	counters map[string]int,
) map[string]int {
	if counters == nil {
		counters = make(map[string]int)
	}
	seq := make(map[string]int, len(rows))
	used := make(map[string]map[int]struct{}, len(rows))
	mark := func(countryCode string, value int) {
		slots, ok := used[countryCode]
		if !ok {
			slots = make(map[int]struct{})
			used[countryCode] = slots
		}
		slots[value] = struct{}{}
	}
	isUsed := func(countryCode string, value int) bool {
		_, ok := used[countryCode][value]
		return ok
	}

	for _, row := range rows {
		code := effectiveCountry(row, overrides, drafts)
		if code != row.CountryCode {
			continue
		}
		seq[row.NodeKey] = row.Seq
		mark(code, row.Seq)
	}
	changed := make([]store.GeoAssignmentDetail, 0, len(rows))
	for _, row := range rows {
		if effectiveCountry(row, overrides, drafts) != row.CountryCode {
			changed = append(changed, row)
		}
	}
	sort.SliceStable(changed, func(i, j int) bool {
		left := effectiveCountry(changed[i], overrides, drafts)
		right := effectiveCountry(changed[j], overrides, drafts)
		if left != right {
			return left < right
		}
		if changed[i].OriginalName != changed[j].OriginalName {
			return changed[i].OriginalName < changed[j].OriginalName
		}
		leftServer := naming.CanonicalServer(changed[i].Server)
		rightServer := naming.CanonicalServer(changed[j].Server)
		if leftServer != rightServer {
			return leftServer < rightServer
		}
		if changed[i].Port != changed[j].Port {
			return changed[i].Port < changed[j].Port
		}
		return changed[i].NodeKey < changed[j].NodeKey
	})
	for _, row := range changed {
		code := effectiveCountry(row, overrides, drafts)
		if slot, ok := history[previewHistoryKey(row.NodeKey, code)]; ok && !isUsed(code, slot.seq) {
			seq[row.NodeKey] = slot.seq
			mark(code, slot.seq)
			continue
		}
		next := counters[code]
		if historyMax[code]+1 > next {
			next = historyMax[code] + 1
		}
		if next < 1 {
			next = 1
		}
		for isUsed(code, next) {
			next++
		}
		seq[row.NodeKey] = next
		mark(code, next)
		counters[code] = next + 1
	}
	return seq
}

func previewSequenceWidths(
	rows []store.GeoAssignmentDetail,
	seq map[string]int,
	overrides map[string]store.GeoOverrideDetail,
	drafts map[string]string,
	base int,
) map[string]int {
	maxSeq := make(map[string]int, len(rows))
	for _, row := range rows {
		code := effectiveCountry(row, overrides, drafts)
		value := row.Seq
		if candidate := seq[row.NodeKey]; candidate > 0 {
			value = candidate
		}
		if value > maxSeq[code] {
			maxSeq[code] = value
		}
	}
	widths := make(map[string]int, len(maxSeq))
	for code, value := range maxSeq {
		widths[code] = naming.SequenceWidthFor(base, value)
	}
	return widths
}

func filterPreviewRows(rows []PreviewRow, countryCode, search string) []PreviewRow {
	search = strings.ToLower(strings.TrimSpace(search))
	out := make([]PreviewRow, 0, len(rows))
	for _, row := range rows {
		if countryCode != "" && row.NewCountryCode != countryCode {
			continue
		}
		if search != "" {
			haystack := strings.ToLower(strings.Join([]string{
				row.OriginalName, row.DisplayName, row.NewDisplayName, row.Server, row.NodeKey,
			}, "\n"))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		out = append(out, row)
	}
	return out
}

// RenumberInput selects the whole job or one country.
type RenumberInput struct {
	JobName     string
	CountryCode string
	ActorID     *int64
}

// RenumberCountryResult summarizes one country.
type RenumberCountryResult struct {
	CountryCode string
	Before      int
	After       int
	Changed     int
	NextSeq     int
}

// RenumberResult is the applied outcome plus fields for
// admin.naming.renumber audit.
type RenumberResult struct {
	Changed      int
	AliasesAdded int
	BeforeCount  int
	AfterCount   int
	Countries    []RenumberCountryResult
	Warnings     []string
	Conflicts    []string
	Applied      bool
}

// Renumber compresses active sequences for a job or a single country. It only
// changes seq, display_name and aliases_json and updates geo_seq_counters. It
// never runs a job and is idempotent.
func (s *AdminService) Renumber(ctx context.Context, input RenumberInput) (RenumberResult, error) {
	if err := s.requireStore(); err != nil {
		return RenumberResult{}, err
	}
	jobName := strings.TrimSpace(input.JobName)
	if jobName == "" {
		return RenumberResult{}, validationError("job_name", "is required")
	}
	if jobName == "*" {
		return RenumberResult{}, validationError("job_name", "must name a task, not the global scope")
	}
	if !s.jobExists(jobName) {
		return RenumberResult{}, ErrJobNotFound
	}
	countryFilter := ""
	if strings.TrimSpace(input.CountryCode) != "" {
		code := naming.NormalizeCountryCode(input.CountryCode)
		if _, ok := naming.CountryByAlpha2(code); !ok {
			return RenumberResult{}, validationError("country_code", "must be a real country code or empty")
		}
		countryFilter = code
	}

	release, ok := s.locks.TryAcquire(jobName)
	if !ok {
		return RenumberResult{}, ErrJobRunning
	}
	defer release()

	var result RenumberResult
	err := s.st.InTxImmediate(ctx, func(tx *store.Tx) error {
		admin := tx.GeoAdmin()
		assignments, err := admin.ListAssignmentDetails(ctx, jobName, true)
		if err != nil {
			return err
		}
		result.BeforeCount = len(assignments)
		result.AfterCount = len(assignments)

		namingRows := make([]naming.RenumberRow, 0, len(assignments))
		for _, assignment := range assignments {
			namingRows = append(namingRows, naming.RenumberRow{
				NodeKey:      assignment.NodeKey,
				CountryCode:  assignment.CountryCode,
				Seq:          assignment.Seq,
				DisplayName:  assignment.DisplayName,
				OriginalName: assignment.OriginalName,
				Aliases:      assignment.Aliases,
			})
		}
		plan, err := naming.Renumber(namingRows, countryFilter, s.options())
		if err != nil {
			return err
		}
		result.Warnings = append(result.Warnings, plan.Warnings...)
		for _, conflict := range plan.Conflicts {
			result.Conflicts = append(result.Conflicts, conflict.Message)
		}

		updates := make([]store.GeoRenumberUpdate, 0, len(plan.Changes))
		countryBefore := make(map[string]int)
		countryChanged := make(map[string]int)
		for _, change := range plan.Changes {
			if !change.Affected {
				continue
			}
			countryBefore[change.CountryCode]++
			if !change.Changed {
				continue
			}
			countryChanged[change.CountryCode]++
			result.Changed++
			result.AliasesAdded += change.AliasesAdded
			updates = append(updates, store.GeoRenumberUpdate{
				NodeKey:     change.NodeKey,
				Seq:         change.NewSeq,
				DisplayName: change.NewDisplayName,
				Aliases:     change.NewAliases,
			})
		}
		if err := admin.ApplyRenumber(ctx, jobName, updates, plan.Counters); err != nil {
			return err
		}
		codes := make([]string, 0, len(countryBefore))
		for code := range countryBefore {
			codes = append(codes, code)
		}
		sort.Strings(codes)
		for _, code := range codes {
			result.Countries = append(result.Countries, RenumberCountryResult{
				CountryCode: code,
				Before:      countryBefore[code],
				After:       countryBefore[code],
				Changed:     countryChanged[code],
				NextSeq:     plan.Counters[code],
			})
		}
		return nil
	})
	if err != nil {
		return RenumberResult{}, err
	}
	result.Applied = true
	return result, nil
}
