package job

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"time"

	"jms2c/internal/config"
	"jms2c/internal/geo"
	"jms2c/internal/naming"
	"jms2c/internal/parser"
	"jms2c/internal/store"
)

// GeoEnricher resolves node countries and optionally renames nodes. It must
// not fail a job; the runner treats an error as a warning and publishes the
// original node names.
type GeoEnricher interface {
	Enrich(ctx context.Context, jobName string, nodes []parser.ProxyNode) ([]parser.ProxyNode, error)
}

// DetailedGeoEnricher is the richer form used by the built-in implementation
// so the runner can record warnings and report how many names changed. Simple
// test doubles only need to implement GeoEnricher.
type DetailedGeoEnricher interface {
	GeoEnricher
	EnrichDetailed(ctx context.Context, jobName string, nodes []parser.ProxyNode) (GeoResult, error)
}

// GeoResult is the outcome of one geo enrichment pass.
type GeoResult struct {
	Nodes    []parser.ProxyNode
	Warnings []string
	Renamed  int
}

type geoRunIDKey struct{}

// WithGeoRunID attaches the current run id to a geo enrichment context. The
// runner can call it without changing the GeoEnricher interface so
// geo_assignments.last_run_id records the writing run. A missing or non-positive
// id leaves the column NULL.
func WithGeoRunID(ctx context.Context, runID int64) context.Context {
	if runID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, geoRunIDKey{}, runID)
}

func geoRunIDFromContext(ctx context.Context) *int64 {
	if ctx == nil {
		return nil
	}
	value, ok := ctx.Value(geoRunIDKey{}).(int64)
	if !ok || value <= 0 {
		return nil
	}
	return &value
}

type resolvedGeoNode struct {
	index   int
	key     string
	country string
	dbBuild int64
	source  string
}

type geoSlotMeta struct {
	dbBuild int64
	source  string
}

type geoSlotKey struct {
	nodeKey string
	country string
	seq     int
}

type serviceGeoEnricher struct {
	cfg  *config.Config
	st   *store.Store
	svc  *geo.Service
	meta geo.Metadata
	log  *slog.Logger
}

// NewGeoEnricher builds the optional geo/naming orchestration used by jobs.
// A nil service is allowed: when geo is enabled the enricher then keeps the
// upstream names and records the missing database policy in the run log.
func NewGeoEnricher(cfg *config.Config, st *store.Store, svc *geo.Service, meta geo.Metadata, log *slog.Logger) DetailedGeoEnricher {
	return &serviceGeoEnricher{cfg: cfg, st: st, svc: svc, meta: meta, log: log}
}

// Enrich implements GeoEnricher. Callers that need warnings and the rename
// count use EnrichDetailed instead.
func (e *serviceGeoEnricher) Enrich(ctx context.Context, jobName string, nodes []parser.ProxyNode) ([]parser.ProxyNode, error) {
	result, err := e.EnrichDetailed(ctx, jobName, nodes)
	return result.Nodes, err
}

// EnrichDetailed implements DetailedGeoEnricher.
func (e *serviceGeoEnricher) EnrichDetailed(ctx context.Context, jobName string, nodes []parser.ProxyNode) (GeoResult, error) {
	result := GeoResult{Nodes: append([]parser.ProxyNode(nil), nodes...)}
	if e.cfg == nil || !e.cfg.Geo.Enabled || len(result.Nodes) == 0 {
		return result, nil
	}
	for i := range result.Nodes {
		if result.Nodes[i].OriginalName == "" {
			result.Nodes[i].OriginalName = result.Nodes[i].Name
		}
	}

	if e.svc == nil {
		result.Warnings = append(result.Warnings, e.missingDatabaseWarning())
		return result, nil
	}
	if stale, warning := e.stalenessWarning(); stale {
		result.Warnings = append(result.Warnings, warning)
		switch e.policy(e.cfg.Geo.OnStale, "warn") {
		case "skip_rename", "block":
			return result, nil
		}
	}

	resolved := make([]resolvedGeoNode, 0, len(result.Nodes))
	for i := range result.Nodes {
		node := result.Nodes[i]
		outcome, err := e.resolve(ctx, node)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return result, ctxErr
			}
			reason := fmt.Sprintf("country lookup failed for %q: %v", displayNodeName(node), err)
			if e.policy(e.cfg.Geo.OnLookupError, "keep") == "unknown" {
				result.Warnings = append(result.Warnings, reason+"; using "+naming.CodeUnknown)
				resolved = append(resolved, resolvedGeoNode{
					index:   i,
					key:     geoStableKey(node),
					country: naming.CodeUnknown,
					source:  geo.SourceUnknown,
				})
			} else {
				result.Warnings = append(result.Warnings, reason+"; keeping the original name")
			}
			continue
		}

		country := naming.NormalizeCountryCode(outcome.CountryCode)
		if country == "" {
			country = naming.CodeUnknown
		}
		if outcome.Multi {
			country = naming.CodeMulti
		}
		resolved = append(resolved, resolvedGeoNode{
			index:   i,
			key:     geoStableKey(node),
			country: country,
			dbBuild: outcome.DBBuild,
			source:  outcome.Source,
		})
	}

	if !e.cfg.Geo.Naming.Enabled {
		e.applyOverrides(ctx, jobName, &result, resolved)
		result.Warnings = append(result.Warnings, geoPreview(resolved))
		return result, nil
	}
	e.applyOverrides(ctx, jobName, &result, resolved)
	return e.applyNaming(ctx, jobName, result, resolved)
}

// applyOverrides applies task-level and global overrides before naming. The
// store query already returns task rows shadowing global rows for the same
// node key. Overrides never change node keys or sequence slot allocation.
func (e *serviceGeoEnricher) applyOverrides(ctx context.Context, jobName string, result *GeoResult, resolved []resolvedGeoNode) {
	if e.st == nil || len(resolved) == 0 {
		return
	}
	rows, err := e.st.GeoAdmin().ListOverrideDetails(ctx, jobName)
	if err != nil {
		result.Warnings = append(result.Warnings,
			fmt.Sprintf("load geo overrides failed: %v", err))
		return
	}
	byKey := make(map[string]store.GeoOverrideDetail, len(rows))
	for _, row := range rows {
		byKey[row.NodeKey] = row
	}
	for i := range resolved {
		override, ok := byKey[resolved[i].key]
		if !ok {
			continue
		}
		country := naming.NormalizeCountryCode(override.CountryCode)
		if country == "" {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("ignoring invalid geo override country %q for node %q",
					override.CountryCode, resolved[i].key))
			continue
		}
		resolved[i].country = country
		if override.JobName == "*" {
			resolved[i].source = geo.SourceGlobalOverride
		} else {
			resolved[i].source = geo.SourceOverride
		}
	}
}

func (e *serviceGeoEnricher) resolve(ctx context.Context, node parser.ProxyNode) (geo.Resolved, error) {
	if e.cfg.Geo.DNS.Enabled || geoIsIP(node.Server) {
		return e.svc.Resolve(ctx, node.Server)
	}
	// DNS lookups are disabled by configuration, so do not contact a resolver
	// for domain names. IP literals still use the offline database.
	return geo.Resolved{CountryCode: naming.CodeUnresolved, Source: geo.SourceUnresolved}, nil
}

func (e *serviceGeoEnricher) applyNaming(ctx context.Context, jobName string, result GeoResult, resolved []resolvedGeoNode) (GeoResult, error) {
	if e.st == nil {
		return result, fmt.Errorf("geo naming needs a store")
	}

	planNodes := make([]naming.Node, 0, len(resolved))
	resolvedByKey := make(map[string]resolvedGeoNode, len(resolved))
	nodeByKey := make(map[string]parser.ProxyNode, len(resolved))
	seenKeys := make(map[string]struct{}, len(resolved))
	for _, item := range resolved {
		if _, ok := seenKeys[item.key]; ok {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("duplicate node key %q; keeping the upstream name for the duplicate", item.key))
			continue
		}
		seenKeys[item.key] = struct{}{}
		node := result.Nodes[item.index]
		planNodes = append(planNodes, naming.Node{
			NodeIdentity: naming.NodeIdentity{
				Type:         node.Type,
				Server:       node.Server,
				Port:         node.Port,
				UUID:         node.UUID,
				OriginalName: node.OriginalName,
			},
			CountryCode: item.country,
		})
		resolvedByKey[item.key] = item
		nodeByKey[item.key] = node
	}

	historyRows, err := e.st.GeoAdmin().ListAssignmentDetails(ctx, jobName, false)
	if err != nil {
		return result, fmt.Errorf("load geo assignments: %w", err)
	}
	// Merge aliases oldest to newest so the active row's recent names win the
	// eight-entry cap.
	sort.SliceStable(historyRows, func(i, j int) bool {
		if historyRows[i].Active != historyRows[j].Active {
			return !historyRows[i].Active
		}
		if historyRows[i].LastSeen != historyRows[j].LastSeen {
			return historyRows[i].LastSeen < historyRows[j].LastSeen
		}
		return historyRows[i].ID < historyRows[j].ID
	})
	history := make([]naming.Assignment, 0, len(historyRows))
	historyMeta := make(map[geoSlotKey]geoSlotMeta, len(historyRows))
	historyAliases := make(map[string][]string, len(historyRows))
	previousDisplay := make(map[string]string, len(historyRows))
	for _, row := range historyRows {
		history = append(history, naming.Assignment{
			NodeKey:      row.NodeKey,
			CountryCode:  row.CountryCode,
			Seq:          row.Seq,
			DisplayName:  row.DisplayName,
			OriginalName: row.OriginalName,
			Active:       row.Active,
		})
		historyMeta[geoSlotKey{nodeKey: row.NodeKey, country: row.CountryCode, seq: row.Seq}] = geoSlotMeta{
			dbBuild: row.DBBuild,
			source:  row.Source,
		}
		historyAliases[row.NodeKey] = naming.MergeAliases(historyAliases[row.NodeKey], row.Aliases, "")
		if row.Active && row.DisplayName != "" {
			previousDisplay[row.NodeKey] = row.DisplayName
		}
	}

	counters := make(map[string]int)
	for _, item := range resolved {
		country := naming.NormalizeCountryCode(item.country)
		if country == "" {
			continue
		}
		if _, ok := counters[country]; ok {
			continue
		}
		next, err := e.st.Geo().NextSeq(ctx, jobName, country)
		if err != nil {
			return result, fmt.Errorf("load geo counter %s: %w", country, err)
		}
		counters[country] = next
	}

	plan, err := naming.Plan(planNodes, history, counters, naming.Options{
		Template: e.cfg.Geo.Naming.Template,
		SeqWidth: e.cfg.Geo.Naming.SeqWidth,
	})
	if err != nil {
		return result, fmt.Errorf("plan geo names: %w", err)
	}
	result.Warnings = append(result.Warnings, plan.Warnings...)

	storePlan := make([]store.GeoAssignmentDetail, 0, len(plan.Assignments))
	for _, assignment := range plan.Assignments {
		row := store.GeoAssignmentDetail{
			GeoAssignment: store.GeoAssignment{
				NodeKey:      assignment.NodeKey,
				CountryCode:  assignment.CountryCode,
				Seq:          assignment.Seq,
				DisplayName:  assignment.DisplayName,
				OriginalName: assignment.OriginalName,
				Active:       assignment.Active,
			},
		}
		if item, ok := resolvedByKey[assignment.NodeKey]; ok && assignment.Active {
			row.DBBuild = item.dbBuild
			row.Source = item.source
		} else if meta, ok := historyMeta[geoSlotKey{
			nodeKey: assignment.NodeKey,
			country: assignment.CountryCode,
			seq:     assignment.Seq,
		}]; ok {
			row.DBBuild = meta.dbBuild
			row.Source = meta.source
		}
		if node, ok := nodeByKey[assignment.NodeKey]; ok {
			row.Server = node.Server
			row.Port = node.Port
		}
		row.Aliases = naming.MergeAliases(historyAliases[assignment.NodeKey],
			[]string{previousDisplay[assignment.NodeKey]}, assignment.DisplayName)
		row.LastRunID = geoRunIDFromContext(ctx)
		storePlan = append(storePlan, row)
	}

	if err := e.st.GeoAdmin().ReplacePlanDetails(ctx, jobName, storePlan); err != nil {
		return result, fmt.Errorf("persist geo assignments: %w", err)
	}
	for country, next := range plan.Counters {
		if next < 1 {
			continue
		}
		if err := e.st.Geo().SetNextSeq(ctx, jobName, country, next); err != nil {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("persist geo counter %s failed: %v", country, err))
		}
	}

	active := make(map[string]naming.Assignment, len(plan.Assignments))
	for _, assignment := range plan.Assignments {
		if assignment.Active {
			active[assignment.NodeKey] = assignment
		}
	}
	usedKeys := make(map[string]struct{}, len(active))
	for i := range result.Nodes {
		node := result.Nodes[i]
		key := geoStableKey(node)
		assignment, ok := active[key]
		if !ok {
			continue
		}
		if _, used := usedKeys[key]; used {
			continue
		}
		usedKeys[key] = struct{}{}
		if assignment.DisplayName == "" {
			continue
		}
		originalName := result.Nodes[i].OriginalName
		if originalName == "" {
			originalName = result.Nodes[i].Name
		}
		oldName := result.Nodes[i].Name
		result.Nodes[i].OriginalName = originalName
		result.Nodes[i].Name = assignment.DisplayName
		result.Nodes[i].Aliases = mergeGeoAliases(assignment.DisplayName,
			historyAliases[key],
			[]string{previousDisplay[key]},
			result.Nodes[i].Aliases,
			naming.Aliases(assignment.DisplayName, originalName, assignment.CountryCode))
		if oldName != assignment.DisplayName {
			result.Renamed++
		}
	}
	return result, nil
}

func (e *serviceGeoEnricher) missingDatabaseWarning() string {
	message := "geo database is unavailable; keeping the original node names"
	switch e.policy(e.cfg.Geo.OnMissing, "skip_rename") {
	case "fail_job":
		message = "geo database is unavailable; on_missing=fail_job requested, but the job continues with the original node names"
	}
	if e.log != nil {
		e.log.Warn("geo database unavailable", "policy", e.policy(e.cfg.Geo.OnMissing, "skip_rename"))
	}
	return message
}

func (e *serviceGeoEnricher) stalenessWarning() (bool, string) {
	if e.meta.BuildEpoch <= 0 {
		return false, ""
	}
	maxStaleness := e.cfg.Geo.MaxStaleness.Duration()
	if maxStaleness <= 0 {
		return false, ""
	}
	buildTime := time.Unix(e.meta.BuildEpoch, 0)
	age := time.Since(buildTime)
	if age <= maxStaleness {
		return false, ""
	}
	return true, fmt.Sprintf(
		"geo database build %s is older than %s (age %s); on_stale=%s",
		buildTime.UTC().Format(time.RFC3339), maxStaleness, age.Truncate(time.Hour),
		e.policy(e.cfg.Geo.OnStale, "warn"))
}

func (e *serviceGeoEnricher) policy(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func geoPreview(resolved []resolvedGeoNode) string {
	counts := make(map[string]int, len(resolved))
	for _, item := range resolved {
		counts[item.country]++
	}
	codes := make([]string, 0, len(counts))
	for code := range counts {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		parts = append(parts, fmt.Sprintf("%s=%d", code, counts[code]))
	}
	return fmt.Sprintf("geo preview: resolved %d nodes (%s); naming is disabled, names unchanged",
		len(resolved), strings.Join(parts, ", "))
}

func geoStableKey(node parser.ProxyNode) string {
	return naming.NodeIdentity{
		Type:         node.Type,
		Server:       node.Server,
		Port:         node.Port,
		UUID:         node.UUID,
		OriginalName: geoOriginalName(node),
	}.StableKey()
}

func geoOriginalName(node parser.ProxyNode) string {
	if strings.TrimSpace(node.OriginalName) != "" {
		return node.OriginalName
	}
	return node.Name
}

func geoIsIP(server string) bool {
	host := strings.TrimSpace(server)
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	_, err := netip.ParseAddr(strings.TrimRight(host, "."))
	return err == nil
}

func displayNodeName(node parser.ProxyNode) string {
	if node.OriginalName != "" {
		return node.OriginalName
	}
	return node.Name
}

func mergeGeoAliases(display string, groups ...[]string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 4)
	for _, group := range groups {
		for _, alias := range group {
			alias = strings.TrimSpace(alias)
			if alias == "" || alias == display {
				continue
			}
			if _, ok := seen[alias]; ok {
				continue
			}
			seen[alias] = struct{}{}
			out = append(out, alias)
		}
	}
	return out
}
