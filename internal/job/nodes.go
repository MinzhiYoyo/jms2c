package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"jms2c/internal/audit"
	"jms2c/internal/config"
	"jms2c/internal/geo"
	"jms2c/internal/naming"
	"jms2c/internal/parser"
	"jms2c/internal/store"
)

const (
	// maxNodeRawBytes is the per-node raw_line + raw_json limit from
	// never blocks publishing.
	maxNodeRawBytes = 16 << 10
)

// NodeGeo is the geo metadata persisted for one node.
type NodeGeo struct {
	CountryCode string
	Source      string
	ResolvedIP  string
	Multi       bool
	DBBuild     int64
	Seq         int
}

// NodeGeoResolver resolves display-safe geo metadata for the inventory. The
// runner treats every error as a warning and keeps the upstream names.
type NodeGeoResolver interface {
	ResolveNode(ctx context.Context, node parser.ProxyNode) (NodeGeo, error)
}

// NewServiceNodeGeoResolver adapts the geo service used by the enricher. It
// performs no naming; it only fills country/source/resolved IP/multi flags.
func NewServiceNodeGeoResolver(cfg *config.Config, svc *geo.Service, meta geo.Metadata) NodeGeoResolver {
	return &serviceNodeGeoResolver{cfg: cfg, svc: svc, meta: meta}
}

type serviceNodeGeoResolver struct {
	cfg  *config.Config
	svc  *geo.Service
	meta geo.Metadata
}

func (r *serviceNodeGeoResolver) ResolveNode(ctx context.Context, node parser.ProxyNode) (NodeGeo, error) {
	if r == nil || r.cfg == nil || !r.cfg.Geo.Enabled || r.svc == nil {
		return NodeGeo{}, nil
	}
	if !r.cfg.Geo.DNS.Enabled && !geoIsIP(node.Server) {
		return NodeGeo{
			CountryCode: naming.CodeUnresolved,
			Source:      geo.SourceUnresolved,
		}, nil
	}

	outcome, err := r.svc.Resolve(ctx, node.Server)
	if err != nil {
		return NodeGeo{}, err
	}
	country := naming.NormalizeCountryCode(outcome.CountryCode)
	if country == "" {
		country = naming.CodeUnknown
	}
	result := NodeGeo{
		CountryCode: country,
		Source:      outcome.Source,
		Multi:       outcome.Multi,
		DBBuild:     outcome.DBBuild,
	}
	if outcome.Address.IsValid() {
		result.ResolvedIP = outcome.Address.String()
	} else if geoIsIP(node.Server) {
		result.ResolvedIP = naming.CanonicalServer(node.Server)
	}
	if result.DBBuild <= 0 {
		result.DBBuild = r.meta.BuildEpoch
	}
	return result, nil
}

// R3 audit event names from the shared catalog.
const (
	auditTypeUpstreamFetch   = audit.EventJobUpstreamFetch
	auditTypeArtifactPublish = audit.EventJobArtifactPublish
)

// upstreamFetchAudit carries one subscription fetch to the audit writer.
type upstreamFetchAudit struct {
	JobName    string
	RunID      int64
	ServiceURL string
	Fetch      parser.SubscriptionFetch
	FetchErr   error
	Duration   time.Duration
	NodeCount  int
}

// artifactPublishAudit carries one artifact publish attempt to the audit
// writer. Converted bytes are stored as converted_ref on success only.
type artifactPublishAudit struct {
	JobName      string
	ArtifactSlug string
	RunID        int64
	Version      *store.ArtifactVersion
	Changed      bool
	Converted    []byte
	ArtifactPath string
	ContentType  string
	PublishErr   error
}

// recordUpstreamFetch writes one job.upstream_fetch audit row. Blob errors and
// size overflow are recorded as stored=false with storage_error and never fail
// the run. Failed fetches never store a body.
func recordUpstreamFetch(ctx context.Context, rec *audit.Recorder, logger *slog.Logger, data upstreamFetchAudit) error {
	if rec == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	host := upstreamHost(data.ServiceURL)
	status := data.Fetch.StatusCode
	bytes := data.Fetch.Bytes
	if bytes <= 0 && len(data.Fetch.Raw) > 0 {
		bytes = int64(len(data.Fetch.Raw))
	}
	nodeCount := data.NodeCount
	if nodeCount <= 0 {
		nodeCount = len(data.Fetch.Nodes)
	}

	e := audit.NewEntry(nil, "", "", "")
	e.SetType(auditTypeUpstreamFetch)
	e.SetSource("job")
	e.SetActor(nil, "system", "", "")
	e.SetTarget("job", data.JobName, data.JobName)
	e.SetBusiness("run_id", data.RunID)
	e.SetBusiness("job", data.JobName)
	e.SetBusiness("url", upstreamURL(data.ServiceURL))
	e.Method = "GET"
	e.Host = host
	e.SetBusiness("status_code", status)
	e.SetBusiness("bytes", bytes)
	e.SetBusiness("duration_ms", data.Duration.Milliseconds())
	e.SetBusiness("node_count", nodeCount)
	e.Finalize(status, bytes, data.Duration.Milliseconds())

	if data.FetchErr != nil {
		e.SetResult(audit.ResultFailure)
		e.SetReason(upstreamFailureReason(data.FetchErr))
		e.SetErrorMessage(sanitizeLog(data.FetchErr.Error()))
		return rec.WriteEntry(auditCtx, e)
	}

	e.SetResult(audit.ResultSuccess)
	rawRef, rawReason := storeUpstreamBlob(auditCtx, rec, logger, audit.CategoryUpstreamRaw,
		data.Fetch.ContentType, data.Fetch.Raw, "")
	e.SetBusiness("raw_ref", rawRef)
	if rawReason != "" {
		e.SetBusiness("storage_error", rawReason)
	}
	return rec.WriteEntry(auditCtx, e)
}

// recordArtifactPublish writes one job.artifact_publish row. Audit failures are
// warnings for the run and never change the publish result.
func recordArtifactPublish(ctx context.Context, rec *audit.Recorder, logger *slog.Logger, data artifactPublishAudit) error {
	if rec == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	e := audit.NewEntry(nil, "", "", "")
	e.SetType(auditTypeArtifactPublish)
	e.SetSource("job")
	e.SetActor(nil, "system", "", "")
	e.SetTarget("artifact", data.ArtifactSlug, data.JobName)
	e.SetBusiness("run_id", data.RunID)
	e.SetBusiness("job", data.JobName)
	e.SetBusiness("artifact_slug", data.ArtifactSlug)

	if data.PublishErr != nil {
		e.SetResult(audit.ResultFailure)
		e.SetReason("publish")
		e.SetErrorMessage(sanitizeLog(data.PublishErr.Error()))
		return rec.WriteEntry(auditCtx, e)
	}
	if data.Version == nil {
		e.SetResult(audit.ResultFailure)
		e.SetReason("publish")
		e.SetErrorMessage("missing artifact version")
		return rec.WriteEntry(auditCtx, e)
	}

	contentType := data.ContentType
	if strings.TrimSpace(contentType) == "" {
		contentType = "text/yaml; charset=utf-8"
	}
	ref, reason := storeUpstreamBlob(auditCtx, rec, logger, audit.CategoryUpstreamConverted,
		contentType, data.Converted, data.ArtifactPath)
	ref.ArtifactVersionID = data.Version.ID

	e.SetResult(audit.ResultSuccess)
	e.SetBusiness("version_id", data.Version.ID)
	e.SetBusiness("sha256", data.Version.SHA256)
	e.SetBusiness("size", data.Version.Size)
	e.SetBusiness("changed", data.Changed)
	e.SetBusiness("converted_ref", ref)
	if reason != "" {
		e.SetBusiness("storage_error", reason)
	}
	return rec.WriteEntry(auditCtx, e)
}

// upstreamURL keeps only scheme and host. Userinfo, path, query and fragment
// may all carry subscription tokens and are always dropped.
func upstreamURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

// storeUpstreamBlob writes a raw/converted body and falls back to a metadata
// reference when the blob store is disabled or returns an error. The returned
// reason is a machine-readable, non-sensitive hint for the audit row.
func storeUpstreamBlob(ctx context.Context, rec *audit.Recorder, logger *slog.Logger,
	category, contentType string, data []byte, sourcePath string) (audit.BlobRef, string) {
	bs := rec.BlobStore()
	if bs == nil {
		return fallbackBlobRef(contentType, data), "store_not_configured"
	}

	var (
		ref audit.BlobRef
		err error
	)
	if sourcePath != "" {
		ref, err = bs.StoreFile(ctx, category, contentType, sourcePath)
		if err != nil && len(data) > 0 {
			// The artifact file may have been cleaned or linked from an
			// unexpected location; store the in-memory YAML copy instead.
			if copyRef, copyErr := bs.StoreBlob(ctx, category, contentType, data); copyErr == nil {
				ref, err = copyRef, nil
			}
		}
	} else {
		ref, err = bs.StoreBlob(ctx, category, contentType, data)
	}
	if err != nil {
		if logger != nil {
			logger.Warn("store upstream audit blob failed", "category", category, "err", sanitizeLog(err.Error()))
		}
		return fallbackBlobRefFromSource(contentType, data, sourcePath), "store_error"
	}
	if ref.Stored {
		return ref, ""
	}
	switch {
	case !bs.Enabled():
		return ref, "disabled"
	case bs.Config().MaxBlobBytes > 0 && ref.Size > bs.Config().MaxBlobBytes:
		return ref, "too_large"
	case !bs.Config().StoreUpstreamBody:
		return ref, "category_disabled"
	default:
		return ref, "not_stored"
	}
}

func fallbackBlobRef(contentType string, data []byte) audit.BlobRef {
	sum := sha256.Sum256(data)
	return audit.BlobRef{
		Stored:      false,
		SHA256:      hex.EncodeToString(sum[:]),
		Size:        int64(len(data)),
		ContentType: contentType,
	}
}

func fallbackBlobRefFromSource(contentType string, data []byte, sourcePath string) audit.BlobRef {
	if len(data) == 0 && sourcePath != "" {
		if raw, err := os.ReadFile(sourcePath); err == nil {
			data = raw
		}
	}
	return fallbackBlobRef(contentType, data)
}

func upstreamFailureReason(err error) string {
	if err == nil {
		return ""
	}
	var httpErr *parser.SubscriptionHTTPError
	switch {
	case errors.As(err, &httpErr):
		return "http_status"
	case errors.Is(err, parser.ErrSubscriptionTooLarge):
		return "too_large"
	case errors.Is(err, parser.ErrSubscriptionDecode):
		return "decode"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	return "network"
}

// writeNodeInventory builds and persists the current snapshot. It runs after
// the artifact publish transaction; an error is only a warning for the run.
func (r *runner) writeNodeInventory(ctx context.Context, nodes []parser.ProxyNode, version *store.ArtifactVersion) ([]string, error) {
	if len(nodes) == 0 {
		return []string{"no nodes parsed; keeping the previous node inventory"}, nil
	}
	versionID := int64(0)
	if version != nil {
		versionID = version.ID
	}

	assignments, warnings := r.loadNodeAssignments(ctx)
	geoMeta, geoWarnings := r.resolveNodeGeo(ctx, nodes)
	warnings = append(warnings, geoWarnings...)

	snapshot, buildWarnings := buildNodeSnapshot(
		r.j.Name, r.j.Slug, r.runID, versionID, time.Now().Unix(),
		nodes, geoMeta, assignments)
	warnings = append(warnings, buildWarnings...)
	if len(snapshot.Nodes) == 0 {
		warnings = append(warnings, "no inventory rows; keeping the previous node inventory")
		return warnings, nil
	}

	result, err := r.m.st.JobNodes().UpsertSnapshot(ctx, snapshot)
	if err != nil {
		return warnings, err
	}
	r.logf("node inventory: upserted %d, removed %d", result.Upserted, result.Removed)
	for _, key := range result.DuplicateKeys {
		warnings = append(warnings, fmt.Sprintf("duplicate node key %q skipped", key))
	}
	return warnings, nil
}

func (r *runner) loadNodeAssignments(ctx context.Context) (map[string]store.GeoAssignmentDetail, []string) {
	if r.m.cfg == nil || !r.m.cfg.Geo.Naming.Enabled {
		return nil, nil
	}
	rows, err := r.m.st.GeoAdmin().ListAssignmentDetails(ctx, r.j.Name, true)
	if err != nil {
		return nil, []string{fmt.Sprintf("load geo assignments failed: %s", sanitizeLog(err.Error()))}
	}
	out := make(map[string]store.GeoAssignmentDetail, len(rows))
	for _, row := range rows {
		out[row.NodeKey] = row
	}
	return out, nil
}

func (r *runner) resolveNodeGeo(ctx context.Context, nodes []parser.ProxyNode) (map[string]NodeGeo, []string) {
	resolver := r.m.nodeGeoResolver()
	if resolver == nil || len(nodes) == 0 {
		return nil, nil
	}
	out := make(map[string]NodeGeo, len(nodes))
	failures := 0
	for _, node := range nodes {
		resolved, err := resolver.ResolveNode(ctx, node)
		if err != nil {
			failures++
			continue
		}
		out[geoStableKey(node)] = resolved
	}
	if failures > 0 {
		return out, []string{fmt.Sprintf("geo metadata failed for %d nodes; keeping partial metadata", failures)}
	}
	return out, nil
}

// buildNodeSnapshot converts parsed nodes into inventory rows. Unknown
// protocols are skipped, missing fields become unavailable, and duplicate keys
// keep the first node. The returned warnings never contain credentials.
func buildNodeSnapshot(jobName, artifactSlug string, runID, versionID, capturedAt int64,
	nodes []parser.ProxyNode, geoMeta map[string]NodeGeo,
	assignments map[string]store.GeoAssignmentDetail) (store.JobNodeSnapshot, []string) {
	snapshot := store.JobNodeSnapshot{
		JobName:      jobName,
		ArtifactSlug: artifactSlug,
		RunID:        runID,
		VersionID:    versionID,
		CapturedAt:   capturedAt,
	}
	warnings := make([]string, 0)
	seen := make(map[string]struct{}, len(nodes))

	for _, node := range nodes {
		typ := strings.ToLower(strings.TrimSpace(node.Type))
		if typ != "ss" && typ != "vmess" && typ != "vless" {
			warnings = append(warnings, fmt.Sprintf("unknown protocol %q skipped from inventory", node.Type))
			continue
		}
		key := geoStableKey(node)
		if _, ok := seen[key]; ok {
			warnings = append(warnings, fmt.Sprintf("duplicate node key %q skipped", key))
			continue
		}
		seen[key] = struct{}{}

		complete, fingerprint := nodeCredentialInfo(node)
		status := store.JobNodeStatusAvailable
		if !complete {
			status = store.JobNodeStatusUnavailable
		}

		name := strings.TrimSpace(node.Name)
		original := strings.TrimSpace(node.OriginalName)
		if original == "" {
			original = name
		}
		if name == "" {
			name = original
		}

		geoInfo := NodeGeo{}
		if geoMeta != nil {
			geoInfo = geoMeta[key]
		}
		if assignment, ok := assignments[key]; ok {
			if assignment.CountryCode != "" {
				geoInfo.CountryCode = assignment.CountryCode
			}
			if assignment.Source != "" {
				geoInfo.Source = assignment.Source
			}
			if assignment.DBBuild > 0 {
				geoInfo.DBBuild = assignment.DBBuild
			}
			if assignment.Seq > 0 {
				geoInfo.Seq = assignment.Seq
			}
			if name == "" && assignment.DisplayName != "" {
				name = assignment.DisplayName
			}
		}

		multi := geoInfo.Multi || geoInfo.CountryCode == naming.CodeMulti
		resolvedIP := geoInfo.ResolvedIP
		if resolvedIP == "" && geoIsIP(node.Server) {
			resolvedIP = naming.CanonicalServer(node.Server)
		}

		rawLine, rawJSON, truncated := limitNodeRaw(node.RawLine, node.RawJSON)
		if truncated {
			warnings = append(warnings,
				fmt.Sprintf("node %s raw content truncated to %d bytes", key, maxNodeRawBytes))
		}

		snapshot.Nodes = append(snapshot.Nodes, store.JobNode{
			NodeKey:               key,
			Name:                  name,
			OriginalName:          original,
			Type:                  typ,
			Server:                strings.TrimSpace(node.Server),
			Port:                  node.Port,
			Network:               node.Network,
			TLS:                   node.TLS,
			RawLine:               rawLine,
			RawJSON:               rawJSON,
			CredentialFingerprint: fingerprint,
			CredentialComplete:    complete,
			ResolvedIP:            resolvedIP,
			CountryCode:           geoInfo.CountryCode,
			CountrySource:         geoInfo.Source,
			MultiLocation:         multi,
			DBBuild:               geoInfo.DBBuild,
			Seq:                   geoInfo.Seq,
			Status:                status,
			FirstSeen:             capturedAt,
		})
	}
	return snapshot, warnings
}

// nodeCredentialInfo reports required-field completeness and a non-secret
// fingerprint. Passwords and UUIDs are hashed, never stored in the fingerprint
// column in plaintext.
func nodeCredentialInfo(node parser.ProxyNode) (bool, string) {
	typ := strings.ToLower(strings.TrimSpace(node.Type))
	server := strings.TrimSpace(node.Server)
	if server == "" || node.Port < 1 || node.Port > 65535 {
		return false, credentialFingerprint(typ, node)
	}

	material := ""
	switch typ {
	case "ss":
		if strings.TrimSpace(node.Cipher) == "" || node.Password == "" {
			return false, credentialFingerprint(typ, node)
		}
		material = node.Cipher + "\x00" + node.Password
	case "vmess":
		if strings.TrimSpace(node.UUID) == "" {
			return false, credentialFingerprint(typ, node)
		}
		material = strings.ToLower(strings.TrimSpace(node.UUID)) + "\x00" + fmt.Sprintf("%d", node.AlterID)
	case "vless":
		if strings.TrimSpace(node.UUID) == "" {
			return false, credentialFingerprint(typ, node)
		}
		material = strings.ToLower(strings.TrimSpace(node.UUID))
	default:
		return false, ""
	}
	if material == "" {
		return false, ""
	}
	sum := sha256.Sum256([]byte(typ + "\x00" + material))
	return true, hex.EncodeToString(sum[:8])
}

func credentialFingerprint(typ string, node parser.ProxyNode) string {
	material := ""
	switch typ {
	case "ss":
		if node.Cipher != "" || node.Password != "" {
			material = node.Cipher + "\x00" + node.Password
		}
	case "vmess":
		if node.UUID != "" {
			material = strings.ToLower(strings.TrimSpace(node.UUID)) + "\x00" + fmt.Sprintf("%d", node.AlterID)
		}
	case "vless":
		if node.UUID != "" {
			material = strings.ToLower(strings.TrimSpace(node.UUID))
		}
	}
	if material == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(typ + "\x00" + material))
	return hex.EncodeToString(sum[:8])
}

// limitNodeRaw keeps at most maxNodeRawBytes across raw_line and raw_json. The
// original line is preserved first because it is enough to re-parse SS links.
func limitNodeRaw(rawLine, rawJSON string) (string, string, bool) {
	if len(rawLine)+len(rawJSON) <= maxNodeRawBytes {
		return rawLine, rawJSON, false
	}
	line := truncateRawText(rawLine, maxNodeRawBytes)
	remaining := maxNodeRawBytes - len(line)
	json := truncateRawText(rawJSON, remaining)
	return line, json, true
}

func truncateRawText(value string, limit int) string {
	if limit <= 0 || value == "" {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	return strings.ToValidUTF8(value[:limit], "")
}
