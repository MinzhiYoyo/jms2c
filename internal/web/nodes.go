package web

import (
	"context"
	"log/slog"
	"sort"
	"strings"

	"jms2c/internal/geo"
	"jms2c/internal/naming"
	"jms2c/internal/store"
)

// nodeInventoryLimit is the maximum number of node rows rendered on an
// queried to tell the page whether the list was truncated.
const nodeInventoryLimit = 200

const nodeInventoryQueryLimit = nodeInventoryLimit + 1

// nodeRowView is the display-only projection of store.JobNodeView. It
// deliberately has no port, raw_line, raw_json or credential fields so a
// template can never render them.
type nodeRowView struct {
	Name         string
	OriginalName string
	ShowOriginal bool

	CountryFlag     string
	CountryName     string
	CountryCode     string
	ShowCountryCode bool
	CountryTitle    string

	Type         string
	Network      string
	TLS          bool
	Server       string
	ResolvedIP   string
	StatusLabel  string
	StatusTone   string
	FirstSeen    int64
	LastSeen     int64
	JobName      string
	ArtifactSlug string
}

// nodeInventoryView carries one page-level node list plus its empty state.
type nodeInventoryView struct {
	Rows         []nodeRowView
	Jobs         []string
	SelectedJob  string
	ShowJob      bool
	ShowArtifact bool
	Truncated    bool
	Limit        int

	EmptyTitle string
	EmptyText  string
}

// adminNodeInventory builds the /admin node card. selected is the nodes_job
// query value: empty defaults to the first configured job, "all" shows every
// job, and an unknown value falls back to the first job.
func (s *Server) adminNodeInventory(ctx context.Context, selected string) nodeInventoryView {
	jobs := s.deps.Jobs.JobNames()
	view := nodeInventoryView{
		Jobs:       jobs,
		ShowJob:    len(jobs) > 1,
		Limit:      nodeInventoryLimit,
		EmptyTitle: "暂无节点清单",
		EmptyText:  "等待一次成功的上游运行；节点状态只表示上游提供情况与字段完整性，不代表网络连通性。",
	}
	if len(jobs) == 0 {
		return view
	}

	selected = strings.TrimSpace(selected)
	if selected == "" {
		selected = jobs[0]
	}
	if selected != "all" && !nodeJobConfigured(jobs, selected) {
		selected = jobs[0]
	}
	view.SelectedJob = selected

	repo := s.deps.Store.JobNodes()
	var (
		rows []store.JobNodeView
		err  error
	)
	if selected == "all" {
		view.ShowJob = true
		rows, err = repo.ListSafe(ctx, store.JobNodeFilter{
			JobNames: jobs,
			Limit:    nodeInventoryQueryLimit,
		})
	} else {
		rows, err = repo.ListSafeByJob(ctx, selected, false, nodeInventoryQueryLimit)
	}
	if err != nil {
		s.deps.Log.Error("list admin job nodes", slog.String("job", selected), slog.Any("error", err))
		return view
	}
	if len(rows) > nodeInventoryLimit {
		view.Truncated = true
		rows = rows[:nodeInventoryLimit]
	}
	view.Rows = make([]nodeRowView, 0, len(rows))
	for _, row := range rows {
		view.Rows = append(view.Rows, newNodeRowView(row))
	}
	return view
}

// accountNodeInventory builds the read-only /account node card. Rows are
// grouped by artifact order and keep the safe artifact slug column when more
// than one artifact exists; the job column is always hidden. The artifact
// §5.3 / §7.3.
func (s *Server) accountNodeInventory(ctx context.Context, links []accountLinkView) nodeInventoryView {
	view := nodeInventoryView{
		Limit:      nodeInventoryLimit,
		EmptyTitle: "暂无节点清单",
		EmptyText:  "等待管理员完成一次成功的上游运行；清单只读，不包含端口与凭据。",
	}

	slugs := make([]string, 0, len(links))
	index := make(map[string]int, len(links))
	for _, link := range links {
		// A configured artifact without a published version has no visible
		// subscription URL, so it must not count as a second product column.
		if link.Artifact.CurrentVersionID == nil {
			continue
		}
		slug := strings.TrimSpace(link.Artifact.Slug)
		if slug == "" {
			continue
		}
		if _, ok := index[slug]; ok {
			continue
		}
		index[slug] = len(slugs)
		slugs = append(slugs, slug)
	}
	// One task/artifact keeps the compact column set; the artifact column is
	// only useful when there is more than one artifact to distinguish.
	view.ShowArtifact = len(slugs) > 1
	if len(slugs) == 0 {
		return view
	}

	rows, err := s.deps.Store.JobNodes().ListSafe(ctx, store.JobNodeFilter{
		ArtifactSlugs: slugs,
		Limit:         nodeInventoryQueryLimit,
	})
	if err != nil {
		s.deps.Log.Error("list account job nodes", slog.Any("error", err))
		return view
	}
	if len(rows) > nodeInventoryLimit {
		view.Truncated = true
		rows = rows[:nodeInventoryLimit]
	}
	sort.SliceStable(rows, func(i, j int) bool {
		left, leftOK := index[rows[i].ArtifactSlug]
		right, rightOK := index[rows[j].ArtifactSlug]
		if !leftOK {
			left = len(index)
		}
		if !rightOK {
			right = len(index)
		}
		return left < right
	})
	view.Rows = make([]nodeRowView, 0, len(rows))
	for _, row := range rows {
		view.Rows = append(view.Rows, newNodeRowView(row))
	}
	return view
}

// newNodeRowView maps the safe repository view to page strings. Node values
// are treated as untrusted text and escaped by html/template.
func newNodeRowView(node store.JobNodeView) nodeRowView {
	name := strings.TrimSpace(node.DisplayName())
	original := strings.TrimSpace(node.OriginalName)
	showOriginal := node.ShowOriginalName()

	countryName := naming.CountryName(node.CountryCode)
	flag := naming.Flag(node.CountryCode)
	if node.MultiLocation {
		countryName = naming.LabelMulti
		flag = naming.Flag(naming.CodeMulti)
	}
	if countryName == "" {
		countryName = naming.LabelUnknown
		if flag == "" {
			flag = naming.Flag(naming.CodeUnknown)
		}
	}

	statusLabel, statusTone := nodeStatus(node.Status)
	countryCode := naming.DisplayCode(node.CountryCode)
	if node.MultiLocation || countryCode == naming.DisplayCodeNone {
		countryCode = ""
	}

	return nodeRowView{
		Name:            nodeText(name),
		OriginalName:    nodeText(original),
		ShowOriginal:    showOriginal,
		CountryFlag:     flag,
		CountryName:     nodeText(countryName),
		CountryCode:     nodeText(countryCode),
		ShowCountryCode: countryCode != "",
		CountryTitle:    "来源：" + nodeCountrySource(node.CountrySource),
		Type:            nodeText(strings.TrimSpace(node.Type)),
		Network:         strings.TrimSpace(node.Network),
		TLS:             node.TLS,
		Server:          nodeText(strings.TrimSpace(node.Server)),
		ResolvedIP:      nodeResolvedIP(node),
		StatusLabel:     statusLabel,
		StatusTone:      statusTone,
		FirstSeen:       node.FirstSeen,
		LastSeen:        node.LastSeen,
		JobName:         nodeText(strings.TrimSpace(node.JobName)),
		ArtifactSlug:    nodeText(strings.TrimSpace(node.ArtifactSlug)),
	}
}

// nodeResolvedIP is only shown as a second line when it differs from the
// server value, so literal-IP nodes do not repeat themselves.
func nodeResolvedIP(node store.JobNodeView) string {
	server := strings.TrimSpace(node.Server)
	resolved := strings.TrimSpace(node.ResolvedIP)
	if resolved == "" || resolved == server {
		return ""
	}
	return resolved
}

func nodeStatus(status string) (string, string) {
	switch status {
	case store.JobNodeStatusAvailable:
		return "可用", "success"
	case store.JobNodeStatusUnavailable:
		return "不可用", "warning"
	case store.JobNodeStatusRemoved:
		return "已移除", "neutral"
	case store.JobNodeStatusDisabled:
		return "已停用", "neutral"
	default:
		return nodeText(status), "neutral"
	}
}

func nodeCountrySource(source string) string {
	switch strings.TrimSpace(source) {
	case geo.SourceDBIP:
		return "DB-IP"
	case geo.SourceGeoLite2:
		return "GeoLite2"
	case geo.SourceOnline:
		return "在线查询"
	case geo.SourcePrivate:
		return "内网地址"
	case geo.SourceUnresolved:
		return "解析失败"
	case geo.SourceUnknown, "":
		return "来源未知"
	default:
		return source
	}
}

func nodeJobConfigured(jobs []string, name string) bool {
	for _, job := range jobs {
		if job == name {
			return true
		}
	}
	return false
}

func nodeText(value string) string {
	if strings.TrimSpace(value) == "" {
		return "—"
	}
	return value
}
