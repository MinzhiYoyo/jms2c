package mail

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Node diff payload helpers are retained for job compatibility. R3 removed the
// node_diff template and artifact_updated no longer renders a node section; a
// caller may still build these fields without affecting the R3 template.

const (
	defaultNodeDiffMaxListed = 10
	maxNodeDiffNameBytes     = 128
)

// NodeDiffView is the sanitized, list-limited form of a node diff. Counts keep
// the real totals even when only the first MaxListed names are shown.
type NodeDiffView struct {
	Added        []string
	Removed      []string
	AddedCount   int
	RemovedCount int
	AddedMore    int
	RemovedMore  int
}

// NewNodeDiffView sanitizes names and limits each side to maxListed entries.
func NewNodeDiffView(added, removed []string, maxListed int) NodeDiffView {
	if maxListed <= 0 {
		maxListed = defaultNodeDiffMaxListed
	}
	if maxListed > 50 {
		maxListed = 50
	}
	added = sanitizeNodeDiffList(added)
	removed = sanitizeNodeDiffList(removed)
	view := NodeDiffView{
		AddedCount:   len(added),
		RemovedCount: len(removed),
	}
	if len(added) > maxListed {
		view.AddedMore = len(added) - maxListed
		added = added[:maxListed]
	}
	if len(removed) > maxListed {
		view.RemovedMore = len(removed) - maxListed
		removed = removed[:maxListed]
	}
	view.Added = added
	view.Removed = removed
	return view
}

// Text renders the plain-text node section. It contains no URLs or attributes.
func (v NodeDiffView) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "节点变化：新增 %d，移除 %d", v.AddedCount, v.RemovedCount)
	if len(v.Added) > 0 {
		b.WriteString("\n新增：")
		b.WriteString(strings.Join(v.Added, "、"))
		if v.AddedMore > 0 {
			fmt.Fprintf(&b, " 等 %d 个", v.AddedMore)
		}
	}
	if len(v.Removed) > 0 {
		b.WriteString("\n移除：")
		b.WriteString(strings.Join(v.Removed, "、"))
		if v.RemovedMore > 0 {
			fmt.Fprintf(&b, " 等 %d 个", v.RemovedMore)
		}
	}
	return b.String()
}

// NodeDiffPayload returns the artifact_updated payload fields some older job
// code still attaches. The R3 artifact_updated template ignores them.
func NodeDiffPayload(added, removed []string, maxListed int) map[string]any {
	view := NewNodeDiffView(added, removed, maxListed)
	return map[string]any{
		"node_diff_available": true,
		"node_diff_text":      view.Text(),
		"node_added_count":    view.AddedCount,
		"node_removed_count":  view.RemovedCount,
		"node_added":          view.Added,
		"node_removed":        view.Removed,
		"node_added_more":     view.AddedMore,
		"node_removed_more":   view.RemovedMore,
	}
}

func sanitizeNodeDiffList(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if clean := sanitizeNodeDiffName(name); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func sanitizeNodeDiffName(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	spacePending := false
	for _, r := range raw {
		switch {
		case unicode.IsSpace(r):
			if b.Len() > 0 {
				spacePending = true
			}
			continue
		case unicode.IsControl(r), isNodeDiffBidiControl(r), r == '\uFEFF':
			continue
		}
		if spacePending {
			b.WriteByte(' ')
			spacePending = false
		}
		b.WriteRune(r)
	}
	return truncateNodeDiffName(b.String(), maxNodeDiffNameBytes)
}

func isNodeDiffBidiControl(r rune) bool {
	switch r {
	case '\u061C', '\u200B', '\u200C', '\u200E', '\u200F',
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2060', '\u2066', '\u2067', '\u2068', '\u2069':
		return true
	}
	return false
}

func truncateNodeDiffName(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
