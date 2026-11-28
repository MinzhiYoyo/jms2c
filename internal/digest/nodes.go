// Package digest builds node-name summaries, node diffs and the weekly digest.
package digest

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"jms2c/internal/store"
)

const (
	// NodeSummaryFormat is the only node_names_json format understood by diff.
	NodeSummaryFormat   = 1
	MaxNodeSummaryBytes = 512 << 10
	// MaxNodeNameBytes caps one normalized node name.
	MaxNodeNameBytes = 128
	// DefaultMaxNodes matches mail.node_diff.max_nodes.
	DefaultMaxNodes = 2000
)

// NodeDiff is the set difference between the previous and current summary.
// Added and Removed are ordered like the summaries they came from.
type NodeDiff struct {
	Available    bool
	Added        []string
	Removed      []string
	AddedCount   int
	RemovedCount int
}

// BuildNodeSummary normalizes and deduplicates rendered node names. The count
// is always the real node count; names may be shorter when limits apply.
func BuildNodeSummary(names []string, maxNodes int) store.NodeNamesSummary {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxNodes
	}
	summary := store.NodeNamesSummary{
		Format: NodeSummaryFormat,
		Count:  len(names),
		Names:  []string{},
	}

	seen := make(map[string]struct{}, len(names))
	for i, raw := range names {
		if i >= maxNodes {
			summary.Truncated = true
			break
		}
		name := NormalizeNodeName(raw)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		summary.Names = append(summary.Names, name)
	}
	if len(summary.Names) > maxNodes {
		summary.Names = summary.Names[:maxNodes]
		summary.Truncated = true
	}

	summary.Names, summary.Truncated = fitNodeSummary(summary.Count, summary.Truncated, summary.Names)
	return summary
}

// NormalizeNodeName removes control and bidi characters, collapses whitespace,
// keeps Unicode letters and emoji, and truncates to MaxNodeNameBytes without
// splitting a UTF-8 sequence.
func NormalizeNodeName(raw string) string {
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
		case unicode.IsControl(r), isBidiControl(r), r == '\uFEFF':
			continue
		}
		if spacePending {
			b.WriteByte(' ')
			spacePending = false
		}
		b.WriteRune(r)
	}
	return truncateUTF8Bytes(b.String(), MaxNodeNameBytes)
}

// isBidiControl lists the formatting characters that can visually reorder
// surrounding text. Other format characters such as ZWJ (U+200D) are kept so
// emoji sequences stay intact.
func isBidiControl(r rune) bool {
	switch r {
	case '\u061C', '\u200B', '\u200C', '\u200E', '\u200F',
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2060', '\u2066', '\u2067', '\u2068', '\u2069':
		return true
	}
	return false
}

func truncateUTF8Bytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// fitNodeSummary enforces the 512 KiB JSON cap by dropping names from the end.
func fitNodeSummary(count int, truncated bool, names []string) ([]string, bool) {
	// Reserve the longer "truncated":true spelling so a summary that fits with
	// false cannot become one byte too large after the flag flips.
	prefix := fmt.Sprintf(`{"format":%d,"count":%d,"truncated":true,"names":[`,
		NodeSummaryFormat, count)
	budget := MaxNodeSummaryBytes - len(prefix) - len(`]}`)
	total := 0
	kept := 0
	for _, name := range names {
		encoded, err := json.Marshal(name)
		if err != nil {
			break
		}
		cost := len(encoded)
		if kept > 0 {
			cost++ // comma
		}
		if total+cost > budget {
			truncated = true
			break
		}
		total += cost
		kept++
	}
	if kept < len(names) {
		names = names[:kept]
		truncated = true
	}
	return names, truncated
}

// MarshalNodeSummary encodes the summary exactly once so callers do not need
// to reimplement the JSON shape.
func MarshalNodeSummary(summary store.NodeNamesSummary) (string, error) {
	if summary.Names == nil {
		summary.Names = []string{}
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// DiffNodeSummaries compares two summaries as sets. Diff is unavailable when
// either side is missing, truncated, not format 1, or the current list is empty
func DiffNodeSummaries(previous, current *store.NodeNamesSummary) NodeDiff {
	diff := NodeDiff{Added: []string{}, Removed: []string{}}
	if previous == nil || current == nil {
		return diff
	}
	if previous.Format != NodeSummaryFormat || current.Format != NodeSummaryFormat {
		return diff
	}
	if previous.Truncated || current.Truncated {
		return diff
	}
	if len(previous.Names) == 0 || len(current.Names) == 0 {
		return diff
	}

	oldSet := make(map[string]struct{}, len(previous.Names))
	for _, name := range previous.Names {
		oldSet[name] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(current.Names))
	for _, name := range current.Names {
		newSet[name] = struct{}{}
	}

	for _, name := range current.Names {
		if _, ok := oldSet[name]; !ok {
			diff.Added = append(diff.Added, name)
		}
	}
	for _, name := range previous.Names {
		if _, ok := newSet[name]; !ok {
			diff.Removed = append(diff.Removed, name)
		}
	}
	diff.AddedCount = len(diff.Added)
	diff.RemovedCount = len(diff.Removed)
	diff.Available = true
	return diff
}
