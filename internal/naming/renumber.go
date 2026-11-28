package naming

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// RenumberRow is one active assignment considered by Renumber. Only display
// state is carried; the persisted country and sequence stay authoritative.
type RenumberRow struct {
	NodeKey      string
	CountryCode  string
	Seq          int
	DisplayName  string
	OriginalName string
	Aliases      []string
}

// RenumberChange describes the old and new display state for one row.
// Affected is false when the row was outside the selected country scope;
// Changed reports whether sequence, display name or aliases differ.
type RenumberChange struct {
	NodeKey        string
	CountryCode    string
	OriginalName   string
	OldSeq         int
	NewSeq         int
	OldDisplayName string
	NewDisplayName string
	OldAliases     []string
	NewAliases     []string
	AliasesAdded   int
	Affected       bool
	Changed        bool
}

// RenumberConflict is a preview/apply warning such as a duplicate or empty
// display name. Duplicate names are resolved with a " #2" suffix and reported
// here so the UI can highlight them.
type RenumberConflict struct {
	NodeKey string
	Kind    string
	Message string
}

// RenumberResult is the deterministic outcome of a manual renumber pass.
// Counters holds the next sequence per affected country (new maximum + 1).
type RenumberResult struct {
	Changes   []RenumberChange
	Counters  map[string]int
	Warnings  []string
	Conflicts []RenumberConflict
}

// Renumber compresses active sequences for one country, or for every country
// when country is empty. Rows are ordered by their current sequence and then
// node key, and receive consecutive numbers starting at 1. The old display
// name is appended to aliases (deduplicated, capped at MaxAliases). The
// function is pure and idempotent.
func Renumber(rows []RenumberRow, country string, opts Options) (RenumberResult, error) {
	opts = opts.withDefaults()
	if opts.SeqWidth < 1 || opts.SeqWidth > 6 {
		return RenumberResult{}, fmt.Errorf("naming: seq width must be between 1 and 6, got %d", opts.SeqWidth)
	}
	template, err := CompileTemplate(opts.Template)
	if err != nil {
		return RenumberResult{}, err
	}

	scope := ""
	if strings.TrimSpace(country) != "" {
		scope = NormalizeCountryCode(country)
		if scope == "" {
			return RenumberResult{}, fmt.Errorf("naming: invalid renumber country %q", country)
		}
	}

	result := RenumberResult{
		Counters:  make(map[string]int),
		Warnings:  make([]string, 0),
		Conflicts: make([]RenumberConflict, 0),
	}
	prepared := make([]RenumberRow, 0, len(rows))
	seenKeys := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		key := strings.TrimSpace(row.NodeKey)
		if key == "" || row.Seq <= 0 {
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"invalid renumber row key=%q seq=%d skipped", row.NodeKey, row.Seq))
			continue
		}
		if _, ok := seenKeys[key]; ok {
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"duplicate renumber row key %q skipped", key))
			continue
		}
		seenKeys[key] = struct{}{}

		code := NormalizeCountryCode(row.CountryCode)
		if code == "" {
			code = CodeUnknown
		}
		row.NodeKey = key
		row.CountryCode = code
		row.DisplayName = strings.TrimSpace(row.DisplayName)
		row.Aliases = MergeAliases(row.Aliases, nil, row.DisplayName)
		prepared = append(prepared, row)
	}
	if len(prepared) == 0 {
		if scope != "" {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("country %s has no active assignments", scope))
		}
		return result, nil
	}

	inScope := func(code string) bool {
		return scope == "" || code == scope
	}
	counts := make(map[string]int)
	for _, row := range prepared {
		if inScope(row.CountryCode) {
			counts[row.CountryCode]++
		}
	}
	if scope != "" && counts[scope] == 0 {
		result.Warnings = append(result.Warnings,
			fmt.Sprintf("country %s has no active assignments", scope))
	}

	sort.SliceStable(prepared, func(i, j int) bool {
		if prepared[i].CountryCode != prepared[j].CountryCode {
			return prepared[i].CountryCode < prepared[j].CountryCode
		}
		if prepared[i].Seq != prepared[j].Seq {
			return prepared[i].Seq < prepared[j].Seq
		}
		return prepared[i].NodeKey < prepared[j].NodeKey
	})

	widths := make(map[string]int, len(counts))
	for code, count := range counts {
		widths[code] = sequenceWidth(opts.SeqWidth, count)
	}

	// Names of rows outside the selected country are fixed and must be
	// reserved before duplicate resolution starts.
	usedNames := make(map[string]struct{}, len(prepared))
	for _, row := range prepared {
		if inScope(row.CountryCode) {
			continue
		}
		name := row.DisplayName
		if name == "" {
			name = cleanDisplayName(row.OriginalName)
		}
		if name != "" {
			usedNames[name] = struct{}{}
		}
	}

	next := make(map[string]int, len(counts))
	changes := make([]RenumberChange, 0, len(prepared))
	for _, row := range prepared {
		change := RenumberChange{
			NodeKey:        row.NodeKey,
			CountryCode:    row.CountryCode,
			OriginalName:   row.OriginalName,
			OldSeq:         row.Seq,
			NewSeq:         row.Seq,
			OldDisplayName: row.DisplayName,
			NewDisplayName: row.DisplayName,
			OldAliases:     append([]string(nil), row.Aliases...),
			NewAliases:     append([]string(nil), row.Aliases...),
			Affected:       inScope(row.CountryCode),
		}
		if change.Affected {
			next[row.CountryCode]++
			change.NewSeq = next[row.CountryCode]

			width := widths[row.CountryCode]
			if width <= 0 {
				width = opts.SeqWidth
			}
			unlimited := template.renderUnlimited(TemplateData{
				CountryCode:  row.CountryCode,
				Seq:          change.NewSeq,
				SeqWidth:     width,
				OriginalName: row.OriginalName,
				DisableFlags: opts.DisableFlags,
			})
			base := cleanDisplayName(unlimited)
			if base == "" {
				base = cleanDisplayName(row.OriginalName)
				if base == "" {
					base = row.NodeKey
				}
				result.Conflicts = append(result.Conflicts, RenumberConflict{
					NodeKey: row.NodeKey,
					Kind:    "empty_display_name",
					Message: fmt.Sprintf("node %q renders an empty display name", row.NodeKey),
				})
			}
			if utf8.RuneCountInString(unlimited) > MaxDisplayNameRunes {
				result.Conflicts = append(result.Conflicts, RenumberConflict{
					NodeKey: row.NodeKey,
					Kind:    "name_too_long",
					Message: fmt.Sprintf("node %q display name exceeds %d runes and is truncated",
						row.NodeKey, MaxDisplayNameRunes),
				})
			}
			final, renamed := uniqueDisplayName(base, usedNames)
			if renamed {
				result.Conflicts = append(result.Conflicts, RenumberConflict{
					NodeKey: row.NodeKey,
					Kind:    "duplicate_display_name",
					Message: fmt.Sprintf("display name %q conflicts; node %q becomes %q",
						base, row.NodeKey, final),
				})
			}
			change.NewDisplayName = final
			change.NewAliases = MergeAliases(row.Aliases, []string{row.DisplayName}, final)
		}
		change.AliasesAdded = len(change.NewAliases) - len(change.OldAliases)
		change.Changed = change.NewSeq != change.OldSeq ||
			change.NewDisplayName != change.OldDisplayName ||
			change.AliasesAdded != 0 ||
			!equalAliases(change.OldAliases, change.NewAliases)
		changes = append(changes, change)
	}
	for code, count := range counts {
		result.Counters[code] = count + 1
	}

	sort.SliceStable(changes, func(i, j int) bool {
		if changes[i].CountryCode != changes[j].CountryCode {
			return changes[i].CountryCode < changes[j].CountryCode
		}
		if changes[i].NewSeq != changes[j].NewSeq {
			return changes[i].NewSeq < changes[j].NewSeq
		}
		return changes[i].NodeKey < changes[j].NodeKey
	})
	result.Changes = changes
	return result, nil
}

// RenderDisplayName compiles text and renders one display name. It is the
// exported counterpart used by read-only previews.
func RenderDisplayName(text string, data TemplateData) (string, error) {
	template, err := CompileTemplate(text)
	if err != nil {
		return "", err
	}
	return template.Render(data), nil
}

// SequenceWidthFor returns the display width for a country whose highest
// sequence is maxSeq. Widths wider than the configured base are used once a
// country reaches the next power of ten.
func SequenceWidthFor(base, maxSeq int) int {
	return sequenceWidth(base, maxSeq)
}

// UniquifyDisplayName appends " #2", " #3", ... until name is unused within
// the supplied set and records the final value. The bool reports a conflict.
func UniquifyDisplayName(base string, used map[string]struct{}) (string, bool) {
	return uniqueDisplayName(base, used)
}

// RenderUnlimited renders the template without cleaning or truncating. It is
// used by previews to report over-long names before they are trimmed.
func (t *Template) RenderUnlimited(data TemplateData) string {
	return t.renderUnlimited(data)
}

// CleanDisplayName removes control characters, collapses whitespace and
// truncates to MaxDisplayNameRunes. It is the public form used by previews
// when a template renders an empty value and the original name is the fallback.
func CleanDisplayName(value string) string {
	return cleanDisplayName(value)
}

// renderUnlimited renders a template without cleaning or truncation so the
// caller can report an over-long name before it is trimmed.
func (t *Template) renderUnlimited(data TemplateData) string {
	if t == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range t.parts {
		if part.field == "" {
			b.WriteString(part.literal)
			continue
		}
		b.WriteString(templateValue(part.field, data))
	}
	return b.String()
}

func equalAliases(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
