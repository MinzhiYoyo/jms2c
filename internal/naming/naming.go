// Package naming provides the pure naming core for geography-aware node
// names. It holds the static country table, flag and label rendering, stable
// node keys, persistent sequence allocation and display-name templates. It
// performs no network, database or filesystem I/O.
package naming

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const (
	// DefaultTemplate renders the default name, for example "🇯🇵 日本 JP 01".
	DefaultTemplate = "{flag} {name_zh} {code} {seq}"
	// DefaultSeqWidth pads sequence numbers to two digits.
	DefaultSeqWidth = 2
	// MaxDisplayNameRunes is the hard limit for a generated display name.
	MaxDisplayNameRunes = 80
)

// NodeIdentity is the stable part of a proxy node. Password and other
// credentials are deliberately absent so they can never enter a node key.
type NodeIdentity struct {
	Type         string
	Server       string
	Port         int
	UUID         string
	OriginalName string
}

// StableKey returns the first 16 hex characters of the SHA-256 of
// type, canonical server, port and identity. Identity prefers UUID and falls
// back to the original subscription name.
func (n NodeIdentity) StableKey() string {
	identity := strings.TrimSpace(n.UUID)
	if identity != "" {
		identity = strings.ToLower(identity)
	} else {
		identity = strings.TrimSpace(n.OriginalName)
	}
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(n.Type)) +
		"\x00" + CanonicalServer(n.Server) +
		"\x00" + strconv.Itoa(n.Port) +
		"\x00" + identity))
	return hex.EncodeToString(sum[:8])
}

// CanonicalServer normalizes a server host for stable keys: surrounding
// brackets and trailing dots are removed, IP addresses are normalized with
// netip (IPv4-mapped addresses are unmapped) and domains are lowercased.
func CanonicalServer(server string) string {
	trimmed := strings.TrimSpace(server)
	if len(trimmed) >= 2 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' {
		inner := trimmed[1 : len(trimmed)-1]
		if _, err := netip.ParseAddr(inner); err == nil {
			trimmed = inner
		}
	}
	trimmed = strings.TrimRight(trimmed, ".")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(trimmed)
}

// Node is one input to Plan: an identity plus its resolved country code.
// CountryCode may be an ISO alpha-2 code or one of the synthetic codes.
type Node struct {
	NodeIdentity
	CountryCode string
}

// Assignment is one persisted slot for a node. Active false keeps history
// after a deletion or a country change so the sequence is not reused.
type Assignment struct {
	NodeKey      string
	CountryCode  string
	Seq          int
	DisplayName  string
	OriginalName string
	Active       bool
}

// Options controls display-name generation.
type Options struct {
	// Template defaults to DefaultTemplate when empty.
	Template string
	// SeqWidth defaults to DefaultSeqWidth; values outside 1..6 are rejected.
	SeqWidth int
	// DisableFlags omits {flag}; used where emoji flags do not render.
	DisableFlags bool
}

func (o Options) withDefaults() Options {
	if o.Template == "" {
		o.Template = DefaultTemplate
	}
	if o.SeqWidth == 0 {
		o.SeqWidth = DefaultSeqWidth
	}
	return o
}

// PlanResult is a complete, deterministic mapping for the current node list.
// Assignments contains active rows plus historical inactive rows that must be
// persisted. Counters is the next sequence per country.
type PlanResult struct {
	Assignments []Assignment
	Counters    map[string]int
	Warnings    []string
}

// Allocator binds naming options. It keeps no mutable state; the counters are
// passed in and returned, so callers own persistence.
type Allocator struct {
	Options Options
}

// NewAllocator returns an allocator with defaults applied.
func NewAllocator(opts Options) *Allocator {
	return &Allocator{Options: opts.withDefaults()}
}

// Plan allocates stable sequence slots for nodes.
func (a *Allocator) Plan(nodes []Node, history []Assignment, counters map[string]int) (PlanResult, error) {
	return Plan(nodes, history, counters, a.Options)
}

// Plan computes display names and sequence slots without touching storage.
//
// Rules from the geo naming spec:
//   - an existing active slot with the same country keeps its sequence;
//   - a deleted node leaves a gap and reuses its old sequence when it returns;
//   - a country change closes the old row and allocates a new sequence;
//   - new nodes are allocated in (country, original name, server, port, key)
//     order;
//   - a country switches to three-digit sequences once its highest allocated
//     sequence reaches 100;
//   - duplicate display names get " #2", " #3", ...
func Plan(nodes []Node, history []Assignment, counters map[string]int, opts Options) (PlanResult, error) {
	opts = opts.withDefaults()
	if opts.SeqWidth < 1 || opts.SeqWidth > 6 {
		return PlanResult{}, fmt.Errorf("naming: seq width must be between 1 and 6, got %d", opts.SeqWidth)
	}
	template, err := CompileTemplate(opts.Template)
	if err != nil {
		return PlanResult{}, err
	}

	warnings := make([]string, 0)
	input, inputWarnings := prepareNodes(nodes)
	warnings = append(warnings, inputWarnings...)
	cleanHistory, historyByKey, historyMax, historyWarnings := prepareHistory(history)
	warnings = append(warnings, historyWarnings...)

	nextCounters := normalizeCounters(counters)
	state := newAllocState(historyMax)

	current := make([]Assignment, 0, len(input))
	pending := make([]planNode, 0)
	retained := make([]retainedNode, 0, len(input))

	for _, node := range input {
		row, active, ok := bestHistoryRow(historyByKey[node.key], node.country)
		if !ok {
			pending = append(pending, node)
			continue
		}
		retained = append(retained, retainedNode{planNode: node, row: row, active: active})
	}

	// Active slots win conflicts over stale inactive rows.
	sort.SliceStable(retained, func(i, j int) bool {
		if retained[i].active != retained[j].active {
			return retained[i].active
		}
		return retained[i].key < retained[j].key
	})
	for _, item := range retained {
		if state.isUsed(item.country, item.row.Seq) {
			warnings = append(warnings, fmt.Sprintf(
				"sequence %d for country %s is already claimed; node %q needs a new slot",
				item.row.Seq, item.country, item.key))
			pending = append(pending, item.planNode)
			continue
		}
		state.mark(item.country, item.row.Seq)
		current = append(current, Assignment{
			NodeKey:      item.key,
			CountryCode:  item.country,
			Seq:          item.row.Seq,
			OriginalName: item.node.OriginalName,
			Active:       true,
		})
	}

	sort.SliceStable(pending, func(i, j int) bool {
		return lessPlanNode(pending[i], pending[j])
	})
	for _, node := range pending {
		seq := state.take(node.country, nextCounters)
		current = append(current, Assignment{
			NodeKey:      node.key,
			CountryCode:  node.country,
			Seq:          seq,
			OriginalName: node.node.OriginalName,
			Active:       true,
		})
	}

	mergeCounters(nextCounters, historyMax)
	mergeCounters(nextCounters, state.next)

	widths := sequenceWidths(opts.SeqWidth, historyMax, nextCounters, current)

	sort.SliceStable(current, func(i, j int) bool {
		if current[i].CountryCode != current[j].CountryCode {
			return current[i].CountryCode < current[j].CountryCode
		}
		return current[i].Seq < current[j].Seq
	})

	usedNames := make(map[string]struct{}, len(current))
	for i := range current {
		width, ok := widths[current[i].CountryCode]
		if !ok {
			width = opts.SeqWidth
		}
		display := template.Render(TemplateData{
			CountryCode:  current[i].CountryCode,
			Seq:          current[i].Seq,
			SeqWidth:     width,
			OriginalName: current[i].OriginalName,
			DisableFlags: opts.DisableFlags,
		})
		if display == "" {
			display = cleanDisplayName(current[i].OriginalName)
			if display == "" {
				display = current[i].NodeKey
			}
			warnings = append(warnings, fmt.Sprintf(
				"empty display name for node %q; using %q", current[i].NodeKey, display))
		}
		final, renamed := uniqueDisplayName(display, usedNames)
		if renamed {
			warnings = append(warnings, fmt.Sprintf(
				"display name %q conflicts; node %q renamed to %q", display, current[i].NodeKey, final))
		}
		current[i].DisplayName = final
	}

	assignments := buildAssignments(current, cleanHistory)

	return PlanResult{
		Assignments: assignments,
		Counters:    nextCounters,
		Warnings:    warnings,
	}, nil
}

// Aliases returns unique match aliases for a renamed node: the old name, the
// country code and the Chinese country name. The display name itself is not
// repeated because Name is matched separately.
func Aliases(display, original, country string) []string {
	aliases := make([]string, 0, 3)
	seen := make(map[string]struct{}, 3)
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || value == display {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		aliases = append(aliases, value)
	}

	add(original)
	code := NormalizeCountryCode(country)
	switch {
	case isSpecialCode(code):
		add(CountryName(code))
	case code != "":
		add(code)
		add(CountryName(code))
	}
	return aliases
}

// TemplateData is the input for one rendered display name.
type TemplateData struct {
	CountryCode  string
	Seq          int
	SeqWidth     int
	OriginalName string
	DisableFlags bool
}

type templatePart struct {
	literal string
	field   string
}

// Template is a compiled display-name template. Compilation rejects unknown
// and unterminated placeholders; rendering never executes text/template.
type Template struct {
	parts []templatePart
}

// CompileTemplate parses one of the fixed placeholders: {flag}, {name_zh},
// {name_en}, {code}, {seq} and {original}.
func CompileTemplate(text string) (*Template, error) {
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("naming: template is empty")
	}
	parts := make([]templatePart, 0, 8)
	remaining := text
	for {
		open := strings.IndexByte(remaining, '{')
		if open < 0 {
			if remaining != "" {
				parts = append(parts, templatePart{literal: remaining})
			}
			break
		}
		if open > 0 {
			parts = append(parts, templatePart{literal: remaining[:open]})
		}
		closeOffset := strings.IndexByte(remaining[open+1:], '}')
		if closeOffset < 0 {
			return nil, fmt.Errorf("naming: unterminated placeholder in template %q", text)
		}
		closeIndex := open + 1 + closeOffset
		name := remaining[open+1 : closeIndex]
		if !isTemplateField(name) {
			return nil, fmt.Errorf("naming: unknown placeholder %q in template", "{"+name+"}")
		}
		parts = append(parts, templatePart{field: name})
		remaining = remaining[closeIndex+1:]
	}
	return &Template{parts: parts}, nil
}

// Render fills the template, collapses whitespace left by empty fields and
// truncates the result to MaxDisplayNameRunes.
func (t *Template) Render(data TemplateData) string {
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
	return cleanDisplayName(b.String())
}

func isTemplateField(name string) bool {
	switch name {
	case "flag", "name_zh", "name_en", "code", "seq", "original":
		return true
	}
	return false
}

func templateValue(field string, data TemplateData) string {
	switch field {
	case "flag":
		if data.DisableFlags {
			return ""
		}
		return Flag(data.CountryCode)
	case "name_zh":
		return CountryName(data.CountryCode)
	case "name_en":
		return CountryNameEn(data.CountryCode)
	case "code":
		return DisplayCode(data.CountryCode)
	case "seq":
		if data.Seq <= 0 {
			return ""
		}
		if data.SeqWidth <= 0 {
			return strconv.Itoa(data.Seq)
		}
		return fmt.Sprintf("%0*d", data.SeqWidth, data.Seq)
	case "original":
		return data.OriginalName
	}
	return ""
}

type planNode struct {
	key     string
	country string
	node    Node
}

type retainedNode struct {
	planNode
	row    Assignment
	active bool
}

func prepareNodes(nodes []Node) ([]planNode, []string) {
	warnings := make([]string, 0)
	out := make([]planNode, 0, len(nodes))
	seen := make(map[string]struct{}, len(nodes))
	for _, node := range nodes {
		key := node.StableKey()
		if _, ok := seen[key]; ok {
			warnings = append(warnings, fmt.Sprintf("duplicate node key %q skipped", key))
			continue
		}
		seen[key] = struct{}{}

		rawCountry := strings.TrimSpace(node.CountryCode)
		country := NormalizeCountryCode(rawCountry)
		if country == "" {
			if rawCountry != "" && !strings.EqualFold(rawCountry, "A1") {
				warnings = append(warnings, fmt.Sprintf(
					"unknown country code %q for node %q; using %s", rawCountry, key, CodeUnknown))
			}
			country = CodeUnknown
		}
		out = append(out, planNode{key: key, country: country, node: node})
	}
	return out, warnings
}

func prepareHistory(history []Assignment) ([]Assignment, map[string][]Assignment, map[string]int, []string) {
	warnings := make([]string, 0)
	clean := make([]Assignment, 0, len(history))
	byKey := make(map[string][]Assignment, len(history))
	maximum := make(map[string]int, len(history))

	for _, row := range history {
		key := strings.TrimSpace(row.NodeKey)
		if key == "" || row.Seq <= 0 {
			warnings = append(warnings, fmt.Sprintf(
				"invalid history row key=%q seq=%d skipped", row.NodeKey, row.Seq))
			continue
		}
		rawCountry := strings.TrimSpace(row.CountryCode)
		country := NormalizeCountryCode(rawCountry)
		if country == "" {
			if rawCountry != "" && !strings.EqualFold(rawCountry, "A1") {
				warnings = append(warnings, fmt.Sprintf(
					"unknown country code %q in history key %q; using %s", rawCountry, key, CodeUnknown))
			}
			country = CodeUnknown
		}
		row.NodeKey = key
		row.CountryCode = country
		clean = append(clean, row)
		byKey[key] = append(byKey[key], row)
		if row.Seq > maximum[country] {
			maximum[country] = row.Seq
		}
	}
	return clean, byKey, maximum, warnings
}

func normalizeCounters(counters map[string]int) map[string]int {
	out := make(map[string]int, len(counters))
	for code, next := range counters {
		country := NormalizeCountryCode(code)
		if country == "" {
			continue
		}
		if next < 1 {
			next = 1
		}
		if next > out[country] {
			out[country] = next
		}
	}
	return out
}

func bestHistoryRow(rows []Assignment, country string) (Assignment, bool, bool) {
	var best Assignment
	found := false
	active := false
	for _, row := range rows {
		if row.CountryCode != country {
			continue
		}
		if !found ||
			(row.Active && !active) ||
			(row.Active == active && row.Seq < best.Seq) {
			best = row
			active = row.Active
			found = true
		}
	}
	return best, active, found
}

func lessPlanNode(a, b planNode) bool {
	if a.country != b.country {
		return a.country < b.country
	}
	if a.node.OriginalName != b.node.OriginalName {
		return a.node.OriginalName < b.node.OriginalName
	}
	aServer := CanonicalServer(a.node.Server)
	bServer := CanonicalServer(b.node.Server)
	if aServer != bServer {
		return aServer < bServer
	}
	if a.node.Port != b.node.Port {
		return a.node.Port < b.node.Port
	}
	return a.key < b.key
}

type allocState struct {
	used    map[string]map[int]struct{}
	next    map[string]int
	history map[string]int
}

func newAllocState(historyMax map[string]int) *allocState {
	return &allocState{
		used:    make(map[string]map[int]struct{}),
		next:    make(map[string]int),
		history: historyMax,
	}
}

func (s *allocState) isUsed(country string, seq int) bool {
	slots, ok := s.used[country]
	if !ok {
		return false
	}
	_, ok = slots[seq]
	return ok
}

func (s *allocState) mark(country string, seq int) {
	slots, ok := s.used[country]
	if !ok {
		slots = make(map[int]struct{})
		s.used[country] = slots
	}
	slots[seq] = struct{}{}
}

// take allocates the next free sequence for a country. The base is the larger
// of the persisted counter and the historical maximum plus one, so a deleted
// slot is never handed to another node.
func (s *allocState) take(country string, counters map[string]int) int {
	seq, ok := s.next[country]
	if !ok {
		seq = counters[country]
		if seq < 1 {
			seq = 1
		}
		if s.history[country]+1 > seq {
			seq = s.history[country] + 1
		}
	}
	for s.isUsed(country, seq) {
		seq++
	}
	s.mark(country, seq)
	s.next[country] = seq + 1
	return seq
}

func mergeCounters(dst, src map[string]int) {
	for country, next := range src {
		if next > dst[country] {
			dst[country] = next
		}
	}
}

func sequenceWidths(base int, historyMax, counters map[string]int, current []Assignment) map[string]int {
	maxSeq := make(map[string]int, len(historyMax)+len(counters))
	for country, seq := range historyMax {
		maxSeq[country] = seq
	}
	for country, next := range counters {
		if next-1 > maxSeq[country] {
			maxSeq[country] = next - 1
		}
	}
	for _, row := range current {
		if row.Seq > maxSeq[row.CountryCode] {
			maxSeq[row.CountryCode] = row.Seq
		}
	}
	widths := make(map[string]int, len(maxSeq))
	for country, max := range maxSeq {
		widths[country] = sequenceWidth(base, max)
	}
	return widths
}

func sequenceWidth(base, maxSeq int) int {
	width := base
	if width < 1 {
		width = 1
	}
	threshold := 1
	for i := 0; i < width; i++ {
		threshold *= 10
	}
	for maxSeq >= threshold {
		width++
		threshold *= 10
	}
	return width
}

func buildAssignments(current []Assignment, history []Assignment) []Assignment {
	currentByKey := make(map[string]Assignment, len(current))
	seen := make(map[string]struct{}, len(current)+len(history))
	out := make([]Assignment, 0, len(current)+len(history))

	for _, row := range current {
		currentByKey[row.NodeKey] = row
		out = append(out, row)
		seen[assignmentKey(row)] = struct{}{}
	}
	for _, row := range history {
		if active, ok := currentByKey[row.NodeKey]; ok &&
			active.CountryCode == row.CountryCode &&
			active.Seq == row.Seq {
			continue
		}
		row.Active = false
		key := assignmentKey(row)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, row)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CountryCode != out[j].CountryCode {
			return out[i].CountryCode < out[j].CountryCode
		}
		if out[i].Seq != out[j].Seq {
			return out[i].Seq < out[j].Seq
		}
		if out[i].Active != out[j].Active {
			return out[i].Active
		}
		return out[i].NodeKey < out[j].NodeKey
	})
	return out
}

func assignmentKey(row Assignment) string {
	return row.NodeKey + "\x00" + row.CountryCode + "\x00" + strconv.Itoa(row.Seq)
}

func uniqueDisplayName(base string, used map[string]struct{}) (string, bool) {
	if _, ok := used[base]; !ok {
		used[base] = struct{}{}
		return base, false
	}
	for suffix := 2; ; suffix++ {
		tag := " #" + strconv.Itoa(suffix)
		candidate := truncateRunes(base, MaxDisplayNameRunes-len([]rune(tag))) + tag
		if _, ok := used[candidate]; !ok {
			used[candidate] = struct{}{}
			return candidate, true
		}
	}
}

func cleanDisplayName(value string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	return truncateRunes(cleaned, MaxDisplayNameRunes)
}

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}
