package naming

import (
	"encoding/json"
	"strings"
)

// MaxAliases is the number of historical display names kept per node. Older
// names fall out so aliases_json cannot grow without bound.
const MaxAliases = 8

// MergeAliases appends historical display names to an existing alias list.
// Values are trimmed, empty values and the current display name are skipped,
// duplicates are ignored and only the most recent MaxAliases entries survive.
// Passing no additions returns a normalized copy of existing, so repeated
// renumber operations are idempotent.
func MergeAliases(existing, additions []string, display string) []string {
	display = strings.TrimSpace(display)
	out := make([]string, 0, len(existing)+len(additions))
	seen := make(map[string]struct{}, len(existing)+len(additions))
	for _, alias := range existing {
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
	for _, alias := range additions {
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
	if len(out) > MaxAliases {
		out = out[len(out)-MaxAliases:]
	}
	return out
}

// EncodeAliases serializes aliases for geo_assignments.aliases_json. A nil or
// empty list is stored as "[]" rather than "null".
func EncodeAliases(aliases []string) (string, error) {
	normalized := MergeAliases(aliases, nil, "")
	if normalized == nil {
		normalized = []string{}
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// DecodeAliases reads aliases_json. An empty string is treated as an empty
// list; malformed JSON is reported so callers can surface corruption instead
// of silently dropping historical names.
func DecodeAliases(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var aliases []string
	if err := json.Unmarshal([]byte(raw), &aliases); err != nil {
		return nil, err
	}
	return MergeAliases(aliases, nil, ""), nil
}
