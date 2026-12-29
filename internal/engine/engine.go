package engine

import (
	"fmt"
	"sort"
	"strings"
)

// Options configures a redaction/detection Engine.
type Options struct {
	EnablePII   bool
	JSONAware   bool // Auto-detect and preserve JSON structure when valid.
	CustomRules []Rule
	Allowlist   []string
}

// Stats summarizes redaction hits per rule ID.
type Stats struct {
	Total   int            `json:"total"`
	Unique  int            `json:"unique"`
	ByRule  map[string]int `json:"by_rule"`
	JSONOut bool           `json:"json_aware"`
}

// Finding represents a single read-only check hit.
type Finding struct {
	RuleID  string `json:"rule_id"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Preview string `json:"preview"`
}

// Engine executes secret detection, deterministic redaction, and mapping tracking.
type Engine struct {
	rules     []Rule
	allowlist []string
	jsonAware bool

	valToPlaceholder map[string]string
	placeholderToVal map[string]string
	ruleCounters     map[string]int
	ruleHits         map[string]int
	totalHits        int
}

// New constructs an Engine with built-in rules plus optional custom/PII rules.
func New(opts Options) *Engine {
	rules := make([]Rule, 0, len(BuiltinRules())+len(opts.CustomRules)+4)
	// Custom rules run first so organization-specific tokens take priority.
	rules = append(rules, opts.CustomRules...)
	rules = append(rules, BuiltinRules()...)
	if opts.EnablePII {
		rules = append(rules, PIIRules()...)
	}
	return &Engine{
		rules:            rules,
		allowlist:        opts.Allowlist,
		jsonAware:        opts.JSONAware,
		valToPlaceholder: make(map[string]string),
		placeholderToVal: make(map[string]string),
		ruleCounters:     make(map[string]int),
		ruleHits:         make(map[string]int),
	}
}

// Redact returns redacted text and updated stats.
func (e *Engine) Redact(input string) (string, Stats) {
	jsonUsed := false
	var out string
	if e.jsonAware {
		if jOut, ok := e.redactJSON(input); ok {
			out = jOut
			jsonUsed = true
		} else {
			out = e.redactPlain(input)
		}
	} else {
		out = e.redactPlain(input)
	}
	return out, e.Stats(jsonUsed)
}

// Stats returns a snapshot of hit counts collected so far.
func (e *Engine) Stats(jsonUsed bool) Stats {
	byRule := make(map[string]int, len(e.ruleHits))
	for k, v := range e.ruleHits {
		byRule[k] = v
	}
	return Stats{
		Total:   e.totalHits,
		Unique:  len(e.placeholderToVal),
		ByRule:  byRule,
		JSONOut: jsonUsed,
	}
}

// Mapping returns a copy of <PLACEHOLDER> -> original value mappings.
func (e *Engine) Mapping() map[string]string {
	out := make(map[string]string, len(e.placeholderToVal))
	for k, v := range e.placeholderToVal {
		out[k] = v
	}
	return out
}

func (e *Engine) placeholderFor(ruleID, value string) string {
	if existing, ok := e.valToPlaceholder[value]; ok {
		e.ruleHits[ruleID]++
		e.totalHits++
		return existing
	}
	e.ruleCounters[ruleID]++
	ph := fmt.Sprintf("<%s_%d>", ruleID, e.ruleCounters[ruleID])
	e.valToPlaceholder[value] = ph
	e.placeholderToVal[ph] = value
	e.ruleHits[ruleID]++
	e.totalHits++
	return ph
}

func (e *Engine) shouldAccept(rule Rule, value string) bool {
	if value == "" {
		return false
	}
	if rePlaceholder.MatchString(value) {
		return false
	}
	if rule.MinLength > 0 && len(value) < rule.MinLength {
		return false
	}
	if rule.MinEntropy > 0 && ShannonEntropy(value) < rule.MinEntropy {
		return false
	}
	if !rule.AllowLowRatio && isFalsePositive(value, rule.SuppressHex, e.allowlist) {
		return false
	}
	return true
}

func (e *Engine) redactPlain(input string) string {
	out := input
	for _, rule := range e.rules {
		matches := rule.Regex.FindAllStringSubmatchIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		var b strings.Builder
		b.Grow(len(out))
		cursor := 0
		changed := false
		for _, m := range matches {
			gStartIdx := rule.Group * 2
			if gStartIdx+1 >= len(m) || m[gStartIdx] < 0 {
				continue
			}
			s, end := m[gStartIdx], m[gStartIdx+1]
			if s < cursor {
				continue
			}
			val := out[s:end]
			if !e.shouldAccept(rule, val) {
				continue
			}
			ph := e.placeholderFor(rule.ID, val)
			b.WriteString(out[cursor:s])
			b.WriteString(ph)
			cursor = end
			changed = true
		}
		if changed {
			b.WriteString(out[cursor:])
			out = b.String()
		}
	}
	return out
}

// Check scans input without mutating it and returns all findings with line/column locations.
func (e *Engine) Check(input string) []Finding {
	type span struct {
		start  int
		end    int
		ruleID string
		val    string
	}
	var spans []span
	for _, rule := range e.rules {
		matches := rule.Regex.FindAllStringSubmatchIndex(input, -1)
		for _, m := range matches {
			gStartIdx := rule.Group * 2
			if gStartIdx+1 >= len(m) || m[gStartIdx] < 0 {
				continue
			}
			s, end := m[gStartIdx], m[gStartIdx+1]
			val := input[s:end]
			if !e.shouldAccept(rule, val) {
				continue
			}
			overlaps := false
			for _, ex := range spans {
				if s < ex.end && end > ex.start {
					overlaps = true
					break
				}
			}
			if overlaps {
				continue
			}
			spans = append(spans, span{start: s, end: end, ruleID: rule.ID, val: val})
		}
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})

	findings := make([]Finding, 0, len(spans))
	for _, sp := range spans {
		line, col := byteOffsetToLineCol(input, sp.start)
		findings = append(findings, Finding{
			RuleID:  sp.ruleID,
			Line:    line,
			Column:  col,
			Preview: MaskPreview(sp.val),
		})
	}
	return findings
}

func byteOffsetToLineCol(s string, offset int) (int, int) {
	line := 1
	col := 1
	if offset > len(s) {
		offset = len(s)
	}
	for i := 0; i < offset; i++ {
		if s[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}
