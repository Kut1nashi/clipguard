package engine

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// CustomConfig holds user-supplied rules and allowlist entries parsed from TOML.
type CustomConfig struct {
	Rules     []Rule
	Allowlist []string
}

type rawRule struct {
	id         string
	pattern    string
	group      int
	minEntropy float64
	minLength  int
}

// LoadCustomTOML parses a lightweight subset of TOML supporting:
//   - allowlist = ["...", "..."]
//   - [[rules]] tables with id, pattern, group, min_entropy, min_length
func LoadCustomTOML(path string) (CustomConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return CustomConfig{}, err
	}
	defer f.Close()

	var cfg CustomConfig
	var current *rawRule
	flush := func() error {
		if current == nil {
			return nil
		}
		if current.id == "" {
			return fmt.Errorf("custom rule missing id")
		}
		if current.pattern == "" {
			return fmt.Errorf("custom rule %q missing pattern", current.id)
		}
		re, err := regexp.Compile(current.pattern)
		if err != nil {
			return fmt.Errorf("custom rule %q invalid regex: %w", current.id, err)
		}
		if current.group < 0 || current.group > re.NumSubexp() {
			return fmt.Errorf("custom rule %q group %d out of range [0,%d]", current.id, current.group, re.NumSubexp())
		}
		cfg.Rules = append(cfg.Rules, Rule{
			ID:          strings.ToUpper(current.id),
			Regex:       re,
			Group:       current.group,
			MinEntropy:  current.minEntropy,
			MinLength:   current.minLength,
			SuppressHex: false,
		})
		current = nil
		return nil
	}

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(stripTOMLComment(scanner.Text()))
		if line == "" {
			continue
		}
		if line == "[[rules]]" {
			if err := flush(); err != nil {
				return CustomConfig{}, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			current = &rawRule{}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if err := flush(); err != nil {
				return CustomConfig{}, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return CustomConfig{}, fmt.Errorf("%s:%d: invalid TOML syntax: %q", path, lineNo, line)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		if current == nil {
			if key == "allowlist" {
				items, err := parseTOMLStringArray(val)
				if err != nil {
					return CustomConfig{}, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				cfg.Allowlist = append(cfg.Allowlist, items...)
			}
			continue
		}

		switch key {
		case "id":
			s, err := parseTOMLString(val)
			if err != nil {
				return CustomConfig{}, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			current.id = s
		case "pattern":
			s, err := parseTOMLString(val)
			if err != nil {
				return CustomConfig{}, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			current.pattern = s
		case "group":
			n, err := strconv.Atoi(val)
			if err != nil {
				return CustomConfig{}, fmt.Errorf("%s:%d: invalid group: %w", path, lineNo, err)
			}
			current.group = n
		case "min_entropy":
			n, err := strconv.ParseFloat(val, 64)
			if err != nil {
				return CustomConfig{}, fmt.Errorf("%s:%d: invalid min_entropy: %w", path, lineNo, err)
			}
			current.minEntropy = n
		case "min_length":
			n, err := strconv.Atoi(val)
			if err != nil {
				return CustomConfig{}, fmt.Errorf("%s:%d: invalid min_length: %w", path, lineNo, err)
			}
			current.minLength = n
		}
	}
	if err := scanner.Err(); err != nil {
		return CustomConfig{}, err
	}
	if err := flush(); err != nil {
		return CustomConfig{}, err
	}
	return cfg, nil
}

func stripTOMLComment(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '#' && !inDouble && !inSingle {
			return line[:i]
		}
	}
	return line
}

func parseTOMLString(s string) (string, error) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strconv.Unquote(s)
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], nil
	}
	return "", fmt.Errorf("expected quoted string, got %q", s)
}

func parseTOMLStringArray(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected array, got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	var buf strings.Builder
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			buf.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			buf.WriteByte(c)
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			buf.WriteByte(c)
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			buf.WriteByte(c)
			continue
		}
		if c == ',' && !inDouble && !inSingle {
			item := strings.TrimSpace(buf.String())
			if item != "" {
				parsed, err := parseTOMLString(item)
				if err != nil {
					return nil, err
				}
				out = append(out, parsed)
			}
			buf.Reset()
			continue
		}
		buf.WriteByte(c)
	}
	if item := strings.TrimSpace(buf.String()); item != "" {
		parsed, err := parseTOMLString(item)
		if err != nil {
			return nil, err
		}
		out = append(out, parsed)
	}
	return out, nil
}
