package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Kut1nashi/clipguard/internal/clipboard"
	"github.com/Kut1nashi/clipguard/internal/engine"
	"github.com/Kut1nashi/clipguard/internal/vault"
)

// Version is overridden at build time with -ldflags if desired.
var Version = "0.1.0"

// Deps injects IO streams and the clipboard backend for testability.
type Deps struct {
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	Clipboard clipboard.Clipboard
}

// Run dispatches clipguard CLI arguments and returns a process exit code.
func Run(args []string, deps Deps) int {
	if deps.Stdin == nil {
		deps.Stdin = os.Stdin
	}
	if deps.Stdout == nil {
		deps.Stdout = os.Stdout
	}
	if deps.Stderr == nil {
		deps.Stderr = os.Stderr
	}

	if len(args) == 0 {
		return runRedact(nil, deps)
	}

	switch args[0] {
	case "redact":
		return runRedact(args[1:], deps)
	case "restore":
		return runRestore(args[1:], deps)
	case "check":
		return runCheck(args[1:], deps)
	case "purge":
		return runPurge(args[1:], deps)
	case "version", "-v", "--version":
		fmt.Fprintf(deps.Stdout, "clipguard %s\n", Version)
		return 0
	case "help", "-h", "--help":
		printHelp(deps.Stdout)
		return 0
	default:
		// If the first argument is a flag (e.g., `clipguard --clip`), default to redact.
		if strings.HasPrefix(args[0], "-") {
			return runRedact(args, deps)
		}
		fmt.Fprintf(deps.Stderr, "clipguard: unknown command %q\n\n", args[0])
		printHelp(deps.Stderr)
		return 2
	}
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, `clipguard - offline secret redaction, reversible restore, and leak scanner

Usage:
  clipguard [redact] [flags]        Redact secrets (default command)
  clipguard restore [flags]         Restore placeholders from a session map
  clipguard check [flags] [file...] Scan read-only; exit 1 if secrets are found
  clipguard purge [flags]           Overwrite and delete a session mapping file
  clipguard version                 Print version information
  clipguard help                    Show this help message

Redact flags:
  --clip             Read from and write back to the system clipboard
  --in <file>        Read input from file instead of stdin
  --out <file>       Write output to file instead of stdout
  --pii              Also redact PII (email, CN phone, IPv4, local user paths)
  --json-aware       Preserve JSON structure and keys when input is valid JSON
  --map <file>       Save reversible placeholder map to file (0600, TTL-guarded)
  --ttl <duration>   Session map TTL (default: 30m)
  --rules <file>     Load custom TOML rules and allowlist
  --quiet            Suppress summary output on stderr
  --stats-json       Emit redaction statistics as JSON on stderr

Restore flags:
  --clip             Read from and write restored text back to clipboard
  --in <file>        Read input from file instead of stdin
  --out <file>       Write output to file instead of stdout
  --map <file>       Session mapping file (default: temp clipguard-session.json)
  --quiet            Suppress summary output on stderr

Check flags:
  --clip             Scan system clipboard text
  --pii              Also flag PII items
  --rules <file>     Load custom TOML rules and allowlist
  --json             Output findings as JSON
  --quiet            Suppress per-finding lines (exit code only)

Purge flags:
  --map <file>       Session mapping file to overwrite and delete
  --clear-session    Alias for purging the default temp session file
`)
}

func buildEngine(enablePII, jsonAware bool, rulesPath string) (*engine.Engine, error) {
	opts := engine.Options{
		EnablePII: enablePII,
		JSONAware: jsonAware,
	}
	if rulesPath != "" {
		cfg, err := engine.LoadCustomTOML(rulesPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load rules %s: %w", rulesPath, err)
		}
		opts.CustomRules = cfg.Rules
		opts.Allowlist = cfg.Allowlist
	}
	return engine.New(opts), nil
}

func readInput(useClip bool, inPath string, deps Deps) (string, error) {
	if useClip {
		if deps.Clipboard == nil {
			return "", clipboard.ErrUnavailable
		}
		return deps.Clipboard.ReadText()
	}
	if inPath != "" {
		b, err := os.ReadFile(inPath)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	b, err := io.ReadAll(deps.Stdin)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func writeOutput(text string, useClip bool, outPath string, deps Deps) error {
	if useClip {
		if deps.Clipboard == nil {
			return clipboard.ErrUnavailable
		}
		return deps.Clipboard.WriteText(text)
	}
	if outPath != "" {
		return os.WriteFile(outPath, []byte(text), 0o600)
	}
	_, err := io.WriteString(deps.Stdout, text)
	return err
}

func runRedact(args []string, deps Deps) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)

	useClip := fs.Bool("clip", false, "Read/write system clipboard")
	inPath := fs.String("in", "", "Input file path")
	outPath := fs.String("out", "", "Output file path")
	enablePII := fs.Bool("pii", false, "Enable PII redaction")
	jsonAware := fs.Bool("json-aware", false, "Preserve valid JSON structure")
	mapPath := fs.String("map", "", "Save reversible mapping table to file")
	ttl := fs.Duration("ttl", vault.DefaultTTL, "TTL for saved mapping table")
	rulesPath := fs.String("rules", "", "Custom TOML rules file")
	quiet := fs.Bool("quiet", false, "Suppress stderr summary")
	statsJSON := fs.Bool("stats-json", false, "Print stats JSON to stderr")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	eng, err := buildEngine(*enablePII, *jsonAware, *rulesPath)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: %v\n", err)
		return 2
	}

	input, err := readInput(*useClip, *inPath, deps)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: read failed: %v\n", err)
		return 1
	}

	redacted, stats := eng.Redact(input)

	if *mapPath != "" && stats.Unique > 0 {
		if err := vault.Save(*mapPath, eng.Mapping(), *ttl); err != nil {
			fmt.Fprintf(deps.Stderr, "clipguard: save map failed: %v\n", err)
			return 1
		}
	}

	if err := writeOutput(redacted, *useClip, *outPath, deps); err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: write failed: %v\n", err)
		return 1
	}

	if *statsJSON {
		b, _ := json.Marshal(stats)
		fmt.Fprintf(deps.Stderr, "%s\n", string(b))
	} else if !*quiet && (*useClip || *outPath != "" || *mapPath != "") {
		fmt.Fprintf(deps.Stderr, "clipguard: redacted %d hit(s) (%d unique)%s\n",
			stats.Total, stats.Unique, formatRuleSummary(stats.ByRule))
		if *mapPath != "" && stats.Unique > 0 {
			fmt.Fprintf(deps.Stderr, "clipguard: mapping saved to %s (ttl %s)\n", *mapPath, ttl.String())
		}
	}
	return 0
}

func formatRuleSummary(byRule map[string]int) string {
	if len(byRule) == 0 {
		return ""
	}
	keys := make([]string, 0, len(byRule))
	for k := range byRule {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, byRule[k]))
	}
	return " [" + strings.Join(parts, ", ") + "]"
}

func runRestore(args []string, deps Deps) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)

	useClip := fs.Bool("clip", false, "Read/write system clipboard")
	inPath := fs.String("in", "", "Input file path")
	outPath := fs.String("out", "", "Output file path")
	mapPath := fs.String("map", "", "Mapping file path")
	quiet := fs.Bool("quiet", false, "Suppress stderr summary")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	targetMap := *mapPath
	if targetMap == "" {
		targetMap = vault.DefaultMapPath()
	}

	sess, err := vault.Load(targetMap)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: load map failed: %v\n", err)
		return 1
	}

	input, err := readInput(*useClip, *inPath, deps)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: read failed: %v\n", err)
		return 1
	}

	restored, count := vault.Restore(input, sess.Mappings)
	if err := writeOutput(restored, *useClip, *outPath, deps); err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: write failed: %v\n", err)
		return 1
	}

	if !*quiet && (*useClip || *outPath != "") {
		fmt.Fprintf(deps.Stderr, "clipguard: restored %d placeholder(s)\n", count)
	}
	return 0
}

type checkReportItem struct {
	Source   string           `json:"source"`
	Findings []engine.Finding `json:"findings"`
}

func runCheck(args []string, deps Deps) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)

	useClip := fs.Bool("clip", false, "Scan clipboard")
	enablePII := fs.Bool("pii", false, "Enable PII detection")
	rulesPath := fs.String("rules", "", "Custom TOML rules file")
	jsonOut := fs.Bool("json", false, "Output findings as JSON")
	quiet := fs.Bool("quiet", false, "Suppress per-finding output")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	eng, err := buildEngine(*enablePII, false, *rulesPath)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: %v\n", err)
		return 2
	}

	type target struct {
		name string
		data string
	}
	var targets []target

	files := fs.Args()
	if *useClip {
		if deps.Clipboard == nil {
			fmt.Fprintf(deps.Stderr, "clipguard: %v\n", clipboard.ErrUnavailable)
			return 2
		}
		txt, err := deps.Clipboard.ReadText()
		if err != nil {
			fmt.Fprintf(deps.Stderr, "clipguard: clipboard read failed: %v\n", err)
			return 2
		}
		targets = append(targets, target{name: "<clipboard>", data: txt})
	} else if len(files) > 0 {
		for _, fp := range files {
			b, err := os.ReadFile(fp)
			if err != nil {
				fmt.Fprintf(deps.Stderr, "clipguard: read %s failed: %v\n", fp, err)
				return 2
			}
			targets = append(targets, target{name: fp, data: string(b)})
		}
	} else {
		b, err := io.ReadAll(deps.Stdin)
		if err != nil {
			fmt.Fprintf(deps.Stderr, "clipguard: read stdin failed: %v\n", err)
			return 2
		}
		targets = append(targets, target{name: "<stdin>", data: string(b)})
	}

	var report []checkReportItem
	total := 0
	for _, t := range targets {
		findings := eng.Check(t.data)
		if len(findings) > 0 {
			total += len(findings)
			report = append(report, checkReportItem{Source: t.name, Findings: findings})
			if !*quiet && !*jsonOut {
				for _, f := range findings {
					fmt.Fprintf(deps.Stderr, "%s:%d:%d: %s (%s)\n", t.name, f.Line, f.Column, f.RuleID, f.Preview)
				}
			}
		}
	}

	if *jsonOut {
		if report == nil {
			report = []checkReportItem{}
		}
		b, _ := json.MarshalIndent(report, "", "  ")
		fmt.Fprintf(deps.Stdout, "%s\n", string(b))
	}

	if total > 0 {
		return 1
	}
	return 0
}

func runPurge(args []string, deps Deps) int {
	fs := flag.NewFlagSet("purge", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)

	mapPath := fs.String("map", "", "Mapping file path to purge")
	_ = fs.Bool("clear-session", false, "Clear default temporary session file")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	target := *mapPath
	if target == "" {
		target = vault.DefaultMapPath()
	}

	if err := vault.Purge(target); err != nil {
		fmt.Fprintf(deps.Stderr, "clipguard: purge failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(deps.Stderr, "clipguard: purged %s\n", target)
	return 0
}
