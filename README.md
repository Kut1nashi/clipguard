# clipguard

Zero-dependency, offline clipboard and pipeline secret redaction, reversible session restore, and Git pre-commit leak scanner written in pure Go.

[中文文档](README_CN.md) · MIT License

## Why clipguard?

When pasting logs, stack traces, `.env` snippets, or JSON payloads into LLMs or issue trackers, secrets leak easily. `clipguard` runs 100% locally with zero network calls and zero third-party dependencies:

- **Native cross-platform clipboard**: Direct Win32 `user32.dll` / `kernel32.dll` UTF-16LE access on Windows (with retry loop, no subprocess overhead), `pbcopy`/`pbpaste` on macOS, and `wl-clipboard`/`xclip`/`xsel` on Linux.
- **15+ high-confidence secret rules + optional PII**: PEM private keys, OpenAI, Anthropic, GitHub, AWS (`AKIA`/`ASIA` + `aws_secret_access_key`), Google API, Slack, Stripe, HuggingFace, JWT, HTTP `Authorization` headers, database/MQ connection strings, URL embedded passwords, and entropy-gated generic secrets. Optional `--pii` redacts emails, China mainland phone numbers, IPv4 addresses, and local user paths.
- **Low false-positive suppression**: Automatically ignores UUIDs, 40/64-char hex Git SHAs / SHA-256 digests, repeated mask strings, and common placeholders (`example`, `changeme`, `your_api_key_here`, `<REDACTED...>`).
- **Deterministic numbered placeholders**: The same secret always maps to the same placeholder (e.g. `<OPENAI_KEY_1>`) within a session, preserving debugging relationships across log lines.
- **JSON-aware mode (`--json-aware`)**: Redacts only JSON string values (never keys) and outputs valid, unescaped JSON (`SetEscapeHTML(false)`).
- **Reversible vault with TTL (`restore` / `purge`)**: Saves `<PLACEHOLDER> <-> original` maps locally with `0600` permissions and automatic TTL expiry (default `30m`). `purge` overwrites with random bytes before deleting.
- **Read-only scanner (`check`)**: Returns exit code `1` when secrets are detected, with line/column locations and masked previews. Ready for Git pre-commit hooks and CI.
- **Custom TOML rules (`--rules`)**: Pure stdlib parser for org-specific patterns and allowlists.

## Quick Start

### Download prebuilt binary

Download zero-dependency binaries for Windows (`amd64`/`arm64`), Linux (`amd64`), and macOS (`arm64`) from [GitHub Releases](https://github.com/Kut1nashi/clipguard/releases).

### Install via `go install` (Go 1.22+)

```bash
go install github.com/Kut1nashi/clipguard/cmd/clipguard@latest
```

### Build from source (Go 1.22+)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o clipguard ./cmd/clipguard
```

### Redact Clipboard & Restore Later

```bash
# 1. Read clipboard -> redact -> write back to clipboard, saving a 30m map
clipguard redact --clip --map ./session.clipguard.json --ttl 30m

# 2. Paste safely into an LLM, then copy the LLM's reply and restore locally
clipguard restore --clip --map ./session.clipguard.json

# 3. Overwrite and delete the mapping file when done
clipguard purge --map ./session.clipguard.json
```

### Pipeline & JSON-Aware Redaction

```bash
# Default command is redact
cat app.log | clipguard

# Preserve JSON syntax and key names
cat payload.json | clipguard --json-aware --stats-json

# Include optional PII rules
cat support.txt | clipguard --pii
```

### Git Pre-commit Hook

Add to `.git/hooks/pre-commit`:

```sh
#!/bin/sh
git diff --cached --name-only -z --diff-filter=ACM | xargs -0 -r clipguard check
```

## Custom Rules (`--rules`)

```toml
allowlist = ["corp_ALLOWED_PLACEHOLDER_000000"]

[[rules]]
id = "CORP_API_TOKEN"
pattern = "corp_[A-Za-z0-9_]{20,}"
group = 0
min_entropy = 0.0
```

## Security Notes

- `clipguard` never transmits data over the network.
- Mapping files contain plaintext secrets; keep them outside Git repositories and run `clipguard purge` when finished.
- Default mapping paths use your OS temp directory (`clipguard-session.json`) and expire automatically after `--ttl` (default `30m`).
- CI workflow template is provided at [ci/github-actions-ci.yml](ci/github-actions-ci.yml).

## License

[MIT License](LICENSE) — Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi)
