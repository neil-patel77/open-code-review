# Security Assurance Case

This document provides a security assurance case for Open Code Review (OCR), justifying that security requirements are met through secure design principles and countermeasures against common implementation weaknesses.

## Threat Model

### System Description

OCR is a CLI tool that:

1. Reads git diff output from a local repository.
2. Sends code diffs to a configured LLM provider (OpenAI, Anthropic, etc.) via HTTPS.
3. Receives review comments from the LLM and presents them to the user.
4. Optionally serves a local web viewer for browsing review session history.

### Actors

| Actor | Trust Level |
|-------|-------------|
| Local user | Trusted — invokes the CLI with full control over configuration |
| LLM provider API | Semi-trusted — responses are validated before use |
| Git repository | Semi-trusted — diffs may contain adversarial content |
| Network | Untrusted — all communication uses TLS |
| Web browser (viewer) | Untrusted — may be exploited via DNS rebinding |

### Trust Boundaries

```
┌──────────────────────────────────────────────────┐
│  User Machine (Trusted Zone)                     │
│                                                  │
│  ┌──────────┐    ┌──────────┐    ┌────────────┐  │
│  │ Git Repo │───▶│ OCR CLI  │───▶│ Local File │  │
│  │ (diffs)  │    │ (core)   │    │  (output)  │  │
│  └──────────┘    └────┬─────┘    └────────────┘  │
│        Trust ────────▶│◀──────── Trust            │
│        Boundary 1     │         Boundary 3        │
│                       │                           │
│                  ┌────┴─────┐                     │
│                  │  Viewer  │◀── Trust Boundary 4  │
│                  │ (HTTP)   │    (Browser access)  │
│                  └──────────┘                     │
└───────────────────────┼───────────────────────────┘
           Trust ──────▶│◀────── Boundary 2
                        │
              ┌─────────┴──────────┐
              │  LLM Provider API  │
              │  (HTTPS only)      │
              └────────────────────┘
```

1. **Git → CLI**: Diff content may contain crafted payloads. Parsed with strict format validation.
2. **CLI → LLM API**: API keys transmitted over HTTPS only. Responses validated before use.
3. **CLI → Local output**: File writes constrained to the working directory.
4. **Browser → Viewer**: Host-header allowlist enforces access control; blocks DNS rebinding.

### Threat Summary

| ID | Threat | Boundary | Mitigation |
|----|--------|----------|------------|
| T1 | Command injection via crafted diff content | 1 | All external commands are `git` only, with hardcoded subcommands; no shell expansion; `--end-of-options` used to prevent flag injection |
| T2 | API key leakage | 2 | Keys may come from env vars, `api_key_cmd`/`auth_token_cmd`, or the user config file (see Credential sources). Never logged, written to review output files, or transmitted beyond the configured LLM endpoint |
| T3 | Path traversal via LLM-suggested file paths | 3 | `pathutil.WithinBase()` validates all file paths against the repository root, both before and after symlink resolution |
| T4 | DNS rebinding against local viewer | 4 | Host-header allowlist rejects requests from non-loopback origins; configurable via `OCR_VIEWER_ALLOWED_HOSTS` |
| T5 | Man-in-the-middle on API communication | 2 | Go's `net/http` enforces TLS 1.2+ with full certificate verification by default; `InsecureSkipVerify` is never set |
| T6 | Malicious LLM response | 2 | JSON schema validation on response structure; line number bounds checking against actual diff ranges |
| T7 | Dependency vulnerabilities | All | `govulncheck` runs in CI; Dependabot monitors for updates; `go.sum` provides integrity verification |
| T8 | Secrets or PII in review output, session files, or telemetry | 1, 3 | **Partial, best effort.** `internal/redact` masks credential and PII *shapes* it recognises on the main output paths. It does not catch every secret, the request sent to the LLM provider is not masked, and a session file is **not** a sanitised copy of the review. See "Review content at rest and on display" |

### Credential sources

API keys are never hardcoded in the binary. They may be supplied at runtime from:

1. Environment variables (`OCR_LLM_TOKEN`, provider-specific variables such as `ANTHROPIC_API_KEY`). Env-only use is supported: a complete `OCR_LLM_*` or Claude Code `ANTHROPIC_*` environment needs no config file.
2. A credential command (`api_key_cmd` / `auth_token_cmd`) whose stdout is the secret. The command string may be stored in config; the secret itself is not.
3. Optional persistence in the user config file (`~/.opencodereview/config.json`) as `api_key` or `auth_token`. `ocr config set` and interactive provider setup write this file in plaintext; `saveConfig` (`cmd/opencodereview/provider_cmd.go`) creates new config files with mode `0600` and tightens existing config files to `0600` before persisting credentials.

`ocr config set` masks `api_key`/`auth_token` when echoing the value. Sensitive request headers are redacted in raw logs. Keys are not written to review output files.

### Review content at rest and on display

Repository content (diffs, full-file scans, model prompts and responses, tool output) can contain credentials or personal data. `internal/redact` masks the shapes it recognises on these paths: terminal, JSON and SARIF output, progress and error messages, session JSONL files (and the HTML export built from them), the analysis report, and telemetry error text and string attributes.

**This is a masking floor, not a security boundary.** Do not rely on it to keep secrets out of anything.

#### What is masked

- Values next to a credential name (`password: x`, `DB_PASSWORD=x`, `client_secret`), URL credentials, and `Authorization`/`Bearer`/`Basic` values.
- In messages only (not in source snippets): `Cookie` and `Set-Cookie` values, `curl -u user:pass`, and flags such as `--password x`. In source a flag is just text, so `// use --password to log in` is left alone, and a `curl -u` line in a snippet is not masked.
- Well-known token formats (GitHub, GitLab, Slack, AWS, Google, Stripe-style, npm, JWT) and PEM private keys.
- A value introduced in a sentence, in messages only. The singular noun (credential, password, secret, token, API key, access key, private key) must be followed directly by `is`, `was`, `to`, `of`, `=` or `:`, as in "the credential is <value>" or "api key = <value>", and the value must have a credential's shape (a digit, a typical symbol, or several capitals).
- Email addresses, US SSNs and Luhn-valid card numbers.
- In session files, the arguments of tool calls are decoded and masked field by field at every depth.

Logs and messages are masked more aggressively than source code, where over-masking would damage suggestions. In source snippets, unquoted values are masked only in env-file lines (capital names, no spaces around `=`) and YAML-style lines, so an unquoted `password = value` in code is left as written.

#### What is not masked

- **The request sent to the LLM provider.** The model sees the real code, so source and prompts, including any secret in the diff, go to the provider unmasked.
- **A session file.** It stores the full prompts, model responses and tool output. It is masked only for the shapes above, so any credential the model repeats without one of those cues is on disk in clear. Treat session files, and the HTML export built from them, as sensitive.
- **Raw LLM logging (`OCR_RAW_LOGGING=1`).** It writes the unmasked request and response bodies to `raw/*.jsonl` (files `0600`, directory `0700`; headers are redacted, bodies are not). Do not enable it on a machine whose disk is shared or backed up.
- The analysis `observations.jsonl`, comment `path`, `category` and `severity`, and output from configuration commands.
- Some progress, error and telemetry call sites are not routed through the mask. `OCR_CONTENT_LOGGING` has no consumer today; if it is wired up it must go through `redact`.

#### Known misses (measured, and recorded as expected-unmasked in `internal/redact/free_text_test.go`)

- Azure SAS signatures (`?sig=...`) and Hugging Face tokens (`hf_...`), which have no name or prefix the masker knows.
- A bracketed key (`cfg["api_key"] = "..."`), and a key written with look-alike Unicode letters.
- A value that comes before its noun ("<value> is the password"), or that appears with no context at all.
- A noun and its value with other words between them ("the credential for admin is <value>"), a plural noun ("credentials: <value>"), a verb in parentheses ("The credential (is <value>)"), and a number under a generic name such as `value` or `key`.
- High-entropy strings of any kind that are not introduced by one of the cues above.

**Over-masking cost.** A value introduced by one of the cues must look like a credential, so an ordinary identifier with a digit, a symbol or several capitals in that exact position ("the token is <CamelCaseIdentifier>") can be masked in a message too. Narrowing the rule removed the cases found in review, but it cannot remove all of them.

#### Properties of the mask

- It is one-way: no original is kept and nothing can be un-masked.
- It still reveals things. Prose keeps a type marker (`[REDACTED:secret]`), and **code fields keep their length** (one `*` per character, so SARIF regions and diff alignment stay valid). A masked 6-character code is therefore visibly 6 characters.
- A suggested fix that would need masking is withheld instead of altered, with a note in the comment.
- In session files, file paths and git refs are masked only for URL credentials and known token prefixes, so that resume keeps working.
- Masking is deterministic, so SARIF fingerprints do not change between runs for the same input.
- The terminal and progress writer masks each write on its own, so a value split across two writes is not seen whole. No emitter in the CLI does this today.

## Secure Design Principles

The following analysis maps [Saltzer & Schroeder's design principles](https://ieeexplore.ieee.org/document/1451869) to the project's implementation.

| Principle | How Applied |
|-----------|-------------|
| **Least privilege** | `CGO_ENABLED=0` eliminates C library attack surface. The CLI requires no elevated permissions. No network listeners except the opt-in viewer. |
| **Fail-safe defaults** | Credentials are not compiled in; they must be supplied via environment variables, `api_key_cmd`/`auth_token_cmd`, or the user config file. The viewer binds to localhost by default; non-loopback hosts require explicit allowlisting. |
| **Complete mediation** | Every viewer HTTP request is checked against the host allowlist (`internal/viewer/hostguard.go`). Every file path from agent tools is validated against the repository root (`internal/tool/filereader.go:98`, `internal/pathutil/path.go`). |
| **Economy of mechanism** | External process execution is limited to `git` with hardcoded subcommands — no shell invocation, no arbitrary command execution. |
| **Open design** | Fully open-source (Apache-2.0). Security relies on TLS, not obscurity. |
| **Separation of privilege** | Credential material is never compiled into the binary; optional persistence is limited to the user config file, which `saveConfig` keeps at mode `0600` (pre-write chmod on existing files; new files created as `0600`). The viewer's host guard is a distinct middleware layer. |
| **Least common mechanism** | Each review session writes to its own JSONL file. No shared state between sessions. |
| **Psychological acceptability** | Security defaults (HTTPS, localhost binding, host allowlist) require no user configuration. Overrides (`OCR_VIEWER_ALLOWED_HOSTS`) are explicit and documented. |

## Countermeasures Against Common Weaknesses

The following maps [OWASP Top 10](https://owasp.org/www-project-top-ten/) and [CWE/SANS Top 25](https://cwe.mitre.org/top25/) categories to the project.

| Weakness | Applicability | Countermeasure |
|----------|---------------|----------------|
| **A03:2021 Injection** (CWE-78 OS Command Injection) | Every `exec.Command` call passes an explicit argument list; none interpolates untrusted input into a shell string. Repository access always invokes `git` directly, with `--end-of-options` to prevent flag injection. Four kinds of call site run something other than `git`, and all of them execute only what the local user configured, never remote or LLM-supplied input: the API-key command (`internal/llm/keycmd_unix.go`, `keycmd_windows.go`) and the agent shell tool (`cmd/opencodereview/shell_unix.go`, `shell_windows.go`) run a user-authored script through `sh -c` / `cmd /c` by design; the MCP client (`internal/mcp/client.go`) spawns the server command from the user's MCP config; the viewer's browser opener (`internal/viewer/browser.go`) runs a fixed platform command (or `$BROWSER`) with a URL built from the user's own `--addr`. | Mitigated |
| **A03:2021 Injection** (CWE-79 Cross-site Scripting) | Viewer template output is HTML-escaped by `html/template`. Defense-in-depth: every viewer response carries a strict Content-Security-Policy (`default-src 'self'`, no `unsafe-inline`) plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy` (`internal/viewer/securityheaders.go`). | Mitigated |
| **A01:2021 Broken Access Control** (CWE-22 Path Traversal) | Agent file-read tool validates paths with `pathutil.WithinBase()` before and after symlink resolution (`internal/tool/filereader.go:91-112`). | Mitigated |
| **A02:2021 Cryptographic Failures** | All API communication uses HTTPS/TLS 1.2+. Go's default TLS configuration is used without weakening. `InsecureSkipVerify` is never set. | Mitigated |
| **A07:2021 Auth Failures** (CWE-798 Hard-coded Credentials) | API keys are never hardcoded in source. They may be read from environment variables, `api_key_cmd`/`auth_token_cmd`, or the user config file (`~/.opencodereview/config.json`); `saveConfig` enforces mode `0600` on create and tightens existing config files to `0600` before persisting credentials. Never logged; `ocr config set` masks them on display. | Mitigated |
| **A05:2021 Security Misconfiguration** | Secure defaults: localhost-only viewer, HTTPS-only API calls, `CGO_ENABLED=0`. The `go vet` and `govulncheck` tools run in CI. | Mitigated |
| **A06:2021 Vulnerable Components** (CWE-1104) | Dependabot monitors Go modules and GitHub Actions. `govulncheck` runs on every push/PR. Dependencies are locked via `go.sum`. | Mitigated |
| **A08:2021 Software Integrity** | Release binaries include SHA-256 checksums. Release tags are cryptographically signed (SSH). `CGO_ENABLED=0` produces static binaries with no external shared library dependencies. | Mitigated |
| **A09:2021 Logging Failures** | API keys and sensitive headers are excluded from all log output and telemetry. | Mitigated |
| **A10:2021 SSRF** | The CLI only makes outbound requests to user-configured LLM API endpoints. The viewer does not make outbound requests. | Not applicable |
| **CWE-416 Use After Free / CWE-787 Out-of-bounds Write** | Go is a memory-safe language. `CGO_ENABLED=0` eliminates C memory risks. Race detector (`-race`) runs in CI. | Not applicable (memory-safe language) |

## Automated Verification

| Check | Tool | When |
|-------|------|------|
| Static analysis | `go vet` | Every push and PR (CI) |
| Known vulnerability scan | `govulncheck` | Every push and PR (CI) |
| Data race detection | `go test -race` | Every push and PR (CI) |
| Dependency monitoring | Dependabot | Continuous |
| Build integrity | `CGO_ENABLED=0`, `go.sum` checksums | Every build |
