// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package redact masks high-confidence secrets and personally identifiable
// information (PII) at the boundaries where OCR emits or persists data:
// terminal/SARIF/JSON output, GitHub comments (via the JSON the Action reads),
// session persistence, and telemetry.
//
// It is a masking floor, not a detector of last resort: callers should still
// avoid placing data they cannot confirm is safe into these paths. Two rendering
// styles are provided on purpose:
//
//   - Text replaces a match with a typed marker ([REDACTED:secret]), which is
//     readable in logs and failure reasons.
//   - Code replaces each rune of a match with '*' (keeping newlines), preserving
//     length, column offsets and diff alignment for source snippets and SARIF
//     regions.
package redact

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Text masks secrets and PII in free text (log lines, failure reasons,
// telemetry error strings) with a typed [REDACTED:type] marker.
func Text(s string) string { return scrub(s, textMask, false) }

// Code masks secrets and PII in source snippets, preserving rune length (and
// newlines) so column offsets and diff alignment stay valid.
func Code(s string) string { return scrub(s, codeMask, true) }

// Path drops directory structure, returning only the base name so caller or
// tenant names embedded in an absolute path do not reach telemetry. An empty
// path yields an empty string.
func Path(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Base(p)
}

// masker renders one matched span. kind is the PII/secret category ("secret",
// "email", "ssn", "card", "private_key"); match is the full matched text.
type masker func(kind, match string) string

func textMask(kind, _ string) string { return "[REDACTED:" + kind + "]" }

func codeMask(_, match string) string {
	var b strings.Builder
	b.Grow(len(match))
	for _, r := range match {
		if r == '\n' {
			b.WriteRune(r)
			continue
		}
		b.WriteRune('*')
	}
	return b.String()
}

// keyWords names credential-like fields. Kept in one place so the text and code
// assignment rules cannot drift apart.
const keyWords = `authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret|password|passwd|token|private[_-]?key|encryption[_-]?key|secret[_-]?key(?:[_-]?base)?|password[_-]?hash|pwd|[_-]pass`

// escapedQuoted matches a value whose quotes are backslash-escaped, as in JSON
// nested inside a string. It must be tried before the bare-value form, which
// would otherwise stop at the first quote and leave the value behind.
const escapedQuoted = `\\+"[^"\r\n]*?\\+"`

// assignKey matches the left side of an assignment. Group 1 is the whole name,
// which may prefix or suffix a keyword (DB_PASSWORD, AWS_SECRET_ACCESS_KEY,
// dbPassword). Group 2 is the separator, including the closing quote of a
// quoted JSON key.
const assignKey = `\b([A-Za-z0-9_.\-]*(?:` + keyWords + `)(?:(?:[_-]?access)?[_-]?key)?)\b((?:\\*["'])?\s*(?:==|!=|=>|:=|=|:)\s*)`

var (
	alnumRe     = regexp.MustCompile(`[A-Za-z0-9]`)
	lowerWordRe = regexp.MustCompile(`^[a-z]+$`)
	portPathRe  = regexp.MustCompile(`^(?:localhost|[\w\-]*\.[\w.\-]*):[0-9]+/`)
	fileExtRe   = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|webp|ico|zip|tgz|gz|tar|sh|service|timer|socket|js|ts|css|json|ya?ml|md|go|py)$`)
	envLineRe   = regexp.MustCompile(`(?m)^([+\- ]?[ \t]*(?:export[ \t]+|-[ \t]+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|_PASS|PWD|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY|ENCRYPTION_KEY))=)([^\s"'` + "`" + `$(){}\[\]*,;.=]+)([ \t\r]*(?:#.*)?)$`)
	yamlLineRe  = regexp.MustCompile(`(?mi)^([+\- ]?[ \t]*([\w\-]*(?:password[_-]?hash|password|passwd|secret[_-]?key|secret|access[_-]?key|api[_-]?key|token|pwd)(?:[_\-][\w\-]*)?):[ \t]+)([^\s"'` + "`" + `$(){}\[\]|>&*.,;]+)([ \t\r]*(?:#.*)?)$`)
	// benignKeyRe names settings that mention a credential but do not hold one.
	benignKeyRe = regexp.MustCompile(`(?i)(?:^max[_-]|[_-](?:ttl|length|len|header|min|max|expiry|timeout|file|path|url|name|type)$|secret(?:name|ref)$|^id-token$)`)
	typeWordRe  = regexp.MustCompile(`^(?:string|str|String|int|bool|boolean|bytes|none|None|nil|null|undefined|true|false|[A-Z][a-z]+(?:[A-Z][a-z]+)*)$`)
	// plainValueRe matches values that are references or settings, not secrets:
	// camelCase or snake_case identifiers, file paths and workflow keywords.
	plainValueRe = regexp.MustCompile(`^(?:[a-z]+(?:[A-Z][a-z0-9]*)+|[a-z]+(?:_[a-z]+)+|/.*|inherit|write|read|value)$`)
	uuidRe       = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	// privateKeyRe matches a PEM private key block, including its body.
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// urlUserinfoRe matches credentials embedded in a URL (scheme://user:pass@host).
	// Group 1 is the scheme, which is preserved.
	urlUserinfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)(?:[^/\s:@]+(?::[^/\s@]+)?|[^/\s:@"']*:[^\s@"']+)@`)
	// authHeaderRe matches "Authorization: Bearer <token>" or "Authorization: Basic <token>"
	// unconditionally so short tokens are not split by broadAssignRe into
	// "Authorization: [REDACTED] <token>".
	authHeaderRe = regexp.MustCompile(`(?i)\b(authorization)\b(\s*[:=]\s*)((?:bearer|basic)\s+[A-Za-z0-9._~+/=\-]+)`)
	// bearerRe matches "Bearer <token>" / "Basic <token>". Group 1 is the token;
	// the whole match is masked only when the token looks like a credential
	// (digits, symbols, or mixed case), so prose such as "basic authentication"
	// is left alone.
	bearerRe = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=\-]+)`)
	// tokenPrefixRe matches well-known credential formats by prefix.
	tokenPrefixRe = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|sk-(?:ant-|proj-)?[A-Za-z0-9\-_]{20,}|sk_live_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_\-]{20,}|npm_[A-Za-z0-9]{36}|eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)\b`)
	// broadAssignRe matches "key = value" with a bare or quoted value (log lines).
	broadAssignRe = regexp.MustCompile(`(?i)` + assignKey + `(` + escapedQuoted + `|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`\\n]*`" + `|[^\s"']+)`)
	// quotedAssignRe matches "key = \"value\"" (source code), so ordinary Go
	// assignments such as `apiKey := os.Getenv("X")` are not misread.
	quotedAssignRe = regexp.MustCompile(`(?i)` + assignKey + `(` + escapedQuoted + `|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`\\n]*`" + `)`)
	// phraseRe finds a credential introduced in a sentence: "the credential is X",
	// "sets the API key to X", "api key = X". The verb must follow the noun
	// directly, and only singular credential nouns count; looser phrasing is a
	// documented miss because it also masks ordinary identifiers. Group 1 is the value.
	phraseRe = regexp.MustCompile("(?i)\\b(?:credential|password|passwd|passphrase|passcode|secret|token|api[ _-]?key|access[ _-]?key|private[ _-]?key)\\b[ \\t]*(?:\\bis\\b|\\bwas\\b|\\bto\\b|\\bof\\b|=|:)[ \\t]*[\"'`]?([^\\s\"'`,;)\\]]{8,})")
	// cookieRe matches a Cookie or Set-Cookie header line. Group 1 is the header
	// name, group 2 the rest of the line.
	cookieRe     = regexp.MustCompile(`(?im)((?:^|[\s"'])(?:set-)?cookie[ \t]*:[ \t]*)([^\r\n]*)`)
	cookiePairRe = regexp.MustCompile(`([A-Za-z0-9_.\-]+)=([^;\s"']*)`)
	// curlUserRe matches "-u user:password" and "--user user:password".
	curlUserRe = regexp.MustCompile(`(?i)(\s(?:-u|--user)(?:=|[ \t]+)["']?)([^\s:"']+:)([^\s"']+)`)
	// secretFlagRe matches a command-line flag followed by its value, such as
	// "--password hunter2". A flag whose name continues ("--password-file") is not matched.
	secretFlagRe = regexp.MustCompile(`(?i)(\s--?(?:password|passwd|passphrase|pass|token|secret|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?token)[ \t]+)(["']?)([^\s"'\-][^\s"']*)`)
	// looseKeyRe matches settings named "key" or "value", alone or as the last
	// part of a name (ssl_key). They only count when the value looks like a credential.
	looseKeyRe  = regexp.MustCompile(`(?i)\b((?:[A-Za-z0-9]+[_.\-])*(?:key|value))\b(\s*(?:=|:)\s*)("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[^\s"']+)`)
	cookieAttrs = map[string]bool{"path": true, "domain": true, "expires": true, "max-age": true, "secure": true, "httponly": true, "samesite": true, "priority": true, "partitioned": true}
	// emailRe matches an email address.
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	// ssnRe matches a US Social Security number.
	ssnRe = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	// cardRe matches a candidate payment-card number (13-19 digits, optional
	// single space/dash separators); candidates are confirmed with Luhn.
	cardRe = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
)

func scrub(s string, m masker, code bool) string {
	if s == "" {
		return s
	}
	// Order matters: private keys first (they may contain anything), then URL
	// credentials and Bearer/Basic so the assignment rule cannot split a token,
	// then explicit token prefixes, then assignments, then PII.
	s = replaceSub(privateKeyRe, s, func(subs []string) string { return m("private_key", subs[0]) })
	s = replaceSub(urlUserinfoRe, s, func(subs []string) string {
		if portPathRe.MatchString(subs[0][len(subs[1]):]) { // host:port/path@x, not credentials
			return subs[0]
		}
		creds := subs[0][len(subs[1]) : len(subs[0])-1] // strip scheme and trailing '@'
		return subs[1] + m("secret", creds) + "@"
	})
	s = replaceSub(authHeaderRe, s, func(subs []string) string {
		return subs[1] + subs[2] + m("secret", subs[3])
	})
	s = replaceSub(bearerRe, s, func(subs []string) string {
		if !looksLikeCredential(subs[1]) {
			return subs[0]
		}
		return m("secret", subs[0])
	})
	s = replaceSub(tokenPrefixRe, s, func(subs []string) string { return m("secret", subs[0]) })
	assignRe := broadAssignRe
	if code {
		assignRe = quotedAssignRe
	}
	s = replaceSub(assignRe, s, func(subs []string) string {
		// Logs and messages hide whatever follows a credential name. Only source
		// code is treated gently, where masking would damage a suggestion.
		if (code && !worthMaskingInCode(subs[1], subs[2], subs[3])) || typeWordRe.MatchString(subs[3]) && !code && strings.ToLower(subs[3]) == subs[3] {
			return subs[0]
		}
		return subs[1] + subs[2] + maskValue(subs[3], m)
	})
	if code {
		// Configuration files write secrets without quotes. Only whole lines in
		// env or YAML shape are matched, so source expressions are left alone.
		for _, re := range []*regexp.Regexp{envLineRe, yamlLineRe} {
			s = replaceSub(re, s, func(subs []string) string {
				key, value := subs[2], subs[3]
				if benignKeyRe.MatchString(key) || typeWordRe.MatchString(value) || plainValueRe.MatchString(value) || strings.EqualFold(key, value) {
					return subs[0]
				}
				return subs[1] + m("secret", value) + subs[4]
			})
		}
	}
	s = maskFreeText(s, m, code)
	s = replaceSub(emailRe, s, func(subs []string) string {
		if strings.HasPrefix(strings.ToLower(subs[0]), "git@") { // scp-style git remote, not PII
			return subs[0]
		}
		domain := subs[0][strings.LastIndexByte(subs[0], '@')+1:]
		if fileExtRe.MatchString(subs[0]) && strings.ContainsAny(domain, "0123456789") { // logo@2x.png, getty@tty1.service
			return subs[0]
		}
		return m("email", subs[0])
	})
	s = replaceSub(ssnRe, s, func(subs []string) string { return m("ssn", subs[0]) })
	s = outsideUUIDs(s, func(part string) string {
		return replaceSub(cardRe, part, func(subs []string) string {
			if !luhnValid(digitsOnly(subs[0])) {
				return subs[0]
			}
			return m("card", subs[0])
		})
	})
	return s
}

// maskFreeText masks credentials that a name next to the value would not reveal,
// in messages only (not in source snippets): ones introduced by a sentence, a header,
// or a command line.
func maskFreeText(s string, m masker, code bool) string {
	if code {
		return s // in source, "--password" or "-u" is just text and the next word is not a value
	}
	s = replaceSub(curlUserRe, s, func(subs []string) string {
		if strings.HasPrefix(subs[3], "[REDACTED") {
			return subs[0]
		}
		return subs[1] + subs[2] + m("secret", subs[3])
	})
	s = replaceSub(secretFlagRe, s, func(subs []string) string {
		if strings.HasPrefix(subs[3], "[REDACTED") {
			return subs[0]
		}
		return subs[1] + subs[2] + m("secret", subs[3])
	})
	s = replaceSub(cookieRe, s, func(subs []string) string {
		return subs[1] + replaceSub(cookiePairRe, subs[2], func(pair []string) string {
			if cookieAttrs[strings.ToLower(pair[1])] || pair[2] == "" || strings.HasPrefix(pair[2], "[REDACTED") {
				return pair[0]
			}
			return pair[1] + "=" + m("secret", pair[2])
		})
	})
	s = replaceSub(phraseRe, s, func(subs []string) string {
		value := strings.TrimRight(subs[1], ".!?:")
		if strings.HasPrefix(value, "[REDACTED") || !strongCredential(value) {
			return subs[0]
		}
		head := subs[0][:len(subs[0])-len(subs[1])]
		return head + m("secret", value) + subs[1][len(value):]
	})
	return replaceSub(looseKeyRe, s, func(subs []string) string {
		inner := strings.Trim(subs[3], `"'`)
		if strings.HasPrefix(inner, "[REDACTED") || !strongCredential(inner) || allDigits(inner) {
			return subs[0] // a bare number under a generic name such as "value" is not treated as a secret
		}
		return subs[1] + subs[2] + maskValue(subs[3], m)
	})
}

func allDigits(t string) bool {
	return t != "" && strings.Trim(t, "0123456789") == ""
}

// strongCredential is stricter than looksLikeCredential, for judging a word that
// only a sentence says is a credential: it needs a digit, a typical symbol, or
// several capitals, so an ordinary word such as "Authentication" is not masked.
func strongCredential(t string) bool {
	t = strings.TrimRight(t, ".,!?:;")
	if utf8.RuneCountInString(t) < 8 {
		return false
	}
	upper := 0
	for _, r := range t {
		switch {
		case r >= '0' && r <= '9', strings.ContainsRune("!@#$%^&*+/=~", r):
			return true
		case r >= 'A' && r <= 'Z':
			upper++
		}
	}
	return upper >= 2
}

// outsideUUIDs applies fn to the text between UUIDs, whose digit groups would
// otherwise sometimes look like a card number.
func outsideUUIDs(s string, fn func(string) string) string {
	var b strings.Builder
	last := 0
	for _, span := range uuidRe.FindAllStringIndex(s, -1) {
		b.WriteString(fn(s[last:span[0]]))
		b.WriteString(s[span[0]:span[1]])
		last = span[1]
	}
	b.WriteString(fn(s[last:]))
	return b.String()
}

// Identifier masks only unmistakable credentials. It is for paths, branch names
// and refs, which later runs compare byte for byte.
func Identifier(s string) string {
	s = replaceSub(urlUserinfoRe, s, func(subs []string) string { return subs[1] + textMask("secret", "") + "@" })
	return tokenPrefixRe.ReplaceAllString(s, textMask("secret", ""))
}

// Writer masks everything written through it, one write at a time.
func Writer(w io.Writer) io.Writer { return maskingWriter{w} }

type maskingWriter struct{ w io.Writer }

func (mw maskingWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(mw.w, Text(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Printf is fmt.Printf through the mask.
func Printf(format string, args ...any) { fmt.Fprintf(Writer(os.Stdout), format, args...) }

// Println is fmt.Println through the mask.
func Println(args ...any) { fmt.Fprintln(Writer(os.Stdout), args...) }

// worthMaskingInCode filters out source expressions that are not secrets.
func worthMaskingInCode(key, sep, value string) bool {
	inner := strings.Trim(value, "\\\"'`")
	if !alnumRe.MatchString(inner) { // "", "{", "}"
		return false
	}
	if strings.HasSuffix(strings.ToLower(key), "token") && lowerWordRe.MatchString(inner) {
		return false // Token: "ident"
	}
	comparison := strings.Contains(sep, "==") || strings.Contains(sep, "!=")
	return !comparison || len(inner) >= 4 // token != "EOF"
}

// maskValue masks an assignment value while keeping any enclosing quotes so
// source syntax survives. Quoted values have only their inner text masked.
func maskValue(value string, m masker) string {
	if strings.HasPrefix(value, `\`) && strings.HasSuffix(value, `"`) {
		start := strings.IndexByte(value, '"') + 1
		end := len(strings.TrimRight(value[:len(value)-1], `\`))
		if start > 0 && end >= start {
			return value[:start] + m("secret", value[start:end]) + value[end:]
		}
	}
	if len(value) >= 2 {
		q := value[0]
		if (q == '"' || q == '\'' || q == '`') && value[len(value)-1] == q {
			return string(q) + m("secret", value[1:len(value)-1]) + string(q)
		}
	}
	return m("secret", value)
}

// replaceSub rewrites every match using build, which receives subs[0] as the
// full match and subs[1..] as capture groups (empty when unmatched).
func replaceSub(re *regexp.Regexp, s string, build func(subs []string) string) string {
	idx := re.FindAllStringSubmatchIndex(s, -1)
	if len(idx) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, match := range idx {
		b.WriteString(s[last:match[0]])
		subs := make([]string, len(match)/2)
		for g := 0; g < len(subs); g++ {
			if match[2*g] >= 0 {
				subs[g] = s[match[2*g]:match[2*g+1]]
			}
		}
		b.WriteString(build(subs))
		last = match[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// looksLikeCredential reports whether t is likely a credential rather than an
// ordinary word, so "basic authentication" is not mistaken for "Basic <token>".
func looksLikeCredential(t string) bool {
	if utf8.RuneCountInString(t) < 8 {
		return false
	}
	var upper, lower, digit, symbol bool
	for _, r := range t {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		default:
			symbol = true
		}
	}
	return digit || symbol || (upper && lower)
}

func digitsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// luhnValid reports whether the digit string passes the Luhn checksum.
func luhnValid(s string) bool {
	if len(s) < 13 {
		return false
	}
	sum := 0
	alt := false
	for i := len(s) - 1; i >= 0; i-- {
		d := int(s[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
