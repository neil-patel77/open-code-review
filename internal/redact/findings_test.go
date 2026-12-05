// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package redact

import (
	"bytes"
	"strings"
	"testing"
)

const syn = "Zq9fakeVALUE123"

func TestShapesFromReview(t *testing.T) {
	for _, in := range []string{
		"redis://:" + syn + "@h", "postgres://u:ab/" + syn + "@h/db",
		`ENCRYPTION_KEY="` + syn + `"`, "secret_key_base: " + syn, "DB_PASS=" + syn, "pwd=" + syn,
		`passwordHash = "` + syn + `"`, "sk_live_" + syn + "abcdefgh", "glpat-" + syn + "abcdefgh",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + syn, `password = "a\"b` + syn + `"`,
		`x_api_key => '` + syn + `'`,
	} {
		if got := Text(in); strings.Contains(got, syn) {
			t.Errorf("Text(%q) leaked: %q", in, got)
		}
	}
	for _, in := range []string{
		"DB_PASSWORD=" + syn, "export API_TOKEN=" + syn, "  password: " + syn, "- SMTP_PASSWORD=" + syn,
		"+DB_PASSWORD=" + syn,
	} {
		if got := Code(in); strings.Contains(got, syn) {
			t.Errorf("Code(%q) leaked: %q", in, got)
		}
	}
}

func TestOrdinaryCodeIsUntouched(t *testing.T) {
	for _, in := range []string{
		`if token == "{" || token == "}" {`, `password == ""`, `case token != "EOF"`, `Token: "ident"`,
		`password string`, `  password: string`, `token := lexer.Next()`, `apiKey := os.Getenv("API_KEY")`,
		"assets/logo@2x.png", "units/getty@tty1.service", "pkg@v1.2.3.zip",
	} {
		if got := Code(in); got != in {
			t.Errorf("Code(%q) = %q", in, got)
		}
	}
}

func TestWriterMasks(t *testing.T) {
	var buf bytes.Buffer
	in := []byte("[ocr] failed: password=" + syn + "\n")
	n, err := Writer(&buf).Write(in)
	if err != nil || n != len(in) || strings.Contains(buf.String(), syn) {
		t.Fatalf("n=%d err=%v out=%q", n, err, buf.String())
	}
}

// A log or error message must hide whatever follows a credential name.
func TestFreeTextMasksPlainLookingPasswords(t *testing.T) {
	for in, secret := range map[string]string{
		"login failed password=synthhunter": "synthhunter",
		"bad token=synthsecretvalue":        "synthsecretvalue",
		"config: password: synthhunter":     "synthhunter",
		"db secret=SYNTH(abc":               "SYNTH(abc",
		`error token: "synthsecretvalue"`:   "synthsecretvalue",
		`if password == "synthhunter"`:      "synthhunter",
		"password=letme,":                   "letme",
		`password="ab!"`:                    "ab!",
		"postgres://u:pa'ssSYNTH@h/db":      "ssSYNTH",
		"postgres://u:1234/restSYNTH@h/db":  "restSYNTH",
		"mail ops@acme.md":                  "ops@acme.md",
		"mail john@corp.sh":                 "john@corp.sh",
	} {
		if got := Text(in); strings.Contains(got, secret) {
			t.Errorf("Text(%q) leaked: %q", in, got)
		}
	}
}

func TestCodeUnquotedAndBenignNames(t *testing.T) {
	for _, in := range []string{
		"export DB_PASSWORD=synthhunter", "- SMTP_PASSWORD=synthhunter",
		"DB_PASSWORD=synthhunter # note", "  password: synthhunter", "password := `synthhunter`",
		`if password == "synthhunter" {`, "DB_PASSWORD=123456",
	} {
		if got := Code(in); strings.Contains(got, "synthhunter") || strings.Contains(got, "123456") {
			t.Errorf("Code(%q) leaked: %q", in, got)
		}
	}
	for _, in := range []string{
		"token_ttl: 3600", "password_min_length: 12", "MAX_TOKEN=4096", "api_key_header: X-Api-Key-2",
		"    token=token,", "  password: Password", "password = None",
	} {
		if got := Code(in); got != in {
			t.Errorf("Code(%q) = %q", in, got)
		}
	}
}

func TestUUIDIsNotACard(t *testing.T) {
	// The digit groups pass the Luhn check, but this is a session id.
	id := "ocr review --resume 41111111-1111-1111-abcd-000000000000"
	if got := Text(id); got != id {
		t.Errorf("Text = %q", got)
	}
}

// Source assignments and workflow settings must not cost a reviewer the
// suggested fix.
func TestOrdinaryAssignmentsKeepSuggestions(t *testing.T) {
	for _, in := range []string{
		"token = nextToken", "token = lexer", "pwd = cwd", "secret = value", "token = next_token",
		"password = hashed", "secret=secret_value", "password: hashedPassword", "password: userPassword",
		"  id-token: write", "    secrets: inherit", "secretName: my-app-tls", "  secretRef: app-creds",
		"passwd: /etc/passwd", "tokenizer: cl100k_base", "passwordPolicy: strict",
	} {
		if got := Code(in); got != in {
			t.Errorf("Code(%q) = %q", in, got)
		}
	}
}

// Accepted trade-off: source snippets leave these alone, messages still hide them.
func TestFreeTextStillMasksWhatCodeLeaves(t *testing.T) {
	for _, in := range []string{
		"db_password=synthhunter", "password=synthhunter", "DB_PASSWORD = synthhunter", "pwd=synthhunter",
	} {
		if got := Text(in); strings.Contains(got, "synthhunter") {
			t.Errorf("Text(%q) leaked: %q", in, got)
		}
	}
}
