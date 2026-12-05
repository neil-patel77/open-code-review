// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package redact

import (
	"strings"
	"testing"
)

// Text must mask high-confidence secrets and PII, leaving a typed marker in
// place of the value. Each case asserts the value is gone and a marker exists.
func TestTextMasksSecretsAndPII(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		secret string
	}{
		{"url userinfo", "clone https://alice:hunter2@github.com/x/y.git failed", "hunter2"},
		{"bearer", "provider error: Authorization: Bearer sk-abc123XYZ rejected", "sk-abc123XYZ"},
		{"basic", "auth failed Basic dXNlcjpwYXNz here", "dXNlcjpwYXNz"},
		{"broad assignment", "config has api_key=SUPERSECRET123 value", "SUPERSECRET123"},
		{"quoted assignment", `token="a b c" trailing`, "a b c"},
		{"github pat", "leaked ghp_abcdefghijklmnopqrstuvwxyz0123456789 now", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		{"aws access key", "creds AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"},
		{"private key block", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA"},
		{"email", "contact jane.doe@example.com now", "jane.doe@example.com"},
		{"ssn", "ssn 123-45-6789 on file", "123-45-6789"},
		{"credit card", "card 4111 1111 1111 1111 ok", "4111 1111 1111 1111"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Text(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("secret %q leaked in %q", tc.secret, got)
			}
			if !strings.Contains(got, "[REDACTED:") {
				t.Fatalf("expected a [REDACTED:type] marker in %q", got)
			}
		})
	}
}

// Text must not mangle ordinary text: numbers that are not Luhn-valid cards,
// short identifiers, and plain prose stay untouched.
func TestTextLeavesBenignInputAlone(t *testing.T) {
	for _, in := range []string{
		"order 123456789 shipped",
		"version 1.2.3 released",
		"user_id = 42",
		"the quick brown fox",
	} {
		if got := Text(in); got != in {
			t.Fatalf("Text(%q) = %q, want unchanged", in, got)
		}
	}
}

// Text is idempotent: redacting already-redacted text changes nothing.
func TestTextIdempotent(t *testing.T) {
	in := "api_key=SUPERSECRET123 and jane.doe@example.com"
	once := Text(in)
	if twice := Text(once); twice != once {
		t.Fatalf("not idempotent: once=%q twice=%q", once, twice)
	}
}

// Code preserves byte length for ASCII input so column offsets and diff
// alignment survive, while still masking the value.
func TestCodePreservesLength(t *testing.T) {
	in := `password := "hunter2" // jane.doe@example.com`
	got := Code(in)
	if len(got) != len(in) {
		t.Fatalf("length changed: %d -> %d (%q)", len(in), len(got), got)
	}
	if strings.Contains(got, "hunter2") {
		t.Fatalf("secret leaked: %q", got)
	}
	if strings.Contains(got, "jane.doe@example.com") {
		t.Fatalf("email leaked: %q", got)
	}
	if !strings.Contains(got, `password := "`) {
		t.Fatalf("benign prefix mangled: %q", got)
	}
}

// Code must not corrupt ordinary Go assignments: the bare `:=` operator with a
// non-secret value is not a credential assignment.
func TestCodeLeavesOrdinaryAssignments(t *testing.T) {
	for _, in := range []string{
		`apiKey := os.Getenv("API_KEY")`,
		`token := fetchToken(ctx)`,
		`count := 42`,
		`name = user.Name`,
	} {
		if got := Code(in); got != in {
			t.Fatalf("Code(%q) = %q, want unchanged", in, got)
		}
	}
}

// Code still masks a secret assigned with := when the value is a quoted literal.
func TestCodeMasksQuotedSecretAssignment(t *testing.T) {
	in := `password := "hunter2"`
	got := Code(in)
	if strings.Contains(got, "hunter2") {
		t.Fatalf("secret leaked: %q", got)
	}
	if len(got) != len(in) {
		t.Fatalf("length changed: %d -> %d", len(in), len(got))
	}
}

// Code masks a standalone token prefix at the same length.
func TestCodeMasksTokenPrefix(t *testing.T) {
	in := `const k = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"`
	got := Code(in)
	if strings.Contains(got, "ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatalf("token leaked: %q", got)
	}
	if len(got) != len(in) {
		t.Fatalf("length changed: %d -> %d", len(in), len(got))
	}
}

// Path drops directory structure so customer/tenant names in absolute paths do
// not reach telemetry.
func TestPathKeepsBaseNameOnly(t *testing.T) {
	cases := map[string]string{
		"/home/acme-client/repo/internal/x.go": "x.go",
		"internal/session/persist.go":          "persist.go",
		"a/b/":                                 "b",
		"":                                     "",
		"plain.go":                             "plain.go",
	}
	for in, want := range cases {
		if got := Path(in); got != want {
			t.Fatalf("Path(%q) = %q, want %q", in, got, want)
		}
	}
}

// Real configuration rarely uses a bare keyword: names carry prefixes and
// suffixes, and JSON puts a quote between the key and the separator.
func TestMasksCompoundAndQuotedKeys(t *testing.T) {
	const secret = "Zq9fakeVALUE123"
	for _, in := range []string{
		`DB_PASSWORD="` + secret + `"`,
		`OPENAI_API_KEY="` + secret + `"`,
		`AWS_SECRET_ACCESS_KEY="` + secret + `"`,
		`secretKey = "` + secret + `"`,
		`dbPassword := "` + secret + `"`,
		`{"password": "` + secret + `"}`,
		`'client_secret' : '` + secret + `'`,
		`if password == "` + secret + `" {`,
	} {
		for name, got := range map[string]string{"Text": Text(in), "Code": Code(in)} {
			if strings.Contains(got, secret) {
				t.Errorf("%s(%q) leaked: %q", name, in, got)
			}
		}
	}
}

func TestLeavesNonSecretNamesAlone(t *testing.T) {
	for _, in := range []string{
		`max_tokens: 4096`,
		`tokenizer = "cl100k"`,
		`apiKey := os.Getenv("X")`,
		`secretsDir = "config"`,
	} {
		if got := Code(in); got != in {
			t.Errorf("Code(%q) = %q, want unchanged", in, got)
		}
	}
}

// Tool-call arguments are JSON held inside a string, so their quotes arrive
// escaped, once per level of nesting.
func TestMasksEscapedQuotedValues(t *testing.T) {
	const secret = "Zq9fakeVALUE123"
	for _, in := range []string{
		`{"existing_code": "const DB_PASSWORD = \"` + secret + `\""}`,
		`{"args": "{\"password\": \"` + secret + `\"}"}`,
		`"{\"a\":\"{\\\"api_key\\\": \\\"` + secret + `\\\"}\"}"`,
		`token = \"two words ` + secret + `\"`,
	} {
		for name, got := range map[string]string{"Text": Text(in), "Code": Code(in)} {
			if strings.Contains(got, secret) {
				t.Errorf("%s(%q) leaked: %q", name, in, got)
			}
		}
	}
	if got := Text(`x = \"` + secret + `\" // keep`); !strings.HasSuffix(got, `\" // keep`) {
		t.Errorf("escaped quotes not preserved: %q", got)
	}
}
