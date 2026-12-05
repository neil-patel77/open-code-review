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
		if got := Text(in); got != in {
			t.Errorf("Text(%q) = %q", in, got)
		}
	}
	prose := "Token: the lexer token := next()"
	if got := Text(prose); got != prose {
		t.Errorf("Text(%q) = %q", prose, got)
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
