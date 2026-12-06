// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package redact

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// Every value in this file is synthetic.
const synthVal = "Synth777XQ9SecretValue"

// The nine inputs QA reported as leaking on bd1b363. Narrowing the prose rule
// must keep every one of them masked.
func TestQANineLeakCasesStayMasked(t *testing.T) {
	for _, in := range []string{
		"The config sets the credential to " + synthVal + " in plaintext. Rotate it.",
		"The credential is " + synthVal + " in plaintext.",
		"Cookie: session=" + synthVal,
		"Set-Cookie: sid=" + synthVal + "; Path=/",
		"curl -u admin:" + synthVal + " https://example.test/x",
		"mysqldump --password " + synthVal,
		"ssl_key: " + synthVal,
		"key=" + synthVal,
		"value=" + synthVal,
	} {
		if got := Text(in); strings.Contains(got, synthVal) {
			t.Errorf("Text(%q) leaked: %q", in, got)
		}
	}
}

// Card 239 F5: ordinary identifiers and numbers in prose must not be masked.
func TestProseIdentifiersAreNotMasked(t *testing.T) {
	for _, in := range []string{
		"The API key name is API_KEY_PROD",
		"The key to ja_JP_JP_u_ca_japanese is built at runtime",
		"Value: 12345678", "value=12345678", "The locale id is en_US_POSIX_variant at runtime",
		"the token for the lexer is TokenKindIdentifier",
	} {
		if got := Text(in); got != in {
			t.Errorf("Text(%q) = %q", in, got)
		}
	}
}

// Card 239 SecOps (required): CLI flags are masked in messages only. In source
// code a flag is just text, and the next word is not a value.
func TestCodeLeavesCommandLineFlagsAlone(t *testing.T) {
	for _, in := range []string{
		"// use --password to log in", "run with --password FILE", "--token is required here",
		"curl -u admin:" + synthVal + " https://example.test/x",
	} {
		if got := Code(in); got != in {
			t.Errorf("Code(%q) = %q", in, got)
		}
	}
}

// Card 239 F1: a credential named in prose, or under a key the keyword list
// does not know, must be masked by what introduces it.
func TestFreeTextCredentialsAreMasked(t *testing.T) {
	for _, in := range []string{
		"The config sets the credential to " + synthVal + " in plaintext. Rotate it.",
		"The credential is " + synthVal + " in plaintext.",
		"the password was " + synthVal + ".",
		"api key = " + synthVal,
		"The API key is " + synthVal + ", please rotate",
		"access key: " + synthVal,
		"Cookie: session=" + synthVal,
		"Set-Cookie: sid=" + synthVal + "; Path=/; HttpOnly",
		"curl -u admin:" + synthVal + " https://example.test/x",
		"mysqldump --password " + synthVal + " db",
		"ssl_key: " + synthVal,
		"key=" + synthVal,
		"value=" + synthVal,
	} {
		got := Text(in)
		if strings.Contains(got, synthVal) {
			t.Errorf("Text(%q) leaked: %q", in, got)
		}
		if again := Text(got); again != got {
			t.Errorf("not idempotent for %q: %q then %q", in, got, again)
		}
	}
}

func TestFreeTextProseIsLeftAlone(t *testing.T) {
	for _, in := range []string{
		"The password is required.", "The token is expired, request a new one.",
		"Store the secret in a vault.", "The key to success is Planning.",
		"credentials are stored in the keychain", "value=true", "key: id", "Cookie: none",
		"set the token to Authentication", "mysqldump --password-file /etc/x",
	} {
		if got := Text(in); got != in {
			t.Errorf("Text(%q) = %q", in, got)
		}
	}
}

// The cookie attributes are not secrets; the names stay, the values go.
func TestCookieKeepsAttributes(t *testing.T) {
	got := Text("Set-Cookie: sid=" + synthVal + "; Path=/; Max-Age=3600; HttpOnly")
	for _, want := range []string{"sid=", "Path=/", "Max-Age=3600", "HttpOnly"} {
		if !strings.Contains(got, want) {
			t.Errorf("lost %q in %q", want, got)
		}
	}
}

// SecOps: measured misses. They are recorded here as EXPECTED UNMASKED so the
// documented limits stay honest. If one of these starts being masked, move it
// to the masked list above and update the documentation.
func TestKnownUnmaskedShapes(t *testing.T) {
	for name, in := range map[string]string{
		"azure sas signature":    "https://example.test/blob?sig=" + synthVal + "&se=2030-01-01",
		"huggingface token":      "hf_" + strings.Repeat("a1B2c3D4e5", 3) + "xyz",
		"bracketed key":          `cfg["api_key"] = "` + synthVal + `"`,
		"homoglyph key":          "p\u0430ssword = " + synthVal,
		"value before its noun":  synthVal + " is the password",
		"value with no context":  "The string " + synthVal + " appears in the diff.",
		"split across two lines": "the password\nis " + synthVal,
		"noun and value apart":   "the credential for admin is " + synthVal,
		"parenthesised verb":     "The credential (is " + synthVal + ")",
		"plural noun":            "credentials: " + synthVal,
	} {
		if got := Text(in); got != in {
			t.Errorf("%s: now masked (%q); move it to the masked list and update the docs", name, got)
		}
	}
}

// Card 239 F4 (advisory): the writer masks each Write call separately, so a
// value split across two writes is not seen whole. No emitter in the CLI does
// this today; the limit is documented.
func TestWriterSplitAcrossWritesIsAKnownLimit(t *testing.T) {
	var buf bytes.Buffer
	w := Writer(&buf)
	_, _ = io.WriteString(w, "card 4111 1111 ")
	_, _ = io.WriteString(w, "1111 1111\n")
	if !strings.Contains(buf.String(), "4111 1111 1111 1111") {
		t.Fatalf("expected the split card to survive as documented, got %q", buf.String())
	}
	buf.Reset()
	_, _ = io.WriteString(w, "card 4111 1111 1111 1111\n")
	if strings.Contains(buf.String(), "4111") {
		t.Fatalf("a whole card in one write must be masked: %q", buf.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriterReportsErrors(t *testing.T) {
	if n, err := Writer(failingWriter{}).Write([]byte("x")); err == nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func capture(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

func TestPrintfAndPrintlnMask(t *testing.T) {
	got := capture(t, func() {
		Printf("failed: password=%s\n", synthVal)
		Println("also token:", synthVal)
	})
	if strings.Contains(got, synthVal) || strings.Count(got, "[REDACTED:") != 2 {
		t.Fatalf("got %q", got)
	}
}

func TestIdentifierKeepsPathsAndMasksCredentials(t *testing.T) {
	for _, keep := range []string{"units/getty@tty1.sh", "fix/a@b.io", "src/main.go", ""} {
		if got := Identifier(keep); got != keep {
			t.Errorf("Identifier(%q) = %q", keep, got)
		}
	}
	for _, in := range []string{"https://user:" + synthVal + "@example.test/r.git", "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "xyz"} {
		if got := Identifier(in); strings.Contains(got, synthVal) || strings.Contains(got, "ghp_a1B2") {
			t.Errorf("Identifier(%q) = %q", in, got)
		}
	}
}

func TestCodeMaskKeepsNewlinesAndLength(t *testing.T) {
	in := "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----"
	got := Code(in)
	if len(got) != len(in) || strings.Count(got, "\n") != 3 || strings.Contains(got, "AAAA") {
		t.Fatalf("got %q", got)
	}
}

func TestCredentialShapeHelpers(t *testing.T) {
	if looksLikeCredential("short") || looksLikeCredential("alllowercase") || !looksLikeCredential("Has1Digit") {
		t.Error("looksLikeCredential")
	}
	if luhnValid("12") || !luhnValid("4111111111111111") || luhnValid("4111111111111112") {
		t.Error("luhnValid")
	}
}
