// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// Redacted must strip secrets and PII from every free-text field while leaving
// the structural fields (path, line numbers, category, severity) untouched.
func TestLlmCommentRedacted(t *testing.T) {
	c := LlmComment{
		Path:           "internal/x.go",
		Content:        "leaked api_key=SUPERSECRET123 and jane.doe@example.com",
		SuggestionCode: `password := "hunter2"`,
		ExistingCode:   `password := "hunter2"`,
		Thinking:       "the user ssn is 123-45-6789",
		StartLine:      10,
		EndLine:        12,
		Category:       "security",
		Severity:       "high",
	}

	got := c.Redacted()

	for _, secret := range []string{"SUPERSECRET123", "jane.doe@example.com", "hunter2", "123-45-6789"} {
		if strings.Contains(got.Content+got.SuggestionCode+got.ExistingCode+got.Thinking, secret) {
			t.Fatalf("secret %q leaked in %+v", secret, got)
		}
	}
	if got.Path != c.Path || got.StartLine != c.StartLine || got.EndLine != c.EndLine ||
		got.Category != c.Category || got.Severity != c.Severity {
		t.Fatalf("structural fields changed: %+v", got)
	}
	if !strings.Contains(got.Content, "[REDACTED:") {
		t.Fatalf("expected a marker in content: %q", got.Content)
	}
}

// Redacted must not mutate the receiver: in-memory analysis keeps its real
// values, only the emitted copy is masked.
func TestLlmCommentRedactedDoesNotMutate(t *testing.T) {
	c := LlmComment{Content: "api_key=SUPERSECRET123"}
	_ = c.Redacted()
	if c.Content != "api_key=SUPERSECRET123" {
		t.Fatalf("receiver mutated: %q", c.Content)
	}
}

// Code fields keep their length so SARIF fix regions and column offsets stay
// valid after redaction.
func TestLlmCommentRedactedCodePreservesLength(t *testing.T) {
	c := LlmComment{
		SuggestionCode: `password := "hunter2"`,
		ExistingCode:   `token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"`,
	}
	got := c.Redacted()
	if len(got.SuggestionCode) != len(c.SuggestionCode) {
		t.Fatalf("suggestion_code length changed: %d -> %d", len(c.SuggestionCode), len(got.SuggestionCode))
	}
	if len(got.ExistingCode) != len(c.ExistingCode) {
		t.Fatalf("existing_code length changed: %d -> %d", len(c.ExistingCode), len(got.ExistingCode))
	}
}

// The JSON encoding is the single choke point the GitHub Action consumes, so a
// marshalled LlmComment must not carry a secret value.
func TestLlmCommentJSONCarriesNoSecret(t *testing.T) {
	c := LlmComment{
		Path:    "a.go",
		Content: "token: ghp_TOKENVALUE99",
	}
	b, err := json.Marshal(c.Redacted())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), "ghp_TOKENVALUE99") {
		t.Fatalf("secret leaked in JSON: %s", b)
	}
}
