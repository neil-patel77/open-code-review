// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package model

import (
	"strings"
	"testing"
)

// A masked suggestion applied as a fix would write asterisks into the code.
func TestRedactedNeverOffersAMaskedFix(t *testing.T) {
	c := LlmComment{Content: "x", ExistingCode: `p := ""`, SuggestionCode: `password := "Zq9fakeVALUE123"`}
	got := c.Redacted()
	if got.SuggestionCode != "" {
		t.Fatalf("suggestion = %q, want withheld", got.SuggestionCode)
	}
	if !strings.Contains(got.Content, "withheld") {
		t.Fatalf("content does not say why: %q", got.Content)
	}
	clean := LlmComment{Content: "x", SuggestionCode: `if token == "{" {`}
	if got := clean.Redacted(); got.SuggestionCode != clean.SuggestionCode || got.Content != "x" {
		t.Fatalf("clean suggestion changed: %+v", got)
	}
}
