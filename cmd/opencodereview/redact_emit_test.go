// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/open-code-review/internal/agent"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/workflow"
)

const (
	emitSecretToken  = "SUPERSECRET123"
	emitSecretEmail  = "jane.doe@example.com"
	emitSecretCode   = "hunter2"
	emitSecretGitHub = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
)

func secretBearingComment() model.LlmComment {
	return model.LlmComment{
		Path:           "internal/x.go",
		Content:        "leaked api_key=" + emitSecretToken + " and " + emitSecretEmail,
		Thinking:       "ssn 123-45-6789 on file",
		SuggestionCode: `password := "` + emitSecretCode + `"`,
		ExistingCode:   `token = "` + emitSecretGitHub + `"`,
		StartLine:      10,
		EndLine:        12,
		Category:       "security",
		Severity:       "high",
	}
}

// assertNoSecrets fails when any known secret value survives in s.
func assertNoSecrets(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{emitSecretToken, emitSecretEmail, emitSecretCode, emitSecretGitHub} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked in output:\n%s", secret, s)
		}
	}
}

// Terminal rendering is one of the exit boundaries: no secret may reach stdout.
func TestRenderCommentRedacts(t *testing.T) {
	out := captureStdout(t, func() {
		renderComment(secretBearingComment(), os.Stdout)
	})
	assertNoSecrets(t, out)
	if !strings.Contains(out, "[security · high]") {
		t.Fatalf("badge lost after redaction:\n%s", out)
	}
}

// outputJSON feeds the GitHub Action in workflow mode, so it must not carry a
// secret in any comment field.
func TestOutputJSONRedacts(t *testing.T) {
	out := captureStdout(t, func() {
		if err := outputJSON([]model.LlmComment{secretBearingComment()}); err != nil {
			t.Fatalf("outputJSON: %v", err)
		}
	})
	assertNoSecrets(t, out)
	var payload struct {
		Comments []model.LlmComment `json:"comments"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(payload.Comments) != 1 || !strings.Contains(payload.Comments[0].Content, "[REDACTED:") {
		t.Fatalf("comment not redacted: %+v", payload.Comments)
	}
}

// SARIF message text and fix replacement content must both be redacted.
func TestSarifResultsRedactMessageAndFix(t *testing.T) {
	results := sarifResults([]model.LlmComment{secretBearingComment()})
	if len(results) != 1 {
		t.Fatalf("want 1 result, got %d", len(results))
	}
	assertNoSecrets(t, results[0].Message.Text)
	if len(results[0].Fixes) == 0 {
		t.Fatal("expected a fix")
	}
	inserted := results[0].Fixes[0].ArtifactChanges[0].Replacements[0].InsertedContent.Text
	assertNoSecrets(t, inserted)
	// Same-length masking keeps the fix region and code shape intact.
	if len(inserted) != len(secretBearingComment().SuggestionCode) {
		t.Fatalf("inserted content length changed: %d", len(inserted))
	}
}

// Masking is deterministic, so the fingerprint is stable across runs even when
// the underlying snippet held a secret.
func TestSarifFingerprintStableAcrossRuns(t *testing.T) {
	c := secretBearingComment()
	fp1 := sarifResults([]model.LlmComment{c})[0].PartialFingerprints[sarifFingerprintKey]
	fp2 := sarifResults([]model.LlmComment{c})[0].PartialFingerprints[sarifFingerprintKey]
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("fingerprint unstable: %q vs %q", fp1, fp2)
	}
}

// The project summary and analysis are LLM prose derived from repository code,
// so they cross the same boundary and must be redacted.
func TestOutputJSONRedactsSummaryAndAnalysis(t *testing.T) {
	var buf bytes.Buffer
	err := outputJSONWithWarnings(
		[]model.LlmComment{secretBearingComment()}, nil,
		1, 0, 0, 0, 0, 0, 0,
		"summary mentions "+emitSecretEmail, nil, nil,
		"", nil, "",
		nil, false, nil, &buf, nil, nil,
		&analysisOutput{
			Report:       &workflow.Report{Markdown: "analysis api_key=" + emitSecretToken},
			ReviewStatus: "complete",
		},
	)
	if err != nil {
		t.Fatalf("outputJSONWithWarnings: %v", err)
	}
	assertNoSecrets(t, buf.String())
}

// Text mode prints the project summary outside the comment renderer, so it
// needs its own pass through the boundary.
func TestEmitRunResultTextRedactsSummary(t *testing.T) {
	ag := &mockResultProvider{
		filesReviewed:  1,
		projectSummary: "project summary mentions api_key=" + emitSecretToken,
		warnings:       []agent.AgentWarning{{File: "a.go", Type: "subtask_error", Message: "token=SUPERSECRET123"}},
	}
	var buf bytes.Buffer
	if err := emitRunResult(context.Background(), ag, nil, time.Now(), "text", "human", nil, nil, &buf, nil); err != nil {
		t.Fatalf("emitRunResult: %v", err)
	}
	assertNoSecrets(t, buf.String())
}

// The text-mode analysis report prints errors, warnings, the stop reason and
// the markdown body directly.
func TestOutputAnalysisTextRedacts(t *testing.T) {
	out := &analysisOutput{
		ReviewStatus: "partial",
		Report: &workflow.Report{
			Status:             "failed",
			StopReason:         "api_key=" + emitSecretToken,
			Errors:             []string{"mail " + emitSecretEmail},
			DeclaredCompletion: "partial",
			Warnings:           []agent.AgentWarning{{Type: "behavior_limit_reached", Message: "token=SUPERSECRET123"}},
			Markdown:           "found token " + emitSecretGitHub,
		},
	}
	var buf bytes.Buffer
	outputAnalysisText(&buf, out)
	assertNoSecrets(t, buf.String())
}

// The text-mode retry report prints each request's path.
func TestOutputRetryReportTextRedactsFilePath(t *testing.T) {
	rep := &llm.RetryReport{
		TotalRequests: 1,
		Requests: []llm.RequestReport{{
			TaskType: string(session.MainTask),
			Outcome:  llm.OutcomeFailed,
			FilePath: "https://alice:hunter2@example.com/x.go",
		}},
	}
	var buf bytes.Buffer
	outputRetryReportText(&buf, rep)
	assertNoSecrets(t, buf.String())
}
