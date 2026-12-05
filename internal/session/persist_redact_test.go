// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/open-code-review/internal/model"
)

// Session records are written to disk unconditionally, so every field that can
// carry repository content or provider text must be masked before it lands in
// the JSONL file. This walks the record types the writer exposes.
func TestSessionJSONLRedactsSecrets(t *testing.T) {
	tmpHome := t.TempDir()
	setTestHome(t, tmpHome)

	repoDir := t.TempDir()
	sessionID := generateUUID()
	jw, err := newJSONLWriter(sessionID, repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	if err != nil {
		t.Fatalf("newJSONLWriter: %v", err)
	}
	jw.WriteSessionStart(time.Now())
	jw.WriteLLMRequest("a.go", MainTask, 1, []map[string]any{
		{"role": "user", "content": "please review api_key=SUPERSECRET123"},
	})
	jw.WriteLLMResponse("a.go", MainTask, "the token is ghp_abcdefghijklmnopqrstuvwxyz0123456789", "reasoning about jane.doe@example.com", nil, "m", TokenUsage{}, time.Millisecond, map[string]any{"raw": "Bearer sk-abc123XYZ"})
	jw.WriteToolCall("a.go", MainTask, "read_file", `{"path":"a.go"}`, "password = \"hunter2\"", true, time.Millisecond)
	jw.WriteLLMError("a.go", MainTask, 2, "auth failed for https://alice:hunter2@example.com", time.Millisecond)
	jw.WriteReviewItemDone("a.go", "", "", "fp", []model.LlmComment{{
		Path:           "a.go",
		Content:        "leaks api_key=SUPERSECRET123",
		SuggestionCode: `password := "hunter2"`,
		ExistingCode:   `token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"`,
	}})
	jw.WriteReviewItemFailed("b.go", "", "", "fp", "failed reading token: SUPERSECRET123")
	if err := jw.WriteSessionEnd(time.Second, []string{"a.go"}, 0, nil, nil); err != nil {
		t.Fatalf("WriteSessionEnd: %v", err)
	}
	jw.closeLockLocked()

	sessionFile := filepath.Join(tmpHome, ".opencodereview", "test-sessions", encodeRepoPath(repoDir), sessionID+".jsonl")
	data, err := os.ReadFile(sessionFile)
	if err != nil {
		t.Fatalf("read session file: %v", err)
	}
	for _, secret := range []string{
		"SUPERSECRET123",
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"jane.doe@example.com",
		"sk-abc123XYZ",
		"hunter2",
	} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret %q leaked into session file:\n%s", secret, data)
		}
	}
	if !strings.Contains(string(data), "[REDACTED:") {
		t.Fatalf("expected a redaction marker in session file:\n%s", data)
	}
	// The session must stay machine-readable: every line is valid JSON and the
	// structural fields survive.
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatalf("invalid JSON line: %s", line)
		}
	}
	if !strings.Contains(string(data), `"sessionId"`) || !strings.Contains(string(data), `"type"`) {
		t.Fatalf("structural fields lost:\n%s", data)
	}
}

// Redaction must preserve numbers exactly; usage counters must not be mangled by
// the JSON round-trip.
func TestSessionJSONLKeepsNumericFields(t *testing.T) {
	tmpHome := t.TempDir()
	setTestHome(t, tmpHome)
	repoDir := t.TempDir()
	sessionID := generateUUID()
	jw, err := newJSONLWriter(sessionID, repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	if err != nil {
		t.Fatalf("newJSONLWriter: %v", err)
	}
	jw.WriteLLMResponse("a.go", MainTask, "ok", "", nil, "m", TokenUsage{PromptTokens: 9007199254740993}, time.Millisecond, nil)
	jw.flushAndClose()

	sessionFile := filepath.Join(tmpHome, ".opencodereview", "test-sessions", encodeRepoPath(repoDir), sessionID+".jsonl")
	data, err := os.ReadFile(sessionFile)
	if err != nil {
		t.Fatalf("read session file: %v", err)
	}
	if !strings.Contains(string(data), "9007199254740993") {
		t.Fatalf("large integer mangled:\n%s", data)
	}
}
