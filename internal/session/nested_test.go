// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package session

import (
	"encoding/json"
	"strings"
	"testing"
)

// Card 239 F3: tool_calls arguments are JSON inside a string, several levels
// deep. Free text and keyed values at any depth must be masked, and the result
// must still be valid JSON with the same shape.
func TestNestedToolCallArgumentsAreMasked(t *testing.T) {
	const v = "Synth777XQ9SecretValue"
	args, err := json.Marshal(map[string]any{"comments": []any{map[string]any{
		"content":       "The config sets the credential to " + v + " in plaintext.",
		"existing_code": `password := "` + v + `"`,
		"meta":          map[string]any{"deep": map[string]any{"deeper": map[string]any{"api_key": v, "note": "token: " + v}}},
		"line":          json.Number("9007199254740993"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := marshalRedactedRecord(map[string]any{
		"type":       "llm_response",
		"tool_calls": []any{map[string]any{"id": "c1", "name": "code_comment", "arguments": string(args)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), v) {
		t.Fatalf("leaked in %s", data)
	}
	var rec struct {
		ToolCalls []struct {
			Arguments string `json:"arguments"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(data, &rec); err != nil || len(rec.ToolCalls) != 1 {
		t.Fatalf("record no longer valid: %v %s", err, data)
	}
	var back map[string]any
	dec := json.NewDecoder(strings.NewReader(rec.ToolCalls[0].Arguments))
	dec.UseNumber()
	if err := dec.Decode(&back); err != nil {
		t.Fatalf("arguments are no longer valid JSON: %v %q", err, rec.ToolCalls[0].Arguments)
	}
	if !strings.Contains(rec.ToolCalls[0].Arguments, "9007199254740993") {
		t.Errorf("number changed: %q", rec.ToolCalls[0].Arguments)
	}
}

func TestArgumentsThatAreNotJSONAreStillMasked(t *testing.T) {
	data, err := marshalRedactedRecord(map[string]any{"arguments": "not json, the credential is Synth777XQ9SecretValue"})
	if err != nil || strings.Contains(string(data), "Synth777") {
		t.Fatalf("%v %s", err, data)
	}
}
