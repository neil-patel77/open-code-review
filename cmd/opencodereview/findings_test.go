// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/agent"
)

func TestSARIFWarningMessagesAreMasked(t *testing.T) {
	data, err := json.Marshal(sarifInvocationFromRun([]agent.AgentWarning{{Type: "x", Message: "password=Zq9fakeVALUE123"}}, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "Zq9fake") {
		t.Fatalf("leaked: %s", data)
	}
}
