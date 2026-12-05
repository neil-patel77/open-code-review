// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package telemetry

import (
	"strings"
	"testing"
)

func TestStringAttributesAreMasked(t *testing.T) {
	kv := AnyToAttr("message", "password=Zq9fakeVALUE123")
	if strings.Contains(kv.Value.AsString(), "Zq9fake") {
		t.Fatalf("leaked: %q", kv.Value.AsString())
	}
}
