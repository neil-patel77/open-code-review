// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package telemetry

import (
	"fmt"
	"strings"
	"testing"
)

// Telemetry is exported off-machine, so an error string must be masked before it
// becomes a span attribute, a status description or a recorded exception.
func TestRedactedErrMasksSecrets(t *testing.T) {
	err := redactedErr(fmt.Errorf("auth failed for https://alice:hunter2@example.com token=SUPERSECRET123"))
	if err == nil {
		t.Fatal("expected non-nil error")
	}
	for _, secret := range []string{"hunter2", "SUPERSECRET123"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("secret %q leaked in %q", secret, err.Error())
		}
	}
	if !strings.Contains(err.Error(), "[REDACTED:") {
		t.Fatalf("expected a redaction marker in %q", err.Error())
	}
}

func TestRedactedErrNil(t *testing.T) {
	if got := redactedErr(nil); got != nil {
		t.Fatalf("redactedErr(nil) = %v, want nil", got)
	}
}
