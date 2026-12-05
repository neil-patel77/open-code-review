// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package session

import (
	"strings"
	"testing"
)

func TestSessionRecordFindings(t *testing.T) {
	data, err := marshalRedactedRecord(map[string]any{
		"filePath": "units/getty@tty1.sh", "gitBranch": "fix/a@b.io",
		"suggestion_code": `password := "Zq9fakeVALUE123"`,
		"nested":          map[string]any{"password": "Zq9fakeVALUE123", "api_key": "Zq9fakeVALUE123", "DB_PASSWORD": "Zq9fakeVALUE123", "token": "Zq9fakeVALUE123"},
		"newPath":         "u/a@b.io", "oldPath": "u/c@d.io",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, want := range []string{"units/getty@tty1.sh", "fix/a@b.io", "u/a@b.io", "u/c@d.io", `"suggestion_code":""`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	if strings.Contains(got, "Zq9fake") {
		t.Errorf("leaked: %s", got)
	}
}
