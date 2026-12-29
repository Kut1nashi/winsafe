//go:build windows

package acl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateAllowedDirDangerousPaths(t *testing.T) {
	var cases []string
	cases = append(cases, `C:\`, `E:\`)
	for _, env := range []string{"WINDIR", "PROGRAMFILES", "PROGRAMDATA", "USERPROFILE"} {
		if v := os.Getenv(env); v != "" {
			cases = append(cases, v)
		}
	}
	if up := os.Getenv("USERPROFILE"); up != "" {
		cases = append(cases,
			filepath.Join(up, ".ssh"),
			filepath.Join(up, ".aws"),
			filepath.Join(up, ".gnupg"),
			filepath.Join(up, "AppData"),
		)
	}

	for _, p := range cases {
		if _, err := ValidateAllowedDir(p); err == nil {
			t.Errorf("expected dangerous path %q to be rejected, but it was allowed", p)
		} else {
			t.Logf("Rejected %q: %v", p, err)
		}
	}
}

func TestApplyAndRestoreLowMandatoryLabel(t *testing.T) {
	dir := t.TempDir()
	valid, err := ValidateAllowedDir(dir)
	if err != nil {
		t.Fatalf("ValidateAllowedDir(t.TempDir()) unexpectedly failed: %v", err)
	}

	before, err := HasExplicitLowLabel(valid)
	if err != nil {
		t.Fatalf("HasExplicitLowLabel(before) failed: %v", err)
	}

	saved, err := ApplyLowMandatoryLabel(valid)
	if err != nil {
		t.Fatalf("ApplyLowMandatoryLabel failed: %v", err)
	}

	during, err := HasExplicitLowLabel(valid)
	if err != nil {
		t.Fatalf("HasExplicitLowLabel(during) failed: %v", err)
	}
	if !during {
		t.Fatalf("expected explicit Low-IL label to be present after ApplyLowMandatoryLabel")
	}

	if err := saved.Restore(); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}

	after, err := HasExplicitLowLabel(valid)
	if err != nil {
		t.Fatalf("HasExplicitLowLabel(after) failed: %v", err)
	}
	if after != before {
		t.Fatalf("expected label state after restore (%t) to match initial state (%t)", after, before)
	}
	t.Logf("Label lifecycle verified: before=%t -> during=%t -> after=%t", before, during, after)
}
