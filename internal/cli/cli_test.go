package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kut1nashi/winsafe/internal/sandbox"
)

func TestParseAndDryRun(t *testing.T) {
	var stdout, stderr bytes.Buffer
	tmp := t.TempDir()

	code := Run([]string{
		"--dry-run",
		"--rw", tmp,
		"--preset", "strict",
		"--env", "SAFE_TEST=1",
		"--audit-json", "-",
		"--",
		"cmd.exe", "/c", "echo", "ok",
	}, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("expected exit 0, got %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "S-1-16-4096") {
		t.Fatalf("dry-run output missing Low Integrity SID:\n%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "KILL_ON_JOB_CLOSE=true") {
		t.Fatalf("dry-run output missing KILL_ON_JOB_CLOSE:\n%s", stdout.String())
	}

	var rep sandbox.AuditReport
	if err := json.Unmarshal(stderr.Bytes(), &rep); err != nil {
		t.Fatalf("failed to parse --audit-json output: %v\nraw:\n%s", err, stderr.String())
	}
	if !rep.DryRun || !rep.Policy.ClipboardBlocked {
		t.Fatalf("unexpected audit report: %+v", rep)
	}
	if rep.Version != "0.1.1" {
		t.Fatalf("expected version 0.1.1, got %q", rep.Version)
	}
}

func TestAuditJSONEmittedOnRunError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	parent := t.TempDir()
	child := filepath.Join(parent, "child")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	auditFile := filepath.Join(parent, "audit.json")

	code := Run([]string{
		"--rw", parent,
		"--rw", child,
		"--audit-json", auditFile,
		"--",
		"cmd.exe", "/c", "echo", "ok",
	}, &stdout, &stderr)

	if code == 0 {
		t.Fatalf("expected non-zero exit code on overlapping --rw error")
	}
	if !strings.Contains(stderr.String(), "winsafe: error:") {
		t.Fatalf("expected error message on stderr, got: %s", stderr.String())
	}
	raw, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatalf("expected --audit-json file to be written even on Run error: %v", err)
	}
	var rep sandbox.AuditReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("invalid audit json: %v\nraw:\n%s", err, string(raw))
	}
	if rep.Version != "0.1.1" {
		t.Fatalf("expected version 0.1.1, got %q", rep.Version)
	}
}
