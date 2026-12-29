package cli

import (
	"bytes"
	"encoding/json"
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
}
