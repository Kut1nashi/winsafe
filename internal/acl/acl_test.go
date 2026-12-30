//go:build windows

package acl

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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

	before, err := GetMandatoryLabelInfo(valid)
	if err != nil {
		t.Fatalf("GetMandatoryLabelInfo(before) failed: %v", err)
	}

	saved, err := ApplyLowMandatoryLabel(valid)
	if err != nil {
		t.Fatalf("ApplyLowMandatoryLabel failed: %v", err)
	}

	during, err := GetMandatoryLabelInfo(valid)
	if err != nil {
		t.Fatalf("GetMandatoryLabelInfo(during) failed: %v", err)
	}
	if !during.Present || during.AceType != systemMandatoryLabelAceType {
		t.Fatalf("expected SYSTEM_MANDATORY_LABEL_ACE (0x11), got %+v", during)
	}
	if during.SID != "S-1-16-4096" {
		t.Fatalf("expected Low Integrity SID S-1-16-4096, got %q", during.SID)
	}
	if during.Mask != SystemMandatoryLabelNoWriteUp {
		t.Fatalf("expected NO_WRITE_UP mask (0x1), got 0x%x", during.Mask)
	}
	wantFlags := uint8(ObjectInheritAce | ContainerInheritAce)
	if during.AceFlags&wantFlags != wantFlags {
		t.Fatalf("expected OICI ace flags (0x%x), got 0x%x", wantFlags, during.AceFlags)
	}

	if err := saved.Restore(); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if saved.wasActive || saved.oldSD != 0 {
		t.Fatalf("expected SavedLabel to be deactivated and freed after successful Restore")
	}

	after, err := GetMandatoryLabelInfo(valid)
	if err != nil {
		t.Fatalf("GetMandatoryLabelInfo(after) failed: %v", err)
	}
	if after != before {
		t.Fatalf("expected label info after restore (%+v) to match initial state (%+v)", after, before)
	}
	t.Logf("ACE lifecycle verified: before=%+v -> during=%+v -> after=%+v", before, during, after)
}

func TestCheckNoOverlap(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	sibling := filepath.Join(root, "sibling")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}

	// Parent + child must be rejected regardless of order or casing
	if err := CheckNoOverlap([]string{root, sub}); err == nil {
		t.Fatalf("expected overlap error for parent/child")
	}
	if err := CheckNoOverlap([]string{strings.ToUpper(sub), root}); err == nil {
		t.Fatalf("expected overlap error for child/parent with different casing")
	}

	// Siblings and duplicate identical canonical paths must be allowed
	if err := CheckNoOverlap([]string{sub, sibling, strings.ToUpper(sub)}); err != nil {
		t.Fatalf("unexpected overlap error for siblings/duplicate: %v", err)
	}
}

func TestConcurrentPathLocksSerializeLabelRestore(t *testing.T) {
	dir := t.TempDir()

	// Simulated label store initialized to explicit Medium (S-1-16-8192)
	var storeMu sync.Mutex
	currentLabel := "S-1-16-8192"
	var maxConcurrent int
	var active int

	runOne := func(hold time.Duration) error {
		locks, err := AcquirePathLocks([]string{dir})
		if err != nil {
			return err
		}
		defer ReleasePathLocks(locks)

		storeMu.Lock()
		active++
		if active > maxConcurrent {
			maxConcurrent = active
		}
		saved := currentLabel
		currentLabel = "S-1-16-4096"
		storeMu.Unlock()

		time.Sleep(hold)

		storeMu.Lock()
		currentLabel = saved
		active--
		storeMu.Unlock()
		return nil
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs <- runOne(60 * time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		errs <- runOne(10 * time.Millisecond)
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent locked run failed: %v", err)
		}
	}

	if maxConcurrent != 1 {
		t.Fatalf("expected mutex to strictly serialize runs (maxConcurrent=1), got %d", maxConcurrent)
	}
	if currentLabel != "S-1-16-8192" {
		t.Fatalf("WS-01 REGRESSION: expected final label S-1-16-8192, got %s", currentLabel)
	}
}

func TestSavedLabelRetainsSnapshotOnFailure(t *testing.T) {
	dir := t.TempDir()
	saved, err := ApplyLowMandatoryLabel(dir)
	if err != nil {
		t.Fatalf("ApplyLowMandatoryLabel failed: %v", err)
	}
	// Restore using an invalid path with NUL byte to force failure before SetNamedSecurityInfoW
	origPath := saved.Path
	saved.Path = origPath + "\x00bad"
	if err := saved.Restore(); err == nil {
		saved.Close()
		t.Fatalf("expected Restore failure on invalid path")
	}
	if !saved.wasActive || saved.oldSD == 0 {
		t.Fatalf("WS-02 REGRESSION: snapshot was freed or deactivated on failed Restore()")
	}
	// Restore with the original path must now succeed and free the snapshot
	saved.Path = origPath
	if err := saved.Restore(); err != nil {
		saved.Close()
		t.Fatalf("retry Restore failed: %v", err)
	}
	if saved.wasActive || saved.oldSD != 0 {
		t.Fatalf("expected snapshot to be released after successful retry")
	}
}
