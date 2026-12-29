//go:build windows

package job

import "testing"

func TestParseSize(t *testing.T) {
	tests := []struct {
		in   string
		want uint64
	}{
		{"", 0},
		{"0", 0},
		{"512", 512},
		{"64K", 64 << 10},
		{"64KB", 64 << 10},
		{"128M", 128 << 20},
		{"512mb", 512 << 20},
		{"1G", 1 << 30},
		{"2GB", 2 << 30},
	}
	for _, tc := range tests {
		got, err := ParseSize(tc.in)
		if err != nil {
			t.Errorf("ParseSize(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
	if _, err := ParseSize("abc"); err == nil {
		t.Errorf("expected error for invalid size")
	}
}

func TestCreateAndQueryJob(t *testing.T) {
	obj, err := Create(Options{
		MaxMemoryBytes: 256 << 20,
		MaxProcesses:   8,
		AllowClipboard: false,
	})
	if err != nil {
		t.Fatalf("Create job failed: %v", err)
	}
	defer obj.Close()

	acc, err := obj.QueryAccounting()
	if err != nil {
		t.Fatalf("QueryAccounting failed: %v", err)
	}
	if acc.TotalProcesses != 0 {
		t.Fatalf("expected 0 processes in empty job, got %d", acc.TotalProcesses)
	}
}
