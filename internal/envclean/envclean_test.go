package envclean

import (
	"strings"
	"testing"
)

func envToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			m[strings.ToUpper(k)] = v
		}
	}
	return m
}

func TestDenyByDefaultBlocksSecrets(t *testing.T) {
	host := []string{
		`SystemRoot=C:\Windows`,
		`PATH=C:\Windows\System32`,
		`OPENAI_API_KEY=sk-secret`,
		`ANTHROPIC_API_KEY=sk-ant-secret`,
		`GITHUB_TOKEN=ghp_secret`,
		`CUSTOM_PASS=12345`,
		`PASSTHROUGH_OK=yes`,
	}

	res, err := Build(host, Options{
		ExplicitEnv: []string{"PASSTHROUGH_OK", "INJECTED=hello"},
		TempDir:     `E:\tmp\sbx`,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	m := envToMap(res.Env)
	for _, blocked := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "CUSTOM_PASS"} {
		if _, ok := m[blocked]; ok {
			t.Errorf("expected %s to be stripped, but it leaked", blocked)
		}
	}
	if m["PASSTHROUGH_OK"] != "yes" {
		t.Errorf("expected PASSTHROUGH_OK=yes, got %q", m["PASSTHROUGH_OK"])
	}
	if m["INJECTED"] != "hello" {
		t.Errorf("expected INJECTED=hello, got %q", m["INJECTED"])
	}
	if m["TEMP"] != `E:\tmp\sbx` || m["TMP"] != `E:\tmp\sbx` {
		t.Errorf("expected TEMP/TMP redirected to sandbox temp dir, got TEMP=%q TMP=%q", m["TEMP"], m["TMP"])
	}
	if res.BlockedSecretCount != 3 {
		t.Errorf("expected BlockedSecretCount=3, got %d", res.BlockedSecretCount)
	}
}

func TestInheritEnvStillFiltersSecrets(t *testing.T) {
	host := []string{
		`FOO=bar`,
		`AWS_SECRET_ACCESS_KEY=supersecret`,
	}
	res, err := Build(host, Options{InheritEnv: true})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	m := envToMap(res.Env)
	if m["FOO"] != "bar" {
		t.Errorf("expected FOO=bar")
	}
	if _, ok := m["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Errorf("expected AWS_SECRET_ACCESS_KEY to be filtered under --inherit-env")
	}

	resAll, err := Build(host, Options{InheritEnv: true, AllowSecrets: true})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	mAll := envToMap(resAll.Env)
	if mAll["AWS_SECRET_ACCESS_KEY"] != "supersecret" {
		t.Errorf("expected AWS_SECRET_ACCESS_KEY allowed under --inherit-env --allow-secrets")
	}
}

func TestGoPreset(t *testing.T) {
	host := []string{
		`GOROOT=E:\Apps\go`,
		`GOPATH=E:\Apps\go-work\gopath`,
		`OPENAI_API_KEY=sk-nope`,
	}
	res, err := Build(host, Options{Preset: "go"})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	m := envToMap(res.Env)
	if m["GOROOT"] != `E:\Apps\go` || m["GOPATH"] != `E:\Apps\go-work\gopath` {
		t.Errorf("go preset missing GOROOT/GOPATH: %v", m)
	}
	if _, ok := m["OPENAI_API_KEY"]; ok {
		t.Errorf("go preset must still block OPENAI_API_KEY")
	}
}
