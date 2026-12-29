package envclean

import (
	"fmt"
	"sort"
	"strings"
)

// DefaultAllowlist contains the minimal safe Windows environment variables needed for processes to start.
var DefaultAllowlist = []string{
	"SYSTEMROOT",
	"WINDIR",
	"COMSPEC",
	"PATHEXT",
	"OS",
	"PROCESSOR_ARCHITECTURE",
	"NUMBER_OF_PROCESSORS",
	"SYSTEMDRIVE",
	"PATH",
}

// PresetDefaults defines environment allowlists and optional default limits per preset.
type PresetDefaults struct {
	AllowKeys    []string
	MaxMemBytes  uint64
	MaxProcesses uint32
}

var presets = map[string]PresetDefaults{
	"strict": {
		AllowKeys:    nil,
		MaxMemBytes:  256 << 20, // 256M
		MaxProcesses: 16,
	},
	"dev": {
		AllowKeys: []string{
			"USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
			"LANG", "LC_ALL", "TERM", "COLORTERM",
		},
	},
	"go": {
		AllowKeys: []string{
			"GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE", "GOPROXY", "GOFLAGS", "GOSUMDB", "CGO_ENABLED",
		},
	},
	"node": {
		AllowKeys: []string{
			"NODE_OPTIONS", "NPM_CONFIG_CACHE", "NPM_CONFIG_PREFIX", "PNPM_HOME", "YARN_CACHE_FOLDER",
		},
	},
	"python": {
		AllowKeys: []string{
			"PYTHONPATH", "PYTHONHOME", "PYTHONUTF8", "PYTHONIOENCODING", "VIRTUAL_ENV",
		},
	},
}

// SecretPatterns identify high-risk credential/token environment variables.
var SecretPatterns = []string{
	"API_KEY",
	"APIKEY",
	"SECRET",
	"ACCESS_TOKEN",
	"AUTH_TOKEN",
	"PRIVATE_KEY",
	"PASSWORD",
	"PASSWD",
	"CREDENTIAL",
	"DATABASE_URL",
	"OPENAI_",
	"ANTHROPIC_",
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"GITLAB_TOKEN",
	"AWS_SECRET",
	"AWS_SESSION_TOKEN",
	"AWS_ACCESS_KEY",
	"AZURE_CLIENT_SECRET",
	"AZURE_OPENAI",
	"SLACK_TOKEN",
	"STRIPE_KEY",
	"GOOGLE_API_KEY",
	"GOOGLE_APPLICATION_CREDENTIALS",
	"GEMINI_API_KEY",
}

// Options controls environment sanitization.
type Options struct {
	Preset       string
	ExplicitEnv  []string // KEY (passthrough from host) or KEY=VAL (inject)
	InheritEnv   bool     // inherit host env except secrets (unless AllowSecrets)
	AllowSecrets bool     // only meaningful with InheritEnv
	TempDir      string   // overrides TEMP and TMP
}

// Result holds the sanitized environment slice and audit summary.
type Result struct {
	Env                []string
	AllowedKeys        []string
	BlockedCount       int
	BlockedSecretCount int
}

// LookupPreset validates and returns a preset's defaults.
func LookupPreset(name string) (PresetDefaults, bool) {
	if name == "" {
		return PresetDefaults{}, true
	}
	p, ok := presets[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

// IsSecretKey reports whether an environment variable name looks like a credential or API key.
func IsSecretKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, pat := range SecretPatterns {
		if strings.Contains(upper, pat) {
			return true
		}
	}
	return false
}

// Build constructs a sanitized environment from hostEnv according to opts.
func Build(hostEnv []string, opts Options) (Result, error) {
	preset, ok := LookupPreset(opts.Preset)
	if !ok {
		return Result{}, fmt.Errorf("unknown preset %q (valid: strict, dev, go, node, python)", opts.Preset)
	}

	hostMap := make(map[string]string, len(hostEnv))
	hostCase := make(map[string]string, len(hostEnv))
	for _, entry := range hostEnv {
		k, v, found := strings.Cut(entry, "=")
		if !found || k == "" {
			continue
		}
		uk := strings.ToUpper(k)
		hostMap[uk] = v
		hostCase[uk] = k
	}

	out := make(map[string]string)
	outCase := make(map[string]string)

	addFromHost := func(k string) {
		uk := strings.ToUpper(k)
		if v, exists := hostMap[uk]; exists {
			out[uk] = v
			outCase[uk] = hostCase[uk]
		}
	}

	if opts.InheritEnv {
		for uk, v := range hostMap {
			if !opts.AllowSecrets && IsSecretKey(uk) {
				continue
			}
			out[uk] = v
			outCase[uk] = hostCase[uk]
		}
	} else {
		for _, k := range DefaultAllowlist {
			addFromHost(k)
		}
		for _, k := range preset.AllowKeys {
			addFromHost(k)
		}
	}

	// Process explicit --env flags (KEY or KEY=VAL)
	for _, spec := range opts.ExplicitEnv {
		if k, v, hasEq := strings.Cut(spec, "="); hasEq {
			k = strings.TrimSpace(k)
			if k == "" {
				return Result{}, fmt.Errorf("invalid --env entry %q: empty key", spec)
			}
			uk := strings.ToUpper(k)
			out[uk] = v
			outCase[uk] = k
		} else {
			k = strings.TrimSpace(spec)
			if k == "" {
				return Result{}, fmt.Errorf("invalid --env entry %q: empty key", spec)
			}
			addFromHost(k)
		}
	}

	// Redirect TEMP and TMP to sandbox-owned directory
	if opts.TempDir != "" {
		out["TEMP"] = opts.TempDir
		outCase["TEMP"] = "TEMP"
		out["TMP"] = opts.TempDir
		outCase["TMP"] = "TMP"
	}

	var res Result
	keys := make([]string, 0, len(out))
	for uk := range out {
		keys = append(keys, uk)
	}
	sort.Strings(keys)

	res.Env = make([]string, 0, len(keys))
	res.AllowedKeys = make([]string, 0, len(keys))
	for _, uk := range keys {
		name := outCase[uk]
		res.Env = append(res.Env, name+"="+out[uk])
		res.AllowedKeys = append(res.AllowedKeys, name)
	}

	for uk := range hostMap {
		if _, kept := out[uk]; !kept {
			res.BlockedCount++
			if IsSecretKey(uk) {
				res.BlockedSecretCount++
			}
		}
	}

	return res, nil
}
