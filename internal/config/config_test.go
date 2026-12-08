package config

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", os.Getenv("UPDATE_GOLDEN") == "1", "rewrite golden files")

func noEnv(string) (string, bool) { return "", false }

// Every validation and decoding message is pinned by a golden file, so a
// change to user-facing text is always a reviewed change.
func TestErrorGolden(t *testing.T) {
	files, _ := filepath.Glob("testdata/errors/*")
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, ".golden") {
			continue
		}
		n++
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(filepath.Clean(f))
			if err != nil {
				t.Fatal(err)
			}
			format, _ := FormatOf(f)
			_, err = Parse(data, format, "/cfg", noEnv)
			if err == nil {
				t.Fatalf("%s: want an error", f)
			}
			var ce *Error
			if !errors.As(err, &ce) {
				t.Fatalf("want *Error, got %T", err)
			}
			for _, p := range ce.Problems {
				if p.Problem == "" {
					t.Errorf("problem without text: %+v", p)
				}
				if p.Fix == "" {
					t.Errorf("problem without a fix (every message must say what to do): %+v", p)
				}
			}
			golden := strings.TrimSuffix(f, filepath.Ext(f)) + ".golden"
			got := err.Error() + "\n"
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(filepath.Clean(golden))
			if err != nil {
				t.Fatalf("%v (run with UPDATE_GOLDEN=1 to create it)", err)
			}
			if got != string(want) {
				t.Errorf("message changed for %s.\n--- got\n%s--- want\n%s", f, got, want)
			}
		})
	}
	if n < 30 {
		t.Fatalf("only %d error cases", n)
	}
}

func TestYAMLAndJSONAreEquivalent(t *testing.T) {
	y, err := os.ReadFile("testdata/full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	j, err := os.ReadFile("testdata/full.json")
	if err != nil {
		t.Fatal(err)
	}
	cy, err := Parse(y, "yaml", "/cfg", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	cj, err := Parse(j, "json", "/cfg", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cy, cj) {
		by, _ := Marshal(cy, "json")
		bj, _ := Marshal(cj, "json")
		t.Fatalf("YAML and JSON differ:\n%s\n----\n%s", by, bj)
	}
}

func TestLoadFromDisk(t *testing.T) {
	c, err := Load("testdata/full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs("testdata")
	if want := filepath.Join(abs, "tls/cert.pem"); c.TLS.Certificates[0].Cert != want {
		t.Errorf("cert path = %q, want %q", c.TLS.Certificates[0].Cert, want)
	}
	if c.File != "testdata/full.yaml" {
		t.Errorf("File = %q", c.File)
	}
	if _, err := Load("testdata/missing.yaml"); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("missing file: %v", err)
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "pquantproxy.toml")
	if err := os.WriteFile(bad, []byte("version = 2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), "extension") {
		t.Errorf("toml: %v", err)
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, bytes.Repeat([]byte("#"), MaxFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "larger than 1 MiB") {
		t.Errorf("big: %v", err)
	}
	broken := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(broken, []byte("version: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(broken); err == nil || !strings.HasPrefix(err.Error(), broken+" has") {
		t.Errorf("error should name the file: %v", err)
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte(`
version: 2
listen: ":8443"
tls: {certificates: [{cert: c.pem, key: k.pem}]}
signer: {local: {dir: keys}}
idps: [{name: okta, countersigned_by: {keys_dir: pub}, native: {audiences: [a]}, issuers: [https://i]}]
routes:
  - {role: edge, idp: okta, upstreams: ["http://127.0.0.1:1"]}
  - {role: guard, upstreams: ["http://127.0.0.1:2"]}
  - {role: egress, upstreams: ["https://scim.example.com"]}
tunnels: [{mode: out, listen: "127.0.0.1:1", upstream: "h:2"}]
`), "yaml", "/cfg", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name string
		got  any
		want any
	}{
		{"profile", c.Profile, "default"},
		{"admin", c.Admin, "127.0.0.1:9090"},
		{"drain", c.DrainDelay.D(), 5 * time.Second},
		{"reload", c.ReloadInterval.D(), 30 * time.Second},
		{"skew", c.ClockSkew.D(), 60 * time.Second},
		{"tls", c.TLS.Policy, "pq-only"},
		{"signer type", c.Signer.Type, "local"},
		{"signer alg", c.Signer.Algorithm, "ML-DSA-65"},
		{"keys dir", c.Signer.Local.Dir, "/cfg/keys"},
		{"policy mode", c.Policy.Default.Mode, "monitor"},
		{"accept", c.Policy.Default.Accept, []string{"countersig", "native"}},
		{"cs algs", c.IDPs[0].CountersignedBy.Algorithms, DefaultCountersigAlgorithms},
		{"native algs", c.IDPs[0].Native.Algorithms, DefaultNativeAlgorithms},
		{"route name", c.Routes[0].Name, "route-1"},
		{"path", c.Routes[0].Match.PathPrefix, "/"},
		{"wrap", *c.Routes[0].Wrap, true},
		{"max ttl", c.Routes[0].MaxTTL.D(), time.Hour},
		{"form ttl", c.Routes[0].FormTTL.D(), 5 * time.Minute},
		{"token paths", c.Routes[0].TokenPaths, DefaultTokenPaths},
		{"edge upstream policy", c.Routes[0].UpstreamTLSPolicy, "pq-preferred"},
		{"edge preserve host", *c.Routes[0].PreserveHost, true},
		{"guard front", c.Routes[1].Front, "inline"},
		{"guard forms", c.Routes[1].FormFields, DefaultFormFields},
		{"egress policy", c.Routes[2].UpstreamTLSPolicy, "pq-only"},
		{"egress ttl", c.Routes[2].EgressTTL.D(), 5 * time.Minute},
		{"egress preserve host", *c.Routes[2].PreserveHost, false},
		{"log", c.DecisionLog.Path, "stdout"},
		{"log size", c.DecisionLog.MaxSize, Size(100 << 20)},
		{"log files", c.DecisionLog.MaxFiles, 10},
		{"sample", *c.DecisionLog.SampleAllowed, 1.0},
		{"tunnel name", c.Tunnels[0].Name, "tunnel-1"},
		{"tunnel policy", c.Tunnels[0].TLSPolicy, "pq-only"},
	}
	for _, ch := range checks {
		if !reflect.DeepEqual(ch.got, ch.want) {
			t.Errorf("%s = %v, want %v", ch.name, ch.got, ch.want)
		}
	}
}

func TestProfileCNSA2Defaults(t *testing.T) {
	c, err := Parse([]byte(`
version: 2
profile: cnsa2
listen: ":8443"
tls: {certificates: [{cert: c.pem, key: k.pem}]}
signer: {local: {dir: keys}}
authz: {grpc_listen: ":9191"}
idps: [{name: okta, countersigned_by: {keys_dir: pub}}]
routes:
  - {role: egress, upstreams: ["https://scim.example.com"]}
  - {role: guard, front: authz}
tunnels: [{mode: out, listen: "127.0.0.1:1", upstream: "h:2"}]
`), "yaml", "/cfg", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS.Policy != "cnsa2" || c.Signer.Algorithm != "ML-DSA-87" || c.Routes[0].UpstreamTLSPolicy != "cnsa2" || c.Tunnels[0].TLSPolicy != "cnsa2" {
		t.Fatalf("cnsa2 defaults not applied: tls=%s alg=%s egress=%s tunnel=%s", c.TLS.Policy, c.Signer.Algorithm, c.Routes[0].UpstreamTLSPolicy, c.Tunnels[0].TLSPolicy)
	}
	if c.Authz.MaxRequestBody != 64<<10 || c.Authz.MaxInFlight != 4096 || len(c.Authz.TrustedProxies) != 2 {
		t.Fatalf("authz defaults: %+v", c.Authz)
	}
	if c.Routes[1].UpstreamTLSPolicy != "" {
		t.Errorf("authz route should have no upstream defaults")
	}
}

func TestGuardFrontDefaultsToAuthzWithoutListener(t *testing.T) {
	c, err := Parse([]byte(`
version: 2
authz: {http_listen: ":8080"}
idps: [{name: okta, countersigned_by: {keys_dir: pub}}]
routes: [{role: guard}]
`), "yaml", "/cfg", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Routes[0].Front != FrontAuthz || c.HasInline() {
		t.Fatalf("front = %q", c.Routes[0].Front)
	}
}

func TestUnknownFieldSuggestion(t *testing.T) {
	_, err := Parse([]byte("version: 2\nroutes: [{role: guard, upstrems: []}]\n"), "yaml", "/cfg", noEnv)
	if err == nil || !strings.Contains(err.Error(), `did you mean "upstreams"?`) || !strings.Contains(err.Error(), "routes[0].upstrems") {
		t.Fatalf("got %v", err)
	}
	_, err = Parse([]byte(`{"version":2,"tunnels":[{"mode":"out","listen":"127.0.0.1:1","upstream":"h:2","servername":"x"}]}`), "json", "/cfg", noEnv)
	if err == nil || !strings.Contains(err.Error(), `did you mean "server_name"?`) {
		t.Fatalf("got %v", err)
	}
}

func TestPathResolution(t *testing.T) {
	c, err := Parse([]byte(`
version: 2
listen: ":8443"
tls: {certificates: [{cert: tls/c.pem, key: /etc/pq/k.pem}]}
idps: [{name: i, countersigned_by: {keys_dir: ../trust/pub}}]
routes: [{role: guard, upstreams: ["http://127.0.0.1:1"], upstream_ca: ca.pem}]
decision_log: {path: logs/d.jsonl, subject_hmac_key_file: hmac.key}
`), "yaml", "/srv/pq", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	for got, want := range map[string]string{
		c.TLS.Certificates[0].Cert:               "/srv/pq/tls/c.pem",
		c.TLS.Certificates[0].Key:                "/etc/pq/k.pem",
		c.IDPs[0].CountersignedBy.KeysDir:        "/srv/trust/pub",
		c.Routes[0].UpstreamCA:                   "/srv/pq/ca.pem",
		c.DecisionLog.Path:                       "/srv/pq/logs/d.jsonl",
		c.DecisionLog.SubjectHMACKeyFile:         "/srv/pq/hmac.key",
		c.Routes[0].Upstreams[0] + "|not-a-path": "http://127.0.0.1:1|not-a-path",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	c, err = Parse([]byte("version: 2\ndecision_log: {path: stderr}\ntunnels: [{mode: out, listen: \"127.0.0.1:1\", upstream: \"h:2\"}]\n"), "yaml", "/srv", noEnv)
	if err != nil || c.DecisionLog.Path != "stderr" {
		t.Fatalf("stderr should stay as it is: %v %q", err, c.DecisionLog.Path)
	}
}

func TestEnvExpansionLimits(t *testing.T) {
	env := map[string]string{"VAULT_TOKEN_DIR": "/run/vault", "ROLE": "arn:aws:iam::1:role/pq", "KEYS": "/evil"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	c, err := Parse([]byte(`
version: 2
signer:
  type: vault-kv
  vault: {address: "https://vault:8200", token_file: "${VAULT_TOKEN_DIR}/token", kv: {path: p}}
  aws_kms: {key_id: k, role_arn: "${ROLE}"}
tunnels: [{mode: out, listen: "127.0.0.1:1", upstream: "h:2"}]
`), "yaml", "/cfg", lookup)
	if err != nil {
		t.Fatal(err)
	}
	if c.Signer.Vault.TokenFile != "/run/vault/token" || c.Signer.AWSKMS.RoleARN != "arn:aws:iam::1:role/pq" {
		t.Fatalf("expansion: %q %q", c.Signer.Vault.TokenFile, c.Signer.AWSKMS.RoleARN)
	}
	// Never in key paths.
	_, err = Parse([]byte(`
version: 2
signer: {local: {dir: "${KEYS}"}}
tunnels: [{mode: out, listen: "127.0.0.1:1", upstream: "h:2"}]
`), "yaml", "/cfg", lookup)
	if err == nil || !strings.Contains(err.Error(), "signer.local.dir") || !strings.Contains(err.Error(), "not expanded") {
		t.Fatalf("key path expansion must be refused: %v", err)
	}
	// A lone $ and an unterminated ${ are kept as written.
	if got, missing := expand("a$b${c", lookup); got != "a$b${c" || missing != nil {
		t.Fatalf("expand = %q %v", got, missing)
	}
}

func TestDurationAndSize(t *testing.T) {
	for in, want := range map[time.Duration]string{0: "0s", 10 * time.Second: "10s", 5 * time.Minute: "5m", time.Hour: "1h", 168 * time.Hour: "168h", 90 * time.Second: "1m30s", 1500 * time.Millisecond: "1.5s"} {
		if got := Duration(in).String(); got != want {
			t.Errorf("Duration(%v) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]Size{"64KiB": 64 << 10, "100MiB": 100 << 20, "1GiB": 1 << 30, "1KB": 1000, "2MB": 2e6, "3GB": 3e9, "17": 17, "5B": 5, "\t7 KiB\t": 7 << 10} {
		got, err := ParseSize(in)
		if err != nil || got != want {
			t.Errorf("ParseSize(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "-1", "lots", "1TiB", "-5KiB", "99999999999999999999GiB"} {
		if _, err := ParseSize(bad); err == nil {
			t.Errorf("ParseSize(%q) should fail", bad)
		}
	}
	for in, want := range map[Size]string{0: "0", 1024: "1KiB", 1 << 20: "1MiB", 3 << 30: "3GiB", 1000: "1000"} {
		if got := in.String(); got != want {
			t.Errorf("Size(%d) = %q, want %q", in, got, want)
		}
	}
	var z Size
	if err := z.UnmarshalJSON([]byte("-3")); err == nil {
		t.Error("negative size accepted")
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	y, _ := os.ReadFile("testdata/full.yaml")
	c, err := Parse(y, "yaml", "/cfg", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"yaml", "json"} {
		out, err := Marshal(c, format)
		if err != nil {
			t.Fatal(err)
		}
		c2, err := Parse(out, format, "/cfg", noEnv)
		if err != nil {
			t.Fatalf("%s output does not load:\n%s\n%v", format, out, err)
		}
		if !reflect.DeepEqual(c, c2) {
			t.Fatalf("%s round trip changed the config:\n%s", format, out)
		}
	}
	if _, err := Marshal(c, "toml"); err == nil {
		t.Error("unknown format accepted")
	}
	if !strings.HasPrefix(mustMarshal(t, c), "version: 2\nprofile: default\n") {
		t.Errorf("YAML output does not keep schema order:\n%s", mustMarshal(t, c))
	}
}

func mustMarshal(t *testing.T, c *Config) string {
	t.Helper()
	b, err := Marshal(c, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFingerprintFollowsFiles(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "pub")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "pquantproxy.yaml")
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(cfg, "version: 2\nauthz: {http_listen: \":8080\"}\nidps: [{name: i, countersigned_by: {keys_dir: pub}}]\nroutes: [{role: guard}]\n")
	c, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := Fingerprint(c)
	if Fingerprint(c) != a {
		t.Fatal("fingerprint is not stable")
	}
	write(filepath.Join(keys, "new.pub"), "x")
	if Fingerprint(c) == a {
		t.Fatal("a new key file must change the fingerprint")
	}
}

func TestSchemaAndFields(t *testing.T) {
	b, err := JSONSchema()
	if err != nil || !bytes.Contains(b, []byte(`"draft/2020-12`)) && !bytes.Contains(b, []byte(`2020-12`)) {
		t.Fatalf("schema: %v", err)
	}
	fields := Fields()
	seen := map[string]bool{}
	for _, f := range fields {
		if f.Doc == "" {
			t.Errorf("%s has no doc tag; every setting must be documented", f.Path)
		}
		seen[f.Path] = true
	}
	for _, want := range []string{"version", "routes[].match.host", "idps[].countersigned_by.keyset_url", "decision_log.sample_allowed", "signer.vault.transit.key"} {
		if !seen[want] {
			t.Errorf("Fields() lacks %s", want)
		}
	}
}

func TestSuggest(t *testing.T) {
	for in, want := range map[string]string{"listn": "listen", "upstrems": "upstreams", "xyzzy": "", "ROUTES": ""} {
		if got := suggest(in, []string{"listen", "upstreams", "routes"}); got != want {
			t.Errorf("suggest(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("a", 100)
	if levenshtein(long, long) != 0 || levenshtein(long, "a") < 3 {
		t.Error("long strings")
	}
}

func FuzzLoad(f *testing.F) {
	for _, p := range []string{"testdata/full.yaml", "testdata/full.json"} {
		if b, err := os.ReadFile(filepath.Clean(p)); err == nil {
			f.Add(b, strings.HasSuffix(p, ".json"))
		}
	}
	errs, _ := filepath.Glob("testdata/errors/*.yaml")
	for _, p := range errs {
		if b, err := os.ReadFile(filepath.Clean(p)); err == nil {
			f.Add(b, false)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, isJSON bool) {
		format := "yaml"
		if isJSON {
			format = "json"
		}
		c, err := Parse(data, format, "/cfg", noEnv)
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) || len(ce.Problems) == 0 {
				t.Fatalf("error is not a *Error with problems: %T %v", err, err)
			}
			return
		}
		// Anything that loads must survive a round trip.
		out, err := Marshal(c, "json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(out, "json", "/cfg", noEnv); err != nil {
			t.Fatalf("valid config does not reload after Marshal: %v\n%s", err, out)
		}
	})
}

func TestEnforcesAndFailOpenSafe(t *testing.T) {
	guard := func(mode string) Route { return Route{Name: "api", Role: RoleGuard, Mode: mode} }
	cases := []struct {
		name string
		c    Config
		want bool // Enforces
	}{
		{"no routes", Config{}, false},
		{"edge only, enforce default", Config{Routes: []Route{{Role: RoleEdge}}, Policy: Policy{Default: PolicyDefault{Mode: ModeEnforce}}}, false},
		{"monitor route", Config{Routes: []Route{guard(ModeMonitor)}}, false},
		{"enforce route", Config{Routes: []Route{guard(ModeMonitor), guard(ModeEnforce)}}, true},
		{"enforce default", Config{Routes: []Route{guard("")}, Policy: Policy{Default: PolicyDefault{Mode: ModeEnforce}}}, true},
		{"enforce rule", Config{Routes: []Route{guard("")}, Policy: Policy{Rules: []Rule{{Name: "a", Mode: ModeOff}, {Name: "b", Mode: ModeEnforce}}}}, true},
		{"off and monitor rules", Config{Routes: []Route{guard("")}, Policy: Policy{Rules: []Rule{{Name: "a", Mode: ModeOff}, {Name: "b", Mode: ModeMonitor}}}}, false},
	}
	for _, c := range cases {
		if got := c.c.Enforces(); got != c.want {
			t.Errorf("%s: Enforces = %v, want %v", c.name, got, c.want)
		}
		if c.c.FailOpenSafe() == c.want {
			t.Errorf("%s: FailOpenSafe must be the opposite of Enforces", c.name)
		}
	}
}

// TestGuardEmptyFormFields checks that form_fields: [] turns form checks
// off on a guard route (the docs suggest it for upload routes that never
// take SAML), while an unset list gets the defaults.
func TestGuardEmptyFormFields(t *testing.T) {
	c, err := Parse([]byte(`
version: 2
listen: ":8443"
tls: {certificates: [{cert: c.pem, key: k.pem}]}
idps: [{name: okta, countersigned_by: {keys_dir: pub}, issuers: [https://i]}]
routes:
  - {name: uploads, role: guard, match: {path_prefix: /upload}, upstreams: ["http://127.0.0.1:2"], form_fields: []}
  - {name: app, role: guard, upstreams: ["http://127.0.0.1:2"]}
`), "yaml", "/cfg", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Routes[0].FormFields; got == nil || len(got) != 0 {
		t.Errorf("form_fields: [] became %v, want an empty list", got)
	}
	if got := c.Routes[1].FormFields; len(got) != len(DefaultFormFields) {
		t.Errorf("unset form_fields became %v, want %v", got, DefaultFormFields)
	}
}
