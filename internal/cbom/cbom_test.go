package cbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sample(t *testing.T) []byte {
	t.Helper()
	b := New()
	idp := b.Service("login.example.com", "https://login.example.com")
	api := b.Service("api.example.com", "https://api.example.com")
	b.Algorithm(idp, JOSE("RS256", 2048))
	b.Algorithm(idp, Named("ML-DSA-65"))
	b.Certificate(idp, Certificate{
		Subject: "CN=login.example.com", Issuer: "CN=Example CA",
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		Signature: rename(RSA(2048), "SHA256-RSA"), PublicKey: Named("ECDSA-P256"), Fingerprint: Fingerprint([]byte("der")),
	})
	b.Protocol(idp, "login.example.com", Protocol{Version: "1.3", Groups: []Algorithm{Named("X25519MLKEM768"), Named("X25519")}})
	b.Protocol(api, "api.example.com", Protocol{Version: "1.3", Groups: []Algorithm{Named("X25519")}})
	b.Algorithm(idp, XMLDSig("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"))
	b.Algorithm(idp, XMLDSig("http://www.w3.org/2001/04/xmlenc#sha256"))
	out, err := b.JSON(Meta{Tool: "pquantproxy", Version: "test", Time: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), Serial: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func schemaValidator(t *testing.T) *validator {
	t.Helper()
	v, err := newValidator("testdata", "bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func check(t *testing.T, v *validator, doc []byte) []string {
	t.Helper()
	var d any
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	return v.validate("bom-1.6.schema.json", v.docs["bom-1.6.schema.json"], d, "$")
}

func TestBOMIsSchemaValid(t *testing.T) {
	v := schemaValidator(t)
	if errs := check(t, v, sample(t)); len(errs) > 0 {
		t.Fatalf("schema errors:\n%s", strings.Join(errs, "\n"))
	}
	empty, err := New().JSON(Meta{Tool: "pquantproxy", Version: "test", Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if errs := check(t, v, empty); len(errs) > 0 {
		t.Fatalf("empty BOM: %v", errs)
	}
}

// The validator must reject documents that break the schema, or the test
// above proves nothing.
func TestValidatorRejects(t *testing.T) {
	v := schemaValidator(t)
	for name, mutate := range map[string]func(map[string]any){
		"bad spec version": func(d map[string]any) { d["specVersion"] = 1.6 },
		"bad serial":       func(d map[string]any) { d["serialNumber"] = "1234" },
		"unknown field":    func(d map[string]any) { d["colour"] = "blue" },
		"bad primitive": func(d map[string]any) {
			c := d["components"].([]any)[0].(map[string]any)
			c["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["primitive"] = "magic"
		},
		"level not integer": func(d map[string]any) {
			c := d["components"].([]any)[0].(map[string]any)
			c["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["nistQuantumSecurityLevel"] = 2.5
		},
		"no component name": func(d map[string]any) { delete(d["components"].([]any)[0].(map[string]any), "name") },
		"bad timestamp":     func(d map[string]any) { d["metadata"].(map[string]any)["timestamp"] = "yesterday" },
	} {
		var d map[string]any
		if err := json.Unmarshal(sample(t), &d); err != nil {
			t.Fatal(err)
		}
		mutate(d)
		b, _ := json.Marshal(d)
		if errs := check(t, v, b); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestContents(t *testing.T) {
	var d struct {
		Components []struct {
			Ref string `json:"bom-ref"`
			CP  struct {
				AssetType string `json:"assetType"`
				Alg       *struct {
					Primitive string `json:"primitive"`
					ParamSet  string `json:"parameterSetIdentifier"`
					Level     int    `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(sample(t), &d); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range d.Components {
		if c.CP.Alg != nil {
			got[c.Ref] = c.CP.Alg.Level
		}
	}
	for ref, want := range map[string]int{
		"crypto:algorithm:ML-DSA-65": 3, "crypto:algorithm:X25519MLKEM768": 3, "crypto:algorithm:X25519": 0,
		"crypto:algorithm:RS256 (RSA-2048)": 0, "crypto:algorithm:SHA-256": 2, "crypto:algorithm:RSA-SHA256": 0,
	} {
		if l, ok := got[ref]; !ok || l != want {
			t.Errorf("%s: level %d (present %v), want %d", ref, l, ok, want)
		}
	}
	deps := map[string][]string{}
	for _, x := range d.Dependencies {
		deps[x.Ref] = x.DependsOn
	}
	if on := strings.Join(deps["service:https://api.example.com"], ","); on != "crypto:protocol:tls:api.example.com" {
		t.Errorf("api depends on %q", on)
	}
	if on := strings.Join(deps["crypto:protocol:tls:login.example.com"], ","); on != "crypto:algorithm:X25519,crypto:algorithm:X25519MLKEM768" {
		t.Errorf("login TLS depends on %q", on)
	}
	if len(deps) != len(d.Components)+2 {
		t.Errorf("%d graph entries for %d components and 2 services", len(deps), len(d.Components))
	}
}

func TestCatalogue(t *testing.T) {
	for _, c := range []struct {
		a     Algorithm
		pq    bool
		level int
	}{
		{Named("ML-DSA-44"), true, 2}, {Named("ML-DSA-87"), true, 5}, {Named("SLH-DSA-SHAKE-128s"), true, 1},
		{Named("SLH-DSA-SHAKE-256s"), true, 5}, {Named("ML-KEM-1024"), true, 5}, {Named("SecP384r1MLKEM1024"), true, 5},
		{JOSE("ES256", 0), false, 0}, {JOSE("PS256", 4096), false, 0}, {Named("no-such-thing"), false, 0},
	} {
		if c.a.PostQuantum() != c.pq || c.a.Quantum != c.level {
			t.Errorf("%s: pq %v level %d", c.a.Name, c.a.PostQuantum(), c.a.Quantum)
		}
	}
	if a := RSA(3072); a.Classical != 128 || a.ParamSet != "3072" {
		t.Errorf("RSA-3072: %+v", a)
	}
	if a := XMLDSig("http://www.w3.org/2000/09/xmldsig#rsa-sha1"); a.Name != "RSA-SHA1" || a.Primitive != Signature {
		t.Errorf("rsa-sha1: %+v", a)
	}
	if Named("no-such-thing").Primitive != Unknown {
		t.Error("unknown primitive")
	}
}
