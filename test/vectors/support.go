// Package vectors runs known-answer tests from NIST ACVP and Project
// Wycheproof against the signature code pquantproxy uses: crypto/mldsa from the
// Go standard library and SLH-DSA from github.com/cloudflare/circl (through
// internal/slhdsa).
//
// The vector files are trimmed copies of the upstream files; see SOURCES.md
// and scripts/fetch-vectors.sh. The trimming and the tests share the rules
// in this file for which vector groups can run.
package vectors

import "fmt"

// Group is one ACVP test group, decoded generically.
type Group map[string]any

func (g Group) str(k string) string {
	switch v := g[k].(type) {
	case string:
		return v
	case bool:
		return fmt.Sprint(v)
	}
	return ""
}

// ParameterSets lists the parameter sets pquantproxy supports, per algorithm.
var ParameterSets = map[string][]string{
	"ML-DSA":  {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},
	"SLH-DSA": {"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256s"},
}

// Wanted reports whether a group's parameter set is one pquantproxy supports.
// Groups for other parameter sets are not kept at all.
func Wanted(algorithm string, g Group) bool {
	for _, p := range ParameterSets[algorithm] {
		if g.str("parameterSet") == p {
			return true
		}
	}
	return false
}

// Support says whether a group can run against the library's public API,
// and if not, why. Every reason here is an interface the library does not
// expose; pquantproxy does not use any of them.
func Support(algorithm, mode string, g Group) (ok bool, reason string) {
	iface, pre := g.str("signatureInterface"), g.str("preHash")
	switch algorithm + "/" + mode {
	case "ML-DSA/keyGen", "SLH-DSA/keyGen":
		return true, ""
	case "ML-DSA/sigGen":
		switch {
		case g.str("keyFormat") == "expanded":
			return false, "crypto/mldsa loads private keys from 32-byte seeds only, not the expanded encoding"
		case g.str("deterministic") == "false":
			return false, "crypto/mldsa signing does not accept caller-chosen randomness (rnd)"
		case pre == "preHash":
			return false, "crypto/mldsa has no HashML-DSA (pre-hash) interface"
		case iface == "internal" && g.str("externalMu") != "true":
			return false, "crypto/mldsa does not expose ML-DSA.Sign_internal on a raw message"
		}
		return true, ""
	case "ML-DSA/sigVer":
		switch {
		case pre == "preHash":
			return false, "crypto/mldsa has no HashML-DSA (pre-hash) interface"
		case iface == "internal":
			return false, "crypto/mldsa does not expose ML-DSA.Verify_internal or external-mu verification"
		}
		return true, ""
	case "SLH-DSA/sigGen", "SLH-DSA/sigVer":
		if iface == "internal" {
			return false, "circl does not expose slh_sign_internal / slh_verify_internal"
		}
		return true, ""
	}
	return false, "unknown algorithm or mode"
}

// Required reports whether a group uses an interface pquantproxy itself relies
// on (pure signing and verification with seed keys). Such groups must never
// be skipped.
func Required(algorithm, mode string, g Group) bool {
	iface, pre := g.str("signatureInterface"), g.str("preHash")
	switch mode {
	case "keyGen":
		return true
	case "sigGen":
		if algorithm == "ML-DSA" && g.str("keyFormat") != "seed" {
			return false
		}
		return iface == "external" && pre == "pure" && g.str("deterministic") == "true"
	case "sigVer":
		return iface == "external" && pre == "pure"
	}
	return false
}
