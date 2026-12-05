package cbom

import (
	"strconv"
	"strings"
)

// named holds the algorithms known by a fixed name. Quantum levels follow
// FIPS 203/204/205 and NIST's security categories; classical levels follow
// NIST SP 800-57 part 1.
var named = map[string]Algorithm{
	"ML-DSA-44":          {Primitive: Signature, ParamSet: "44", OID: "2.16.840.1.101.3.4.3.17", Quantum: 2, Classical: 128},
	"ML-DSA-65":          {Primitive: Signature, ParamSet: "65", OID: "2.16.840.1.101.3.4.3.18", Quantum: 3, Classical: 192},
	"ML-DSA-87":          {Primitive: Signature, ParamSet: "87", OID: "2.16.840.1.101.3.4.3.19", Quantum: 5, Classical: 256},
	"SLH-DSA-SHAKE-128s": {Primitive: Signature, ParamSet: "SHAKE-128s", OID: "2.16.840.1.101.3.4.3.26", Quantum: 1, Classical: 128},
	"SLH-DSA-SHAKE-256s": {Primitive: Signature, ParamSet: "SHAKE-256s", OID: "2.16.840.1.101.3.4.3.30", Quantum: 5, Classical: 256},
	"ML-KEM-768":         {Primitive: KEM, ParamSet: "768", OID: "2.16.840.1.101.3.4.4.2", Quantum: 3, Classical: 192},
	"ML-KEM-1024":        {Primitive: KEM, ParamSet: "1024", OID: "2.16.840.1.101.3.4.4.3", Quantum: 5, Classical: 256},
	// TLS key exchange groups. A hybrid group is as strong against a
	// quantum computer as its ML-KEM half.
	"X25519MLKEM768":     {Primitive: KEM, ParamSet: "768", Curve: "x25519", Quantum: 3, Classical: 128},
	"SecP256r1MLKEM768":  {Primitive: KEM, ParamSet: "768", Curve: "secp256r1", Quantum: 3, Classical: 128},
	"SecP384r1MLKEM1024": {Primitive: KEM, ParamSet: "1024", Curve: "secp384r1", Quantum: 5, Classical: 192},
	"MLKEM1024":          {Primitive: KEM, ParamSet: "1024", Quantum: 5, Classical: 256},
	"X25519":             {Primitive: KeyAgree, Curve: "x25519", OID: "1.3.101.110", Classical: 128},
	"P-256":              {Primitive: KeyAgree, Curve: "secp256r1", OID: "1.2.840.10045.3.1.7", Classical: 128},
	"P-384":              {Primitive: KeyAgree, Curve: "secp384r1", OID: "1.3.132.0.34", Classical: 192},
	"Ed25519":            {Primitive: Signature, Curve: "ed25519", OID: "1.3.101.112", Classical: 128},
	"Ed448":              {Primitive: Signature, Curve: "ed448", OID: "1.3.101.113", Classical: 224},
	"ECDSA-P256":         {Primitive: Signature, Curve: "secp256r1", Classical: 128},
	"ECDSA-P384":         {Primitive: Signature, Curve: "secp384r1", Classical: 192},
	"ECDSA-P521":         {Primitive: Signature, Curve: "secp521r1", Classical: 256},
	// Hashes: categories 2 and 4 are defined by SHA-256 and SHA-384
	// collisions; SHA-1 collisions are practical today.
	"SHA-1":   {Primitive: Hash, OID: "1.3.14.3.2.26"},
	"SHA-256": {Primitive: Hash, OID: "2.16.840.1.101.3.4.2.1", Quantum: 2, Classical: 128},
	"SHA-384": {Primitive: Hash, OID: "2.16.840.1.101.3.4.2.2", Quantum: 4, Classical: 192},
	"SHA-512": {Primitive: Hash, OID: "2.16.840.1.101.3.4.2.3", Quantum: 4, Classical: 256},
}

// Named returns a known algorithm by name, or an Unknown one.
func Named(name string) Algorithm {
	a, ok := named[name]
	if !ok {
		a = Algorithm{Primitive: Unknown}
	}
	a.Name = name
	return a
}

// RSA returns RSA with the given modulus size, as used for signatures.
func RSA(bits int) Algorithm {
	cl := 0
	switch {
	case bits >= 15360:
		cl = 256
	case bits >= 7680:
		cl = 192
	case bits >= 3072:
		cl = 128
	case bits >= 2048:
		cl = 112
	}
	n := "RSA"
	if bits > 0 {
		n += "-" + strconv.Itoa(bits)
	}
	a := Algorithm{Name: n, Primitive: Signature, OID: "1.2.840.113549.1.1.1", Classical: cl}
	if bits > 0 {
		a.ParamSet = strconv.Itoa(bits)
	}
	return a
}

// JOSE returns the algorithm behind a JWS "alg" value. keyBits is the RSA
// modulus size when known (0 otherwise).
func JOSE(alg string, keyBits int) Algorithm {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		a := RSA(keyBits)
		a.Name = alg
		if keyBits > 0 {
			a.Name += " (RSA-" + strconv.Itoa(keyBits) + ")"
		}
		return a
	case "ES256":
		return rename(Named("ECDSA-P256"), alg)
	case "ES384":
		return rename(Named("ECDSA-P384"), alg)
	case "ES512":
		return rename(Named("ECDSA-P521"), alg)
	case "EdDSA", "Ed25519":
		return rename(Named("Ed25519"), alg)
	}
	return Named(alg)
}

func rename(a Algorithm, n string) Algorithm { a.Name = n; return a }

// XMLDSig returns the algorithm behind an XML Signature SignatureMethod or
// DigestMethod URI.
func XMLDSig(uri string) Algorithm {
	frag := uri
	if i := strings.LastIndexAny(uri, "#/"); i >= 0 {
		frag = uri[i+1:]
	}
	switch frag {
	case "rsa-sha1":
		return rename(RSA(0), "RSA-SHA1")
	case "rsa-sha256", "rsa-sha384", "rsa-sha512":
		return rename(RSA(0), strings.ToUpper(frag))
	case "ecdsa-sha256":
		return rename(Named("ECDSA-P256"), "ECDSA-SHA256")
	case "ecdsa-sha384":
		return rename(Named("ECDSA-P384"), "ECDSA-SHA384")
	case "ecdsa-sha512":
		return rename(Named("ECDSA-P521"), "ECDSA-SHA512")
	case "sha1":
		return Named("SHA-1")
	case "sha256":
		return Named("SHA-256")
	case "sha384":
		return Named("SHA-384")
	case "sha512":
		return Named("SHA-512")
	}
	a := Named(uri)
	return a
}
