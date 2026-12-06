package keys

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// OIDs of post-quantum public keys (NIST CSOR, FIPS 204 and FIPS 205).
var algByOID = map[string]Algorithm{
	"2.16.840.1.101.3.4.3.17": MLDSA44,
	"2.16.840.1.101.3.4.3.18": MLDSA65,
	"2.16.840.1.101.3.4.3.19": MLDSA87,
	"2.16.840.1.101.3.4.3.26": SLHDSASHAKE128s,
	"2.16.840.1.101.3.4.3.30": SLHDSASHAKE256s,
}

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// ParseSPKI reads a DER SubjectPublicKeyInfo holding an ML-DSA or SLH-DSA
// key and returns the raw public key and its algorithm.
func ParseSPKI(der []byte) ([]byte, Algorithm, error) {
	var s spki
	rest, err := asn1.Unmarshal(der, &s)
	if err != nil || len(rest) != 0 {
		return nil, "", errors.New("the public key is not a valid SubjectPublicKeyInfo")
	}
	alg, ok := algByOID[s.Algorithm.Algorithm.String()]
	if !ok {
		return nil, "", fmt.Errorf("the public key has algorithm %s, which pquantproxy does not support", s.Algorithm.Algorithm)
	}
	if len(s.Algorithm.Parameters.FullBytes) != 0 {
		return nil, "", errors.New("post-quantum public keys must have no algorithm parameters")
	}
	if s.PublicKey.BitLength != 8*len(s.PublicKey.Bytes) {
		return nil, "", errors.New("the public key is not a whole number of bytes")
	}
	if err := checkRaw(alg, s.PublicKey.Bytes); err != nil {
		return nil, "", err
	}
	return s.PublicKey.Bytes, alg, nil
}

// MarshalSPKI encodes a public key as DER SubjectPublicKeyInfo.
func MarshalSPKI(alg Algorithm, raw []byte) ([]byte, error) {
	for oid, a := range algByOID {
		if a != alg {
			continue
		}
		var id asn1.ObjectIdentifier
		n := 0
		for _, c := range oid + "." {
			if c == '.' {
				id, n = append(id, n), 0
				continue
			}
			n = n*10 + int(c-'0')
		}
		return asn1.Marshal(spki{pkix.AlgorithmIdentifier{Algorithm: id}, asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)}})
	}
	return nil, fmt.Errorf("%w %q", ErrUnknownAlgorithm, alg)
}

// Snapshotter is a signer whose key can change (re-read from Vault). Its
// Snapshot returns the signer to use for one whole signature, so the key id
// in the header and the key that signs always match.
type Snapshotter interface {
	Snapshot() Signer
}
