// Package cbom writes a CycloneDX 1.6 cryptography bill of materials
// (CBOM): one cryptographic-asset component per algorithm, certificate and
// protocol found, services for the scanned endpoints, and dependency links
// from each endpoint to the assets it uses.
//
// What it trusts: the caller's findings. It does no network access.
package cbom

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// SpecVersion is the CycloneDX version written.
const SpecVersion = "1.6"

// Primitive values used by this package (CycloneDX algorithmProperties).
const (
	Signature = "signature"
	KEM       = "kem"
	KeyAgree  = "key-agree"
	Hash      = "hash"
	PKE       = "pke"
	Unknown   = "unknown"
)

// Algorithm describes one cryptographic algorithm.
type Algorithm struct {
	Name      string // e.g. ML-DSA-65, RSA-2048, X25519MLKEM768
	Primitive string // Signature, KEM, KeyAgree, Hash, PKE or Unknown
	ParamSet  string // parameterSetIdentifier, e.g. "65" or "2048"
	Curve     string // for elliptic-curve algorithms
	OID       string
	// Quantum is the NIST post-quantum security category (1-5); 0 means a
	// quantum computer breaks it.
	Quantum int
	// Classical is the classical security strength in bits, 0 if unknown.
	Classical int
}

// PostQuantum reports whether the algorithm resists a quantum computer.
func (a Algorithm) PostQuantum() bool { return a.Quantum > 0 }

// Certificate describes one X.509 certificate.
type Certificate struct {
	Subject, Issuer     string
	NotBefore, NotAfter time.Time
	Signature           Algorithm // the algorithm the issuer signed with
	PublicKey           Algorithm // the certificate's key
	Fingerprint         string    // SHA-256 of the DER, hex
}

// Protocol describes a TLS endpoint's key exchange.
type Protocol struct {
	Version string      // e.g. "1.3"
	Groups  []Algorithm // accepted key exchange groups
}

// Builder collects findings and writes the BOM.
type Builder struct {
	components map[string]map[string]any
	services   map[string]map[string]any
	deps       map[string]map[string]bool
}

// New returns an empty Builder.
func New() *Builder {
	return &Builder{components: map[string]map[string]any{}, services: map[string]map[string]any{}, deps: map[string]map[string]bool{}}
}

func (b *Builder) link(from, to string) {
	if from == "" {
		return
	}
	if b.deps[from] == nil {
		b.deps[from] = map[string]bool{}
	}
	b.deps[from][to] = true
}

// Service adds a scanned endpoint (a URL) and returns its reference.
func (b *Builder) Service(name, url string) string {
	ref := "service:" + url
	if _, ok := b.services[ref]; !ok {
		b.services[ref] = map[string]any{"bom-ref": ref, "name": name, "endpoints": []string{url}}
	}
	return ref
}

// Algorithm adds an algorithm used by service (a reference from Service,
// or "" for none) and returns its reference.
func (b *Builder) Algorithm(service string, a Algorithm) string {
	ref := "crypto:algorithm:" + a.Name
	if _, ok := b.components[ref]; !ok {
		props := map[string]any{"primitive": nonEmpty(a.Primitive, Unknown), "nistQuantumSecurityLevel": a.Quantum}
		if a.ParamSet != "" {
			props["parameterSetIdentifier"] = a.ParamSet
		}
		if a.Curve != "" {
			props["curve"] = a.Curve
		}
		if a.Classical > 0 {
			props["classicalSecurityLevel"] = a.Classical
		}
		cp := map[string]any{"assetType": "algorithm", "algorithmProperties": props}
		if a.OID != "" {
			cp["oid"] = a.OID
		}
		b.components[ref] = asset(ref, a.Name, cp)
	}
	b.link(service, ref)
	return ref
}

// Certificate adds a certificate presented by service and returns its
// reference. Its algorithms are added too.
func (b *Builder) Certificate(service string, c Certificate) string {
	ref := "crypto:certificate:" + c.Fingerprint
	if _, ok := b.components[ref]; !ok {
		sig := b.Algorithm("", c.Signature)
		key := b.Algorithm("", c.PublicKey)
		props := map[string]any{
			"subjectName": c.Subject, "issuerName": c.Issuer,
			"notValidBefore": c.NotBefore.UTC().Format(time.RFC3339), "notValidAfter": c.NotAfter.UTC().Format(time.RFC3339),
			"signatureAlgorithmRef": sig, "subjectPublicKeyRef": key, "certificateFormat": "X.509",
		}
		b.components[ref] = asset(ref, nonEmpty(c.Subject, "certificate "+short(c.Fingerprint)), map[string]any{"assetType": "certificate", "certificateProperties": props})
		b.link(ref, sig)
		b.link(ref, key)
	}
	b.link(service, ref)
	return ref
}

// Protocol adds the TLS protocol as seen on service and returns its
// reference. Each service gets its own protocol component, because the
// accepted groups differ between endpoints.
func (b *Builder) Protocol(service, host string, p Protocol) string {
	ref := "crypto:protocol:tls:" + host
	var refs []string
	for _, g := range p.Groups {
		r := b.Algorithm("", g)
		refs = append(refs, r)
		b.link(ref, r)
	}
	props := map[string]any{"type": "tls", "version": p.Version}
	if len(refs) > 0 {
		names := make([]string, len(p.Groups))
		for i, g := range p.Groups {
			names[i] = g.Name
		}
		props["cryptoRefArray"] = refs
		props["cipherSuites"] = []map[string]any{{"name": "key exchange groups: " + strings.Join(names, ", "), "algorithms": refs}}
	}
	b.components[ref] = asset(ref, "TLS "+p.Version+" on "+host, map[string]any{"assetType": "protocol", "protocolProperties": props})
	b.link(service, ref)
	return ref
}

func asset(ref, name string, cp map[string]any) map[string]any {
	return map[string]any{"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp}
}

// Meta is the BOM's header.
type Meta struct {
	Tool, Version string
	Time          time.Time
	Serial        string // urn:uuid:...; random when empty
}

// JSON writes the BOM. Output is deterministic for the same findings and
// Meta.
func (b *Builder) JSON(m Meta) ([]byte, error) {
	serial := m.Serial
	if serial == "" {
		var err error
		if serial, err = newSerial(); err != nil {
			return nil, err
		}
	}
	var comps, svcs, deps []any
	for _, ref := range slices.Sorted(maps.Keys(b.components)) {
		comps = append(comps, b.components[ref])
	}
	for _, ref := range slices.Sorted(maps.Keys(b.services)) {
		svcs = append(svcs, b.services[ref])
	}
	// Every component and service appears in the graph, with an empty
	// dependsOn when it has none, as the specification asks.
	all := slices.Concat(slices.Collect(maps.Keys(b.components)), slices.Collect(maps.Keys(b.services)))
	slices.Sort(all)
	for _, ref := range all {
		d := map[string]any{"ref": ref}
		if on := slices.Sorted(maps.Keys(b.deps[ref])); len(on) > 0 {
			d["dependsOn"] = on
		}
		deps = append(deps, d)
	}
	doc := map[string]any{
		"$schema":      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		"bomFormat":    "CycloneDX",
		"specVersion":  SpecVersion,
		"serialNumber": serial,
		"version":      1,
		"metadata": map[string]any{
			"timestamp": m.Time.UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []any{map[string]any{"type": "application", "name": m.Tool, "version": m.Version}}},
		},
	}
	if comps != nil {
		doc["components"] = comps
	}
	if svcs != nil {
		doc["services"] = svcs
	}
	if deps != nil {
		doc["dependencies"] = deps
	}
	return json.MarshalIndent(doc, "", "  ")
}

func newSerial() (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u[:])
	return fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", h[:8], h[8:12], h[12:16], h[16:20], h[20:]), nil
}

// Fingerprint returns the hex SHA-256 of a certificate's DER bytes.
func Fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
