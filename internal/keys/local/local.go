// Package local stores signing keys as files in a folder:
//
//	keys/
//	  ml-dsa-65-abcdefghijkl.seed   0600, 32-byte ML-DSA seed (or SLH-DSA private key)
//	  ml-dsa-65-abcdefghijkl.pub    0644, FIPS 204/205 public key
//	  active                        KID used for new signatures
//	  next                          optional: KID published but not yet signing
//
// The KID is derived from the public key (keys.NewKID), so file names can't
// claim a key they don't hold. A folder with only .pub files is a trust
// folder for a guard: it verifies but cannot sign.
package local

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// File names inside a key folder.
const (
	ActiveFile = "active"
	NextFile   = "next"
	// RetiredFile lists keys that stopped signing: "<kid> retired=<RFC 3339>".
	RetiredFile = "retired"
	seedExt     = ".seed"
	pubExt      = ".pub"
	stagedTag   = "staged="
)

// ErrNoKeys means the folder holds no keys.
var ErrNoKeys = errors.New("no keys found")

// Store is a loaded key folder. It is a keys.Verifier for every public key
// in the folder.
type Store struct {
	Dir      string
	ActiveID string
	NextID   string
	StagedAt time.Time // when NextID was staged; zero if unknown
	retired  map[string]time.Time
	set      *keys.Set
	signers  map[string]*keys.SoftSigner
}

// Generate creates a key in dir. If the folder has no active key yet, the
// new key becomes active. It returns the new KID.
func Generate(dir string, alg keys.Algorithm) (string, error) {
	if _, err := keys.ParseAlgorithm(string(alg)); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	kid, err := writeKey(dir, alg)
	if err != nil {
		return "", err
	}
	if _, err := readLine(dir, ActiveFile); errors.Is(err, fs.ErrNotExist) {
		if err := writePublic(dir, ActiveFile, []byte(kid+"\n")); err != nil {
			return "", err
		}
	}
	return kid, nil
}

func writeKey(dir string, alg keys.Algorithm) (string, error) {
	priv, err := keys.GeneratePrivate(alg)
	if err != nil {
		return "", err
	}
	s, err := keys.NewSoftSigner(alg, priv, keys.BackendLocal)
	if err != nil {
		return "", err
	}
	kid := s.KID()
	seed := filepath.Join(dir, kid+seedExt)
	f, err := os.OpenFile(filepath.Clean(seed), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(priv); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return kid, writePublic(dir, kid+pubExt, s.Public().Raw)
}

// SetActive makes kid the key used for new signatures.
func SetActive(dir, kid string) error {
	return writePublic(dir, ActiveFile, []byte(kid+"\n"))
}

// Stage creates a new key of the active key's algorithm (or alg, if set)
// and records it as "next": published to guards but not yet signing.
func Stage(dir string, alg keys.Algorithm, now time.Time) (string, error) {
	st, err := Load(dir)
	if err != nil {
		return "", err
	}
	if st.NextID != "" {
		return "", fmt.Errorf("key %s is already staged; promote it first (pquantproxy keys rotate --promote -dir %s) or delete the file %s", st.NextID, dir, filepath.Join(dir, NextFile))
	}
	if alg == "" {
		pk, ok := st.Lookup(st.ActiveID)
		if !ok {
			return "", fmt.Errorf("the folder %s has no active key; create one with: pquantproxy keys generate -dir %s", dir, dir)
		}
		alg = pk.Alg
	}
	kid, err := writeKey(dir, alg)
	if err != nil {
		return "", err
	}
	body := kid + "\n" + stagedTag + now.UTC().Format(time.RFC3339) + "\n"
	return kid, writePublic(dir, NextFile, []byte(body))
}

// Promote makes the staged key active. Guards cache key sets for up to
// maxTTL, so promoting sooner could make them reject new signatures; it is
// refused unless force is set.
func Promote(dir string, maxTTL time.Duration, now time.Time, force bool) (oldKID, newKID string, err error) {
	st, err := Load(dir)
	if err != nil {
		return "", "", err
	}
	if st.NextID == "" {
		return "", "", fmt.Errorf("no key is staged in %s; stage one first with: pquantproxy keys rotate --stage -dir %s", dir, dir)
	}
	if _, ok := st.signers[st.NextID]; !ok {
		return "", "", fmt.Errorf("the staged key %s has no private key file in %s", st.NextID, dir)
	}
	if !force {
		if st.StagedAt.IsZero() {
			return "", "", fmt.Errorf("the staging time of key %s is unknown, so pquantproxy cannot tell whether guards have it yet; add --force if you are sure every guard has the new public key", st.NextID)
		}
		if ready := st.StagedAt.Add(maxTTL); now.Before(ready) {
			return "", "", fmt.Errorf("key %s was staged at %s; guards may not have it until %s (staging time + max_ttl %s). Try again after that, or add --force if you are sure every guard has the new public key", st.NextID, st.StagedAt.Format(time.RFC3339), ready.UTC().Format(time.RFC3339), maxTTL)
		}
	}
	if err := SetActive(dir, st.NextID); err != nil {
		return "", "", err
	}
	if st.ActiveID != "" {
		if err := appendRetired(dir, st.ActiveID, now); err != nil {
			return "", "", err
		}
	}
	if err := os.Remove(filepath.Join(dir, NextFile)); err != nil {
		return "", "", err
	}
	return st.ActiveID, st.NextID, nil
}

// Load reads every key in dir. Private key files readable by group or
// other users are refused.
func Load(dir string) (*Store, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read key folder: %w (create keys with: pquantproxy keys generate -dir %s)", err, dir)
	}
	st := &Store{Dir: dir, signers: map[string]*keys.SoftSigner{}}
	if _, err := os.Stat(filepath.Join(dir, "alg")); err == nil {
		return nil, fmt.Errorf("the key folder %s uses the pq-auth-proxy 0.2 layout, which 0.3 does not read. Create new keys with: pquantproxy keys generate -dir <new folder>, then give guards the new public keys (pquantproxy keys export-public)", dir)
	}
	var pubs []keys.PublicKey
	seen := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			continue
		}
		switch {
		case strings.HasSuffix(name, seedExt):
			kid := strings.TrimSuffix(name, seedExt)
			s, err := loadSeed(dir, name, kid)
			if err != nil {
				return nil, err
			}
			st.signers[kid] = s
			if !seen[kid] {
				pubs, seen[kid] = append(pubs, s.Public()), true
			}
		case strings.HasSuffix(name, pubExt):
			kid := strings.TrimSuffix(name, pubExt)
			pk, err := loadPub(dir, name, kid)
			if err != nil {
				return nil, err
			}
			if s, ok := st.signers[kid]; ok && !bytes.Equal(s.Public().Raw, pk.Raw) {
				return nil, fmt.Errorf("%s does not match %s%s", filepath.Join(dir, name), kid, seedExt)
			}
			if !seen[kid] {
				pubs, seen[kid] = append(pubs, pk), true
			}
		}
	}
	if len(pubs) == 0 {
		return nil, fmt.Errorf("%w in %s (create one with: pquantproxy keys generate -dir %s)", ErrNoKeys, dir, dir)
	}
	if line, err := readLine(dir, ActiveFile); err == nil {
		st.ActiveID = line
	}
	if b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, NextFile))); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for i := 0; sc.Scan(); i++ {
			l := strings.TrimSpace(sc.Text())
			switch {
			case i == 0:
				st.NextID = l
			case strings.HasPrefix(l, stagedTag):
				if t, err := time.Parse(time.RFC3339, strings.TrimPrefix(l, stagedTag)); err == nil {
					st.StagedAt = t
				}
			}
		}
	}
	st.retired = readRetired(dir)
	for _, id := range []string{st.ActiveID, st.NextID} {
		if id != "" && !seen[id] {
			return nil, fmt.Errorf("the key folder %s names key %s as active or next, but has no file for it", dir, id)
		}
	}
	sort.Slice(pubs, func(i, j int) bool { return pubs[i].KID < pubs[j].KID })
	for i := range pubs {
		switch pubs[i].KID {
		case st.ActiveID:
			pubs[i].Status = keys.StatusActive
		case st.NextID:
			pubs[i].Status = keys.StatusNext
		default:
			pubs[i].Status = keys.StatusRetired
		}
	}
	if st.set, err = keys.NewSet(pubs...); err != nil {
		return nil, err
	}
	return st, nil
}

func loadSeed(dir, name, kid string) (*keys.SoftSigner, error) {
	p := filepath.Clean(filepath.Join(dir, name))
	fi, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("the private key file %s can be read by other users (mode %04o). Fix it with: chmod 600 %s", p, fi.Mode().Perm(), p)
	}
	alg, err := algOf(kid)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	s, err := keys.NewSoftSigner(alg, b, keys.BackendLocal)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if s.KID() != kid {
		return nil, fmt.Errorf("%s holds key %s; the file name must match the key (rename it to %s%s)", p, s.KID(), s.KID(), seedExt)
	}
	return s, nil
}

func loadPub(dir, name, kid string) (keys.PublicKey, error) {
	p := filepath.Clean(filepath.Join(dir, name))
	alg, err := algOf(kid)
	if err != nil {
		return keys.PublicKey{}, fmt.Errorf("%s: %w", p, err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return keys.PublicKey{}, err
	}
	pk := keys.PublicKey{KID: kid, Alg: alg, Raw: b}
	if err := pk.Check(); err != nil {
		return keys.PublicKey{}, fmt.Errorf("%s: %w", p, err)
	}
	return pk, nil
}

// algOf finds the algorithm from a KID's prefix.
func algOf(kid string) (keys.Algorithm, error) {
	i := strings.LastIndexByte(kid, '-')
	if i < 0 {
		return "", fmt.Errorf("%q is not a pquantproxy key id", kid)
	}
	prefix := kid[:i]
	for _, a := range keys.Algorithms() {
		if strings.ToLower(string(a)) == prefix {
			return a, nil
		}
	}
	return "", fmt.Errorf("%q does not start with a supported algorithm name", kid)
}

// Signer returns the signer for the active key.
func (s *Store) Signer() (keys.Signer, error) {
	if s.ActiveID == "" {
		return nil, fmt.Errorf("the key folder %s has no active key (the file %q is missing); create one with: pquantproxy keys generate -dir %s", s.Dir, ActiveFile, s.Dir)
	}
	sg, ok := s.signers[s.ActiveID]
	if !ok {
		return nil, fmt.Errorf("the key folder %s has only the public half of the active key %s, so it cannot sign", s.Dir, s.ActiveID)
	}
	return sg, nil
}

// Staged returns the next key and when it was staged.
func (s *Store) Staged() (string, time.Time) { return s.NextID, s.StagedAt }

// RetiredAt returns when kid stopped signing, or zero if unknown.
func (s *Store) RetiredAt(kid string) time.Time { return s.retired[kid] }

func appendRetired(dir, kid string, now time.Time) error {
	f, err := os.OpenFile(filepath.Clean(filepath.Join(dir, RetiredFile)), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // holds key ids and times, no secrets
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(f, "%s retired=%s\n", kid, now.UTC().Format(time.RFC3339)); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func readRetired(dir string) map[string]time.Time {
	out := map[string]time.Time{}
	b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, RetiredFile)))
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		kid, ts, ok := strings.Cut(strings.TrimSpace(l), " retired=")
		if !ok {
			continue
		}
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			out[kid] = t
		}
	}
	return out
}

// SignerFor returns a signer of algorithm alg: the active key if it has that
// algorithm, else the key of that algorithm with the lowest KID.
func (s *Store) SignerFor(alg keys.Algorithm) (keys.Signer, error) {
	if sg, ok := s.signers[s.ActiveID]; ok && sg.Algorithm() == alg {
		return sg, nil
	}
	kids := make([]string, 0, len(s.signers))
	for kid, sg := range s.signers {
		if sg.Algorithm() == alg {
			kids = append(kids, kid)
		}
	}
	if len(kids) == 0 {
		return nil, fmt.Errorf("the key folder %s has no %s private key", s.Dir, alg)
	}
	slices.Sort(kids)
	return s.signers[kids[0]], nil
}

// CanSign reports whether the active key's private half is present.
func (s *Store) CanSign() bool { _, err := s.Signer(); return err == nil }

// HasPrivate reports whether any private key file is present.
func (s *Store) HasPrivate() bool { return len(s.signers) > 0 }

// HasPrivateKey reports whether kid's private half is present.
func (s *Store) HasPrivateKey(kid string) bool { _, ok := s.signers[kid]; return ok }

// Lookup returns the public key with this KID.
func (s *Store) Lookup(kid string) (keys.PublicKey, bool) { return s.set.Lookup(kid) }

// Keys lists every public key, sorted by KID.
func (s *Store) Keys() []keys.PublicKey { return s.set.Keys() }

// ExportPublic copies the public keys from one folder to another so a guard
// can verify without being able to sign. Private key files and the
// active/next markers are never copied. Keys already in to are kept.
func ExportPublic(from, to string) (int, error) {
	st, err := Load(from)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(to, 0o755); err != nil { //nolint:gosec // holds public keys only
		return 0, err
	}
	for _, pk := range st.Keys() {
		if err := writePublic(to, pk.KID+pubExt, pk.Raw); err != nil {
			return 0, err
		}
	}
	return len(st.Keys()), nil
}

func writePublic(dir, name string, b []byte) error {
	return os.WriteFile(filepath.Clean(filepath.Join(dir, name)), b, 0o644) //nolint:gosec // public keys and markers are meant to be readable
}

func readLine(dir, name string) (string, error) {
	b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, name)))
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(line), nil
}
