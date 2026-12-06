package keyset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// SeqFile is the file in the signer's key folder that remembers the last
// published seq.
const SeqFile = "keyset-seq"

// Source lists the edge's keys with their status (active, next, retired).
type Source interface {
	Keys() []keys.PublicKey
}

// Retirer is implemented by sources that know when a key stopped signing.
type Retirer interface {
	RetiredAt(kid string) time.Time
}

// Stager is implemented by sources that know when the next key was staged.
type Stager interface {
	Staged() (kid string, at time.Time)
}

// Publisher builds and signs the edge's key set with an online root.
type Publisher struct {
	Source   Source
	Root     keys.Signer
	Issuer   string
	IDP      string
	Validity time.Duration // default 168h
	MaxTTL   time.Duration // retired keys stay published this long after retiring
	SeqDir   string        // folder for SeqFile; empty: seq is the iat in seconds
	Log      *slog.Logger
	Now      func() time.Time

	mu      sync.Mutex
	current *Set
	fprint  string
}

func (p *Publisher) defaults() {
	if p.Validity <= 0 {
		p.Validity = 168 * time.Hour
	}
	if p.Now == nil {
		p.Now = time.Now
	}
	if p.Log == nil {
		p.Log = slog.New(slog.DiscardHandler)
	}
}

// Payload builds the payload for now (seq is filled in by Publish).
func (p *Publisher) Payload(now time.Time) Payload {
	p.defaults()
	pl := Payload{V: Version, Issuer: p.Issuer, IDP: p.IDP, IAT: now.Unix(), Exp: now.Add(p.Validity).Unix()}
	ret, _ := p.Source.(Retirer)
	stg, _ := p.Source.(Stager)
	for _, pk := range p.Source.Keys() {
		k := Key{Kty: "AKP", Alg: string(pk.Alg), KID: pk.KID, Pub: jose.FromPublicKey(pk).Pub, Status: pk.Status}
		switch pk.Status {
		case StatusActive:
		case StatusNext:
			if stg != nil {
				if kid, at := stg.Staged(); kid == pk.KID && !at.IsZero() {
					k.NBF = at.Unix()
				}
			}
		default:
			k.Status = StatusRetired
			// A retired key stays while tokens it signed may still be
			// in use. With no known retirement time it stays until the
			// operator deletes it.
			if ret != nil {
				if at := ret.RetiredAt(pk.KID); !at.IsZero() && !now.Before(at.Add(p.MaxTTL)) {
					continue
				}
			}
		}
		pl.Keys = append(pl.Keys, k)
	}
	return pl
}

// keysPrint identifies the key content so a change triggers a re-sign.
func keysPrint(pl Payload) string {
	var b strings.Builder
	for _, k := range pl.Keys {
		fmt.Fprintf(&b, "%s/%s/%d;", k.KID, k.Status, k.NBF)
	}
	return b.String()
}

// Current returns the published document, or nil before the first Publish.
func (p *Publisher) Current() *Set {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current
}

// Publish signs a new key set if none exists, the keys changed, or half the
// validity has passed. It returns the set in use.
func (p *Publisher) Publish(ctx context.Context) (*Set, error) {
	p.defaults()
	now := p.Now()
	pl := p.Payload(now)
	fp := keysPrint(pl)
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.current; c != nil && fp == p.fprint && now.Before(c.IssuedAt().Add(p.Validity/2)) {
		return c, nil
	}
	pl.Seq = p.nextSeq(now)
	raw, err := Build(pl)
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithTimeout(ctx, keys.SignTimeout*5) // SLH-DSA is slow
	defer cancel()
	if raw, err = AddSignature(sctx, raw, p.Root); err != nil {
		return nil, err
	}
	set, err := Verify(raw, []keys.PublicKey{p.Root.Public()}, Expect{IDP: p.IDP})
	if err != nil {
		return nil, err
	}
	p.saveSeq(pl.Seq)
	p.current, p.fprint = set, fp
	p.Log.Info("published a new key set", "idp", p.IDP, "seq", pl.Seq, "keys", len(pl.Keys), "expires", set.ExpiresAt().UTC())
	return set, nil
}

// nextSeq is one more than the last seq, and never less than now in
// seconds, so it keeps growing even if the seq file is lost or read-only.
func (p *Publisher) nextSeq(now time.Time) uint64 {
	seq := uint64(max(now.Unix(), 0)) //nolint:gosec // clamped to zero above
	if p.SeqDir == "" {
		return seq
	}
	if b, err := os.ReadFile(filepath.Clean(filepath.Join(p.SeqDir, SeqFile))); err == nil {
		if last, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil && last >= seq {
			seq = last + 1
		}
	}
	if p.current != nil && p.current.Payload.Seq >= seq {
		seq = p.current.Payload.Seq + 1
	}
	return seq
}

func (p *Publisher) saveSeq(seq uint64) {
	if p.SeqDir == "" {
		return
	}
	path := filepath.Join(p.SeqDir, SeqFile)
	if err := os.WriteFile(path, []byte(strconv.FormatUint(seq, 10)+"\n"), 0o600); err != nil {
		p.Log.Warn("cannot save the key set seq; the next one is derived from the clock instead", "file", path, "err", err)
	}
}

// Run re-checks every interval (default a minute) until ctx ends, so the set
// is re-signed at half validity and after key changes.
func (p *Publisher) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := p.Publish(ctx); err != nil && !errors.Is(err, context.Canceled) {
				p.Log.Error("cannot re-sign the key set; guards keep the last one", "err", err)
			}
		}
	}
}

// Static serves a key set signed offline (pquantproxy root sign).
type Static struct {
	Set *Set
}

// LoadStatic reads a pre-signed key set file. Roots, if given, must sign it.
func LoadStatic(path string, roots []keys.PublicKey) (*Static, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var s *Set
	if len(roots) > 0 {
		s, err = Verify(raw, roots, Expect{IDP: mustIDP(raw)})
	} else {
		s, err = Parse(raw, false)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &Static{Set: s}, nil
}

func mustIDP(raw []byte) string {
	if s, err := Parse(raw, false); err == nil {
		return s.Payload.IDP
	}
	return ""
}
