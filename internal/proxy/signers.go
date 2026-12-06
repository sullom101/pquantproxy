package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/awskms"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keys/vault"
	"github.com/sullom101/pquantproxy/internal/keys/vaultkv"
	"github.com/sullom101/pquantproxy/internal/keys/vaulttransit"
	"github.com/sullom101/pquantproxy/internal/keyset"
)

// signerSet is everything Build needs from the signer section.
type signerSet struct {
	primary, fallback keys.Signer
	store             *local.Store  // type local only
	own               keys.Verifier // keys this process signs with (edge unwrap, /.well-known/pq-keys)
	source            interface{ Keys() []keys.PublicKey }
	seqDir            string
	vault             *vault.Client
	runners           []func(context.Context) // background refresh loops
}

// SignerInfo describes the signer for logs and /status.
type SignerInfo struct {
	Backend   string `json:"backend"`
	KID       string `json:"kid"`
	Algorithm string `json:"algorithm"`
	Fallback  string `json:"fallback_kid,omitempty"`
}

// Signer describes the signer in use now (a Vault key can change while
// running), or nil if this process does not sign.
func (rt *Runtime) Signer() *SignerInfo {
	if rt.signers == nil {
		return nil
	}
	return rt.signers.info()
}

// seenKeys remembers every key a changing signer (Vault) has used since
// start, so tokens signed before a rotation still unwrap at the edge and
// stay in the published key set as retired.
type seenKeys struct {
	signers []keys.Signer
	mu      sync.Mutex
	seen    []keys.PublicKey
}

func (k *seenKeys) Keys() []keys.PublicKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	cur := map[string]bool{}
	for i, s := range k.signers {
		pk := s.Public()
		if i == 0 {
			pk.Status = keys.StatusActive
		} else {
			pk.Status = keys.StatusNext // a fallback: may sign at any time
		}
		cur[pk.KID] = true
		if j := slices.IndexFunc(k.seen, func(x keys.PublicKey) bool { return x.KID == pk.KID }); j >= 0 {
			k.seen[j] = pk
		} else {
			k.seen = append(k.seen, pk)
		}
	}
	out := make([]keys.PublicKey, 0, len(k.seen))
	for _, pk := range k.seen {
		if !cur[pk.KID] {
			pk.Status = keys.StatusRetired
		}
		out = append(out, pk)
	}
	return out
}

func (k *seenKeys) Lookup(kid string) (keys.PublicKey, bool) {
	for _, pk := range k.Keys() {
		if pk.KID == kid {
			return pk, true
		}
	}
	return keys.PublicKey{}, false
}

// kmsRegion returns the region in a KMS key ARN, or def.
func kmsRegion(keyID, def string) string {
	if p := strings.Split(keyID, ":"); len(p) >= 6 && p[0] == "arn" && p[2] == "kms" && p[3] != "" {
		return p[3]
	}
	return def
}

func vaultClient(v *config.Vault) (*vault.Client, error) {
	if v == nil {
		return nil, fmt.Errorf("signer.vault is missing")
	}
	return vault.New(vault.Options{
		Address: v.Address, CA: v.CA, Method: v.Auth.Method, Mount: v.Auth.Mount, Role: v.Auth.Role,
		TokenFile: v.TokenFile, RoleID: v.Auth.RoleID, SecretIDFile: v.Auth.SecretID,
	})
}

func loadSigners(ctx context.Context, s *config.Signer, log *slog.Logger) (*signerSet, error) {
	ss := &signerSet{}
	switch s.Type {
	case config.SignerLocal, "":
		if s.Local == nil {
			return nil, fmt.Errorf("signer.local is missing; add signer: {local: {dir: keys}}")
		}
		st, err := local.Load(s.Local.Dir)
		if err != nil {
			return nil, fmt.Errorf("signer.local.dir: %w", err)
		}
		sg, err := st.Signer()
		if err != nil {
			return nil, fmt.Errorf("signer.local.dir: %w. Create a key with: pquantproxy keys generate -dir %s", err, s.Local.Dir)
		}
		ss.primary, ss.store, ss.own, ss.source, ss.seqDir = sg, st, st, st, st.Dir
	case config.SignerAWSKMS:
		k := s.AWSKMS
		if k == nil {
			return nil, fmt.Errorf("signer.aws_kms is missing; add signer.aws_kms.key_id")
		}
		p, err := awskms.New(ctx, awskms.Options{KeyID: k.KeyID, Region: k.Region, RoleARN: k.RoleARN})
		if err != nil {
			return nil, fmt.Errorf("signer.aws_kms: %w", err)
		}
		ss.primary = p
		if k.FallbackKeyID != "" {
			f, err := awskms.New(ctx, awskms.Options{KeyID: k.FallbackKeyID, Region: kmsRegion(k.FallbackKeyID, k.Region), RoleARN: k.RoleARN})
			if err != nil {
				return nil, fmt.Errorf("signer.aws_kms.fallback_key_id: %w", err)
			}
			if f.Algorithm() != p.Algorithm() {
				return nil, fmt.Errorf("signer.aws_kms.fallback_key_id is %s but key_id is %s; use the same key spec", f.Algorithm(), p.Algorithm())
			}
			ss.fallback = f
		}
	case config.SignerVaultTransit, config.SignerVaultKV:
		c, err := vaultClient(s.Vault)
		if err != nil {
			return nil, err
		}
		ss.vault = c
		if s.Type == config.SignerVaultTransit {
			if s.Vault.Transit == nil {
				return nil, fmt.Errorf("signer.vault.transit is missing")
			}
			t, err := vaulttransit.New(ctx, c, s.Vault.Transit.Mount, s.Vault.Transit.Key, log)
			if err != nil {
				return nil, fmt.Errorf("signer.vault.transit: %w", err)
			}
			ss.primary, ss.runners = t, append(ss.runners, t.Run)
		} else {
			if s.Vault.KV == nil {
				return nil, fmt.Errorf("signer.vault.kv is missing")
			}
			k, err := vaultkv.New(ctx, c, s.Vault.KV.Mount, s.Vault.KV.Path, log)
			if err != nil {
				return nil, fmt.Errorf("signer.vault.kv: %w", err)
			}
			ss.primary, ss.runners = k, append(ss.runners, k.Run)
		}
	default:
		return nil, fmt.Errorf("signer.type %q is not supported; use local, aws-kms, vault-transit or vault-kv", s.Type)
	}
	if s.Algorithm != "" && string(ss.primary.Algorithm()) != s.Algorithm {
		return nil, fmt.Errorf("the signing key %s is %s, but signer.algorithm (set by the profile) is %s. Create a %s key, or change the profile", ss.primary.KID(), ss.primary.Algorithm(), s.Algorithm, s.Algorithm)
	}
	if ss.own == nil {
		sk := &seenKeys{signers: []keys.Signer{ss.primary}}
		if ss.fallback != nil {
			sk.signers = append(sk.signers, ss.fallback)
		}
		ss.own, ss.source = sk, sk
	}
	return ss, nil
}

func (ss *signerSet) info() *SignerInfo {
	in := &SignerInfo{Backend: ss.primary.Backend(), KID: ss.primary.KID(), Algorithm: string(ss.primary.Algorithm())}
	if ss.fallback != nil {
		in.Fallback = ss.fallback.KID()
	}
	return in
}

// rootSigner loads the key-set root: a local folder or a Transit key.
func rootSigner(ctx context.Context, c *config.Config, r config.Root, vc *vault.Client, log *slog.Logger) (keys.Signer, error) {
	if r.Type == config.SignerVaultTransit {
		if r.Transit == nil {
			return nil, fmt.Errorf("keyset.publish.root.transit is missing")
		}
		if vc == nil {
			if c.Signer == nil {
				return nil, fmt.Errorf("keyset.publish.root: a vault-transit root needs signer.vault")
			}
			var err error
			if vc, err = vaultClient(c.Signer.Vault); err != nil {
				return nil, fmt.Errorf("keyset.publish.root: %w", err)
			}
		}
		t, err := vaulttransit.New(ctx, vc, r.Transit.Mount, r.Transit.Key, log)
		if err != nil {
			return nil, fmt.Errorf("keyset.publish.root.transit: %w", err)
		}
		if !slices.Contains(keyset.RootAlgorithms, t.Algorithm()) {
			return nil, fmt.Errorf("keyset.publish.root.transit: key %s is %s; a root must be an SLH-DSA key", r.Transit.Key, t.Algorithm())
		}
		return t, nil
	}
	rs, err := local.Load(r.Dir)
	if err != nil {
		return nil, fmt.Errorf("keyset.publish.root.dir: %w. Create a root with: pquantproxy root init -dir %s", err, r.Dir)
	}
	root, err := rs.Signer()
	if err != nil {
		return nil, fmt.Errorf("keyset.publish.root.dir: %w", err)
	}
	return root, nil
}
