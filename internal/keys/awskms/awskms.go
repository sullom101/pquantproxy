// Package awskms signs with an AWS KMS ML-DSA key (key spec ML_DSA_44,
// ML_DSA_65 or ML_DSA_87). The private key never leaves KMS.
//
// Sign uses SigningAlgorithm ML_DSA_SHAKE_256 with MessageType RAW: the
// JWS signing input is small (the token is hashed into "th"), well under
// the 4096-byte RAW limit, and RAW signatures are plain FIPS 204 ML-DSA
// signatures with an empty context, as RFC 9964 requires.
package awskms

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// MaxRawMessage is the largest message KMS signs with MessageType RAW.
const MaxRawMessage = 4096

// API is the part of the KMS client this package uses.
type API interface {
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error)
}

// Options says which key to use and how to reach KMS.
type Options struct {
	KeyID    string // ARN, key id or alias
	Region   string // empty: from the AWS environment
	RoleARN  string // optional role to assume
	Endpoint string // optional custom endpoint (tests, VPC endpoints)
}

// Signer is a keys.Signer backed by KMS.
type Signer struct {
	api   API
	keyID string
	pub   keys.PublicKey
}

var algBySpec = map[types.KeySpec]keys.Algorithm{
	types.KeySpecMlDsa44: keys.MLDSA44,
	types.KeySpecMlDsa65: keys.MLDSA65,
	types.KeySpecMlDsa87: keys.MLDSA87,
}

// New connects with the standard AWS credential chain (IRSA web identity,
// environment, shared config, IMDSv2) and loads the key.
func New(ctx context.Context, o Options) (*Signer, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if o.Region != "" {
		opts = append(opts, awsconfig.WithRegion(o.Region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("cannot load AWS settings: %w", err)
	}
	if o.RoleARN != "" {
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), o.RoleARN))
	}
	client := kms.NewFromConfig(cfg, func(ko *kms.Options) {
		if o.Endpoint != "" {
			ko.BaseEndpoint = aws.String(o.Endpoint)
		}
	})
	return NewWithClient(ctx, client, o.KeyID)
}

// NewWithClient loads the key through api, then signs a probe and checks it
// locally, so a wrong key or a broken KMS setup stops startup instead of
// producing signatures nobody can verify.
func NewWithClient(ctx context.Context, api API, keyID string) (*Signer, error) {
	if keyID == "" {
		return nil, errors.New("signer.aws_kms.key_id is empty")
	}
	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("cannot read KMS key %s: %w", keyID, err)
	}
	alg, ok := algBySpec[out.KeySpec]
	if !ok {
		return nil, fmt.Errorf("KMS key %s has key spec %s; pquantproxy needs ML_DSA_44, ML_DSA_65 or ML_DSA_87", keyID, out.KeySpec)
	}
	if out.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("KMS key %s has key usage %s; create it with key usage SIGN_VERIFY", keyID, out.KeyUsage)
	}
	raw, oidAlg, err := ParsePublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("KMS key %s: %w", keyID, err)
	}
	if oidAlg != alg {
		return nil, fmt.Errorf("KMS key %s: key spec says %s but the public key is %s", keyID, alg, oidAlg)
	}
	pk := keys.PublicKey{KID: keys.NewKID(alg, raw), Alg: alg, Raw: raw, Status: keys.StatusActive}
	if err := pk.Check(); err != nil {
		return nil, fmt.Errorf("KMS key %s: %w", keyID, err)
	}
	s := &Signer{api: api, keyID: keyID, pub: pk}
	probe := []byte("pquantproxy startup probe")
	sig, err := s.Sign(ctx, probe)
	if err != nil {
		return nil, fmt.Errorf("test signature with KMS key %s failed: %w", keyID, err)
	}
	if err := keys.Verify(pk, probe, sig); err != nil {
		return nil, fmt.Errorf("KMS key %s made a signature that does not verify with its own public key; refusing to start: %w", keyID, err)
	}
	return s, nil
}

// ParsePublicKey reads a DER SubjectPublicKeyInfo holding an ML-DSA key.
func ParsePublicKey(der []byte) ([]byte, keys.Algorithm, error) {
	raw, alg, err := keys.ParseSPKI(der)
	if err == nil && !alg.IsMLDSA() {
		return nil, "", fmt.Errorf("the public key is %s, not ML-DSA", alg)
	}
	return raw, alg, err
}

// KID implements keys.Signer.
func (s *Signer) KID() string { return s.pub.KID }

// Algorithm implements keys.Signer.
func (s *Signer) Algorithm() keys.Algorithm { return s.pub.Alg }

// Public implements keys.Signer.
func (s *Signer) Public() keys.PublicKey { return s.pub }

// Backend implements keys.Signer.
func (s *Signer) Backend() string { return keys.BackendAWSKMS }

// KeyID is the configured KMS key.
func (s *Signer) KeyID() string { return s.keyID }

// Sign implements keys.Signer.
func (s *Signer) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if len(msg) > MaxRawMessage {
		return nil, fmt.Errorf("message is %d bytes; KMS signs at most %d bytes in RAW mode", len(msg), MaxRawMessage)
	}
	out, err := s.api.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          msg,
		MessageType:      types.MessageTypeRaw,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return nil, fmt.Errorf("KMS sign with %s: %w", s.keyID, err)
	}
	if len(out.Signature) != s.pub.Alg.SignatureSize() {
		return nil, fmt.Errorf("KMS returned a %d-byte signature; %s signatures are %d bytes", len(out.Signature), s.pub.Alg, s.pub.Alg.SignatureSize())
	}
	return out.Signature, nil
}
