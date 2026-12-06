package awskms

import (
	"context"
	"encoding/base64"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/awskms/kmstest"
)

func client(url string) *kms.Client {
	return kms.New(kms.Options{
		Region:       "us-west-1",
		BaseEndpoint: aws.String(url),
		Credentials:  credentials.NewStaticCredentialsProvider(kmstest.AccessKey, kmstest.SecretKey, ""),
	})
}

func TestSignerWithFakeKMS(t *testing.T) {
	f := kmstest.New(t, keys.MLDSA65)
	ctx := context.Background()
	s, err := NewWithClient(ctx, client(f.URL), "alias/pquantproxy-edge")
	if err != nil {
		t.Fatal(err)
	}
	if s.KID() != f.Signer.KID() || s.Algorithm() != keys.MLDSA65 || s.Backend() != keys.BackendAWSKMS || s.KeyID() != "alias/pquantproxy-edge" {
		t.Fatalf("%s %s", s.KID(), s.Algorithm())
	}
	msg := []byte("header.payload")
	sig, err := s.Sign(ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Verify(s.Public(), msg, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, make([]byte, MaxRawMessage+1)); err == nil {
		t.Fatal("message over the RAW limit sent")
	}
}

func TestStartupRefusals(t *testing.T) {
	ctx := context.Background()
	for name, mutate := range map[string]func(*kmstest.Server){
		"wrong key spec":  func(f *kmstest.Server) { f.Spec = "ECC_NIST_P256" },
		"wrong usage":     func(f *kmstest.Server) { f.Usage = "ENCRYPT_DECRYPT" },
		"spec mismatch":   func(f *kmstest.Server) { f.Spec = "ML_DSA_87" },
		"bad public key":  func(f *kmstest.Server) { f.PubDER = []byte{1, 2, 3} },
		"probe fails":     func(f *kmstest.Server) { f.BadSig = true },
		"short signature": func(f *kmstest.Server) { f.Signer = shortSigner{f.Signer} },
		"outage":          func(f *kmstest.Server) { f.SetFailing(true) },
	} {
		f := kmstest.New(t, keys.MLDSA65)
		mutate(f)
		if _, err := NewWithClient(ctx, client(f.URL), "k"); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	if _, err := NewWithClient(ctx, client("http://127.0.0.1:1"), "k"); err == nil {
		t.Error("unreachable KMS: started")
	}
	if _, err := NewWithClient(ctx, client("http://127.0.0.1:1"), ""); err == nil {
		t.Error("empty key id: started")
	}
}

type shortSigner struct{ keys.Signer }

func (s shortSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	b, err := s.Signer.Sign(ctx, m)
	return b[:100], err
}

func TestNewUsesEndpointAndRegion(t *testing.T) {
	f := kmstest.New(t, keys.MLDSA44)
	t.Setenv("AWS_ACCESS_KEY_ID", kmstest.AccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", kmstest.SecretKey)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONFIG_FILE", os.DevNull)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)
	s, err := New(context.Background(), Options{KeyID: "k", Region: "eu-south-1", Endpoint: f.URL})
	if err != nil {
		t.Fatal(err)
	}
	if s.Algorithm() != keys.MLDSA44 {
		t.Fatal(s.Algorithm())
	}
}

func TestParsePublicKey(t *testing.T) {
	f := kmstest.New(t, keys.MLDSA87)
	raw, alg, err := ParsePublicKey(f.PubDER)
	if err != nil || alg != keys.MLDSA87 || len(raw) != keys.MLDSA87.PublicKeySize() {
		t.Fatalf("%v %s %d", err, alg, len(raw))
	}
	slh, _ := keys.MarshalSPKI(keys.SLHDSASHAKE128s, make([]byte, keys.SLHDSASHAKE128s.PublicKeySize()))
	if _, _, err := ParsePublicKey(slh); err == nil {
		t.Fatal("SLH-DSA accepted as an ML-DSA KMS key")
	}
	// An RSA SubjectPublicKeyInfo is refused.
	rsaOID, _ := base64.StdEncoding.DecodeString("MA0GCSqGSIb3DQEBAQUAAwIAAA==")
	if _, _, err := ParsePublicKey(rsaOID); err == nil {
		t.Fatal("RSA key accepted")
	}
}

// TestLiveKMS runs only when PQUANTPROXY_TEST_AWS_KMS_KEY_ID names a real key.
func TestLiveKMS(t *testing.T) {
	id := os.Getenv("PQUANTPROXY_TEST_AWS_KMS_KEY_ID")
	if id == "" {
		t.Skip("set PQUANTPROXY_TEST_AWS_KMS_KEY_ID to test against real AWS KMS")
	}
	if _, err := New(context.Background(), Options{KeyID: id}); err != nil {
		t.Fatal(err)
	}
}
