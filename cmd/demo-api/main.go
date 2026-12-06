// Command demo-api is a stand-in for a customer's existing API: it verifies
// RS256 bearer tokens from the demo IdP and nothing else.
package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

func main() {
	listen := flag.String("listen", ":9100", "listen address (plain HTTP: put pquantproxy -role guard in front)")
	idp := flag.String("idp", "http://localhost:9000", "IdP base URL, used to fetch its RSA public key")
	scim := flag.String("scim-token", "demo-scim-token", "static bearer token for /scim/v2")
	nativeIDP := flag.String("native-idp", "", "base URL of a demo IdP started with -native-alg; its ML-DSA tokens are accepted too")
	flag.Parse()
	api := &demo.API{IDPKey: fetchKey(*idp), SCIMToken: *scim}
	kind := "legacy API (verifies RS256 only)"
	if *nativeIDP != "" {
		pk := fetchNativeKey(*nativeIDP)
		api.NativeKey = &pk
		kind = "API (verifies RS256, and " + string(pk.Alg) + " tokens from " + *nativeIDP + ")"
	}
	log.Printf("%s on %s", kind, *listen)
	srv := &http.Server{Addr: *listen, Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// get fetches url, retrying for up to 30 seconds while the IdP starts.
func get(url string) []byte {
	for i := 0; ; i++ {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		var resp *http.Response
		if err == nil {
			resp, err = http.DefaultClient.Do(req) //nolint:gosec // demo: URL comes from the operator's flag
		}
		if err == nil {
			b, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && rerr == nil {
				return b
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if i == 30 {
			log.Fatalf("could not fetch %s: %v", url, err)
		}
		time.Sleep(time.Second)
	}
}

func fetchNativeKey(idp string) keys.PublicKey {
	jwks, err := jose.ParseJWKS(get(idp + "/jwks.json"))
	if err != nil || len(jwks) == 0 {
		log.Fatalf("no keys at %s/jwks.json: %v", idp, err)
	}
	pk, err := jwks[0].PublicKey([]keys.Algorithm{keys.MLDSA44, keys.MLDSA65, keys.MLDSA87})
	if err != nil {
		log.Fatal(err)
	}
	return pk
}

func fetchKey(idp string) *rsa.PublicKey {
	blk, _ := pem.Decode(get(idp + "/pubkey.pem"))
	if blk == nil {
		log.Fatal("no PEM from IdP")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	return k.(*rsa.PublicKey)
}
