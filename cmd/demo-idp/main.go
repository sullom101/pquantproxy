// Command demo-idp is a stand-in for a customer's existing identity provider:
// a client-credentials token endpoint that signs RS256 JWTs. It knows nothing
// about post-quantum cryptography, unless -native-alg makes it sign access
// tokens with ML-DSA.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/keys"
)

func main() {
	listen := flag.String("listen", ":9000", "listen address (plain HTTP: put pquantproxy -role edge in front)")
	issuer := flag.String("issuer", "https://localhost:8443", "issuer claim")
	cert := flag.String("cert", "", "serve HTTPS with this certificate (PEM); needs -key")
	keyFile := flag.String("key", "", "private key (PEM) for -cert")
	nativeAlg := flag.String("native-alg", "", "sign access tokens with this ML-DSA algorithm (for example ML-DSA-65) and publish an AKP JWKS, like an IdP with native post-quantum support")
	flag.Parse()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	idp := &demo.IDP{Key: key, Issuer: *issuer}
	kind := "legacy IdP (RS256)"
	if *nativeAlg != "" {
		alg, err := keys.ParseAlgorithm(*nativeAlg)
		if err != nil || !alg.IsMLDSA() {
			log.Fatalf("-native-alg: %q is not ML-DSA-44, ML-DSA-65 or ML-DSA-87", *nativeAlg)
		}
		priv, err := keys.GeneratePrivate(alg)
		if err != nil {
			log.Fatal(err)
		}
		if idp.Native, err = keys.NewSoftSigner(alg, priv, keys.BackendLocal); err != nil {
			log.Fatal(err)
		}
		kind = "IdP with native " + *nativeAlg + " access tokens"
	}
	log.Printf("%s on %s", kind, *listen)
	srv := &http.Server{Addr: *listen, Handler: idp.Handler(), ReadHeaderTimeout: 10 * time.Second}
	if *cert != "" {
		log.Fatal(srv.ListenAndServeTLS(*cert, *keyFile))
	}
	log.Fatal(srv.ListenAndServe())
}
