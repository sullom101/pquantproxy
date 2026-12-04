// Command demo-idp is a stand-in for a customer's existing identity provider:
// a client-credentials token endpoint that signs RS256 JWTs. It knows nothing
// about post-quantum cryptography.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"flag"
	"log"
	"net/http"

	"github.com/sullom101/pq-auth-proxy/internal/demo"
)

func main() {
	listen := flag.String("listen", ":9000", "listen address (plain HTTP: put pqproxy -role edge in front)")
	issuer := flag.String("issuer", "https://localhost:8443", "issuer claim")
	flag.Parse()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("legacy IdP (RS256) on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, (&demo.IdP{Key: key, Issuer: *issuer}).Handler()))
}
