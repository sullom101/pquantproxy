// Command hostedidp runs one simulated hosted IdP tenant (Okta or Auth0)
// over HTTPS, for the hosted-IdP demo in deploy/compose/hosted-idps.
//
//	hostedidp -profile okta -host corp.okta.test -cert tls/cert.pem -key tls/key.pem
//
// The client ID and secret come from HI_CLIENT_ID and HI_CLIENT_SECRET.
// They are demo values. Never point real clients at this program.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/sullom101/pquantproxy/test/hostedidp/sim"
)

func main() {
	profile := flag.String("profile", "okta", "okta or auth0")
	host := flag.String("host", "corp.okta.test", "the tenant's host name; the issuer is built from it")
	listen := flag.String("listen", ":8443", "listen address (HTTPS)")
	cert := flag.String("cert", "", "TLS certificate (PEM)")
	key := flag.String("key", "", "TLS private key (PEM)")
	leak := flag.Bool("leak-key", false, "serve the RSA signing key at /demo/leaked-signing-key, to play an attacker who broke RSA (demo only)")
	flag.Parse()
	p := sim.Profile(*profile)
	if p != sim.Okta && p != sim.Auth0 {
		log.Fatalf("-profile: %q is not okta or auth0", *profile)
	}
	id, secret := os.Getenv("HI_CLIENT_ID"), os.Getenv("HI_CLIENT_SECRET")
	if id == "" || secret == "" {
		log.Fatal("set HI_CLIENT_ID and HI_CLIENT_SECRET (demo values)")
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	idp := &sim.IDP{Profile: p, Host: *host, Key: rk, KID: fmt.Sprintf("%s-rsa-%d", p, time.Now().Unix()), ClientID: id, Secret: secret, LeakKey: *leak}
	log.Printf("simulated %s tenant %s (issuer %s) on %s", p, *host, idp.Issuer(), *listen)
	srv := &http.Server{Addr: *listen, Handler: idp.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServeTLS(*cert, *key))
}
