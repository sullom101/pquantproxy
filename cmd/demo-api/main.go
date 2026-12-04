// Command demo-api is a stand-in for a customer's existing API: it verifies
// RS256 bearer tokens from the demo IdP and nothing else.
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/sullom101/pq-auth-proxy/internal/demo"
)

func main() {
	listen := flag.String("listen", ":9100", "listen address (plain HTTP: put pqproxy -role guard in front)")
	idp := flag.String("idp", "http://localhost:9000", "IdP base URL, used to fetch its RSA public key")
	scim := flag.String("scim-token", "demo-scim-token", "static bearer token for /scim/v2")
	flag.Parse()
	pub := fetchKey(*idp)
	log.Printf("legacy API (verifies RS256 only) on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, (&demo.API{IdPKey: pub, SCIMToken: *scim}).Handler()))
}

func fetchKey(idp string) *rsa.PublicKey {
	for i := 0; ; i++ {
		resp, err := http.Get(idp + "/pubkey.pem")
		if err == nil && resp.StatusCode == 200 {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			blk, _ := pem.Decode(b)
			if blk == nil {
				log.Fatal("no PEM from IdP")
			}
			k, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				log.Fatal(err)
			}
			return k.(*rsa.PublicKey)
		}
		if i == 30 {
			log.Fatalf("could not reach IdP at %s: %v", idp, err)
		}
		time.Sleep(time.Second)
	}
}
