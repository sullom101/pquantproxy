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

	"github.com/sullom101/pqproxy/internal/demo"
)

func main() {
	listen := flag.String("listen", ":9100", "listen address (plain HTTP: put pqproxy -role guard in front)")
	idp := flag.String("idp", "http://localhost:9000", "IdP base URL, used to fetch its RSA public key")
	scim := flag.String("scim-token", "demo-scim-token", "static bearer token for /scim/v2")
	flag.Parse()
	pub := fetchKey(*idp)
	log.Printf("legacy API (verifies RS256 only) on %s", *listen)
	srv := &http.Server{Addr: *listen, Handler: (&demo.API{IDPKey: pub, SCIMToken: *scim}).Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func fetchKey(idp string) *rsa.PublicKey {
	for i := 0; ; i++ {
		var resp *http.Response
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, idp+"/pubkey.pem", nil)
		if err == nil {
			resp, err = http.DefaultClient.Do(req)
		}
		if err == nil && resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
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
