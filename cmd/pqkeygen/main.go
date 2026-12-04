// Command pqkeygen creates ML-DSA countersigning keys and, for local demos,
// a self-signed TLS certificate.
//
//	pqkeygen -keys ./keys                      # new ML-DSA-65 key, marked active
//	pqkeygen -keys ./keys -alg ML-DSA-87       # CNSA 2.0 parameter set
//	pqkeygen -keys ./keys -public ./pubkeys    # copy public halves for guards
//	pqkeygen -tls ./tls -hosts localhost,edge,guard
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/sullom101/pq-auth-proxy/internal/keyring"
	"github.com/sullom101/pq-auth-proxy/internal/selfsigned"
)

func main() {
	keys := flag.String("keys", "", "directory for ML-DSA keys (creates a new active key)")
	alg := flag.String("alg", "ML-DSA-65", "ML-DSA-44, ML-DSA-65 or ML-DSA-87")
	public := flag.String("public", "", "copy public keys from -keys into this directory")
	tlsDir := flag.String("tls", "", "write a self-signed demo TLS cert and key here")
	hosts := flag.String("hosts", "localhost,127.0.0.1", "comma-separated SANs for -tls")
	flag.Parse()

	if *keys == "" && *tlsDir == "" {
		flag.Usage()
		os.Exit(2)
	}
	if *keys != "" && *public == "" {
		kid, err := keyring.Generate(*keys, *alg)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("generated %s key %s in %s (now active)\n", *alg, kid, *keys)
	}
	if *public != "" {
		if err := keyring.ExportPublic(*keys, *public); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("copied public keys to %s\n", *public)
	}
	if *tlsDir != "" {
		if err := selfsigned.Write(*tlsDir, strings.Split(*hosts, ",")); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("wrote %s/cert.pem and %s/key.pem\n", *tlsDir, *tlsDir)
	}
}
