// Command hostedwalk drives the hosted-IdP demo in deploy/compose/hosted-idps:
// an Okta-style and an Auth0-style tenant, an edge in front of each, and
// one guard in front of an orders API.
//
//	hostedwalk setup -dir /hi -uid 65532
//	    (setup container, as root) makes the TLS certificate, each edge's
//	    signing key and key set root, and the edge and guard configs.
//	hostedwalk run -dir /hi
//	    (client container) walks through today's risk, monitor mode and
//	    enforcing one IdP while the other keeps migrating.
//
// With HI_OKTA_ISSUER or HI_AUTH0_ISSUER set (see real-tenants.env.example),
// the edges forward to real tenants instead of the simulators.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: hostedwalk setup|run [flags]"))
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "/hi", "shared folder")
	var err error
	switch os.Args[1] {
	case "setup":
		uid := fs.Int("uid", 65532, "owner of the files")
		_ = fs.Parse(os.Args[2:])
		err = Setup(*dir, *uid, Tenants())
	case "run":
		w := &Walk{Dir: *dir, Tenants: Tenants()}
		fs.StringVar(&w.Guard, "guard", "https://guard:9443", "the guard in front of the orders API")
		fs.StringVar(&w.GuardAdmin, "guard-admin", "http://guard:9090", "the guard's admin address")
		_ = fs.Parse(os.Args[2:])
		w.Creds = CredsFromEnv()
		err = w.Run(context.Background(), os.Stdout)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "hostedwalk:", err)
	os.Exit(1)
}

// Creds are the client credentials for each tenant.
type Creds struct {
	OktaID, OktaSecret, OktaScope       string
	Auth0ID, Auth0Secret, Auth0Audience string
}

// CredsFromEnv reads the credentials. The simulators use HI_CLIENT_ID and
// HI_CLIENT_SECRET for both tenants.
func CredsFromEnv() Creds {
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	id, secret := os.Getenv("HI_CLIENT_ID"), os.Getenv("HI_CLIENT_SECRET")
	return Creds{
		OktaID: get("HI_OKTA_CLIENT_ID", id), OktaSecret: get("HI_OKTA_CLIENT_SECRET", secret), OktaScope: get("HI_OKTA_SCOPE", "orders.read"),
		Auth0ID: get("HI_AUTH0_CLIENT_ID", id), Auth0Secret: get("HI_AUTH0_CLIENT_SECRET", secret), Auth0Audience: get("HI_AUTH0_AUDIENCE", "https://orders.example/api"),
	}
}
