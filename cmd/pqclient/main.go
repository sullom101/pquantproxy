// Command pqclient walks through the demo: it fetches a token through the
// edge, calls the API through the guard, then shows the guard rejecting a
// token without a post-quantum countersignature.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/sullom101/pq-auth-proxy/internal/pqtls"
)

func main() {
	edge := flag.String("edge", "https://localhost:8443", "edge proxy (in front of the IdP)")
	guard := flag.String("guard", "https://localhost:9443", "guard proxy (in front of the API)")
	ca := flag.String("ca", "tls/cert.pem", "CA bundle for the proxies; comma-separate several")
	egress := flag.String("egress", "", "egress proxy for the SCIM step, e.g. http://127.0.0.1:8480 (empty skips it)")
	scimToken := flag.String("scim-token", "demo-scim-token", "static SCIM bearer token")
	flag.Parse()

	cfg, err := pqtls.ClientConfig("", pqtls.PQOnly)
	if err != nil {
		log.Fatal(err)
	}
	cfg.RootCAs = x509.NewCertPool()
	for _, f := range strings.Split(*ca, ",") {
		pem, err := os.ReadFile(f)
		if err != nil {
			log.Fatal(err)
		}
		cfg.RootCAs.AppendCertsFromPEM(pem)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}

	fmt.Println("1. Token request through the edge (hybrid ML-KEM TLS)")
	resp, err := c.PostForm(*edge+"/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"billing-service"}})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("   negotiated key exchange: %s\n", pqtls.GroupName(resp.TLS.CurveID))
	var tok map[string]any
	json.NewDecoder(resp.Body).Decode(&tok)
	resp.Body.Close()
	at, _ := tok["access_token"].(string)
	fmt.Printf("   access_token: %s... (%d bytes, wrapped with %v)\n", at[:min(40, len(at))], len(at), tok["pq_alg"])
	fmt.Printf("   id_token countersig present: %v\n\n", tok["pq_id_token_countersig"] != nil)

	fmt.Println("2. API call through the guard with the wrapped token")
	show(c, *guard+"/orders", at)

	fmt.Println("3. API call with a classically valid token but no PQ countersignature")
	fmt.Println("   (what a quantum attacker who recovered the IdP's RSA key could mint)")
	inner := unwrapUnverified(at)
	show(c, *guard+"/orders", inner)

	fmt.Println("4. Classical-only client (X25519, no ML-KEM) against the guard")
	classical := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519},
	}}}
	if _, err := classical.Get(*guard + "/orders"); err != nil {
		fmt.Printf("   handshake refused as expected: %v\n", err)
	} else {
		fmt.Println("   UNEXPECTED: classical handshake accepted (is the guard in pq-preferred mode?)")
	}

	fmt.Println("\n5. SAML login: the IdP's login form through the edge, posted to the app's guard")
	resp, err = c.Get(*edge + "/saml/sso?RelayState=/home&acs=" + url.QueryEscape(*guard+"/saml/acs"))
	if err != nil {
		log.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	form := url.Values{}
	for _, m := range regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`).FindAllStringSubmatch(string(page), -1) {
		form.Add(m[1], html.UnescapeString(m[2]))
	}
	fmt.Printf("   form fields from the edge: %s\n", strings.Join(keys(form), ", "))
	postForm(c, *guard+"/saml/acs", form)

	fmt.Println("6. The same SAML response with the countersignature removed")
	form.Del("PQCountersig")
	postForm(c, *guard+"/saml/acs", form)

	if *egress != "" {
		fmt.Println("7. SCIM: a legacy provisioning tool posts a user to the local egress proxy over plain HTTP")
		scim := func(cl *http.Client, base string) {
			req, _ := http.NewRequest("POST", base+"/scim/v2/Users", strings.NewReader(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bob@example.com"}`))
			req.Header.Set("Authorization", "Bearer "+*scimToken)
			req.Header.Set("Content-Type", "application/scim+json")
			resp, err := cl.Do(req)
			if err != nil {
				log.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fmt.Printf("   HTTP %d %s\n\n", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		scim(http.DefaultClient, *egress)
		fmt.Println("8. The same SCIM token sent straight to the guard, as someone who stole it would")
		scim(c, *guard)
	}
}

func show(c *http.Client, u, token string) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	fmt.Printf("   HTTP %d %s\n\n", resp.StatusCode, strings.TrimSpace(string(b)))
}

// unwrapUnverified pulls the inner RS256 token out of a wrapped token for the
// demo's attack step. Real verifiers use countersign.Unwrap.
func unwrapUnverified(w string) string {
	p := strings.Split(w, ".")
	if len(p) != 5 {
		return w
	}
	b, _ := base64.RawURLEncoding.DecodeString(p[3])
	return string(b)
}

func postForm(c *http.Client, u string, form url.Values) {
	resp, err := c.PostForm(u, form)
	if err != nil {
		log.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	fmt.Printf("   HTTP %d %s\n\n", resp.StatusCode, strings.TrimSpace(string(b)))
}

func keys(v url.Values) []string {
	out := make([]string, 0, len(v))
	for k := range v {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
