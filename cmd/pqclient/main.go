// Command pqclient walks through the demo: it fetches a token through the
// edge, calls the API through the guard, then shows the guard rejecting a
// token without a post-quantum countersignature.
package main

import (
	"context"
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

	"github.com/sullom101/pquantproxy/internal/pqtls"
)

func main() {
	edge := flag.String("edge", "https://localhost:8443", "edge proxy (in front of the IdP)")
	guard := flag.String("guard", "https://localhost:9443", "guard proxy (in front of the API)")
	ca := flag.String("ca", "tls/cert.pem", "CA bundle for the proxies; comma-separate several")
	egress := flag.String("egress", "", "egress proxy for the SCIM step, e.g. http://127.0.0.1:8480 (empty skips it)")
	scimToken := flag.String("scim-token", "demo-scim-token", "static SCIM bearer token")
	tokenFrom := flag.String("token-from", "", "instead of the walk-through: get a token straight from this IdP URL (no edge) and call the guard's /orders with it once")
	flag.Parse()

	cfg, err := pqtls.ClientConfig("", pqtls.PQOnly)
	if err != nil {
		log.Fatal(err)
	}
	cfg.RootCAs = x509.NewCertPool()
	for _, f := range strings.Split(*ca, ",") {
		pem, err := os.ReadFile(f) //nolint:gosec // demo client: the CA path comes from the operator's own flag

		if err != nil {
			log.Fatal(err)
		}
		cfg.RootCAs.AppendCertsFromPEM(pem)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}

	if *tokenFrom != "" {
		resp := do(http.DefaultClient, http.MethodPost, *tokenFrom+"/oauth/token", url.Values{"grant_type": {"client_credentials"}}.Encode(), formType, "")
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
			log.Fatalf("no access token from %s: %v", *tokenFrom, err)
		}
		closeBody(resp)
		fmt.Printf("   token from %s: %d bytes, signed with %s\n", *tokenFrom, len(tok.AccessToken), alg(tok.AccessToken))
		show(c, *guard+"/orders", tok.AccessToken)
		return
	}

	fmt.Println("1. Token request through the edge (hybrid ML-KEM TLS)")
	resp := do(c, http.MethodPost, *edge+"/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"billing-service"}}.Encode(), formType, "")
	fmt.Printf("   negotiated key exchange: %s\n", pqtls.GroupName(resp.TLS.CurveID))
	var tok map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		log.Fatalf("token response is not JSON: %v", err)
	}
	closeBody(resp)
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
	creq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, *guard+"/orders", nil)
	if cresp, err := classical.Do(creq); err != nil {
		fmt.Printf("   handshake refused as expected: %v\n", err)
	} else {
		closeBody(cresp)
		fmt.Println("   UNEXPECTED: classical handshake accepted (is the guard in pq-preferred mode?)")
	}

	fmt.Println("\n5. SAML login: the IdP's login form through the edge, posted to the app's guard")
	resp = do(c, http.MethodGet, *edge+"/saml/sso?RelayState=/home&acs="+url.QueryEscape(*guard+"/saml/acs"), "", "", "")
	page, _ := io.ReadAll(resp.Body)
	closeBody(resp)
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
			request(cl, http.MethodPost, base+"/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bob@example.com"}`, "application/scim+json", *scimToken)
		}
		scim(http.DefaultClient, *egress)
		fmt.Println("8. The same SCIM token sent straight to the guard, as someone who stole it would")
		scim(c, *guard)
	}
}

const formType = "application/x-www-form-urlencoded"

// do sends one request and stops the walk-through if it can't be sent.
func do(c *http.Client, method, u, body, contentType, bearer string) *http.Response {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, u, r)
	if err != nil {
		log.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	return resp
}

func closeBody(resp *http.Response) {
	if err := resp.Body.Close(); err != nil {
		log.Printf("closing response body: %v", err)
	}
}

// request sends one request and prints its status and body.
func request(c *http.Client, method, u, body, contentType, bearer string) {
	resp := do(c, method, u, body, contentType, bearer)
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	fmt.Printf("   HTTP %d %s\n\n", resp.StatusCode, strings.TrimSpace(string(b)))
}

func show(c *http.Client, u, token string) {
	request(c, http.MethodGet, u, "", "", token)
}

// unwrapUnverified pulls the inner RS256 token out of a wrapped token for the
// demo's attack step. Real verifiers use pkg/verify.VerifyWrapped.
func unwrapUnverified(w string) string {
	p := strings.Split(w, ".")
	if len(p) != 5 || p[0] != "pqw2" {
		return w
	}
	b, _ := base64.RawURLEncoding.DecodeString(p[1])
	return string(b)
}

// alg returns the alg in a JWT's header, for display only.
func alg(token string) string {
	h, _, _ := strings.Cut(token, ".")
	b, _ := base64.RawURLEncoding.DecodeString(h)
	var hdr struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(b, &hdr) != nil || hdr.Alg == "" {
		return "an unknown algorithm"
	}
	return hdr.Alg
}

func postForm(c *http.Client, u string, form url.Values) {
	request(c, http.MethodPost, u, form.Encode(), formType, "")
}

func keys(v url.Values) []string {
	out := make([]string, 0, len(v))
	for k := range v {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
