// Command e2eclient runs inside the kind cluster for the end-to-end test
// (test/e2e). The test drives it with kubectl exec, so requests start from
// a pod in the mesh and pass through the app's Istio sidecar:
//
//	e2eclient idle                             keep the pod running
//	e2eclient token -url URL [-ca FILE]        print an access token (client credentials)
//	e2eclient get -url URL [-token T] [-ca FILE] [-for 30s] [-every 50ms]
//	                                           send requests, print status counts as JSON
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Counts is what get prints.
type Counts struct {
	Sent     int            `json:"sent"`
	Status   map[string]int `json:"status"` // "200": 12, "error": 1
	FirstErr string         `json:"first_error,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: e2eclient idle|token|get"))
	}
	var err error
	switch os.Args[1] {
	case "idle":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, os.Interrupt)
		<-ch
	case "token":
		err = token(os.Args[2:])
	case "get":
		err = get(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "e2eclient:", err)
	os.Exit(1)
}

func client(ca string) (*http.Client, error) {
	c := &http.Client{Timeout: 5 * time.Second}
	if ca == "" {
		return c, nil
	}
	pem, err := os.ReadFile(ca) //nolint:gosec // test client: the CA path is a flag
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}
	return c, nil
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	u := fs.String("url", "", "token endpoint")
	ca := fs.String("ca", "", "CA bundle for an https token endpoint")
	id := fs.String("client-id", "e2e-client", "client_id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := client(*ca)
	if err != nil {
		return err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {*id}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, *u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", *u, resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return err
	}
	fmt.Println(tr.AccessToken)
	return nil
}

func get(args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	u := fs.String("url", "", "URL to call")
	tok := fs.String("token", "", "bearer token")
	dur := fs.Duration("for", 0, "keep sending for this long (default: one request)")
	every := fs.Duration("every", 50*time.Millisecond, "time between requests with -for")
	ca := fs.String("ca", "", "CA certificate (PEM) for https URLs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := client(*ca)
	if err != nil {
		return err
	}
	res := Counts{Status: map[string]int{}}
	end := time.Now().Add(*dur)
	for {
		res.Sent++
		code, err := once(c, *u, *tok)
		if err != nil {
			res.Status["error"]++
			if res.FirstErr == "" {
				res.FirstErr = err.Error()
			}
		} else {
			res.Status[strconv.Itoa(code)]++
		}
		if !time.Now().Before(end) {
			break
		}
		time.Sleep(*every)
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func once(c *http.Client, u, tok string) (int, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
