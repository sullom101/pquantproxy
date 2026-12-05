// Package vault is a small HashiCorp Vault / OpenBao HTTP client: login
// (token file, Kubernetes, AppRole), token renewal, and JSON requests. No
// Vault SDK is used (PLAN section 2.4).
package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Login methods.
const (
	MethodToken      = "token"
	MethodKubernetes = "kubernetes"
	MethodAppRole    = "approle"
)

// DefaultServiceAccountToken is where Kubernetes mounts the pod's token.
const DefaultServiceAccountToken = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // a file path, not a credential

const maxResponse = 1 << 20

// Options configures a Client.
type Options struct {
	Address      string // https://vault:8200
	CA           string // CA bundle file; empty: system roots
	Method       string // token (default), kubernetes, approle
	Mount        string // auth mount; default: the method name
	Role         string // kubernetes and approle
	TokenFile    string // method token
	Token        string // method token, fixed value (command-line use; VAULT_TOKEN)
	RoleID       string // approle
	SecretIDFile string // approle
	JWTFile      string // kubernetes; default DefaultServiceAccountToken
	HTTPClient   *http.Client
	Now          func() time.Time
}

// Client talks to Vault.
type Client struct {
	o    Options
	http *http.Client

	mu        sync.Mutex
	token     string
	renewAt   time.Time // renew (or log in again) after this
	renewable bool
}

// New checks the options and returns a client. It does not log in yet.
func New(o Options) (*Client, error) {
	if o.Address == "" {
		return nil, errors.New("signer.vault.address is empty")
	}
	o.Address = strings.TrimRight(o.Address, "/")
	if !strings.HasPrefix(o.Address, "https://") && !strings.HasPrefix(o.Address, "http://127.0.0.1") && !strings.HasPrefix(o.Address, "http://localhost") {
		return nil, fmt.Errorf("signer.vault.address %s must use https (plain http is allowed only to localhost)", o.Address)
	}
	if o.Method == "" {
		o.Method = MethodToken
	}
	if o.Mount == "" {
		o.Mount = o.Method
	}
	if o.JWTFile == "" {
		o.JWTFile = DefaultServiceAccountToken
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	switch o.Method {
	case MethodToken:
		if o.TokenFile == "" && o.Token == "" {
			return nil, errors.New("signer.vault.token_file is empty (needed for auth method token)")
		}
	case MethodKubernetes:
		if o.Role == "" {
			return nil, errors.New("signer.vault.auth.role is empty (needed for auth method kubernetes)")
		}
	case MethodAppRole:
		if o.RoleID == "" || o.SecretIDFile == "" {
			return nil, errors.New("signer.vault.auth.role_id and secret_id_file are needed for auth method approle")
		}
	default:
		return nil, fmt.Errorf("signer.vault.auth.method %q is not supported; use token, kubernetes or approle", o.Method)
	}
	c := &Client{o: o, http: o.HTTPClient}
	if c.http == nil {
		tc := &tls.Config{MinVersion: tls.VersionTLS12}
		if o.CA != "" {
			pem, err := os.ReadFile(filepath.Clean(o.CA))
			if err != nil {
				return nil, fmt.Errorf("signer.vault.ca: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("signer.vault.ca: no PEM certificates found")
			}
			tc.RootCAs = pool
		}
		// An outer limit only: every call also has its own deadline from
		// ctx (2 s for token signing). SLH-DSA root signatures can take
		// several seconds.
		c.http = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment}}
	}
	return c, nil
}

// Error is a Vault error response.
type Error struct {
	Status int
	Errors []string
}

func (e *Error) Error() string {
	return fmt.Sprintf("vault answered %d: %s", e.Status, strings.Join(e.Errors, "; "))
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

type authResp struct {
	Auth struct {
		ClientToken   string `json:"client_token"`
		LeaseDuration int64  `json:"lease_duration"`
		Renewable     bool   `json:"renewable"`
	} `json:"auth"`
}

// ensureToken logs in or renews when needed.
func (c *Client) ensureToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.o.Now()
	if c.token != "" && now.Before(c.renewAt) {
		return c.token, nil
	}
	if c.o.Method == MethodToken && c.o.Token != "" {
		return c.o.Token, nil
	}
	if c.o.Method == MethodToken {
		// Re-read the file each period so a rotated token (Vault Agent)
		// is picked up.
		t, err := readFile(c.o.TokenFile)
		if err != nil {
			return "", fmt.Errorf("signer.vault.token_file: %w", err)
		}
		c.token, c.renewAt = t, now.Add(time.Minute)
		return t, nil
	}
	if c.token != "" && c.renewable {
		var ar authResp
		if err := c.do(ctx, c.token, http.MethodPost, "/v1/auth/token/renew-self", map[string]any{}, &ar); err == nil && ar.Auth.ClientToken != "" {
			c.setToken(ar, now)
			return c.token, nil
		}
		// Renewal failed (maximum TTL reached, token revoked): log in.
	}
	body := map[string]any{"role": c.o.Role}
	if c.o.Method == MethodKubernetes {
		jwt, err := readFile(c.o.JWTFile)
		if err != nil {
			return "", fmt.Errorf("reading the Kubernetes service account token: %w", err)
		}
		body["jwt"] = jwt
	} else {
		sid, err := readFile(c.o.SecretIDFile)
		if err != nil {
			return "", fmt.Errorf("signer.vault.auth.secret_id_file: %w", err)
		}
		body = map[string]any{"role_id": c.o.RoleID, "secret_id": sid}
	}
	var ar authResp
	if err := c.do(ctx, "", http.MethodPost, "/v1/auth/"+c.o.Mount+"/login", body, &ar); err != nil {
		return "", fmt.Errorf("vault login (%s): %w", c.o.Method, err)
	}
	if ar.Auth.ClientToken == "" {
		return "", fmt.Errorf("vault login (%s) returned no token", c.o.Method)
	}
	c.setToken(ar, now)
	return c.token, nil
}

func (c *Client) setToken(ar authResp, now time.Time) {
	c.token, c.renewable = ar.Auth.ClientToken, ar.Auth.Renewable
	lease := time.Duration(ar.Auth.LeaseDuration) * time.Second
	if lease <= 0 {
		lease = time.Hour
	}
	// Renew at two thirds of the lease.
	c.renewAt = now.Add(lease * 2 / 3)
}

// Do sends an authenticated JSON request. in may be nil (no body); out may
// be nil.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	tok, err := c.ensureToken(ctx)
	if err != nil {
		return err
	}
	err = c.do(ctx, tok, method, path, in, out)
	var ve *Error
	if errors.As(err, &ve) && ve.Status == http.StatusForbidden {
		// The token may have been revoked: log in again once.
		c.mu.Lock()
		c.token = ""
		c.mu.Unlock()
		if tok, err = c.ensureToken(ctx); err != nil {
			return err
		}
		err = c.do(ctx, tok, method, path, in, out)
	}
	return err
}

func (c *Client) do(ctx context.Context, token, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.o.Address+path, body)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode}
		var eb struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(b, &eb)
		e.Errors = eb.Errors
		return e
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("vault response for %s is not the expected JSON: %w", path, err)
	}
	return nil
}
