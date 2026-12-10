// Package coverage counts guard decisions in memory and reports how much
// traffic carries a valid post-quantum signature: since start and over
// rolling windows (1 h, 24 h), per IdP, route and protocol, with the top
// clients. The admin server serves the report at /coverage; pquantproxy coverage
// merges the reports of several guards.
//
// What it trusts: decisions made by this process. It never sees tokens or
// subjects; client IDs are the OAuth client or SAML SP names the guard
// already logs.
package coverage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Window names in a Report.
const (
	WindowStart = "since_start"
	Window1h    = "1h"
	Window24h   = "24h"
)

// Report is the /coverage document.
type Report struct {
	Guard   string           `json:"guard,omitempty"` // filled in by Fetch: where it came from
	Since   time.Time        `json:"since"`           // process start
	Now     time.Time        `json:"now"`
	Windows map[string][]Row `json:"windows"`
}

// Row counts the decisions for one IdP, route and protocol.
type Row struct {
	IDP         string           `json:"idp"`
	Route       string           `json:"route"`
	Protocol    string           `json:"protocol"`
	Total       int64            `json:"total"`        // all checked requests, including off
	AllowedPQ   int64            `json:"allowed_pq"`   // allowed with a valid post-quantum signature
	MonitorPass int64            `json:"monitor_pass"` // let through by monitor mode
	Off         int64            `json:"off"`          // not checked (mode off)
	Denied      map[string]int64 `json:"denied"`       // by reason
	Coverage    float64          `json:"coverage"`     // AllowedPQ / (Total - Off), 0..1
	TopClients  []Client         `json:"top_clients,omitempty"`
}

// Client counts one client's requests in a row.
type Client struct {
	ID          string `json:"id"`
	Total       int64  `json:"total"`
	MonitorPass int64  `json:"monitor_pass"`
}

// AdminTokenEnv names the environment variable the commands that read a
// proxy's admin server (coverage, check, mode, report) take the admin
// token from.
const AdminTokenEnv = "PQUANTPROXY_ADMIN_TOKEN" //nolint:gosec // the name of a variable, not a credential

// Fetch reads /coverage from a guard's admin address (http://host:port).
func Fetch(ctx context.Context, admin string, client *http.Client) (*Report, error) {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	u := strings.TrimRight(admin, "/")
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"/coverage", nil)
	if err != nil {
		return nil, err
	}
	if tok := os.Getenv(AdminTokenEnv); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("%s/coverage needs the admin token: put the contents of the proxy's admin_token_file in the environment variable %s", u, AdminTokenEnv)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s/coverage answered %s", u, resp.Status)
	}
	var r Report
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("%s/coverage: %w", u, err)
	}
	r.Guard = admin
	return &r, nil
}
