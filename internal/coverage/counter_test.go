package coverage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func dec(idp, route, client string, o decision.Outcome, r decision.Reason) decision.Decision {
	return decision.Decision{IDP: idp, Route: route, Protocol: "oidc", ClientID: client, Outcome: o, Reason: r}
}

func row(t *testing.T, rep *Report, w, idp, route string) Row {
	t.Helper()
	for _, r := range rep.Windows[w] {
		if r.IDP == idp && r.Route == route {
			return r
		}
	}
	t.Fatalf("no row %s/%s in window %s: %+v", idp, route, w, rep.Windows[w])
	return Row{}
}

func TestCounterWindows(t *testing.T) {
	ck := &clock{time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	c := NewCounter(ck.now)
	// 25 hours ago (relative to the end): only in since_start.
	c.Add(dec("corp", "app", "old", decision.MonitorPass, decision.Missing))
	ck.t = ck.t.Add(23 * time.Hour) // 2 hours before the end: in 24h, not 1h
	c.Add(dec("corp", "app", "web", decision.MonitorPass, decision.Missing))
	c.Add(dec("corp", "app", "web", decision.Allow, decision.OKCountersig))
	ck.t = ck.t.Add(2 * time.Hour) // the end
	for range 3 {
		c.Add(dec("corp", "app", "web", decision.Allow, decision.OKCountersig))
	}
	c.Add(dec("corp", "app", "cli", decision.Deny, decision.BadSignature))
	c.Add(dec("corp", "app", "", decision.Off, decision.PolicyOff))
	rep := c.Report()

	all := row(t, rep, WindowStart, "corp", "app")
	if all.Total != 8 || all.MonitorPass != 2 || all.AllowedPQ != 4 || all.Off != 1 || all.Denied["bad_signature"] != 1 {
		t.Errorf("since start: %+v", all)
	}
	if got, want := all.Coverage, 4.0/7.0; got != want {
		t.Errorf("coverage %v, want %v", got, want)
	}
	day := row(t, rep, Window24h, "corp", "app")
	if day.Total != 7 || day.MonitorPass != 1 {
		t.Errorf("24h: %+v", day)
	}
	hour := row(t, rep, Window1h, "corp", "app")
	if hour.Total != 5 || hour.MonitorPass != 0 || hour.AllowedPQ != 3 {
		t.Errorf("1h: %+v", hour)
	}
	if hour.TopClients[0].ID != "web" || hour.TopClients[0].Total != 3 {
		t.Errorf("clients: %+v", hour.TopClients)
	}
	if day.TopClients[0].ID != "web" || day.TopClients[0].MonitorPass != 1 {
		t.Errorf("unsigned clients come first: %+v", day.TopClients)
	}
	// A day later everything has left the rolling windows.
	ck.t = ck.t.Add(25 * time.Hour)
	rep = c.Report()
	if len(rep.Windows[Window24h]) != 0 || len(rep.Windows[Window1h]) != 0 || len(rep.Windows[WindowStart]) != 1 {
		t.Errorf("after a day: %+v", rep.Windows)
	}
	if !rep.Since.Equal(time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("since %v", rep.Since)
	}
}

func TestCounterBounds(t *testing.T) {
	c := NewCounter(nil)
	for i := range maxClients + 50 {
		c.Add(dec("corp", "app", fmt.Sprintf("client-%03d", i), decision.MonitorPass, decision.Missing))
	}
	for range 100 {
		c.Add(dec("corp", "app", "client-250", decision.MonitorPass, decision.Missing))
	}
	r := row(t, c.Report(), WindowStart, "corp", "app")
	if len(r.TopClients) != topClients || r.TopClients[0].ID != other || r.TopClients[0].MonitorPass != 150 {
		t.Errorf("clients beyond the cap should count as %s: %+v", other, r.TopClients)
	}
	if r.Total != int64(maxClients+150) {
		t.Errorf("total %d", r.Total)
	}
}

func TestCounterConcurrent(t *testing.T) {
	c := NewCounter(nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				c.Add(dec("corp", "app", "web", decision.Allow, decision.OKCountersig))
				_ = c.Report()
			}
		})
	}
	wg.Wait()
	if r := row(t, c.Report(), Window1h, "corp", "app"); r.Total != 4000 || r.Coverage != 1 {
		t.Errorf("%+v", r)
	}
}

func TestMergeAndReady(t *testing.T) {
	a, b := NewCounter(nil), NewCounter(nil)
	for range 60 {
		a.Add(dec("corp", "app", "web", decision.Allow, decision.OKCountersig))
		b.Add(dec("corp", "app", "web", decision.Allow, decision.OKCountersig))
	}
	b.Add(dec("corp", "app", "batch", decision.MonitorPass, decision.Missing))
	a.Add(dec("okta", "admin", "ops", decision.Allow, decision.OKNative))
	b.Add(dec("okta", "admin", "ops", decision.Off, decision.PolicyOff))
	m := Merge([]*Report{a.Report(), b.Report()})
	app := row(t, m, Window24h, "corp", "app")
	if app.Total != 121 || app.AllowedPQ != 120 || app.MonitorPass != 1 || app.TopClients[0].ID != "batch" || app.TopClients[1].Total != 120 {
		t.Errorf("merged: %+v", app)
	}
	if ok, why := app.Ready(DefaultMinRequests); ok || why != "1 request had no valid post-quantum signature" {
		t.Errorf("ready %v %q", ok, why)
	}
	clean := Row{Total: 150, AllowedPQ: 150}
	if ok, _ := clean.Ready(DefaultMinRequests); !ok {
		t.Error("clean row not ready")
	}
	if ok, why := (Row{Total: 40, AllowedPQ: 40}).Ready(100); ok || why != "only 40 requests seen; wait for 100" {
		t.Errorf("few: %v %q", ok, why)
	}
	if ok, why := (Row{Total: 3, Off: 3}).Ready(100); ok || why != "not checked (mode off)" {
		t.Errorf("off: %v %q", ok, why)
	}
	if adm := row(t, m, WindowStart, "okta", "admin"); adm.Coverage != 1 || adm.Total != 2 {
		t.Errorf("off excluded from coverage: %+v", adm)
	}
	if m.Since.IsZero() || m.Now.Before(m.Since) {
		t.Errorf("times %v %v", m.Since, m.Now)
	}
}

func TestFetch(t *testing.T) {
	c := NewCounter(nil)
	c.Add(dec("corp", "app", "web", decision.Allow, decision.OKCountersig))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/coverage" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(c.Report())
	}))
	defer srv.Close()
	rep, err := Fetch(context.Background(), strings.TrimPrefix(srv.URL, "http://"), nil)
	if err != nil || rep.Guard != strings.TrimPrefix(srv.URL, "http://") || len(rep.Windows[Window1h]) != 1 {
		t.Fatalf("%v %+v", err, rep)
	}
	if _, err := Fetch(context.Background(), srv.URL+"/nope", srv.Client()); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: %v", err)
	}
}

// A guard with an admin token answers 401 until the command sends it, and
// the error says which environment variable to set.
func TestFetchSendsAdminToken(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "token needed", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(NewCounter(nil).Report())
	}))
	defer srv.Close()
	t.Setenv(AdminTokenEnv, "")
	if _, err := Fetch(context.Background(), srv.URL, nil); err == nil || !strings.Contains(err.Error(), AdminTokenEnv) {
		t.Fatalf("without the token: %v", err)
	}
	t.Setenv(AdminTokenEnv, token)
	if _, err := Fetch(context.Background(), srv.URL, nil); err != nil {
		t.Fatalf("with the token: %v", err)
	}
}
