package coverage

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
)

// Bucket is the resolution of the rolling windows: a window of 1 h covers
// the last 12 buckets, so it may include up to 5 minutes more.
const Bucket = 5 * time.Minute

const (
	buckets    = int(24 * time.Hour / Bucket)
	maxClients = 200    // per row and bucket; the rest count as OtherClients
	maxRows    = 10_000 // distinct (IdP, route, protocol) per bucket
	topClients = 5      // clients listed per row
	other      = "(other)"
	noClient   = "(none)"
)

type key struct{ idp, route, protocol string }

type clientCell struct{ total, monitorPass int64 }

type cell struct {
	total, allowedPQ, monitorPass, off int64
	denied                             map[string]int64
	clients                            map[string]*clientCell
}

func (c *cell) add(d decision.Decision) {
	c.total++
	switch d.Outcome {
	case decision.Allow:
		c.allowedPQ++
	case decision.MonitorPass:
		c.monitorPass++
	case decision.Off:
		c.off++
	case decision.Deny:
		if c.denied == nil {
			c.denied = map[string]int64{}
		}
		c.denied[string(d.Reason)]++
	}
	id := d.ClientID
	if id == "" {
		id = noClient
	}
	if c.clients == nil {
		c.clients = map[string]*clientCell{}
	}
	cc := c.clients[id]
	if cc == nil {
		if len(c.clients) >= maxClients {
			id = other
			cc = c.clients[id]
		}
		if cc == nil {
			cc = &clientCell{}
			c.clients[id] = cc
		}
	}
	cc.total++
	if d.Outcome == decision.MonitorPass {
		cc.monitorPass++
	}
}

type slot struct {
	index int64 // bucket number (unix time / Bucket); 0 when empty
	cells map[key]*cell
}

// Counter counts guard decisions in memory. It is safe for concurrent use.
type Counter struct {
	mu    sync.Mutex
	now   func() time.Time
	since time.Time
	total map[key]*cell
	slots [buckets]slot
}

// NewCounter returns an empty counter. now is the clock (time.Now if nil).
func NewCounter(now func() time.Time) *Counter {
	if now == nil {
		now = time.Now
	}
	return &Counter{now: now, since: now(), total: map[key]*cell{}}
}

// Add counts one decision.
func (c *Counter) Add(d decision.Decision) {
	k := key{d.IDP, d.Route, d.Protocol}
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := c.now().UnixNano() / int64(Bucket)
	s := &c.slots[idx%int64(buckets)]
	if s.index != idx {
		*s = slot{index: idx, cells: map[key]*cell{}}
	}
	for _, m := range []map[key]*cell{c.total, s.cells} {
		ce := m[k]
		if ce == nil {
			if len(m) >= maxRows {
				continue // bounded memory: drop counts for new rows past the limit
			}
			ce = &cell{}
			m[k] = ce
		}
		ce.add(d)
	}
}

// Report returns the counts since start and over the last hour and day.
func (c *Counter) Report() *Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	idx := now.UnixNano() / int64(Bucket)
	window := func(n int64) []Row {
		sum := map[key]*cell{}
		for i := range c.slots {
			s := &c.slots[i]
			if s.index == 0 || s.index <= idx-n || s.index > idx {
				continue
			}
			for k, ce := range s.cells {
				mergeCell(sum, k, ce)
			}
		}
		return rows(sum)
	}
	return &Report{
		Since: c.since.UTC(), Now: now.UTC(),
		Windows: map[string][]Row{
			WindowStart: rows(c.total),
			Window1h:    window(int64(time.Hour / Bucket)),
			Window24h:   window(int64(buckets)),
		},
	}
}

func mergeCell(into map[key]*cell, k key, ce *cell) {
	t := into[k]
	if t == nil {
		t = &cell{denied: map[string]int64{}, clients: map[string]*clientCell{}}
		into[k] = t
	}
	t.total += ce.total
	t.allowedPQ += ce.allowedPQ
	t.monitorPass += ce.monitorPass
	t.off += ce.off
	for r, n := range ce.denied {
		t.denied[r] += n
	}
	for id, cc := range ce.clients {
		x := t.clients[id]
		if x == nil {
			x = &clientCell{}
			t.clients[id] = x
		}
		x.total += cc.total
		x.monitorPass += cc.monitorPass
	}
}

func rows(m map[key]*cell) []Row {
	out := make([]Row, 0, len(m))
	for k, ce := range m {
		r := Row{IDP: k.idp, Route: k.route, Protocol: k.protocol, Total: ce.total, AllowedPQ: ce.allowedPQ,
			MonitorPass: ce.monitorPass, Off: ce.off, Denied: maps.Clone(ce.denied)}
		if r.Denied == nil {
			r.Denied = map[string]int64{}
		}
		for id, cc := range ce.clients {
			r.TopClients = append(r.TopClients, Client{ID: id, Total: cc.total, MonitorPass: cc.monitorPass})
		}
		out = append(out, r.finish())
	}
	sortRows(out)
	return out
}

// finish computes coverage and trims the client list.
func (r Row) finish() Row {
	if checked := r.Total - r.Off; checked > 0 {
		r.Coverage = float64(r.AllowedPQ) / float64(checked)
	} else {
		r.Coverage = 0
	}
	// Clients still sending unsigned requests first, then the busiest.
	slices.SortFunc(r.TopClients, func(a, b Client) int {
		return cmp.Or(cmp.Compare(b.MonitorPass, a.MonitorPass), cmp.Compare(b.Total, a.Total), cmp.Compare(a.ID, b.ID))
	})
	if len(r.TopClients) > topClients {
		r.TopClients = r.TopClients[:topClients]
	}
	if len(r.TopClients) == 0 {
		r.TopClients = nil
	}
	return r
}

func sortRows(rs []Row) {
	slices.SortFunc(rs, func(a, b Row) int {
		return cmp.Or(cmp.Compare(a.IDP, b.IDP), cmp.Compare(a.Route, b.Route), cmp.Compare(a.Protocol, b.Protocol))
	})
}

// Merge adds up the reports of several guards. Client lists are merged from
// each guard's top clients, so a client that is in no guard's top list is
// not shown.
func Merge(reports []*Report) *Report {
	out := &Report{Windows: map[string][]Row{}}
	for _, w := range []string{WindowStart, Window1h, Window24h} {
		sum := map[key]*Row{}
		for _, rep := range reports {
			for _, r := range rep.Windows[w] {
				k := key{r.IDP, r.Route, r.Protocol}
				t := sum[k]
				if t == nil {
					t = &Row{IDP: r.IDP, Route: r.Route, Protocol: r.Protocol, Denied: map[string]int64{}}
					sum[k] = t
				}
				t.Total += r.Total
				t.AllowedPQ += r.AllowedPQ
				t.MonitorPass += r.MonitorPass
				t.Off += r.Off
				for reason, n := range r.Denied {
					t.Denied[reason] += n
				}
				for _, c := range r.TopClients {
					i := slices.IndexFunc(t.TopClients, func(x Client) bool { return x.ID == c.ID })
					if i < 0 {
						t.TopClients = append(t.TopClients, c)
					} else {
						t.TopClients[i].Total += c.Total
						t.TopClients[i].MonitorPass += c.MonitorPass
					}
				}
			}
		}
		rs := make([]Row, 0, len(sum))
		for _, r := range sum {
			rs = append(rs, r.finish())
		}
		sortRows(rs)
		out.Windows[w] = rs
	}
	for i, rep := range reports {
		if i == 0 || rep.Since.Before(out.Since) {
			out.Since = rep.Since
		}
		if rep.Now.After(out.Now) {
			out.Now = rep.Now
		}
	}
	return out
}

// DefaultMinRequests is how many checked requests a row needs before it is
// called ready to enforce.
const DefaultMinRequests = 100

// Ready says whether a row could be switched to enforce without blocking
// anyone seen in the window: no monitor passes and at least min checked
// requests (minRequests). why explains a no.
func (r Row) Ready(minRequests int64) (ok bool, why string) {
	checked := r.Total - r.Off
	switch {
	case checked == 0 && r.Off > 0:
		return false, "not checked (mode off)"
	case r.MonitorPass > 0:
		return false, plural(r.MonitorPass, "request had", "requests had") + " no valid post-quantum signature"
	case checked < minRequests:
		return false, "only " + plural(checked, "request", "requests") + " seen; wait for " + strconv.FormatInt(minRequests, 10)
	}
	return true, ""
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.FormatInt(n, 10) + " " + many
}
