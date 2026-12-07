// Package decision defines what a guard decided about one request and
// writes the decision log: one JSON line per decision or policy change.
//
// What it writes: only the fields of a Line. It never writes tokens,
// countersignatures, cookies, form values or header changes. Subjects are
// left out unless a key is set, and then written only as an HMAC.
package decision

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// QueueSize is how many lines may wait for the writer before lines are
// dropped.
const QueueSize = 10000

// MinSubjectKeySize is the shortest accepted subject HMAC key.
const MinSubjectKeySize = 32

// Line is one line of the decision log.
type Line struct {
	Time       string  `json:"ts"`
	Type       string  `json:"type"` // decision | policy_change | keyset_loaded
	RequestID  string  `json:"request_id,omitempty"`
	Route      string  `json:"route,omitempty"`
	IDP        string  `json:"idp,omitempty"`
	Protocol   string  `json:"protocol,omitempty"`
	ClientID   string  `json:"client_id,omitempty"`
	Subject    string  `json:"subject,omitempty"`
	Issuer     string  `json:"issuer,omitempty"` // only for idp unknown
	Outcome    Outcome `json:"outcome,omitempty"`
	Reason     Reason  `json:"reason,omitempty"`
	VerifiedBy string  `json:"verified_by,omitempty"`
	Alg        string  `json:"alg,omitempty"`
	KID        string  `json:"kid,omitempty"`
	Rule       string  `json:"rule,omitempty"`
	Mode       string  `json:"mode,omitempty"`
	Front      string  `json:"front,omitempty"`
	TLSGroup   string  `json:"tls_group,omitempty"`
	OldMode    string  `json:"old_mode,omitempty"`
	NewMode    string  `json:"new_mode,omitempty"`
	// keyset_loaded only.
	Seq       uint64   `json:"seq,omitempty"`
	IssuedAt  string   `json:"issued_at,omitempty"`
	ExpiresAt string   `json:"expires_at,omitempty"`
	KIDs      []string `json:"kids,omitempty"`
	RootAlg   string   `json:"root_alg,omitempty"`
}

const tsFormat = "2006-01-02T15:04:05.000Z07:00"

// Options configures a Log.
type Options struct {
	Path          string  // stdout, stderr or a file
	MaxSize       int64   // rotate the file at this size (0: never)
	MaxFiles      int     // rotated files kept
	SampleAllowed float64 // share of allowed decisions written, 0 to 1
	SubjectKey    []byte  // HMAC key for subjects; nil: subjects left out
	// OnDrop is called with the outcome of every line dropped because the
	// queue was full or the write failed ("policy_change" for policy
	// events, "keyset_loaded" for key set events).
	OnDrop func(outcome string)
	// OnWriteError is called for every failed write (for example, the disk
	// is full). Deciding continues; only the log line is lost.
	OnWriteError func(error)
	// QueueSize is how many lines may wait for the writer. Default:
	// QueueSize.
	QueueSize int
}

type item struct {
	line    Line
	outcome string // "" for lines that are never dropped
	allow   bool
}

// Log writes decision log lines from a background goroutine.
type Log struct {
	opts Options
	now  func() time.Time
	rnd  func() float64

	mu      sync.Mutex
	cond    *sync.Cond
	q       []item
	cap     int
	closed  bool
	stopped chan struct{}
	err     error

	// Owned by the writer goroutine.
	w    io.Writer
	f    *os.File // nil for stdout, stderr and NewWriter
	size int64
}

// Open opens the decision log.
func Open(o Options) (*Log, error) {
	if o.SubjectKey != nil && len(o.SubjectKey) < MinSubjectKeySize {
		return nil, fmt.Errorf("the subject HMAC key is %d bytes; use at least %d random bytes", len(o.SubjectKey), MinSubjectKeySize)
	}
	switch o.Path {
	case "", "stdout":
		return start(os.Stdout, nil, o), nil
	case "stderr":
		return start(os.Stderr, nil, o), nil
	}
	f, _, err := openFile(o.Path)
	if err != nil {
		return nil, err
	}
	return start(f, f, o), nil
}

// ReadSubjectKey reads a subject HMAC key file. A trailing newline is
// ignored.
func ReadSubjectKey(path string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	b = bytes.TrimRight(b, "\r\n")
	if len(b) < MinSubjectKeySize {
		return nil, fmt.Errorf("%s holds %d bytes; use at least %d random bytes (for example: head -c 32 /dev/urandom | base64 > %s)", path, len(b), MinSubjectKeySize, path)
	}
	return b, nil
}

func openFile(path string) (*os.File, int64, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, 0, err
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

// NewWriter logs every line to w (tests, embedding).
func NewWriter(w io.Writer) *Log { return start(w, nil, Options{SampleAllowed: 1}) }

// NewWriterWith writes lines to w with the given options (Path, MaxSize and
// MaxFiles are ignored).
func NewWriterWith(w io.Writer, o Options) *Log { return start(w, nil, o) }

func start(w io.Writer, f *os.File, o Options) *Log {
	if o.QueueSize <= 0 {
		o.QueueSize = QueueSize
	}
	l := &Log{opts: o, now: time.Now, rnd: rand.Float64, cap: o.QueueSize, stopped: make(chan struct{}), w: w, f: f}
	if f != nil {
		if fi, err := f.Stat(); err == nil {
			l.size = fi.Size()
		}
	}
	if l.opts.OnDrop == nil {
		l.opts.OnDrop = func(string) {}
	}
	if l.opts.OnWriteError == nil {
		l.opts.OnWriteError = func(error) {}
	}
	l.cond = sync.NewCond(&l.mu)
	go l.run()
	return l
}

// Subject returns how a subject is written: "" without a key, else
// hmac-sha256:<hex>.
func (l *Log) Subject(s string) string {
	if s == "" || l.opts.SubjectKey == nil {
		return ""
	}
	m := hmac.New(sha256.New, l.opts.SubjectKey)
	m.Write([]byte(s))
	return "hmac-sha256:" + hex.EncodeToString(m.Sum(nil))
}

// Decision queues one decision. Allowed decisions are sampled.
func (l *Log) Decision(d Decision) {
	if d.Outcome == Allow && l.opts.SampleAllowed < 1 && l.rnd() >= l.opts.SampleAllowed {
		return
	}
	t := d.Time
	if t.IsZero() {
		t = l.now()
	}
	l.push(item{outcome: string(d.Outcome), allow: d.Outcome == Allow, line: Line{
		Time: t.UTC().Format(tsFormat), Type: "decision", RequestID: d.RequestID,
		Route: d.Route, IDP: d.IDP, Protocol: d.Protocol, ClientID: d.ClientID, Subject: l.Subject(d.Subject), Issuer: d.Issuer,
		Outcome: d.Outcome, Reason: d.Reason, VerifiedBy: d.VerifiedBy, Alg: d.Alg, KID: d.KID,
		Rule: d.Rule, Mode: d.Mode, Front: d.Front, TLSGroup: d.TLSGroup,
	}})
}

// PolicyChange records that a rule's mode changed (old is empty for a rule
// that did not exist before, new for one that was removed).
func (l *Log) PolicyChange(rule, oldMode, newMode string) {
	l.push(item{line: Line{Time: l.now().UTC().Format(tsFormat), Type: "policy_change", Rule: rule, OldMode: oldMode, NewMode: newMode}})
}

// KeysetLoaded records that a guard started using a key set: the IdP, its
// sequence number, when it was issued and expires, its key IDs and the
// algorithm of the root that signed it. The evidence report builds the
// rotation history from these lines.
func (l *Log) KeysetLoaded(idp string, seq uint64, issued, expires time.Time, kids []string, rootAlg string) {
	l.push(item{line: Line{
		Time: l.now().UTC().Format(tsFormat), Type: "keyset_loaded", IDP: idp, Seq: seq,
		IssuedAt: issued.UTC().Format(tsFormat), ExpiresAt: expires.UTC().Format(tsFormat), KIDs: kids, RootAlg: rootAlg,
	}})
}

// push queues a line. When the queue is full, an allowed decision is
// dropped; any other line takes the place of the oldest queued allowed
// decision; if there is none, a monitor_pass or off decision is dropped,
// while denies and policy changes are always queued.
func (l *Log) push(it item) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if len(l.q) >= l.cap {
		if it.allow {
			l.opts.OnDrop(string(Allow))
			return
		}
		evicted := false
		for i := range l.q {
			if l.q[i].allow {
				l.q = append(l.q[:i], l.q[i+1:]...)
				l.opts.OnDrop(string(Allow))
				evicted = true
				break
			}
		}
		if !evicted && it.outcome != "" && it.outcome != string(Deny) {
			l.opts.OnDrop(it.outcome)
			return
		}
	}
	l.q = append(l.q, it)
	l.cond.Signal()
}

func (l *Log) run() {
	defer close(l.stopped)
	for {
		l.mu.Lock()
		for len(l.q) == 0 && !l.closed {
			l.cond.Wait()
		}
		batch := l.q
		l.q = nil
		closed := l.closed
		l.mu.Unlock()
		for _, it := range batch {
			if err := l.write(it.line); err != nil {
				l.setErr(err)
				l.opts.OnWriteError(err)
				l.opts.OnDrop(it.dropLabel())
			}
		}
		if closed && len(batch) == 0 {
			return
		}
	}
}

// write writes one line and returns the error that lost it, if any.
func (l *Log) write(line Line) error {
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if l.f != nil && l.opts.MaxSize > 0 && l.size > 0 && l.size+int64(len(b)) > l.opts.MaxSize {
		if err := l.rotate(); err != nil {
			l.setErr(err)
		}
	}
	n, err := l.w.Write(b)
	l.size += int64(n)
	return err
}

// dropLabel is the OnDrop label for a line: its outcome, or its type.
func (it item) dropLabel() string {
	if it.outcome != "" {
		return it.outcome
	}
	return it.line.Type
}

func (l *Log) setErr(err error) {
	l.mu.Lock()
	if l.err == nil {
		l.err = err
	}
	l.mu.Unlock()
}

// rotate renames path to path.1, path.1 to path.2 and so on, keeping
// MaxFiles rotated files, and opens a new path.
func (l *Log) rotate() error {
	p := l.opts.Path
	if err := l.f.Close(); err != nil {
		return err
	}
	keep := max(l.opts.MaxFiles, 0)
	_ = os.Remove(fmt.Sprintf("%s.%d", p, keep))
	for i := keep - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", p, i), fmt.Sprintf("%s.%d", p, i+1))
	}
	if keep > 0 {
		if err := os.Rename(p, p+".1"); err != nil {
			return err
		}
	} else if err := os.Remove(p); err != nil {
		return err
	}
	f, size, err := openFile(p)
	if err != nil {
		l.w = io.Discard
		l.f = nil
		return err
	}
	l.f, l.w, l.size = f, f, size
	return nil
}

// Close writes every queued line and closes the file. Lines queued after
// Close are dropped. Closing twice is harmless.
func (l *Log) Close() error {
	l.mu.Lock()
	already := l.closed
	l.closed = true
	l.cond.Broadcast()
	l.mu.Unlock()
	<-l.stopped
	if already {
		return nil
	}
	var cerr error
	if l.f != nil {
		cerr = l.f.Close()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.err, cerr)
}
