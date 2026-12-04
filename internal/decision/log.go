// Package decision defines what a guard decided about one request and
// writes the decision log: one JSON line per decision or policy change.
//
// What it trusts: the values it is given. It never writes tokens,
// countersignatures, cookies or form values; callers pass only the fields
// of an Event.
package decision

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one line of the decision log.
type Event struct {
	Time    time.Time `json:"ts"`
	Type    string    `json:"type"` // decision | policy_change
	Rule    string    `json:"rule,omitempty"`
	OldMode string    `json:"old_mode,omitempty"`
	NewMode string    `json:"new_mode,omitempty"`
}

// Log writes decision log lines.
type Log struct {
	mu  sync.Mutex
	w   io.Writer
	c   io.Closer
	now func() time.Time
}

// Open opens the decision log at path ("stdout", "stderr" or a file).
func Open(path string) (*Log, error) {
	switch path {
	case "", "stdout":
		return &Log{w: os.Stdout, now: time.Now}, nil
	case "stderr":
		return &Log{w: os.Stderr, now: time.Now}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{w: f, c: f, now: time.Now}, nil
}

// NewWriter logs to w (tests, embedding).
func NewWriter(w io.Writer) *Log { return &Log{w: w, now: time.Now} }

// PolicyChange records that a rule's mode changed (old is empty for a rule
// that did not exist before).
func (l *Log) PolicyChange(rule, oldMode, newMode string) {
	l.write(Event{Time: l.now().UTC(), Type: "policy_change", Rule: rule, OldMode: oldMode, NewMode: newMode})
}

func (l *Log) write(e Event) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(append(b, '\n'))
}

// Close flushes and closes the log file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.c != nil {
		err := l.c.Close()
		l.c = nil
		return err
	}
	return nil
}
