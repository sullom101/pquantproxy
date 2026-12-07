// Package cli is the subcommand dispatcher of the pquantproxy binary and the
// output helpers every subcommand shares.
//
// It uses only the standard flag package. Every command has a usage line,
// a one-line summary and one example, shown by -h. Exit codes are the same
// everywhere: 0 ok, 1 a problem was found or it would not start, 2 the
// command line was wrong.
//
// What it trusts: nothing. It parses arguments and formats text.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Exit codes.
const (
	OK      = 0 // done, nothing wrong
	Problem = 1 // a problem was found, or it would not start
	Usage   = 2 // the command line was wrong
)

// Env is what a command may touch: its output streams and the environment.
// Tests replace it.
type Env struct {
	Stdout, Stderr io.Writer
	Stdin          io.Reader
	LookupEnv      func(string) (string, bool)
}

// OSEnv is the process environment.
func OSEnv() *Env {
	return &Env{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin, LookupEnv: os.LookupEnv}
}

// Printf writes to standard output and ignores write errors (a closed pipe
// is not the command's problem).
func (e *Env) Printf(format string, a ...any) { _, _ = fmt.Fprintf(e.Stdout, format, a...) }

// Errorf writes to standard error.
func (e *Env) Errorf(format string, a ...any) { _, _ = fmt.Fprintf(e.Stderr, format, a...) }

// Command is one subcommand, or a group of them (Subs).
type Command struct {
	Name    string // as typed: "check", or "schema" inside "config"
	Summary string // one line, shown in the command list
	Usage   string // flags and arguments after the command path, e.g. "-config FILE [-json]"
	Example string // one complete example command line
	// Flags declares the command's flags on fs before parsing. The
	// returned function runs the command after a successful parse, with
	// the arguments left after the flags.
	Flags func(fs *flag.FlagSet) func(env *Env, args []string) int
	Subs  []*Command
	// Hidden commands run when typed but are left out of the command list
	// and of "did you mean" suggestions (tools for testing, not for daily
	// use).
	Hidden bool
}

// App is the top-level program.
type App struct {
	Name     string
	Summary  string
	Commands []*Command
	// Default runs when the first argument is a flag (for example
	// "pquantproxy -config x.yaml" runs "pquantproxy run -config x.yaml").
	Default string
}

// Main runs the program with args (without the program name) and returns
// the exit code.
func (a *App) Main(env *Env, args []string) int {
	if len(args) == 0 {
		a.help(env.Stderr)
		return Usage
	}
	switch args[0] {
	case "-version", "--version":
		if find(a.Commands, "version") != nil {
			args = []string{"version"}
		}
	case "-h", "-help", "--help", "help":
		if len(args) > 1 {
			return a.Main(env, append(args[1:], "-h"))
		}
		a.help(env.Stdout)
		return OK
	}
	if strings.HasPrefix(args[0], "-") && a.Default != "" {
		args = append([]string{a.Default}, args...)
	}
	return dispatch(env, a.Name, a.Commands, args)
}

func dispatch(env *Env, path string, cmds []*Command, args []string) int {
	c := find(cmds, args[0])
	if c == nil {
		env.Errorf("%s: unknown command %q.%s\nRun \"%s -h\" for the list of commands.\n", path, args[0], didYouMean(args[0], cmds), path)
		return Usage
	}
	path += " " + c.Name
	args = args[1:]
	if len(c.Subs) > 0 {
		if len(args) == 0 || args[0] == "-h" || args[0] == "-help" || args[0] == "--help" {
			w, code := env.Stdout, OK
			if len(args) == 0 {
				w, code = env.Stderr, Usage
			}
			groupHelp(w, path, c)
			return code
		}
		return dispatch(env, path, c.Subs, args)
	}
	fs := flag.NewFlagSet(path, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	run := c.Flags(fs)
	// The flag package would print the help to stderr on -h before
	// returning ErrHelp; print it once, to stdout for -h and to stderr
	// after a flag error (which the flag package has already printed).
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			commandHelp(env.Stdout, path, c, fs)
			return OK
		}
		commandHelp(env.Stderr, path, c, fs)
		return Usage
	}
	return run(env, fs.Args())
}

func find(cmds []*Command, name string) *Command {
	for _, c := range cmds {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func didYouMean(s string, cmds []*Command) string {
	best, bestD := "", 3
	for _, c := range cmds {
		if c.Hidden {
			continue
		}
		if d := distance(s, c.Name); d < bestD {
			best, bestD = c.Name, d
		}
	}
	if best == "" {
		return ""
	}
	return fmt.Sprintf(" Did you mean %q?", best)
}

func distance(a, b string) int {
	if len(a) > 32 || len(b) > 32 {
		return 99
	}
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

func (a *App) help(w io.Writer) {
	_, _ = fmt.Fprintf(w, "%s: %s\n\nUsage:\n  %s <command> [flags]\n\nCommands:\n", a.Name, a.Summary, a.Name)
	listCommands(w, a.Commands)
	_, _ = fmt.Fprintf(w, "\nRun \"%s <command> -h\" for the flags of a command and an example.\n", a.Name)
}

func listCommands(w io.Writer, cmds []*Command) {
	width := 0
	for _, c := range cmds {
		if !c.Hidden {
			width = max(width, len(c.Name))
		}
	}
	for _, c := range cmds {
		if c.Hidden {
			continue
		}
		_, _ = fmt.Fprintf(w, "  %-*s  %s\n", width, c.Name, c.Summary)
	}
}

func groupHelp(w io.Writer, path string, c *Command) {
	_, _ = fmt.Fprintf(w, "%s: %s\n\nUsage:\n  %s <command> [flags]\n\nCommands:\n", path, c.Summary, path)
	listCommands(w, c.Subs)
	if c.Example != "" {
		_, _ = fmt.Fprintf(w, "\nExample:\n  %s\n", c.Example)
	}
}

func commandHelp(w io.Writer, path string, c *Command, fs *flag.FlagSet) {
	_, _ = fmt.Fprintf(w, "%s: %s\n\nUsage:\n  %s %s\n", path, c.Summary, path, c.Usage)
	if c.Example != "" {
		_, _ = fmt.Fprintf(w, "\nExample:\n  %s\n", c.Example)
	}
	var names []string
	fs.VisitAll(func(f *flag.Flag) { names = append(names, f.Name) })
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	_, _ = fmt.Fprintf(w, "\nFlags:\n")
	for _, n := range names {
		f := fs.Lookup(n)
		kind, usage := flag.UnquoteUsage(f)
		line := "  -" + n
		if kind != "" {
			line += " " + kind
		}
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" && f.DefValue != "0s" {
			usage += fmt.Sprintf(" (default %s)", f.DefValue)
		}
		_, _ = fmt.Fprintf(w, "%s\n      %s\n", line, usage)
	}
}

// Walk calls fn for every runnable command with its full path.
func (a *App) Walk(fn func(path string, c *Command)) {
	var walk func(prefix string, cmds []*Command)
	walk = func(prefix string, cmds []*Command) {
		for _, c := range cmds {
			p := prefix + " " + c.Name
			if len(c.Subs) > 0 {
				fn(p, c)
				walk(p, c.Subs)
				continue
			}
			fn(p, c)
		}
	}
	walk(a.Name, a.Commands)
}

// SplitList splits a comma-separated flag value and drops empty items.
func SplitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
