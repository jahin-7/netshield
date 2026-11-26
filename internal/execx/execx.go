// Package execx runs external commands behind an interface so callers can be
// tested without touching the system.
package execx

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Runner executes a command and returns its standard output.
type Runner interface {
	Run(ctx context.Context, stdin, name string, args ...string) (string, error)
}

// OS runs real commands.
type OS struct{}

// Run implements Runner. Errors include the command's standard error.
func (OS) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Call records one command invocation made through a Fake.
type Call struct {
	Name  string
	Args  []string
	Stdin string
}

// Fake records calls and answers them with Handler (or empty success).
type Fake struct {
	Calls   []Call
	Handler func(c Call) (string, error)
}

// Run implements Runner.
func (f *Fake) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	c := Call{Name: name, Args: args, Stdin: stdin}
	f.Calls = append(f.Calls, c)
	if f.Handler != nil {
		return f.Handler(c)
	}
	return "", nil
}
