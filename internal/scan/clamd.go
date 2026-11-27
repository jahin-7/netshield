package scan

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Clamd talks to a ClamAV daemon over its documented command protocol.
type Clamd struct {
	Network string // "unix" or "tcp"
	Address string
}

func (c *Clamd) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, c.Network, c.Address)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	return conn, nil
}

func readReply(conn net.Conn) (string, error) {
	s, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString(0)
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimRight(s, "\x00\n"), nil
}

func (c *Clamd) command(ctx context.Context, cmd string) (string, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("z" + cmd + "\x00")); err != nil {
		return "", err
	}
	return readReply(conn)
}

// Ping reports whether the daemon answers.
func (c *Clamd) Ping(ctx context.Context) error {
	r, err := c.command(ctx, "PING")
	if err != nil {
		return err
	}
	if r != "PONG" {
		return fmt.Errorf("unexpected PING reply %q", r)
	}
	return nil
}

// Version returns the engine and signature versions, for example
// "ClamAV 1.5.4/28194/Wed Nov 25 12:26:59 2026".
func (c *Clamd) Version(ctx context.Context) (string, error) { return c.command(ctx, "VERSION") }

// Verdict is the outcome of one scan.
type Verdict struct {
	Found     bool
	Signature string
}

// ErrScan means the engine reported an error instead of a verdict.
var ErrScan = errors.New("scan engine error")

// Scan streams r to the daemon with INSTREAM. The content is only ever sent as
// data; nothing is opened or run by name.
func (c *Clamd) Scan(ctx context.Context, r io.Reader) (*Verdict, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return nil, err
	}
	buf := make([]byte, 64*1024)
	var hdr [4]byte
	var werr error
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(hdr[:], uint32(n))
			if _, werr = conn.Write(hdr[:]); werr == nil {
				_, werr = conn.Write(buf[:n])
			}
			if werr != nil {
				break // the daemon may have closed early with an explanation
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	if werr == nil {
		binary.BigEndian.PutUint32(hdr[:], 0)
		_, werr = conn.Write(hdr[:])
	}
	reply, rerr := readReply(conn)
	if reply == "" {
		if werr != nil {
			return nil, werr
		}
		return nil, rerr
	}
	return ParseReply(reply)
}

// ParseReply interprets one clamd INSTREAM reply line.
func ParseReply(reply string) (*Verdict, error) {
	body := strings.TrimPrefix(reply, "stream: ")
	switch {
	case body == "OK":
		return &Verdict{}, nil
	case strings.HasSuffix(body, " FOUND"):
		sig := strings.TrimSuffix(body, " FOUND")
		if sig == "" {
			return nil, fmt.Errorf("%w: empty signature name in %q", ErrScan, reply)
		}
		return &Verdict{Found: true, Signature: sig}, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrScan, reply)
}

// ParseVersion splits clamd's VERSION reply into engine and signature version.
func ParseVersion(v string) (engine, sigs string) {
	parts := strings.SplitN(v, "/", 3)
	engine = parts[0]
	if len(parts) > 1 {
		sigs = parts[1]
	}
	return
}
