package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Message is everything that leaves the machine. It has no free-form
// fields filled from network data.
type Message struct {
	Title    string
	Body     string
	Severity string
	Click    string // dashboard link, optional
}

// Notifier delivers a message. Adapters other than ntfy can implement it.
type Notifier interface {
	Send(ctx context.Context, m Message) error
}

// NTFYSender posts to an ntfy server.
type NTFYSender struct {
	Cfg    NTFY
	Client *http.Client
}

// NewNTFY returns a sender that does not follow redirects, so a token is never
// forwarded to a different host.
func NewNTFY(c NTFY) *NTFYSender {
	return &NTFYSender{Cfg: c, Client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (s *NTFYSender) token() (string, error) {
	if s.Cfg.TokenFile == "" {
		return "", nil
	}
	fi, err := os.Stat(s.Cfg.TokenFile)
	if err != nil {
		return "", errors.New("the ntfy token file cannot be read")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the ntfy token file must not be readable by group or others (mode 600)")
	}
	b, err := os.ReadFile(s.Cfg.TokenFile)
	if err != nil {
		return "", errors.New("the ntfy token file cannot be read")
	}
	return strings.TrimSpace(string(b)), nil
}

// scrub removes the topic and token from text that may be logged or stored.
func (s *NTFYSender) scrub(text, token string) string {
	for _, secret := range []string{token, s.Cfg.Topic} {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "***")
		}
	}
	return text
}

var priority = map[string]string{"critical": "5", "high": "4", "medium": "3", "low": "2", "info": "1"}

// Send posts one message.
func (s *NTFYSender) Send(ctx context.Context, m Message) error {
	tok, err := s.token()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.Cfg.URL, "/")+"/"+s.Cfg.Topic, strings.NewReader(m.Body))
	if err != nil {
		return errors.New("bad ntfy address")
	}
	req.Header.Set("Title", m.Title)
	req.Header.Set("Priority", priority[m.Severity])
	req.Header.Set("Tags", "shield")
	if m.Click != "" {
		req.Header.Set("Click", m.Click)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		// net/http errors quote the URL, which contains the topic.
		var msg string
		if errors.Is(err, context.DeadlineExceeded) {
			msg = "timed out"
		} else {
			msg = s.scrub(err.Error(), tok)
		}
		return fmt.Errorf("ntfy request failed: %s", msg)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("ntfy answered %d", resp.StatusCode)
	}
	return nil
}
