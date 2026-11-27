package endpoint

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Header names used by the Wazuh integration script.
const (
	HeaderTimestamp = "X-NetShield-Timestamp"
	HeaderSignature = "X-NetShield-Signature"
)

// Sign returns the signature the integration script must send: the hex
// HMAC-SHA256 of "<timestamp>.<body>" under the shared secret.
func Sign(secret []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Receiver accepts alerts pushed by a Wazuh manager's integration script.
type Receiver struct {
	Svc    *Service
	Secret []byte
}

// Handler returns the receiver's routes.
func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /v1/wazuh/alert", r.alert)
	return mux
}

// HTTPServer wraps the handler with timeouts and header limits.
func (r *Receiver) HTTPServer(addr string) *http.Server {
	return &http.Server{Addr: addr, Handler: r.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
}

var errAuth = errors.New("bad signature")

func (r *Receiver) verify(req *http.Request, body []byte) error {
	tsv := req.Header.Get(HeaderTimestamp)
	secs, err := strconv.ParseInt(tsv, 10, 64)
	if err != nil {
		return errAuth
	}
	skew := r.Svc.now().Sub(time.Unix(secs, 0))
	max := time.Duration(r.Svc.Cfg.MaxSkewSeconds) * time.Second
	if skew > max || skew < -max {
		return errors.New("timestamp outside the allowed window")
	}
	got := strings.TrimSpace(req.Header.Get(HeaderSignature))
	if !hmac.Equal([]byte(got), []byte(Sign(r.Secret, tsv, body))) {
		return errAuth
	}
	return nil
}

func (r *Receiver) alert(w http.ResponseWriter, req *http.Request) {
	max := r.Svc.Cfg.MaxBodyBytes
	if req.ContentLength > max {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, max))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
		return
	}
	// The signature is checked before the body is parsed or anything stored.
	if err := r.verify(req, body); err != nil {
		_ = r.Svc.DB.Count("webhook-rejected")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	a, err := ParseAlert(body)
	if err != nil {
		_ = r.Svc.DB.Count("malformed")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a usable Wazuh alert"})
		return
	}
	out, err := r.Svc.Handle(a, "webhook")
	if err != nil {
		log.Printf("endpoint: could not process alert %s from agent %s: %v (run `endpoint ingest` on the manager's alerts.json to backfill)", a.ID, a.AgentID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not process the alert"})
		return
	}
	if out != Filtered && out != Manager {
		log.Printf("endpoint: alert %s agent %s rule %s: %s", a.ID, a.AgentID, a.RuleID, out)
	}
	writeJSON(w, http.StatusOK, map[string]string{"outcome": string(out)})
}
